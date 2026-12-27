#![cfg(target_os = "linux")]

//! Multipart uploads must do what they say. The restored gateway answered
//! AbortMultipartUpload 204 for any id, completed an upload whose body it could
//! not parse by assembling every part, accepted any ETag, let an upload id
//! complete onto a different key than it was created for, destroyed the upload
//! when a completion failed, and listed every upload as initiated "now".

mod common;
use common::*;

fn upload_id(r: &Reply) -> String {
    let t = r.text();
    let a = t.find("<UploadId>").expect("UploadId") + 10;
    let b = t[a..].find("</UploadId>").unwrap() + a;
    t[a..b].to_string()
}

async fn begin(gw: &Gateway, key: &str) -> String {
    let r = post(&gw.url(&format!("/mp-bucket/{key}?uploads")), b"").await;
    assert_eq!(r.status, 200, "{}", r.text());
    upload_id(&r)
}

async fn part(gw: &Gateway, key: &str, id: &str, n: u32, data: &[u8]) -> String {
    let r = put(
        &gw.url(&format!("/mp-bucket/{key}?partNumber={n}&uploadId={id}")),
        data,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    r.header("etag").unwrap()
}

fn complete_body<S: AsRef<str>>(parts: &[(u32, S)]) -> Vec<u8> {
    let mut s = String::from("<CompleteMultipartUpload>");
    for (n, etag) in parts {
        s.push_str(&format!(
            "<Part><PartNumber>{n}</PartNumber><ETag>{}</ETag></Part>",
            etag.as_ref().replace('"', "&quot;")
        ));
    }
    s.push_str("</CompleteMultipartUpload>");
    s.into_bytes()
}

async fn gw() -> Gateway {
    let gw = start().await;
    gw.mkbucket("mp-bucket");
    gw
}

#[tokio::test]
async fn a_full_upload_assembles_the_parts_in_the_order_listed() {
    let gw = gw().await;
    let id = begin(&gw, "big.bin").await;
    let e2 = part(&gw, "big.bin", &id, 2, b"-world").await;
    let e1 = part(&gw, "big.bin", &id, 1, b"hello").await;
    let r = post(
        &gw.url(&format!("/mp-bucket/big.bin?uploadId={id}")),
        &complete_body(&[(1, &e1), (2, &e2)]),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(
        std::fs::read(gw.path("mp-bucket/big.bin")).unwrap(),
        b"hello-world"
    );
    // The id is spent.
    let r = delete(&gw.url(&format!("/mp-bucket/big.bin?uploadId={id}"))).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.code().as_deref(), Some("NoSuchUpload"));
}

#[tokio::test]
async fn aborting_an_unknown_upload_is_no_such_upload_not_204() {
    let gw = gw().await;
    let r = delete(&gw.url("/mp-bucket/x.bin?uploadId=does-not-exist")).await;
    assert_eq!(r.status, 404, "{}", r.text());
    assert_eq!(r.code().as_deref(), Some("NoSuchUpload"));
}

#[tokio::test]
async fn abort_removes_the_upload_and_a_second_abort_is_an_error() {
    let gw = gw().await;
    let id = begin(&gw, "a.bin").await;
    part(&gw, "a.bin", &id, 1, b"data").await;
    let url = gw.url(&format!("/mp-bucket/a.bin?uploadId={id}"));
    assert_eq!(delete(&url).await.status, 204);
    assert_eq!(delete(&url).await.status, 404);
    let r = put(
        &gw.url(&format!("/mp-bucket/a.bin?partNumber=2&uploadId={id}")),
        b"x",
    )
    .await;
    assert_eq!(r.status, 404);
    assert!(!gw.path("mp-bucket/a.bin").exists());
}

#[tokio::test]
async fn an_upload_id_only_works_for_the_key_it_was_created_for() {
    let gw = gw().await;
    let id = begin(&gw, "mine.bin").await;
    let e = part(&gw, "mine.bin", &id, 1, b"mine").await;
    // Another key.
    let r = put(
        &gw.url(&format!("/mp-bucket/other.bin?partNumber=1&uploadId={id}")),
        b"x",
    )
    .await;
    assert_eq!(r.status, 404);
    let r = post(
        &gw.url(&format!("/mp-bucket/other.bin?uploadId={id}")),
        &complete_body(&[(1, &e)]),
    )
    .await;
    assert_eq!(r.status, 404);
    assert!(!gw.path("mp-bucket/other.bin").exists());
    assert_eq!(
        delete(&gw.url(&format!("/mp-bucket/other.bin?uploadId={id}")))
            .await
            .status,
        404
    );
    // The upload is intact for its own key.
    let r = post(
        &gw.url(&format!("/mp-bucket/mine.bin?uploadId={id}")),
        &complete_body(&[(1, &e)]),
    )
    .await;
    assert_eq!(r.status, 200);
}

#[tokio::test]
async fn a_body_that_is_not_understood_does_not_assemble_all_parts() {
    let gw = gw().await;
    let id = begin(&gw, "c.bin").await;
    let e = part(&gw, "c.bin", &id, 1, b"abc").await;
    for body in [&b"garbage"[..], b"<CompleteMultipartUpload/>", b""] {
        let r = post(&gw.url(&format!("/mp-bucket/c.bin?uploadId={id}")), body).await;
        assert_eq!(r.status, 400, "{}", r.text());
        assert_eq!(r.code().as_deref(), Some("MalformedXML"));
        assert!(
            !gw.path("mp-bucket/c.bin").exists(),
            "garbage completed the upload"
        );
    }
    // None of those failures spent the upload.
    let r = post(
        &gw.url(&format!("/mp-bucket/c.bin?uploadId={id}")),
        &complete_body(&[(1, &e)]),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
}

#[tokio::test]
async fn a_wrong_etag_or_a_missing_part_is_invalid_part_and_keeps_the_upload() {
    let gw = gw().await;
    let id = begin(&gw, "d.bin").await;
    let e1 = part(&gw, "d.bin", &id, 1, b"one").await;
    let url = gw.url(&format!("/mp-bucket/d.bin?uploadId={id}"));
    let r = post(&url, &complete_body(&[(1, "\"0000\"")])).await;
    assert_eq!((r.status, r.code().as_deref()), (400, Some("InvalidPart")));
    let r = post(&url, &complete_body(&[(1, e1.as_str()), (2, "\"aaaa\"")])).await;
    assert_eq!((r.status, r.code().as_deref()), (400, Some("InvalidPart")));
    assert!(!gw.path("mp-bucket/d.bin").exists());
    assert_eq!(post(&url, &complete_body(&[(1, &e1)])).await.status, 200);
    assert_eq!(std::fs::read(gw.path("mp-bucket/d.bin")).unwrap(), b"one");
}

#[tokio::test]
async fn parts_out_of_order_or_repeated_are_invalid_part_order() {
    let gw = gw().await;
    let id = begin(&gw, "e.bin").await;
    let e1 = part(&gw, "e.bin", &id, 1, b"1").await;
    let e2 = part(&gw, "e.bin", &id, 2, b"2").await;
    let url = gw.url(&format!("/mp-bucket/e.bin?uploadId={id}"));
    for parts in [vec![(2, &e2), (1, &e1)], vec![(1, &e1), (1, &e1)]] {
        let r = post(&url, &complete_body(&parts)).await;
        assert_eq!(
            (r.status, r.code().as_deref()),
            (400, Some("InvalidPartOrder"))
        );
    }
    assert!(!gw.path("mp-bucket/e.bin").exists());
}

#[tokio::test]
async fn list_parts_and_list_uploads_are_truthful() {
    let gw = gw().await;
    let id = begin(&gw, "l.bin").await;
    part(&gw, "l.bin", &id, 3, b"three").await;
    let r = get(&gw.url(&format!("/mp-bucket/l.bin?uploadId={id}"))).await;
    assert_eq!(r.status, 200);
    assert!(
        r.text().contains("<PartNumber>3</PartNumber>"),
        "{}",
        r.text()
    );
    assert_eq!(
        get(&gw.url("/mp-bucket/l.bin?uploadId=nope")).await.status,
        404
    );

    let first = get(&gw.url("/mp-bucket?uploads")).await.text();
    assert!(first.contains(&id), "{first}");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let second = get(&gw.url("/mp-bucket?uploads")).await.text();
    assert_eq!(
        first, second,
        "Initiated changes between calls: it is the current time, not the start time"
    );
}

#[tokio::test]
async fn metadata_on_create_multipart_is_refused_not_dropped() {
    let gw = gw().await;
    let r = send(
        reqwest::Method::POST,
        &gw.url("/mp-bucket/m.bin?uploads"),
        &[("x-amz-meta-owner", "alice")],
        Some(vec![]),
    )
    .await;
    assert_eq!(r.status, 501, "{}", r.text());
}
