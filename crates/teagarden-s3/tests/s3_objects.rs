#![cfg(target_os = "linux")]

//! Object operations must do what the request asked or fail. On the restored
//! gateway a PUT that carried `x-amz-copy-source` (CopyObject), metadata, an ACL
//! or a condition was stored as a plain upload and answered 200; a GET with a
//! `Range` returned the whole object with 200; a folder-marker key became a file;
//! and DeleteObjects looked up the XML-escaped spelling of a key, deleted nothing
//! and reported it deleted.

mod common;
use common::*;

async fn gw_with_bucket() -> Gateway {
    let gw = start().await;
    gw.mkbucket("data-bucket");
    gw
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(data))
}

#[tokio::test]
async fn put_reports_the_etag_that_head_and_get_then_return() {
    let gw = gw_with_bucket().await;
    let url = gw.url("/data-bucket/etag.txt");
    let r = put(&url, b"etag me").await;
    assert_eq!(r.status, 200);
    let etag = r.header("etag").expect("PUT returns an ETag");
    assert_eq!(etag, format!("\"{}\"", sha256_hex(b"etag me")));
    assert_eq!(head(&url).await.header("etag"), Some(etag));
}

#[tokio::test]
async fn copy_object_is_refused_and_the_destination_is_not_touched() {
    let gw = gw_with_bucket().await;
    put(&gw.url("/data-bucket/src.txt"), b"source").await;
    put(&gw.url("/data-bucket/dst.txt"), b"destination").await;
    let r = put_with(
        &gw.url("/data-bucket/dst.txt"),
        &[("x-amz-copy-source", "/data-bucket/src.txt")],
        b"",
    )
    .await;
    assert_eq!(r.status, 501, "{}", r.text());
    assert_eq!(r.code().as_deref(), Some("NotImplemented"));
    assert_eq!(
        std::fs::read(gw.path("data-bucket/dst.txt")).unwrap(),
        b"destination",
        "a refused CopyObject still overwrote the destination"
    );
}

#[tokio::test]
async fn writes_that_carry_unsupported_semantics_are_refused_and_store_nothing() {
    let gw = gw_with_bucket().await;
    let cases: &[(&str, &str)] = &[
        ("x-amz-meta-owner", "alice"),
        ("x-amz-acl", "public-read"),
        ("x-amz-grant-read", "id=1"),
        ("x-amz-tagging", "a=b"),
        ("x-amz-storage-class", "GLACIER"),
        ("x-amz-server-side-encryption", "AES256"),
        ("x-amz-object-lock-mode", "GOVERNANCE"),
        ("x-amz-website-redirect-location", "/elsewhere"),
        ("if-none-match", "*"),
        ("if-match", "\"abc\""),
    ];
    for (i, (h, v)) in cases.iter().enumerate() {
        let url = gw.url(&format!("/data-bucket/refused-{i}.txt"));
        let r = put_with(&url, &[(h, v)], b"payload").await;
        assert_eq!(r.status, 501, "{h}: {}", r.text());
        assert!(
            !gw.path(&format!("data-bucket/refused-{i}.txt")).exists(),
            "{h}: refused but stored"
        );
    }
    // STANDARD is what is stored, so asking for it is fine.
    let r = put_with(
        &gw.url("/data-bucket/ok.txt"),
        &[("x-amz-storage-class", "STANDARD")],
        b"x",
    )
    .await;
    assert_eq!(r.status, 200);
}

#[tokio::test]
async fn a_conditional_delete_is_refused_and_deletes_nothing() {
    let gw = gw_with_bucket().await;
    put(&gw.url("/data-bucket/keep.txt"), b"keep").await;
    let r = send(
        reqwest::Method::DELETE,
        &gw.url("/data-bucket/keep.txt"),
        &[("if-match", "\"nope\"")],
        None,
    )
    .await;
    assert_eq!(r.status, 501, "{}", r.text());
    assert!(gw.path("data-bucket/keep.txt").exists());
}

#[tokio::test]
async fn keys_that_the_volume_cannot_represent_are_refused() {
    let gw = gw_with_bucket().await;
    // A folder marker would become a regular file named "folder".
    let r = put(&gw.url("/data-bucket/folder/"), b"").await;
    assert!(r.status == 501 || r.status == 400, "{}", r.status);
    assert!(!gw.path("data-bucket/folder").exists());
    // Segments that alias other keys once resolved to paths.
    for key in ["a//b"] {
        let r = put(&gw.url(&format!("/data-bucket/{key}")), b"x").await;
        assert!(r.status == 400 || r.status == 404, "{key}: {}", r.status);
    }
    assert!(!gw.path("data-bucket/a").exists());
}

#[tokio::test]
async fn range_gets_return_206_with_exactly_the_requested_bytes() {
    let gw = gw_with_bucket().await;
    let url = gw.url("/data-bucket/digits.txt");
    put(&url, b"0123456789").await;

    let r = get_with(&url, &[("range", "bytes=2-5")]).await;
    assert_eq!(r.status, 206);
    assert_eq!(r.body, b"2345");
    assert_eq!(r.header("content-range").as_deref(), Some("bytes 2-5/10"));
    assert_eq!(r.header("content-length").as_deref(), Some("4"));

    let r = get_with(&url, &[("range", "bytes=7-")]).await;
    assert_eq!((r.status, r.body.as_slice()), (206, &b"789"[..]));
    let r = get_with(&url, &[("range", "bytes=-3")]).await;
    assert_eq!((r.status, r.body.as_slice()), (206, &b"789"[..]));
    // An end past the object is clamped.
    let r = get_with(&url, &[("range", "bytes=8-999")]).await;
    assert_eq!((r.status, r.body.as_slice()), (206, &b"89"[..]));
    assert_eq!(r.header("content-range").as_deref(), Some("bytes 8-9/10"));
}

#[tokio::test]
async fn an_unsatisfiable_range_is_416_and_a_multi_range_serves_the_whole_object() {
    let gw = gw_with_bucket().await;
    let url = gw.url("/data-bucket/digits.txt");
    put(&url, b"0123456789").await;
    let r = get_with(&url, &[("range", "bytes=10-")]).await;
    assert_eq!(r.status, 416);
    assert_eq!(r.header("content-range").as_deref(), Some("bytes */10"));
    assert_eq!(r.code().as_deref(), Some("InvalidRange"));
    // S3 serves only one range; several are answered with the whole object.
    let r = get_with(&url, &[("range", "bytes=0-1,4-5")]).await;
    assert_eq!((r.status, r.body.as_slice()), (200, &b"0123456789"[..]));
    // A range in another unit, or malformed, is ignored.
    let r = get_with(&url, &[("range", "items=1-2")]).await;
    assert_eq!((r.status, r.body.len()), (200, 10));
}

#[tokio::test]
async fn conditional_get_and_head_are_evaluated() {
    let gw = gw_with_bucket().await;
    let url = gw.url("/data-bucket/cond.txt");
    let etag = put(&url, b"conditional").await.header("etag").unwrap();

    let r = get_with(&url, &[("if-none-match", &etag)]).await;
    assert_eq!(r.status, 304);
    assert!(r.body.is_empty());
    assert_eq!(
        send(
            reqwest::Method::HEAD,
            &url,
            &[("if-none-match", &etag)],
            None
        )
        .await
        .status,
        304
    );
    // A different tag means the object changed: serve it.
    let r = get_with(&url, &[("if-none-match", "\"other\"")]).await;
    assert_eq!((r.status, r.body.as_slice()), (200, &b"conditional"[..]));

    assert_eq!(
        get_with(&url, &[("if-match", "\"other\"")]).await.status,
        412
    );
    assert_eq!(get_with(&url, &[("if-match", &etag)]).await.status, 200);
    assert_eq!(
        get_with(
            &url,
            &[("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT")]
        )
        .await
        .status,
        304
    );
    assert_eq!(
        get_with(
            &url,
            &[("if-unmodified-since", "Thu, 01 Jan 1970 00:00:00 GMT")]
        )
        .await
        .status,
        412
    );
}

#[tokio::test]
async fn delete_objects_deletes_keys_given_with_xml_escapes() {
    let gw = gw_with_bucket().await;
    put(&gw.url("/data-bucket/a&b.txt"), b"amp").await;
    put(&gw.url("/data-bucket/plain.txt"), b"plain").await;
    let body = b"<Delete><Object><Key>a&amp;b.txt</Key></Object>\
                 <Object><Key>plain.txt</Key></Object></Delete>";
    let r = post(&gw.url("/data-bucket?delete"), body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(
        !gw.path("data-bucket/a&b.txt").exists(),
        "reported deleted, still there"
    );
    assert!(!gw.path("data-bucket/plain.txt").exists());
}

#[tokio::test]
async fn delete_objects_reports_keys_it_cannot_delete_as_errors() {
    let gw = gw_with_bucket().await;
    let body = b"<Delete><Object><Key>a/../escape.txt</Key></Object></Delete>";
    let r = post(&gw.url("/data-bucket?delete"), body).await;
    assert_eq!(r.status, 200);
    let t = r.text();
    assert!(t.contains("<Error>"), "{t}");
    assert!(!t.contains("<Deleted>"), "{t}");
}

#[tokio::test]
async fn error_bodies_escape_what_the_client_sent() {
    let gw = gw_with_bucket().await;
    let r = get(&gw.url("/data-bucket/%3Cscript%3E.txt")).await;
    assert_eq!(r.status, 404);
    let t = r.text();
    assert!(!t.contains("<script>"), "{t}");
    assert!(t.contains("&lt;script&gt;"), "{t}");
}

#[tokio::test]
async fn config_debug_never_shows_the_secret() {
    let cfg = teagarden_s3::GatewayConfig {
        bind: "127.0.0.1:9000".parse().unwrap(),
        access_key: ACCESS_KEY.into(),
        secret_key: SECRET_KEY.into(),
        region: REGION.into(),
    };
    let shown = format!("{cfg:?} {cfg:#?}");
    assert!(!shown.contains(SECRET_KEY), "{shown}");
}
