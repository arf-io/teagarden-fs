#![cfg(target_os = "linux")]

//! System tests for ListObjectsV2 pagination, delimiter grouping, and
//! continuation tokens, driven over real HTTP with SigV4 signatures against a
//! live axum gateway. This is the wire-level proof that the pagination logic is
//! correct end-to-end (not just the pure `paginate()` unit tests): every key is
//! returned exactly once across pages, CommonPrefixes are never duplicated, and
//! KeyCount / IsTruncated / NextContinuationToken stay consistent.

use std::sync::Arc;

use teagarden_s3::auth::sign_request_headers;
use teagarden_s3::gateway::{GatewayConfig, S3Gateway};
use teagarden_s3::volume::LocalFsVolumeHandle;
use tempfile::TempDir;

const ACCESS_KEY: &str = "testaccesskey";
const SECRET_KEY: &str = "testsecret";
const REGION: &str = "us-east-1";
const BUCKET: &str = "b";

async fn start_gateway() -> (String, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    // The bucket is a directory of the volume; creating one is a separate call.
    std::fs::create_dir(dir.path().join(BUCKET)).expect("bucket dir");
    let volume = Arc::new(LocalFsVolumeHandle::new(dir.path()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = GatewayConfig {
        bind: addr,
        access_key: ACCESS_KEY.into(),
        secret_key: SECRET_KEY.into(),
        region: REGION.into(),
    };
    let router = S3Gateway::new(volume, config).router();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    (format!("http://{addr}"), dir)
}

fn sign(rb: reqwest::RequestBuilder, method: &str, url: &str) -> reqwest::RequestBuilder {
    let parsed = url::Url::parse(url).unwrap();
    let host = parsed.host_str().unwrap_or("localhost");
    let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let host_with_port = format!("{host}{port}");
    let (auth, date) = sign_request_headers(
        method,
        parsed.path(),
        parsed.query().unwrap_or(""),
        &host_with_port,
        "UNSIGNED-PAYLOAD",
        ACCESS_KEY,
        SECRET_KEY,
        REGION,
    );
    rb.header("authorization", auth)
        .header("x-amz-date", date)
        .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
}

async fn put_object(base: &str, key: &str, body: &str) {
    let url = format!("{base}/{BUCKET}/{key}");
    let c = reqwest::Client::new();
    let resp = sign(c.put(&url), "PUT", &url)
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "PUT {key} failed: {}",
        resp.status()
    );
}

async fn list(base: &str, query: &str) -> String {
    list_status(base, query, 200).await
}

async fn list_status(base: &str, query: &str, expect: u16) -> String {
    let url = format!("{base}/{BUCKET}?{query}");
    let c = reqwest::Client::new();
    let resp = sign(c.get(&url), "GET", &url).send().await.unwrap();
    assert_eq!(
        resp.status(),
        expect,
        "unexpected status for query: {query}"
    );
    resp.text().await.unwrap()
}

// --- naive XML extractors (test keys never contain XML-special chars) ---

fn between_all(xml: &str, open: &str, close: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(open) {
        let after = &rest[i + open.len()..];
        if let Some(j) = after.find(close) {
            out.push(after[..j].to_string());
            rest = &after[j + close.len()..];
        } else {
            break;
        }
    }
    out
}

fn one(xml: &str, open: &str, close: &str) -> Option<String> {
    between_all(xml, open, close).into_iter().next()
}

fn keys(xml: &str) -> Vec<String> {
    between_all(xml, "<Key>", "</Key>")
}
fn common_prefixes(xml: &str) -> Vec<String> {
    // CommonPrefixes wrap a <Prefix>; the top-level <Prefix> is the request
    // prefix, so scope extraction to the CommonPrefixes blocks.
    between_all(
        xml,
        "<CommonPrefixes><Prefix>",
        "</Prefix></CommonPrefixes>",
    )
}
fn is_truncated(xml: &str) -> bool {
    one(xml, "<IsTruncated>", "</IsTruncated>").as_deref() == Some("true")
}
fn next_token(xml: &str) -> Option<String> {
    one(xml, "<NextContinuationToken>", "</NextContinuationToken>")
}
fn key_count(xml: &str) -> usize {
    one(xml, "<KeyCount>", "</KeyCount>")
        .and_then(|s| s.parse().ok())
        .unwrap()
}

#[tokio::test]
async fn v2_pagination_returns_every_key_exactly_once() {
    let (base, _dir) = start_gateway().await;
    // 25 full pages. Every PUT waits until its file is on the disk (fsync), so the
    // number of objects is what this test costs, and the number of pages is what it
    // tests: 2,500 objects in pages of 100 took four minutes on the forge.
    // The product's own largest page, 1,000 keys, is not reached here, and was not with
    // 2,500 objects: `listing.rs` tests that border without a disk.
    let n = 250;
    let mut handles = Vec::new();
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    for i in 0..n {
        let base = base.clone();
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _p = sem.acquire().await.unwrap();
            put_object(&base, &format!("obj/{i:05}.dat"), "x").await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Page through with max-keys=10 following continuation tokens.
    let mut seen = Vec::new();
    let mut token: Option<String> = None;
    let mut pages = 0;
    loop {
        pages += 1;
        assert!(pages < 1000, "pagination did not terminate");
        let q = match &token {
            Some(t) => format!("list-type=2&max-keys=10&continuation-token={t}"),
            None => "list-type=2&max-keys=10".to_string(),
        };
        let xml = list(&base, &q).await;
        let page_keys = keys(&xml);
        assert!(page_keys.len() <= 10, "a page holds more than max-keys");
        // KeyCount must equal the number of Contents (no delimiter here).
        assert_eq!(key_count(&xml), page_keys.len(), "KeyCount mismatch");
        seen.extend(page_keys.clone());
        if is_truncated(&xml) {
            let t = next_token(&xml).expect("truncated page must carry a token");
            token = Some(t);
        } else {
            assert_eq!(pages, 25);
            assert!(
                next_token(&xml).is_none(),
                "final page must not carry a NextContinuationToken"
            );
            break;
        }
    }

    let mut expected: Vec<String> = (0..n).map(|i| format!("obj/{i:05}.dat")).collect();
    expected.sort();
    seen.sort();
    assert_eq!(seen.len(), n, "wrong total key count across pages");
    assert_eq!(
        seen, expected,
        "keys differ (gap or duplicate across pages)"
    );
}

#[tokio::test]
async fn v2_delimiter_rolls_up_prefixes_without_duplication() {
    let (base, _dir) = start_gateway().await;
    // 50 "directories" x 2 files + 3 top-level objects.
    let dirs = 50;
    for d in 0..dirs {
        for f in 0..2 {
            put_object(&base, &format!("dir{d:03}/file{f}.txt"), "x").await;
        }
    }
    for t in ["a-top.txt", "m-top.txt", "z-top.txt"] {
        put_object(&base, t, "x").await;
    }

    // Page with delimiter=/ and a small max-keys to force prefixes across pages.
    let mut all_prefixes = Vec::new();
    let mut all_contents = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let q = match &token {
            Some(t) => format!("list-type=2&delimiter=/&max-keys=10&continuation-token={t}"),
            None => "list-type=2&delimiter=/&max-keys=10".to_string(),
        };
        let xml = list(&base, &q).await;
        all_prefixes.extend(common_prefixes(&xml));
        all_contents.extend(keys(&xml));
        // KeyCount = Contents + CommonPrefixes on this page.
        assert_eq!(
            key_count(&xml),
            keys(&xml).len() + common_prefixes(&xml).len(),
            "KeyCount must count contents + common prefixes"
        );
        if is_truncated(&xml) {
            token = Some(next_token(&xml).expect("token"));
        } else {
            break;
        }
    }

    let mut expected_prefixes: Vec<String> = (0..dirs).map(|d| format!("dir{d:03}/")).collect();
    expected_prefixes.sort();
    all_prefixes.sort();
    assert_eq!(
        all_prefixes, expected_prefixes,
        "common prefixes wrong or duplicated across pages"
    );
    all_contents.sort();
    assert_eq!(
        all_contents,
        vec!["a-top.txt", "m-top.txt", "z-top.txt"],
        "only top-level keys should be Contents under delimiter=/"
    );
}

#[tokio::test]
async fn v2_start_after_is_exclusive() {
    let (base, _dir) = start_gateway().await;
    for k in ["a", "b", "c", "d"] {
        put_object(&base, k, "x").await;
    }
    let xml = list(&base, "list-type=2&start-after=b").await;
    let mut got = keys(&xml);
    got.sort();
    assert_eq!(got, vec!["c", "d"]);
    assert!(!is_truncated(&xml));
}

#[tokio::test]
async fn v2_max_keys_zero_is_terminal_not_truncated() {
    let (base, _dir) = start_gateway().await;
    put_object(&base, "a", "x").await;
    put_object(&base, "b", "x").await;
    let xml = list(&base, "list-type=2&max-keys=0").await;
    assert_eq!(keys(&xml).len(), 0);
    // Must be terminal — a truncated zero page would loop a compliant client.
    assert!(!is_truncated(&xml));
    assert!(next_token(&xml).is_none());
}

#[tokio::test]
async fn v1_marker_paginates_large_bucket_without_looping() {
    // A ListObjectsV1 client (no list-type, paginating with `marker`=last key)
    // must make progress, not loop on the first page forever.
    let (base, _dir) = start_gateway().await;
    let n = 30;
    for i in 0..n {
        put_object(&base, &format!("k{i:03}"), "x").await;
    }
    let mut seen = Vec::new();
    let mut marker: Option<String> = None;
    let mut iters = 0;
    loop {
        iters += 1;
        assert!(iters < 50, "V1 marker pagination did not terminate");
        let q = match &marker {
            Some(m) => format!("max-keys=10&marker={m}"),
            None => "max-keys=10".to_string(),
        };
        let xml = list(&base, &q).await;
        let page = keys(&xml);
        assert!(!page.is_empty(), "a truncated page must return keys");
        seen.extend(page.clone());
        if is_truncated(&xml) {
            // V1 clients resume from the last key returned.
            marker = Some(page.into_iter().max().unwrap());
        } else {
            break;
        }
    }
    seen.sort();
    seen.dedup();
    assert_eq!(
        seen.len(),
        n,
        "V1 marker pagination missed or duplicated keys"
    );
}

#[tokio::test]
async fn v2_malformed_continuation_token_is_rejected() {
    let (base, _dir) = start_gateway().await;
    put_object(&base, "a", "x").await;
    let xml = list_status(&base, "list-type=2&continuation-token=%21%21notbase64", 400).await;
    assert!(xml.contains("InvalidArgument"), "got: {xml}");
}

#[tokio::test]
async fn v2_negative_max_keys_is_invalid_argument() {
    let (base, _dir) = start_gateway().await;
    let url = format!("{base}/{BUCKET}?list-type=2&max-keys=-1");
    let c = reqwest::Client::new();
    let resp = sign(c.get(&url), "GET", &url).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    let body = resp.text().await.unwrap();
    assert!(body.contains("InvalidArgument"), "got: {body}");
}
