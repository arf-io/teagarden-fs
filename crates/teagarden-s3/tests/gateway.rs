#![cfg(target_os = "linux")]

/// Integration tests for the S3-compatible gateway.
///
/// Each test starts a real axum server bound to a random port and exercises it
/// via plain HTTP with proper SigV4 UNSIGNED-PAYLOAD signatures.
/// A `tempfile::TempDir` provides the backing store; no Telegram credentials
/// are needed.
use std::sync::Arc;
use teagarden_s3::auth::sign_request_headers;
use teagarden_s3::gateway::{GatewayConfig, S3Gateway};
use teagarden_s3::volume::LocalFsVolumeHandle;
use tempfile::TempDir;

const ACCESS_KEY: &str = "testaccesskey";
const SECRET_KEY: &str = "testsecret";
const REGION: &str = "us-east-1";

// ---------------------------------------------------------------------------
// Server fixture
// ---------------------------------------------------------------------------

async fn start_gateway() -> (String, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    // The bucket is a directory of the volume; creating one is a separate call.
    std::fs::create_dir(dir.path().join("testbucket")).expect("bucket dir");
    let volume = Arc::new(LocalFsVolumeHandle::new(dir.path()));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let config = GatewayConfig {
        bind: addr,
        access_key: ACCESS_KEY.into(),
        secret_key: SECRET_KEY.into(),
        region: REGION.into(),
    };

    let router = S3Gateway::new(volume, config).router();
    tokio::spawn(async move { axum::serve(listener, router).await.expect("serve") });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    (format!("http://{addr}"), dir)
}

/// Add SigV4 UNSIGNED-PAYLOAD headers to a reqwest request builder.
fn sign(rb: reqwest::RequestBuilder, method: &str, url: &str) -> reqwest::RequestBuilder {
    let parsed = url::Url::parse(url).expect("parse url");
    let host = parsed.host_str().unwrap_or("localhost");
    let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let host_with_port = format!("{host}{port}");
    let path = parsed.path();
    let query = parsed.query().unwrap_or("");

    let (auth, date) = sign_request_headers(
        method,
        path,
        query,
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

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_root_returns_list_buckets_xml() {
    let (base, _dir) = start_gateway().await;
    let url = base.clone();
    let resp = sign(client().get(&url), "GET", &url)
        .send()
        .await
        .expect("GET /");
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.expect("body");
    assert!(body.contains("ListAllMyBucketsResult"), "body: {body}");
    // The one bucket is the directory the fixture created, not the access key.
    assert!(body.contains("<Name>testbucket</Name>"), "body: {body}");
    assert!(!body.contains("testaccesskey"), "body: {body}");
}

#[tokio::test]
async fn put_then_get_roundtrip() {
    let (base, _dir) = start_gateway().await;

    let payload = b"hello from the S3 gateway test".to_vec();
    let url = format!("{base}/testbucket/hello.txt");

    let put_resp = sign(client().put(&url).body(payload.clone()), "PUT", &url)
        .send()
        .await
        .expect("PUT");
    assert_eq!(put_resp.status(), 200, "PUT should return 200");

    let get_resp = sign(client().get(&url), "GET", &url)
        .send()
        .await
        .expect("GET");
    assert_eq!(get_resp.status(), 200, "GET after PUT should return 200");

    let got = get_resp.bytes().await.expect("body bytes");
    assert_eq!(got.as_ref(), payload.as_slice());
}

#[tokio::test]
async fn head_object_returns_content_length() {
    let (base, _dir) = start_gateway().await;
    let payload = b"twelve bytes";
    let url = format!("{base}/testbucket/sized.bin");

    sign(client().put(&url).body(payload.to_vec()), "PUT", &url)
        .send()
        .await
        .expect("PUT");

    let head_resp = sign(client().head(&url), "HEAD", &url)
        .send()
        .await
        .expect("HEAD");
    assert_eq!(head_resp.status(), 200);

    let content_length = head_resp
        .headers()
        .get("content-length")
        .expect("content-length header")
        .to_str()
        .expect("header value as str")
        .parse::<u64>()
        .expect("parse content-length");

    assert_eq!(content_length, payload.len() as u64);
}

#[tokio::test]
async fn delete_then_get_returns_404() {
    let (base, _dir) = start_gateway().await;
    let url = format!("{base}/testbucket/to-delete.txt");

    sign(client().put(&url).body(b"delete me".to_vec()), "PUT", &url)
        .send()
        .await
        .expect("PUT");

    let del_resp = sign(client().delete(&url), "DELETE", &url)
        .send()
        .await
        .expect("DELETE");
    assert_eq!(del_resp.status(), 204, "DELETE should return 204");

    let get_resp = sign(client().get(&url), "GET", &url)
        .send()
        .await
        .expect("GET after DELETE");
    assert_eq!(get_resp.status(), 404);
}

#[tokio::test]
async fn list_objects_with_prefix_filters_results() {
    let (base, _dir) = start_gateway().await;

    for (key, body) in [
        ("foo/a.txt", b"a" as &[u8]),
        ("foo/b.txt", b"b"),
        ("bar/c.txt", b"c"),
    ] {
        let url = format!("{base}/testbucket/{key}");
        sign(client().put(&url).body(body.to_vec()), "PUT", &url)
            .send()
            .await
            .expect("PUT");
    }

    let list_url = format!("{base}/testbucket?prefix=foo/");
    let resp = sign(client().get(&list_url), "GET", &list_url)
        .send()
        .await
        .expect("GET with prefix");

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.expect("body");
    assert!(body.contains("a.txt"), "a.txt not found in: {body}");
    assert!(body.contains("b.txt"), "b.txt not found in: {body}");
    assert!(!body.contains("c.txt"), "c.txt should not appear: {body}");
}

#[tokio::test]
async fn list_objects_empty_bucket_returns_empty_xml() {
    let (base, _dir) = start_gateway().await;
    let url = format!("{base}/testbucket");
    let resp = sign(client().get(&url), "GET", &url)
        .send()
        .await
        .expect("GET bucket");

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.expect("body");
    assert!(body.contains("ListBucketResult"), "body: {body}");
    assert!(body.contains("<KeyCount>0</KeyCount>"), "body: {body}");
}

#[tokio::test]
async fn get_object_returns_correct_content_type_for_known_extension() {
    let (base, _dir) = start_gateway().await;
    let url = format!("{base}/testbucket/image.png");

    sign(client().put(&url).body(vec![0u8; 16]), "PUT", &url)
        .send()
        .await
        .expect("PUT");

    let resp = sign(client().get(&url), "GET", &url)
        .send()
        .await
        .expect("GET");
    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get("content-type")
        .expect("content-type")
        .to_str()
        .expect("str");
    assert_eq!(ct, "image/png");
}

#[tokio::test]
async fn get_nonexistent_key_returns_404_with_xml() {
    let (base, _dir) = start_gateway().await;
    let url = format!("{base}/testbucket/does-not-exist.bin");
    let resp = sign(client().get(&url), "GET", &url)
        .send()
        .await
        .expect("GET missing");

    assert_eq!(resp.status(), 404);
    let body = resp.text().await.expect("body");
    assert!(body.contains("<Code>NoSuchKey</Code>"), "body: {body}");
}

#[tokio::test]
async fn put_overwrites_existing_object() {
    let (base, _dir) = start_gateway().await;
    let url = format!("{base}/testbucket/overwrite.txt");

    sign(client().put(&url).body(b"v1".to_vec()), "PUT", &url)
        .send()
        .await
        .expect("PUT v1");
    sign(client().put(&url).body(b"v2 content".to_vec()), "PUT", &url)
        .send()
        .await
        .expect("PUT v2");

    let resp = sign(client().get(&url), "GET", &url)
        .send()
        .await
        .expect("GET");
    let body = resp.bytes().await.expect("bytes");
    assert_eq!(body.as_ref(), b"v2 content");
}

#[tokio::test]
async fn list_objects_key_count_is_accurate() {
    let (base, _dir) = start_gateway().await;

    for i in 0..5u32 {
        let url = format!("{base}/testbucket/file{i}.bin");
        sign(client().put(&url).body(vec![i as u8; 4]), "PUT", &url)
            .send()
            .await
            .expect("PUT");
    }

    let url = format!("{base}/testbucket");
    let resp = sign(client().get(&url), "GET", &url)
        .send()
        .await
        .expect("GET");
    let body = resp.text().await.expect("body");
    assert!(body.contains("<KeyCount>5</KeyCount>"), "body: {body}");
}

#[tokio::test]
async fn delete_nonexistent_key_returns_204() {
    let (base, _dir) = start_gateway().await;
    let url = format!("{base}/testbucket/ghost.bin");
    let resp = sign(client().delete(&url), "DELETE", &url)
        .send()
        .await
        .expect("DELETE");
    assert_eq!(resp.status(), 204, "idempotent delete should return 204");
}
