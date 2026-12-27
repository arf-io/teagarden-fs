//! A live gateway over a temp directory and a SigV4-signing HTTP client, for the
//! operation-level tests. Everything goes over real HTTP.
#![allow(dead_code)]

use std::sync::Arc;

use teagarden_s3::auth::sign_request_headers;
use teagarden_s3::gateway::{GatewayConfig, S3Gateway};
use teagarden_s3::volume::LocalFsVolumeHandle;
use tempfile::TempDir;

pub const ACCESS_KEY: &str = "test-access-key";
pub const SECRET_KEY: &str = "test-secret-value-0123456789";
pub const REGION: &str = "us-east-1";

pub struct Gateway {
    pub base: String,
    pub dir: TempDir,
}

impl Gateway {
    pub fn path(&self, rel: &str) -> std::path::PathBuf {
        self.dir.path().join(rel)
    }

    /// Create a bucket the way an operator could have: a directory in the volume.
    pub fn mkbucket(&self, name: &str) {
        std::fs::create_dir(self.path(name)).unwrap();
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }
}

pub async fn start() -> Gateway {
    let dir = TempDir::new().expect("tempdir");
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
    tokio::spawn(async move { axum::serve(listener, router).await.expect("serve") });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    Gateway {
        base: format!("http://{addr}"),
        dir,
    }
}

/// Sign `rb` (UNSIGNED-PAYLOAD) for `method` + `url`.
pub fn sign(rb: reqwest::RequestBuilder, method: &str, url: &str) -> reqwest::RequestBuilder {
    let parsed = url::Url::parse(url).unwrap();
    let host = format!(
        "{}{}",
        parsed.host_str().unwrap(),
        parsed.port().map(|p| format!(":{p}")).unwrap_or_default()
    );
    let (auth, date) = sign_request_headers(
        method,
        parsed.path(),
        parsed.query().unwrap_or(""),
        &host,
        "UNSIGNED-PAYLOAD",
        ACCESS_KEY,
        SECRET_KEY,
        REGION,
    );
    rb.header("authorization", auth)
        .header("x-amz-date", date)
        .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
}

pub struct Reply {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    /// The `<Code>` of an S3 error body, if any.
    pub fn code(&self) -> Option<String> {
        let t = self.text();
        let a = t.find("<Code>")? + 6;
        let b = t[a..].find("</Code>")? + a;
        Some(t[a..b].to_string())
    }
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap().to_string())
    }
}

async fn finish(rb: reqwest::RequestBuilder) -> Reply {
    let resp = rb.send().await.expect("request");
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp.bytes().await.expect("body").to_vec();
    Reply {
        status,
        headers,
        body,
    }
}

pub async fn send(
    method: reqwest::Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
) -> Reply {
    let mut rb = reqwest::Client::new().request(method.clone(), url);
    if let Some(b) = body {
        rb = rb.body(b);
    }
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    finish(sign(rb, method.as_str(), url)).await
}

pub async fn get(url: &str) -> Reply {
    send(reqwest::Method::GET, url, &[], None).await
}
pub async fn get_with(url: &str, headers: &[(&str, &str)]) -> Reply {
    send(reqwest::Method::GET, url, headers, None).await
}
pub async fn head(url: &str) -> Reply {
    send(reqwest::Method::HEAD, url, &[], None).await
}
pub async fn put(url: &str, body: &[u8]) -> Reply {
    send(reqwest::Method::PUT, url, &[], Some(body.to_vec())).await
}
pub async fn put_with(url: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    send(reqwest::Method::PUT, url, headers, Some(body.to_vec())).await
}
pub async fn delete(url: &str) -> Reply {
    send(reqwest::Method::DELETE, url, &[], None).await
}
pub async fn post(url: &str, body: &[u8]) -> Reply {
    send(reqwest::Method::POST, url, &[], Some(body.to_vec())).await
}
