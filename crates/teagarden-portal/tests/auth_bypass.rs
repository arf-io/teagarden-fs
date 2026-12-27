//! Regression tests for the WebDAV router-fallback authentication bypass.
//!
//! The portal mounts `dav_dispatch` as the router *fallback* so it can catch
//! WebDAV custom methods (PROPFIND/MKCOL/COPY/MOVE) on arbitrary paths. In axum,
//! `route_layer(require_auth)` does NOT run for the fallback, so an earlier
//! version let an unauthenticated client read/write/delete arbitrary volume
//! paths by hitting any unmatched route (`PUT /pwned`, `GET /secret`, ...).
//! `dav_dispatch` now enforces authentication directly. These tests drive the
//! fully-wired router to prove unauthenticated access is rejected.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt; // for `oneshot`

use teagarden_portal::auth::{LogEmailSender, UserStore};
use teagarden_portal::config::PortalState;
use teagarden_portal::router::build_router;
use teagarden_s3::{LocalFsVolumeHandle, VolumeHandle};

async fn test_state(dir: &std::path::Path) -> PortalState {
    let secret = b"test-secret-32-bytes-aaaaaaaaaaaa".to_vec();
    let vault = dir.join("vault");
    std::fs::create_dir_all(&vault).unwrap();
    let users = UserStore::open(dir.join("users.json"), secret.clone())
        .await
        .unwrap();
    let volume: Arc<dyn VolumeHandle + Send + Sync> = Arc::new(LocalFsVolumeHandle::new(vault));
    PortalState {
        volume,
        users: Arc::new(users),
        hmac_secret: Arc::new(secret),
        base_url: Arc::new("http://localhost".to_string()),
        email_sender: Arc::new(LogEmailSender),
    }
}

async fn status_for(method: &str, path: &str, body: &'static str) -> StatusCode {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(test_state(dir.path()).await);
    let req = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::from(body))
        .unwrap();
    router.oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn unauthenticated_put_to_unmatched_path_is_rejected() {
    // The exact bypass: PUT to a path that misses every named route lands on the
    // fallback. It must NOT create a file — it must be rejected as unauthorized.
    let status = status_for("PUT", "/pwned.txt", "malicious").await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "unauthenticated PUT to fallback must be 401, got {status}"
    );
}

#[tokio::test]
async fn unauthenticated_get_to_unmatched_path_is_rejected() {
    let status = status_for("GET", "/anything-secret", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "got {status}");
}

#[tokio::test]
async fn unauthenticated_delete_to_unmatched_path_is_rejected() {
    let status = status_for("DELETE", "/anything", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "got {status}");
}

#[tokio::test]
async fn unauthenticated_propfind_is_rejected() {
    let status = status_for("PROPFIND", "/somedir", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "got {status}");
}

#[tokio::test]
async fn unauthenticated_mkcol_is_rejected() {
    let status = status_for("MKCOL", "/newdir", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "got {status}");
}

#[tokio::test]
async fn options_is_allowed_unauthenticated_for_capability_discovery() {
    // OPTIONS returns only static WebDAV capability headers (no file data); it is
    // intentionally allowed without auth so clients can probe capabilities.
    let status = status_for("OPTIONS", "/", "").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "OPTIONS should be 200, got {status}"
    );
}
