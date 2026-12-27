#![cfg(feature = "test-helpers")]
//! Security & negative path tests for the REST API.
//!
//! Validates proper error responses for unauthorized operations,
//! missing parameters, malformed inputs, and state violations.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use teagarden_api::server;
use teagarden_api::server::auth::BearerAuth;
use teagarden_api::server::state::AppState;
use teagarden_api::service::auth::AuthService;
use teagarden_api::service::deadman::DeadmanService;

const TEST_TOKEN: &str = "security-api-test-token";

fn setup() -> (AppState, BearerAuth, tempfile::TempDir) {
    let dir = tempfile::TempDir::new().unwrap();
    let session_path = dir.path().join("test.session");
    let auth = AuthService::with_credentials(12345, "hash123".into(), session_path);
    let deadman = DeadmanService::with_data_dir(dir.path().join("deadman"));
    let state = AppState::with_deadman(dir.path().to_path_buf(), auth, deadman);
    let bearer_auth = BearerAuth::new(TEST_TOKEN);
    (state, bearer_auth, dir)
}

fn app(state: &AppState, bearer_auth: &BearerAuth) -> axum::Router {
    server::build_app(state.clone(), bearer_auth.clone())
}

async fn post(
    state: &AppState,
    bearer_auth: &BearerAuth,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("Authorization", format!("Bearer {TEST_TOKEN}"))
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap();

    let resp = app(state, bearer_auth).oneshot(req).await.unwrap();
    let status = resp.status();
    let rbody = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json = serde_json::from_slice(&rbody).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn get(
    state: &AppState,
    bearer_auth: &BearerAuth,
    uri: &str,
) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .uri(uri)
        .header("Authorization", format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let resp = app(state, bearer_auth).oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn delete(
    state: &AppState,
    bearer_auth: &BearerAuth,
    uri: &str,
) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method("DELETE")
        .uri(uri)
        .header("Authorization", format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let resp = app(state, bearer_auth).oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn provision(state: &AppState, name: &str, password: &str) -> String {
    state
        .inner
        .volumes
        .create(Some(name), password, 0, 0, 0, None)
        .await
        .expect("create test volume");
    state
        .inner
        .volumes
        .list()
        .await
        .expect("list test volumes")
        .into_iter()
        .find(|volume| volume.display_name == name)
        .expect("created test volume")
        .volume_id
}

// ---- Volume creation: missing/invalid password ----

#[tokio::test]
async fn create_volume_no_password_returns_error() {
    let (state, ba, _dir) = setup();
    let (status, _json) = post(
        &state,
        &ba,
        "/api/v1/volumes",
        serde_json::json!({"name": "test"}),
    )
    .await;
    // Missing required field → 422 (Unprocessable Entity) from axum's Json extractor
    assert!(status.is_client_error());
}

#[tokio::test]
async fn create_volume_empty_password_returns_400() {
    let (state, ba, _dir) = setup();
    let (status, json) = post(
        &state,
        &ba,
        "/api/v1/volumes",
        serde_json::json!({"name": "test", "password": ""}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

#[tokio::test]
async fn create_volume_too_short_password_returns_400() {
    let (state, ba, _dir) = setup();
    let (status, json) = post(
        &state,
        &ba,
        "/api/v1/volumes",
        serde_json::json!({"name": "test", "password": "abc"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

// ---- Volume operations: nonexistent volumes ----

#[tokio::test]
async fn open_nonexistent_volume_returns_error() {
    let (state, ba, _dir) = setup();
    let (status, _json) = post(
        &state,
        &ba,
        "/api/v1/volumes/nonexistent-id/open",
        serde_json::json!({"password": "password123"}),
    )
    .await;
    // Either 404 (volume not found) or 500 (file not found)
    assert!(status.is_client_error() || status.is_server_error());
}

#[tokio::test]
async fn close_nonexistent_session_returns_400() {
    let (state, ba, _dir) = setup();
    let (status, json) = post(
        &state,
        &ba,
        "/api/v1/volumes/fake-id/close",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "SESSION_NOT_OPEN");
}

#[tokio::test]
async fn delete_nonexistent_volume_returns_error() {
    let (state, ba, _dir) = setup();
    let (status, _json) = delete(&state, &ba, "/api/v1/volumes/nonexistent-id").await;
    assert!(status.is_client_error() || status.is_server_error());
}

// ---- Sharing: operations without open session ----

#[tokio::test]
async fn create_share_without_session_returns_400() {
    let (state, ba, _dir) = setup();

    let vid = provision(&state, "share-test", "password123").await;

    // Try to create share
    let (status, json) = post(
        &state,
        &ba,
        "/api/v1/shares",
        serde_json::json!({"volume_id": vid, "user_id": "alice", "access_level": "read-only"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

#[tokio::test]
async fn list_shares_without_session_returns_400() {
    let (state, ba, _dir) = setup();

    let vid = provision(&state, "list-test", "password123").await;

    let (status, json) = get(&state, &ba, &format!("/api/v1/shares/volume/{vid}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "SESSION_NOT_OPEN");
}

// ---- Deadman: double arm, disarm without arm ----

#[tokio::test]
async fn deadman_arm_fails_closed() {
    let (state, ba, _dir) = setup();

    let (status, json) = post(&state, &ba, "/api/v1/deadman/arm", serde_json::json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

#[tokio::test]
async fn deadman_disarm_without_arm_returns_400() {
    let (state, ba, _dir) = setup();
    let (status, json) = post(&state, &ba, "/api/v1/deadman/disarm", serde_json::json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

// ---- Mount/unmount: state violations ----

#[tokio::test]
async fn mount_without_session_returns_400() {
    let (state, ba, _dir) = setup();

    let vid = provision(&state, "mount-test", "password123").await;

    let (status, json) = post(
        &state,
        &ba,
        &format!("/api/v1/volumes/{vid}/mount"),
        serde_json::json!({"password": "password123", "mount_point": "/tmp/test"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

#[tokio::test]
async fn unmount_without_session_returns_400() {
    let (state, ba, _dir) = setup();
    let (status, json) = post(
        &state,
        &ba,
        "/api/v1/volumes/fake/unmount",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "SESSION_NOT_OPEN");
}

// ---- Malformed requests ----

#[tokio::test]
async fn malformed_json_body_returns_error() {
    let (state, ba, _dir) = setup();

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/volumes")
        .header("content-type", "application/json")
        .header("Authorization", format!("Bearer {TEST_TOKEN}"))
        .body(Body::from("{invalid json"))
        .unwrap();

    let resp = app(&state, &ba).oneshot(req).await.unwrap();
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn nonexistent_route_returns_404() {
    let (state, ba, _dir) = setup();
    let (status, _) = get(&state, &ba, "/api/v1/nonexistent").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---- Open session blocks delete ----

#[tokio::test]
async fn delete_volume_always_fails_closed_without_remote_deletion() {
    let (state, ba, _dir) = setup();

    let vid = provision(&state, "no-del", "password123").await;

    // Open session
    post(
        &state,
        &ba,
        &format!("/api/v1/volumes/{vid}/open"),
        serde_json::json!({"password": "password123"}),
    )
    .await;

    // Delete refuses because remote deletion is not implemented.
    let (status, json) = delete(&state, &ba, &format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");

    // Closing the session does not make a local-only deletion safe.
    post(
        &state,
        &ba,
        &format!("/api/v1/volumes/{vid}/close"),
        serde_json::json!({}),
    )
    .await;
    let (status, _) = delete(&state, &ba, &format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---- Bearer token authentication ----

#[tokio::test]
async fn unauthenticated_request_to_protected_endpoint_returns_401() {
    let (state, ba, _dir) = setup();
    let req = Request::builder()
        .uri("/api/v1/volumes")
        .body(Body::empty())
        .unwrap();
    let resp = app(&state, &ba).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn wrong_bearer_token_returns_401() {
    let (state, ba, _dir) = setup();
    let req = Request::builder()
        .uri("/api/v1/volumes")
        .header("Authorization", "Bearer wrong-token-here")
        .body(Body::empty())
        .unwrap();
    let resp = app(&state, &ba).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn status_endpoint_allows_unauthenticated() {
    let (state, ba, _dir) = setup();
    let req = Request::builder()
        .uri("/api/v1/status")
        .body(Body::empty())
        .unwrap();
    let resp = app(&state, &ba).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}
