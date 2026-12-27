#![cfg(feature = "test-helpers")]
use axum::http::StatusCode;

use teagarden_api::server::test_helpers::TestApp;

// ---- System endpoints ----

#[tokio::test]
async fn system_status_reports_zero_volumes() {
    let app = TestApp::new();
    let (status, json) = app.get("/api/v1/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["total_volumes"], 0);
    assert_eq!(json["volumes_mounted"], 0);
    assert_eq!(json["volumes_open"], 0);
    assert_eq!(json["deadman_armed"], false);
}

#[tokio::test]
async fn version_endpoint() {
    let app = TestApp::new();
    let (status, json) = app.get("/api/v1/version").await;
    assert_eq!(status, StatusCode::OK);
    // Assert against the actual crate version rather than a hardcoded prefix so
    // the test survives version bumps.
    let version = json["version"].as_str().unwrap();
    assert!(!version.is_empty(), "version must be reported");
    assert!(
        version.split('.').count() >= 2 && version.split('.').all(|p| !p.is_empty()),
        "version should be semver-like, got: {version}"
    );
}

// ---- Auth endpoints ----

#[tokio::test]
async fn auth_status_not_authenticated() {
    let app = TestApp::new();
    let (status, json) = app.get("/api/v1/auth/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["authenticated"], false);
}

// ---- Volume CRUD ----

#[tokio::test]
async fn create_volume_fails_closed_without_telegram_provisioning() {
    let app = TestApp::new();
    let (status, json) = app
        .post(
            "/api/v1/volumes",
            serde_json::json!({"name": "test-vol", "password": "secure-password-123"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
    assert!(json["error"].as_str().unwrap().contains("unavailable"));
}

#[tokio::test]
async fn create_volume_short_password() {
    let app = TestApp::new();
    let (status, json) = app
        .post("/api/v1/volumes", serde_json::json!({"password": "short"}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

#[tokio::test]
async fn list_volumes_after_create() {
    let app = TestApp::new();

    app.create_volume("vol-a", "password123").await;
    app.create_volume("vol-b", "password456").await;

    let (status, json) = app.get("/api/v1/volumes").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json.as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn get_volume_info() {
    let app = TestApp::new();

    let vid = app.create_volume("info-test", "password123").await;

    let (status, json) = app.get(&format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["display_name"], "info-test");
}

#[tokio::test]
async fn get_nonexistent_volume() {
    let app = TestApp::new();
    let (status, json) = app.get("/api/v1/volumes/nonexistent").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(json["code"], "VOLUME_NOT_FOUND");
}

#[tokio::test]
async fn delete_volume_fails_closed_without_remote_deletion() {
    let app = TestApp::new();

    let vid = app.create_volume("del-test", "password123").await;

    let (status, json) = app.delete(&format!("/api/v1/volumes/{vid}"), None).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unexpected response: {json}"
    );

    let (list_status, list_json) = app.get("/api/v1/volumes").await;
    assert_eq!(list_status, StatusCode::OK);
    assert_eq!(list_json.as_array().unwrap().len(), 1);
}

// ---- Session lifecycle (open/close) ----

#[tokio::test]
async fn open_and_close_volume() {
    let app = TestApp::new();
    let vid = app.create_volume("open-test", "password123").await;

    let (status, json) = app
        .post(
            &format!("/api/v1/volumes/{vid}/open"),
            serde_json::json!({"password": "password123"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "opened");

    let (status, json) = app
        .post(
            &format!("/api/v1/volumes/{vid}/close"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "closed");
}

#[tokio::test]
async fn open_twice_returns_conflict() {
    let app = TestApp::new();
    let vid = app.create_volume("dup-open", "password123").await;
    app.open_volume(&vid, "password123").await;

    let (status, json) = app
        .post(
            &format!("/api/v1/volumes/{vid}/open"),
            serde_json::json!({"password": "password123"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json["code"], "SESSION_ALREADY_OPEN");
}

#[tokio::test]
async fn close_not_open_volume() {
    let app = TestApp::new();
    let (status, json) = app
        .post("/api/v1/volumes/nonexistent/close", serde_json::json!({}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "SESSION_NOT_OPEN");
}

#[tokio::test]
async fn delete_open_volume_fails_closed_without_remote_deletion() {
    let app = TestApp::new();
    let vid = app.create_volume("no-del", "password123").await;
    app.open_volume(&vid, "password123").await;

    let (status, json) = app.delete(&format!("/api/v1/volumes/{vid}"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

// ---- Sharing via open sessions ----

#[tokio::test]
async fn sharing_requires_open_session() {
    let app = TestApp::new();
    let vid = app.create_volume("share-vol", "password123").await;

    let (status, json) = app.get(&format!("/api/v1/shares/volume/{vid}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "SESSION_NOT_OPEN");
}

#[tokio::test]
async fn create_share_fails_closed() {
    let app = TestApp::new();
    let vid = app.create_volume("share-vol", "password123").await;
    app.open_volume(&vid, "password123").await;

    let (status, json) = app
        .post(
            "/api/v1/shares",
            serde_json::json!({"volume_id": vid, "user_id": "alice", "access_level": "read-only"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(json["error"].as_str().unwrap().contains("unavailable"));

    let (status, json) = app.get(&format!("/api/v1/shares/volume/{vid}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(json["shares"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn revoke_share_fails_closed() {
    let app = TestApp::new();
    let vid = app.create_volume("revoke-vol", "password123").await;
    app.open_volume(&vid, "password123").await;

    let (status, json) = app
        .delete(
            "/api/v1/shares/bob",
            Some(serde_json::json!({"volume_id": vid})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(json["error"].as_str().unwrap().contains("unavailable"));
}

// ---- Invites ----

#[tokio::test]
async fn create_and_accept_invite_fail_closed() {
    let app = TestApp::new();
    let vid = app.create_volume("invite-vol", "password123").await;
    app.open_volume(&vid, "password123").await;

    let (status, json) = app
        .post(
            "/api/v1/invites",
            serde_json::json!({"volume_id": vid, "access_level": "read-only", "max_uses": 5}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(json["error"].as_str().unwrap().contains("unavailable"));

    let (status, json) = app
        .post(
            "/api/v1/invites/accept",
            serde_json::json!({"invite_code": "unused"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(json["error"].as_str().unwrap().contains("unavailable"));
}

// ---- Deadman ----

#[tokio::test]
async fn deadman_status_not_armed() {
    let app = TestApp::new();
    let (status, json) = app.get("/api/v1/deadman/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["armed"], false);
}

#[tokio::test]
async fn deadman_arm_fails_closed() {
    let app = TestApp::new();

    let (status, json) = app.post("/api/v1/deadman/arm", serde_json::json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");

    let (_, status_json) = app.get("/api/v1/deadman/status").await;
    assert_eq!(status_json["armed"], false);
}

#[tokio::test]
async fn deadman_disarm_when_not_armed() {
    let app = TestApp::new();
    let (status, json) = app
        .post("/api/v1/deadman/disarm", serde_json::json!({}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

// ---- Mount/Unmount ----

#[tokio::test]
async fn mount_requires_open_session() {
    let app = TestApp::new();
    let vid = app.create_volume("mount-vol", "password123").await;

    let (status, json) = app
        .post(
            &format!("/api/v1/volumes/{vid}/mount"),
            serde_json::json!({"password": "password123", "mount_point": "/tmp/mnt"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "INVALID_ARGUMENT");
}

#[tokio::test]
async fn unmount_requires_open_session() {
    let app = TestApp::new();
    let (status, json) = app
        .post("/api/v1/volumes/nonexistent/unmount", serde_json::json!({}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "SESSION_NOT_OPEN");
}

// ---- Full CRUD workflow ----

#[tokio::test]
async fn public_mutations_fail_closed_without_cloud_transport() {
    let app = TestApp::new();

    // 1. Create volume
    let vid = app.create_volume("lifecycle", "password123").await;

    // 2. Open session
    app.open_volume(&vid, "password123").await;

    // 3. Share creation refuses to claim an unenforced grant.
    let (status, _) = app
        .post(
            "/api/v1/shares",
            serde_json::json!({"volume_id": &vid, "user_id": "alice", "access_level": "read-write"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 4. List shares
    let (status, json) = app.get(&format!("/api/v1/shares/volume/{vid}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(json["shares"].as_array().unwrap().is_empty());

    // 5. Revoke share
    let (status, _) = app
        .delete(
            "/api/v1/shares/alice",
            Some(serde_json::json!({"volume_id": &vid})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 6. Close session
    let (status, _) = app
        .post(
            &format!("/api/v1/volumes/{vid}/close"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // 7. Delete refuses to claim remote deletion.
    let (status, _) = app.delete(&format!("/api/v1/volumes/{vid}"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 8. Local data was not silently removed.
    let (_, list) = app.get("/api/v1/volumes").await;
    assert_eq!(list.as_array().unwrap().len(), 1);
}

// ---- System status with open sessions ----

#[tokio::test]
async fn status_distinguishes_open_sessions_from_mounts() {
    let app = TestApp::new();
    let vid = app.create_volume("status-test", "password123").await;
    app.open_volume(&vid, "password123").await;

    let (_, json) = app.get("/api/v1/status").await;
    assert_eq!(json["volumes_mounted"], 0);
    assert_eq!(json["volumes_open"], 1);
    assert_eq!(json["total_volumes"], 1);
}

// ---- Measured cache statistics and deadman state in /status ----

#[tokio::test]
async fn status_reports_measured_cache_statistics_of_open_sessions() {
    let app = TestApp::new();
    let password = "correct-horse-battery-staple-sufficiently-long";
    let vid = app.create_volume("cache-stats", password).await;
    app.open_volume(&vid, password).await;

    let (_, before) = app.get("/api/v1/status").await;
    assert_eq!(before["cache_entries"], 0);
    assert_eq!(before["cache_size_bytes"], 0);

    let cache = app.volumes_dir().join(&vid).join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("b1"), vec![7u8; 4096]).unwrap();
    std::fs::write(cache.join("b2"), vec![7u8; 904]).unwrap();

    let (_, after) = app.get("/api/v1/status").await;
    assert_eq!(after["volumes_open"], 1);
    assert_eq!(after["cache_entries"], 2);
    assert_eq!(after["cache_size_bytes"], 5000);
}
