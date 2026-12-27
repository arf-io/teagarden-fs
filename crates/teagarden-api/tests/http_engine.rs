#![cfg(feature = "test-helpers")]
//! HTTP engine integration tests.
//!
//! Spins up a real Axum server on a random TCP port and exercises every endpoint
//! via a real reqwest HTTP client — positive paths and negative/error paths.
//!
//! Unlike the oneshot tests (which bypass networking), these tests prove that:
//!   - TCP accept + HTTP parsing works end-to-end
//!   - Correct Content-Type and status codes reach the client
//!   - Authorization middleware behaves correctly over real sockets

use reqwest::{Client, Response, StatusCode};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tempfile::TempDir;
use tokio::net::TcpListener;

use teagarden_api::server;
use teagarden_api::server::auth::BearerAuth;
use teagarden_api::server::state::AppState;
use teagarden_api::service::auth::AuthService;
use teagarden_api::service::deadman::DeadmanService;

const TEST_TOKEN: &str = "engine-test-token-00000000000000000000000";
const WRONG_TOKEN: &str = "wrong-token";
const STRONG_PASSWORD: &str = "correct-horse-battery-staple-sufficiently-long";

/// A live HTTP server bound to a random local port.
pub struct TestServer {
    pub base_url: String,
    pub client: Client,
    state: AppState,
    _dir: TempDir,
}

impl TestServer {
    pub async fn spawn() -> Self {
        let dir = TempDir::new().unwrap();
        let session_path = dir.path().join("test.session");
        let auth = AuthService::with_credentials(12345, "hash123".into(), session_path);
        let deadman = DeadmanService::with_data_dir(dir.path().join("deadman"));
        let state = AppState::with_deadman(dir.path().to_path_buf(), auth, deadman);
        let bearer_auth = BearerAuth::new(TEST_TOKEN);
        let router = server::build_app(state.clone(), bearer_auth);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let client = Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();

        Self {
            base_url,
            client,
            state,
            _dir: dir,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    pub async fn get_auth(&self, path: &str) -> Response {
        self.client
            .get(self.url(path))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap()
    }

    pub async fn get_unauth(&self, path: &str) -> Response {
        self.client.get(self.url(path)).send().await.unwrap()
    }

    pub async fn get_wrong_auth(&self, path: &str) -> Response {
        self.client
            .get(self.url(path))
            .bearer_auth(WRONG_TOKEN)
            .send()
            .await
            .unwrap()
    }

    pub async fn post_auth(&self, path: &str, body: Value) -> Response {
        self.client
            .post(self.url(path))
            .bearer_auth(TEST_TOKEN)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    pub async fn post_unauth(&self, path: &str, body: Value) -> Response {
        self.client
            .post(self.url(path))
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    pub async fn delete_auth(&self, path: &str) -> Response {
        self.client
            .delete(self.url(path))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap()
    }

    pub async fn delete_auth_with_body(&self, path: &str, body: Value) -> Response {
        self.client
            .delete(self.url(path))
            .bearer_auth(TEST_TOKEN)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    pub async fn delete_unauth(&self, path: &str) -> Response {
        self.client.delete(self.url(path)).send().await.unwrap()
    }

    /// Helper: create a volume, return its ID.
    pub async fn create_volume(&self, name: &str) -> String {
        self.state
            .inner
            .volumes
            .create(Some(name), STRONG_PASSWORD, 0, 0, 0, None)
            .await
            .expect("create test volume");
        let volume_id = self
            .state
            .inner
            .volumes
            .list()
            .await
            .expect("list test volumes")
            .into_iter()
            .find(|volume| volume.display_name == name)
            .expect("created test volume")
            .volume_id;
        // A session never creates a volume's metadata database (the first
        // mount does), so give the volume the one a mount would have made.
        server::test_helpers::seed_db(self._dir.path(), &volume_id, STRONG_PASSWORD);
        volume_id
    }

    /// Helper: open a volume session.
    pub async fn open_volume(&self, volume_id: &str) -> Value {
        let resp = self
            .post_auth(
                &format!("/api/v1/volumes/{volume_id}/open"),
                json!({ "password": STRONG_PASSWORD }),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json().await.unwrap()
    }
}

// ── System endpoints ──────────────────────────────────────────────────────────

#[tokio::test]
async fn status_ok_unauthenticated() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_unauth("/api/v1/status").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert!(body["uptime_secs"].is_number());
}

#[tokio::test]
async fn version_ok_unauthenticated() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_unauth("/api/v1/version").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert!(body["version"].as_str().is_some());
}

#[tokio::test]
async fn status_ok_authenticated() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_auth("/api/v1/status").await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn unknown_route_returns_404() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_auth("/api/v1/does-not-exist").await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

// ── Authorization middleware ──────────────────────────────────────────────────

#[tokio::test]
async fn protected_endpoint_requires_auth() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_unauth("/api/v1/volumes").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["code"].as_str(), Some("AUTH_REQUIRED"));
}

#[tokio::test]
async fn wrong_token_returns_401() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_wrong_auth("/api/v1/volumes").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn missing_bearer_prefix_returns_401() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .client
        .get(srv.url("/api/v1/volumes"))
        .header("Authorization", TEST_TOKEN) // no "Bearer " prefix
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn all_protected_endpoints_reject_unauthenticated() {
    let srv = TestServer::spawn().await;
    let cases: &[(&str, &str)] = &[
        ("GET", "/api/v1/volumes"),
        ("GET", "/api/v1/auth/status"),
        ("GET", "/api/v1/deadman/status"),
    ];
    for (method, path) in cases {
        let resp = srv
            .client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                srv.url(path),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path} should be 401"
        );
    }
}

// ── Auth endpoints ────────────────────────────────────────────────────────────

#[tokio::test]
async fn auth_status_reports_not_authenticated() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_auth("/api/v1/auth/status").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["authenticated"].as_bool(), Some(false));
}

#[tokio::test]
async fn auth_login_returns_status_response() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .client
        .post(srv.url("/api/v1/auth/session"))
        .bearer_auth(TEST_TOKEN)
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    // login_start always returns 200 with a status field (body is ignored)
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert!(body["status"].is_string());
}

#[tokio::test]
async fn auth_logout_without_session_is_ok() {
    let srv = TestServer::spawn().await;
    let resp = srv.delete_auth("/api/v1/auth/session").await;
    // Logout with no active session should succeed (idempotent)
    assert!(resp.status().is_success(), "got {}", resp.status());
}

// ── Volume CRUD ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn create_volume_fails_closed_without_telegram_provisioning() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .post_auth(
            "/api/v1/volumes",
            json!({ "name": "engine-test-vol", "password": STRONG_PASSWORD }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert!(body["error"].as_str().unwrap().contains("unavailable"));
}

#[tokio::test]
async fn create_volume_short_password_returns_400() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .post_auth(
            "/api/v1/volumes",
            json!({ "name": "short-pw", "password": "short" }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert!(body["code"].is_string());
}

#[tokio::test]
async fn create_volume_empty_password_returns_400() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .post_auth("/api/v1/volumes", json!({ "name": "x", "password": "" }))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn create_volume_no_body_returns_error() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .client
        .post(srv.url("/api/v1/volumes"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn list_volumes_empty_initially() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_auth("/api/v1/volumes").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert!(body.is_array(), "expected array, got: {body}");
    assert_eq!(body.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn list_volumes_shows_created() {
    let srv = TestServer::spawn().await;
    srv.create_volume("list-test").await;
    let resp = srv.get_auth("/api/v1/volumes").await;
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn get_volume_info_found() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("info-test").await;
    let resp = srv.get_auth(&format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["volume_id"].as_str(), Some(vid.as_str()));
}

#[tokio::test]
async fn get_nonexistent_volume_returns_404() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .get_auth("/api/v1/volumes/00000000-0000-0000-0000-000000000000")
        .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_volume_fails_closed_without_remote_deletion() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("delete-test").await;

    let resp = srv.delete_auth(&format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Local state must remain when remote deletion cannot be attempted.
    let resp = srv.get_auth(&format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn delete_nonexistent_volume_returns_error() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .delete_auth("/api/v1/volumes/00000000-0000-0000-0000-000000000000")
        .await;
    assert!(resp.status().is_client_error());
}

// ── Volume sessions (open / close) ───────────────────────────────────────────

#[tokio::test]
async fn open_and_close_volume_lifecycle() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("session-test").await;

    // Open
    let resp = srv
        .post_auth(
            &format!("/api/v1/volumes/{vid}/open"),
            json!({ "password": STRONG_PASSWORD }),
        )
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "open failed: {:?}",
        resp.text().await
    );

    // Holding the keys in an API session is not a FUSE mount.
    let resp = srv.get_auth(&format!("/api/v1/volumes/{vid}")).await;
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["mounted"], false);
    assert!(body["mount_point"].is_null());

    // Close
    let resp = srv
        .post_auth(&format!("/api/v1/volumes/{vid}/close"), json!({}))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn open_nonexistent_volume_returns_error() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .post_auth(
            "/api/v1/volumes/00000000-0000-0000-0000-000000000000/open",
            json!({ "password": STRONG_PASSWORD }),
        )
        .await;
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn open_wrong_password_returns_error() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("wrong-pw-test").await;
    let resp = srv
        .post_auth(
            &format!("/api/v1/volumes/{vid}/open"),
            json!({ "password": "definitely-wrong-password-12345" }),
        )
        .await;
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn open_twice_returns_conflict() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("double-open").await;
    srv.open_volume(&vid).await;

    let resp = srv
        .post_auth(
            &format!("/api/v1/volumes/{vid}/open"),
            json!({ "password": STRONG_PASSWORD }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn close_not_open_volume_returns_error() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("not-open").await;
    let resp = srv
        .post_auth(&format!("/api/v1/volumes/{vid}/close"), json!({}))
        .await;
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn delete_open_volume_still_fails_closed() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("open-delete-test").await;
    srv.open_volume(&vid).await;

    let resp = srv.delete_auth(&format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ── Volume mount / unmount ────────────────────────────────────────────────────

#[tokio::test]
async fn mount_without_open_session_returns_error() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("mount-test").await;
    let resp = srv
        .post_auth(
            &format!("/api/v1/volumes/{vid}/mount"),
            json!({ "password": STRONG_PASSWORD, "mount_point": "/tmp/teagarden-test-mount" }),
        )
        .await;
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn unmount_without_open_session_returns_error() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("unmount-test").await;
    let resp = srv
        .post_auth(&format!("/api/v1/volumes/{vid}/unmount"), json!({}))
        .await;
    assert!(resp.status().is_client_error());
}

// ── Sharing ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn list_shares_without_open_session_returns_error() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("share-list-test").await;
    let resp = srv.get_auth(&format!("/api/v1/shares/volume/{vid}")).await;
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn create_share_without_open_session_returns_error() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("share-create-test").await;
    let resp = srv
        .post_auth(
            "/api/v1/shares",
            json!({ "volume_id": vid, "user_id": "user123", "access_level": "read-only" }),
        )
        .await;
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn revoke_nonexistent_share_returns_error() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .delete_auth("/api/v1/shares/00000000-0000-0000-0000-000000000000")
        .await;
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn sharing_mutations_fail_closed_with_open_session() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("sharing-flow").await;
    srv.open_volume(&vid).await;

    // List shares — empty initially
    let resp = srv.get_auth(&format!("/api/v1/shares/volume/{vid}")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert!(body["shares"].is_array());
    assert_eq!(body["shares"].as_array().unwrap().len(), 0);

    // Creating a local record must not be reported as a cryptographic grant.
    let resp = srv
        .post_auth(
            "/api/v1/shares",
            json!({ "volume_id": vid, "user_id": "alice", "access_level": "read-only" }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // No roster entry was written.
    let resp = srv.get_auth(&format!("/api/v1/shares/volume/{vid}")).await;
    let body: Value = resp.json().await.unwrap();
    assert!(body["shares"].as_array().unwrap().is_empty());

    // Revocation also refuses to claim cryptographic eviction.
    let resp = srv
        .delete_auth_with_body("/api/v1/shares/alice", json!({ "volume_id": vid }))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ── Invites ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn create_invite_without_open_session_returns_error() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("invite-test").await;
    let resp = srv
        .post_auth(
            "/api/v1/invites",
            json!({ "volume_id": vid, "access_level": "read-only" }),
        )
        .await;
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn accept_invalid_invite_returns_error() {
    let srv = TestServer::spawn().await;
    // POST to the new endpoint with a syntactically invalid invite_code blob.
    // The handler must reject it with a 4xx before touching any state.
    let resp = srv
        .post_auth(
            "/api/v1/invites/accept",
            json!({"invite_code": "not-valid-base64!!!", "volume_id": "vol-fake", "user_id": "nobody"}),
        )
        .await;
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn invite_flow_fails_closed_with_open_session() {
    let srv = TestServer::spawn().await;
    let vid = srv.create_volume("invite-flow").await;
    srv.open_volume(&vid).await;

    // Create invite
    let resp = srv
        .post_auth(
            "/api/v1/invites",
            json!({ "volume_id": vid, "access_level": "read-only" }),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ── Deadman switch ────────────────────────────────────────────────────────────

#[tokio::test]
async fn deadman_status_initially_not_armed() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_auth("/api/v1/deadman/status").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["armed"].as_bool(), Some(false));
}

#[tokio::test]
async fn deadman_arm_fails_closed() {
    let srv = TestServer::spawn().await;

    let resp = srv.post_auth("/api/v1/deadman/arm", json!({})).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Status remains not armed.
    let resp = srv.get_auth("/api/v1/deadman/status").await;
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["armed"].as_bool(), Some(false));
}

#[tokio::test]
async fn repeated_deadman_arm_returns_400() {
    let srv = TestServer::spawn().await;
    srv.post_auth("/api/v1/deadman/arm", json!({})).await;
    let resp = srv.post_auth("/api/v1/deadman/arm", json!({})).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn deadman_disarm_when_not_armed_returns_400() {
    let srv = TestServer::spawn().await;
    let resp = srv.post_auth("/api/v1/deadman/disarm", json!({})).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn deadman_status_unauthenticated_returns_401() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_unauth("/api/v1/deadman/status").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ── Malformed requests ────────────────────────────────────────────────────────

#[tokio::test]
async fn malformed_json_returns_4xx() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .client
        .post(srv.url("/api/v1/volumes"))
        .bearer_auth(TEST_TOKEN)
        .header("content-type", "application/json")
        .body("{not valid json}")
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn non_json_content_type_returns_error() {
    let srv = TestServer::spawn().await;
    let resp = srv
        .client
        .post(srv.url("/api/v1/volumes"))
        .bearer_auth(TEST_TOKEN)
        .header("content-type", "text/plain")
        .body("name=test")
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error());
}

// ── Full lifecycle ────────────────────────────────────────────────────────────

#[tokio::test]
async fn full_volume_lifecycle() {
    let srv = TestServer::spawn().await;

    // Create
    let vid = srv.create_volume("lifecycle-vol").await;

    // Verify it shows in list
    let resp = srv.get_auth("/api/v1/volumes").await;
    let body: Value = resp.json().await.unwrap();
    let vols = body.as_array().unwrap();
    assert!(vols
        .iter()
        .any(|v| v["volume_id"].as_str() == Some(vid.as_str())));

    // Get info
    let resp = srv.get_auth(&format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Open session
    srv.open_volume(&vid).await;

    // REST cannot prove remote deletion, regardless of session state.
    let resp = srv.delete_auth(&format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Close session
    let resp = srv
        .post_auth(&format!("/api/v1/volumes/{vid}/close"), json!({}))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Closing the session does not make a local-only deletion honest.
    let resp = srv.delete_auth(&format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // No local or remote state was deleted.
    let resp = srv.get_auth(&format!("/api/v1/volumes/{vid}")).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn multiple_volumes_isolated() {
    let srv = TestServer::spawn().await;

    let v1 = srv.create_volume("vol-alpha").await;
    let v2 = srv.create_volume("vol-beta").await;
    let v3 = srv.create_volume("vol-gamma").await;

    let resp = srv.get_auth("/api/v1/volumes").await;
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body.as_array().unwrap().len(), 3);

    // REST deletion fails closed and preserves every volume.
    let resp = srv.delete_auth(&format!("/api/v1/volumes/{v2}")).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp = srv.get_auth("/api/v1/volumes").await;
    let body: Value = resp.json().await.unwrap();
    let vols = body.as_array().unwrap();
    assert_eq!(vols.len(), 3);

    let ids: Vec<&str> = vols
        .iter()
        .map(|v| v["volume_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&v1.as_str()));
    assert!(ids.contains(&v2.as_str()));
    assert!(ids.contains(&v3.as_str()));
}

#[tokio::test]
async fn response_headers_include_content_type_json() {
    let srv = TestServer::spawn().await;
    let resp = srv.get_unauth("/api/v1/status").await;
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("application/json"), "content-type was: {ct}");
}
