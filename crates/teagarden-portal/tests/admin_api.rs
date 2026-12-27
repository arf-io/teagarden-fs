//! Real-application tests for the portal's authenticated browse flow and the
//! `/api/admin/*` management surface.
//!
//! These drive the FULLY-WIRED axum router (the real `require_auth` /
//! `require_admin` middleware stack), not the handlers in isolation. They close
//! two gaps the consolidation phase missed:
//!   1. The portal browse UI's authenticated happy-path was never tested
//!      end-to-end (the only prior test, `auth_bypass.rs`, covered the *negative*
//!      path only — that unauthenticated requests are rejected). This is exactly
//!      why a SPA that sent no credentials passed CI while being non-functional.
//!   2. The admin management surface is new in v0.5.0 and is the highest-value
//!      attack surface, so it is red-teamed: a Viewer/Editor must not reach it,
//!      must not self-escalate their own role, and the last admin must not be
//!      removable.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt; // for `oneshot`

use teagarden_portal::auth::{LogEmailSender, User, UserStore};
use teagarden_portal::config::PortalState;
use teagarden_portal::rbac::Role;
use teagarden_portal::router::build_router;
use teagarden_s3::{LocalFsVolumeHandle, VolumeHandle};

/// Build a portal state over a throwaway temp dir.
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

/// Seed a user directly in the store and return it.
async fn seed_user(state: &PortalState, username: &str, password: &str, role: Role) -> User {
    state
        .users
        .create_user(username.to_string(), None, Some(password), role)
        .await
        .unwrap()
}

/// Log a user in over the real `/auth/login` route and return their bearer token.
async fn login(router: &axum::Router, username: &str, password: &str) -> String {
    let body = serde_json::json!({ "username": username, "password": password }).to_string();
    let req = Request::builder()
        .method("POST")
        .uri("/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "login should succeed");
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["token"].as_str().unwrap().to_string()
}

/// Issue a request with an optional bearer token; return (status, body bytes).
async fn req(
    router: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    json_body: Option<serde_json::Value>,
) -> (StatusCode, Vec<u8>) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let body = match json_body {
        Some(j) => {
            b = b.header("content-type", "application/json");
            Body::from(j.to_string())
        }
        None => Body::empty(),
    };
    let resp = router.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

// ===========================================================================
// Authenticated browse happy-path (the gap auth_bypass.rs never covered)
// ===========================================================================

#[tokio::test]
async fn login_then_list_files_round_trips_with_bearer_token() {
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path()).await;
    seed_user(&state, "viewer", "hunter2", Role::Viewer).await;
    let router = build_router(state);

    // No token → 401 (matches auth_bypass.rs).
    let (status, _) = req(&router, "GET", "/api/files/", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Log in, then list with the bearer token → 200 (a real authenticated browse).
    let token = login(&router, "viewer", "hunter2").await;
    let (status, body) = req(&router, "GET", "/api/files/", Some(&token), None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an authenticated viewer must be able to list files: {}",
        String::from_utf8_lossy(&body)
    );
    // The empty vault lists as an empty JSON array.
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v.is_array(), "listing should be a JSON array");
}

#[tokio::test]
async fn access_token_query_param_authenticates_get_requests() {
    // Browser downloads navigate via `<a href>` and cannot send an Authorization
    // header; the SPA appends `?access_token=`. The middleware must honour it.
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path()).await;
    seed_user(&state, "viewer", "hunter2", Role::Viewer).await;
    let router = build_router(state);
    let token = login(&router, "viewer", "hunter2").await;

    let (ok, _) = req(
        &router,
        "GET",
        &format!("/api/files/?access_token={token}"),
        None,
        None,
    )
    .await;
    assert_eq!(ok, StatusCode::OK, "valid ?access_token must authenticate");

    let (bad, _) = req(
        &router,
        "GET",
        "/api/files/?access_token=not-a-real-token",
        None,
        None,
    )
    .await;
    assert_eq!(
        bad,
        StatusCode::UNAUTHORIZED,
        "bogus ?access_token must 401"
    );
}

// ===========================================================================
// Admin management surface — happy path
// ===========================================================================

#[tokio::test]
async fn admin_can_manage_users_and_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path()).await;
    seed_user(&state, "root", "adminpw", Role::Admin).await;
    let router = build_router(state);
    let token = login(&router, "root", "adminpw").await;

    // List users → just the admin so far.
    let (status, body) = req(&router, "GET", "/api/admin/users", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    let users: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(users.as_array().unwrap().len(), 1);
    // password_hash must NEVER be exposed.
    assert!(
        !String::from_utf8_lossy(&body).contains("password_hash"),
        "user listing must not leak password_hash"
    );

    // Create an editor.
    let (status, body) = req(
        &router,
        "POST",
        "/api/admin/users",
        Some(&token),
        Some(serde_json::json!({"username":"alice","password":"alicepw","role":"editor"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let alice: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let alice_id = alice["id"].as_str().unwrap().to_string();
    assert_eq!(alice["role"], "editor");
    assert_eq!(alice["has_password"], true);

    // Promote alice to admin.
    let (status, body) = req(
        &router,
        "PUT",
        &format!("/api/admin/users/{alice_id}"),
        Some(&token),
        Some(serde_json::json!({"role":"admin"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let updated: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(updated["role"], "admin");

    // Alice can now log in and is herself an admin.
    let alice_token = login(&router, "alice", "alicepw").await;
    let (status, _) = req(&router, "GET", "/api/admin/users", Some(&alice_token), None).await;
    assert_eq!(status, StatusCode::OK);

    // Sessions are listable; revoking alice's session logs her out.
    let (status, body) = req(&router, "GET", "/api/admin/sessions", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    let sessions: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(sessions.as_array().unwrap().len() >= 2);

    // Delete alice (two admins exist, so this is allowed).
    let (status, _) = req(
        &router,
        "DELETE",
        &format!("/api/admin/users/{alice_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Her token is now invalid (deleting a user revokes their sessions).
    let (status, _) = req(&router, "GET", "/api/admin/users", Some(&alice_token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ===========================================================================
// Admin management surface — red team
// ===========================================================================

#[tokio::test]
async fn non_admins_are_locked_out_of_the_admin_surface() {
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path()).await;
    seed_user(&state, "root", "adminpw", Role::Admin).await;
    seed_user(&state, "ed", "edpw", Role::Editor).await;
    seed_user(&state, "vi", "vipw", Role::Viewer).await;
    let router = build_router(state);

    for (user, pw) in [("ed", "edpw"), ("vi", "vipw")] {
        let token = login(&router, user, pw).await;
        // Every admin route must be FORBIDDEN for a non-admin.
        for (method, uri, body) in [
            ("GET", "/api/admin/users".to_string(), None),
            (
                "POST",
                "/api/admin/users".to_string(),
                Some(serde_json::json!({"username":"x","role":"admin"})),
            ),
            ("GET", "/api/admin/sessions".to_string(), None),
        ] {
            let (status, _) = req(&router, method, &uri, Some(&token), body).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{user} must be FORBIDDEN from {method} {uri}, got {status}"
            );
        }
    }
}

#[tokio::test]
async fn editor_cannot_self_escalate_to_admin() {
    // The classic privilege-escalation attempt: an Editor PUTs their own role to
    // Admin. The `require_admin` gate must reject it before it ever reaches the
    // store, and the user's role must be unchanged afterward.
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path()).await;
    seed_user(&state, "root", "adminpw", Role::Admin).await;
    let ed = seed_user(&state, "ed", "edpw", Role::Editor).await;
    let router = build_router(state.clone());

    let ed_token = login(&router, "ed", "edpw").await;
    let (status, _) = req(
        &router,
        "PUT",
        &format!("/api/admin/users/{}", ed.id),
        Some(&ed_token),
        Some(serde_json::json!({"role":"admin"})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an editor must not be able to self-promote"
    );
    // The store still has ed as an Editor.
    let still = state.users.find_by_id(ed.id).await.unwrap();
    assert_eq!(
        still.role,
        Role::Editor,
        "role must be unchanged after the blocked self-escalation"
    );
}

#[tokio::test]
async fn last_admin_cannot_be_deleted_or_demoted() {
    // Lock-out guard: with exactly one admin, neither deletion nor demotion is
    // allowed (else the portal becomes permanently unmanageable).
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path()).await;
    let root = seed_user(&state, "root", "adminpw", Role::Admin).await;
    let router = build_router(state);
    let token = login(&router, "root", "adminpw").await;

    let (status, _) = req(
        &router,
        "DELETE",
        &format!("/api/admin/users/{}", root.id),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "deleting the last admin must be refused"
    );

    let (status, _) = req(
        &router,
        "PUT",
        &format!("/api/admin/users/{}", root.id),
        Some(&token),
        Some(serde_json::json!({"role":"viewer"})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "demoting the last admin must be refused"
    );
}

#[tokio::test]
async fn auth_me_returns_identity_for_authenticated_user() {
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path()).await;
    seed_user(&state, "ed", "edpw", Role::Editor).await;
    let router = build_router(state);

    // Unauthenticated → 401.
    let (status, _) = req(&router, "GET", "/auth/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Authenticated → own identity, no password_hash leak.
    let token = login(&router, "ed", "edpw").await;
    let (status, body) = req(&router, "GET", "/auth/me", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    let me: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(me["username"], "ed");
    assert_eq!(me["role"], "editor");
    assert!(!String::from_utf8_lossy(&body).contains("password_hash"));
}

#[tokio::test]
async fn admin_page_is_served_as_static_html() {
    // The /admin page itself is public static HTML; it gates on /auth/me + the
    // admin API client-side. (Privileged data only ever flows through the
    // Admin-gated /api/admin/* endpoints, which the other tests cover.)
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path()).await;
    let router = build_router(state);
    let (status, body) = req(&router, "GET", "/admin", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("Administration"));
}

#[tokio::test]
async fn admin_routes_require_authentication() {
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path()).await;
    let router = build_router(state);
    // No token at all → 401, never 403/200.
    for (method, uri) in [
        ("GET", "/api/admin/users"),
        ("POST", "/api/admin/users"),
        ("GET", "/api/admin/sessions"),
    ] {
        let (status, _) = req(&router, method, uri, None, None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri} with no token must be 401"
        );
    }
}
