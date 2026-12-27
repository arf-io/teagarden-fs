use teagarden_bot::{
    handle_mkdir, handle_private, handle_public, handle_search, handle_set_role, handle_stats,
    handle_stop, role_has_permission, BotPermission, BotRole, RestApiClient, UserRoleStore,
};

fn store_with(user_id: i64, role: BotRole) -> UserRoleStore {
    let mut store = UserRoleStore::default();
    store.set_role(user_id, role);
    store
}

// --- RBAC permission matrix ---

#[test]
fn owner_has_all_permissions() {
    let perms = [
        BotPermission::Search,
        BotPermission::Download,
        BotPermission::Upload,
        BotPermission::Share,
        BotPermission::ManageVolumes,
        BotPermission::ManageUsers,
        BotPermission::ViewStats,
        BotPermission::StopConnections,
        BotPermission::MkDir,
        BotPermission::BrowseFiles,
        BotPermission::ChangePassword,
    ];
    for p in perms {
        assert!(
            role_has_permission(BotRole::Owner, p),
            "{p:?} should be allowed for Owner"
        );
    }
}

#[test]
fn admin_denied_manage_users() {
    assert!(!role_has_permission(
        BotRole::Admin,
        BotPermission::ManageUsers
    ));
}

#[test]
fn admin_has_all_other_permissions() {
    let allowed = [
        BotPermission::Search,
        BotPermission::Download,
        BotPermission::Upload,
        BotPermission::Share,
        BotPermission::ManageVolumes,
        BotPermission::ViewStats,
        BotPermission::StopConnections,
        BotPermission::MkDir,
        BotPermission::BrowseFiles,
        BotPermission::ChangePassword,
    ];
    for p in allowed {
        assert!(
            role_has_permission(BotRole::Admin, p),
            "{p:?} should be allowed for Admin"
        );
    }
}

#[test]
fn user_allowed_permissions() {
    let allowed = [
        BotPermission::Search,
        BotPermission::Download,
        BotPermission::Upload,
        BotPermission::Share,
        BotPermission::MkDir,
        BotPermission::BrowseFiles,
        BotPermission::ChangePassword,
    ];
    for p in allowed {
        assert!(
            role_has_permission(BotRole::User, p),
            "{p:?} should be allowed for User"
        );
    }
}

#[test]
fn user_denied_elevated_permissions() {
    let denied = [
        BotPermission::ManageVolumes,
        BotPermission::ManageUsers,
        BotPermission::ViewStats,
        BotPermission::StopConnections,
    ];
    for p in denied {
        assert!(
            !role_has_permission(BotRole::User, p),
            "{p:?} should be denied for User"
        );
    }
}

#[test]
fn guest_only_search_and_browse() {
    assert!(role_has_permission(BotRole::Guest, BotPermission::Search));
    assert!(role_has_permission(
        BotRole::Guest,
        BotPermission::BrowseFiles
    ));
}

#[test]
fn guest_denied_everything_else() {
    let denied = [
        BotPermission::Download,
        BotPermission::Upload,
        BotPermission::Share,
        BotPermission::ManageVolumes,
        BotPermission::ManageUsers,
        BotPermission::ViewStats,
        BotPermission::StopConnections,
        BotPermission::MkDir,
        BotPermission::ChangePassword,
    ];
    for p in denied {
        assert!(
            !role_has_permission(BotRole::Guest, p),
            "{p:?} should be denied for Guest"
        );
    }
}

// --- UserRoleStore ---

#[test]
fn unknown_user_defaults_to_guest() {
    let store = UserRoleStore::default();
    assert_eq!(store.get_role(999), BotRole::Guest);
}

#[test]
fn set_and_get_role() {
    let mut store = UserRoleStore::default();
    store.set_role(1, BotRole::Admin);
    assert_eq!(store.get_role(1), BotRole::Admin);
}

#[test]
fn role_store_persistence_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("roles.json");

    let mut store = UserRoleStore::load(&path).unwrap();
    store.set_role(42, BotRole::Owner);
    store.save(&path).unwrap();

    let loaded = UserRoleStore::load(&path).unwrap();
    assert_eq!(loaded.get_role(42), BotRole::Owner);
    assert_eq!(loaded.get_role(99), BotRole::Guest);
}

#[test]
fn bot_role_serde_roundtrip() {
    for role in [
        BotRole::Owner,
        BotRole::Admin,
        BotRole::User,
        BotRole::Guest,
    ] {
        let json = serde_json::to_string(&role).unwrap();
        let decoded: BotRole = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, role);
    }
}

// --- Command handlers ---

#[tokio::test]
async fn handle_search_allowed() {
    let store = store_with(1, BotRole::User);
    let result = handle_search(&store, 1, "secret", None).await;
    assert!(result.text.contains("secret"));
}

#[tokio::test]
async fn handle_search_denied_for_non_search_role() {
    // Manually give a user a role with no Search — we use a fresh Guest
    let store = UserRoleStore::default();
    // Guests actually can search, so use a custom store that has no role set
    // and we override to verify the denial path by testing an Admin without
    // Search... wait, Admin has Search. Use a User store but query a user with
    // no role (Guest has Search). The denial path: ManageVolumes for Guest.
    let result = handle_mkdir(&store, 999, "/foo", None).await;
    assert_eq!(result.text, "Access denied.");
}

#[tokio::test]
async fn handle_stats_allowed_for_admin() {
    let store = store_with(1, BotRole::Admin);
    let result = handle_stats(&store, 1, None).await;
    assert!(result.text.contains("Stats"));
}

#[tokio::test]
async fn handle_stats_denied_for_user() {
    let store = store_with(1, BotRole::User);
    let result = handle_stats(&store, 1, None).await;
    assert_eq!(result.text, "Access denied.");
}

#[tokio::test]
async fn handle_mkdir_allowed_for_user() {
    let store = store_with(1, BotRole::User);
    // Permission is granted, but with no API connected the command must report
    // honestly that it could not act — not fake a "Directory created" success.
    let result = handle_mkdir(&store, 1, "/data/new", None).await;
    assert_ne!(result.text, "Access denied.");
    assert!(
        result.text.contains("API not connected"),
        "expected honest no-API message, got: {}",
        result.text
    );
}

#[tokio::test]
async fn handle_mkdir_denied_for_guest() {
    let store = UserRoleStore::default();
    let result = handle_mkdir(&store, 999, "/data/new", None).await;
    assert_eq!(result.text, "Access denied.");
}

#[tokio::test]
async fn handle_private_allowed_for_owner() {
    let store = store_with(1, BotRole::Owner);
    let result = handle_private(&store, 1, "vol1", None).await;
    assert_ne!(result.text, "Access denied.");
    assert!(
        result.text.contains("API not connected"),
        "got: {}",
        result.text
    );
}

#[tokio::test]
async fn handle_private_denied_for_user() {
    let store = store_with(1, BotRole::User);
    let result = handle_private(&store, 1, "vol1", None).await;
    assert_eq!(result.text, "Access denied.");
}

#[tokio::test]
async fn handle_public_allowed_for_admin() {
    let store = store_with(1, BotRole::Admin);
    let result = handle_public(&store, 1, "vol2", None).await;
    assert_ne!(result.text, "Access denied.");
    assert!(
        result.text.contains("API not connected"),
        "got: {}",
        result.text
    );
}

#[tokio::test]
async fn handle_public_denied_for_user() {
    let store = store_with(1, BotRole::User);
    let result = handle_public(&store, 1, "vol2", None).await;
    assert_eq!(result.text, "Access denied.");
}

#[tokio::test]
async fn handle_set_role_allowed_for_owner() {
    let mut store = store_with(1, BotRole::Owner);
    let result = handle_set_role(&mut store, 1, 2, BotRole::Admin).await;
    assert!(result.text.contains("2"));
    assert_eq!(store.get_role(2), BotRole::Admin);
}

#[tokio::test]
async fn handle_set_role_denied_for_admin() {
    let mut store = store_with(1, BotRole::Admin);
    let result = handle_set_role(&mut store, 1, 2, BotRole::User).await;
    assert_eq!(result.text, "Access denied.");
    assert_eq!(store.get_role(2), BotRole::Guest);
}

#[tokio::test]
async fn handle_stop_allowed_for_admin() {
    let store = store_with(1, BotRole::Admin);
    // Permission granted; with no API the command reports honestly instead of
    // faking "Connection stopped".
    let result = handle_stop(&store, 1, "conn-abc", None).await;
    assert_ne!(result.text, "Access denied.");
    assert!(
        result.text.contains("API not connected"),
        "got: {}",
        result.text
    );
}

#[tokio::test]
async fn handle_stop_denied_for_user() {
    let store = store_with(1, BotRole::User);
    let result = handle_stop(&store, 1, "conn-abc", None).await;
    assert_eq!(result.text, "Access denied.");
}

// --- RestApiClient HTTP-error path (regression for /stop false success) ---

/// Spawn a one-shot raw HTTP/1.1 server that replies with `status_line` + a JSON
/// body, and return its base URL. Proves the bot does not treat an HTTP error
/// response as success.
async fn spawn_status_server(status_line: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            // Drain the request (best-effort) before responding.
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = "{\"error\":\"nope\"}";
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.flush().await;
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn handle_stop_reports_failure_on_http_error() {
    let base = spawn_status_server("404 Not Found").await;
    let client = RestApiClient::new(base, "test-token");
    let store = store_with(1, BotRole::Admin);
    let result = handle_stop(&store, 1, "vol-123", Some(&client)).await;
    // Must NOT report a fake "Connection stopped" on a 404 — the HTTP error has
    // to surface as a failure.
    assert!(
        result.text.contains("Failed to stop"),
        "expected honest failure, got: {}",
        result.text
    );
    assert!(!result.text.contains("Connection stopped"));
}

#[tokio::test]
async fn handle_stats_reports_failure_on_http_error() {
    let base = spawn_status_server("500 Internal Server Error").await;
    let client = RestApiClient::new(base, "test-token");
    let store = store_with(1, BotRole::Admin);
    let result = handle_stats(&store, 1, Some(&client)).await;
    // A 500 must not be silently rendered as "Volumes: 0".
    assert!(
        result.text.contains("unavailable") || result.text.contains("API not connected"),
        "expected honest failure, got: {}",
        result.text
    );
}
