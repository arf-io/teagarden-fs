use crate::rbac::{role_has_permission, BotPermission, BotRole, UserRoleStore};

/// How Telegram should render the text of a command reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseMode {
    /// Render the reply as HTML.
    Html,
    /// Render the reply as Telegram Markdown.
    Markdown,
    /// Send the reply as plain, unformatted text.
    Plain,
}

/// The text reply produced by a command handler, plus how it should be rendered.
#[derive(Debug, Clone)]
pub struct CommandResult {
    /// The reply text to send back to the user.
    pub text: String,
    /// The formatting mode Telegram should apply to `text`.
    pub parse_mode: ParseMode,
}

impl CommandResult {
    /// Build the standard "Access denied." plain-text reply used when a user
    /// lacks the permission required for a command.
    pub fn denied() -> Self {
        Self {
            text: "Access denied.".to_owned(),
            parse_mode: ParseMode::Plain,
        }
    }
}

/// Thin HTTP client for calling the teagarden REST API.
pub struct RestApiClient {
    client: reqwest::Client,
    base_url: String,
    token: String,
}

impl RestApiClient {
    /// Construct a client targeting `base_url`, authenticating with bearer
    /// `token`. The underlying HTTP client is built with bounded connect and
    /// request timeouts so a hung REST endpoint cannot block the bot worker.
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        // Bound connect + request time so a hung REST endpoint can't block the bot
        // worker (these calls run inside the update loop, outside the shutdown select).
        // `.expect` not a `Client::new()` fallback (which would be timeout-less and
        // panics on the same init failure anyway) — fail loudly.
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("build reqwest client with timeouts (TLS/resolver init)");
        Self {
            client,
            base_url: base_url.into(),
            token: token.into(),
        }
    }

    /// Issue an authenticated GET to `path` and return the parsed JSON body,
    /// turning HTTP 4xx/5xx responses into errors.
    pub async fn get(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {}", self.token))
            .send()
            .await?
            // Turn HTTP 4xx/5xx into an error so callers do not treat an error
            // body (e.g. a 404 JSON ErrorResponse) as a successful result.
            .error_for_status()?
            .json::<serde_json::Value>()
            .await?;
        Ok(resp)
    }

    /// Issue an authenticated POST of `body` to `path` and return the parsed
    /// JSON response, turning HTTP 4xx/5xx responses into errors.
    pub async fn post(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.token))
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json::<serde_json::Value>()
            .await?;
        Ok(resp)
    }

    /// Issue an authenticated DELETE to `path` and return the parsed JSON
    /// response, turning HTTP 4xx/5xx responses into errors.
    pub async fn delete(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .client
            .delete(&url)
            .header("Authorization", format!("Bearer {}", self.token))
            .send()
            .await?
            .error_for_status()?
            .json::<serde_json::Value>()
            .await?;
        Ok(resp)
    }
}

/// Simple percent-encode spaces for query strings; sufficient for basic file paths.
fn url_encode(s: &str) -> String {
    s.replace(' ', "%20")
}

/// Handle `/search` (and `/list`): query files by prefix and report the match
/// count. Requires the `Search` permission; falls back to a placeholder reply
/// when no REST API is connected.
pub async fn handle_search(
    store: &UserRoleStore,
    user_id: i64,
    query: &str,
    api: Option<&RestApiClient>,
) -> CommandResult {
    if !role_has_permission(store.get_role(user_id), BotPermission::Search) {
        return CommandResult::denied();
    }
    let Some(client) = api else {
        return CommandResult {
            text: format!("Search results for: {query} (API not connected)"),
            parse_mode: ParseMode::Markdown,
        };
    };
    match client
        .get(&format!("/api/v1/files?prefix={}", url_encode(query)))
        .await
    {
        Ok(val) => {
            let count = val.as_array().map(|a| a.len()).unwrap_or(0);
            CommandResult {
                text: format!("{count} results for: {query}"),
                parse_mode: ParseMode::Markdown,
            }
        }
        Err(e) => {
            tracing::warn!("search API call failed: {e}");
            CommandResult {
                text: format!("Search failed for {query}: {e}"),
                parse_mode: ParseMode::Markdown,
            }
        }
    }
}

/// Handle `/stats`: report the number of volumes from the REST API. Requires
/// the `ViewStats` permission; reports unavailable when no API is connected or
/// the call fails.
pub async fn handle_stats(
    store: &UserRoleStore,
    user_id: i64,
    api: Option<&RestApiClient>,
) -> CommandResult {
    if !role_has_permission(store.get_role(user_id), BotPermission::ViewStats) {
        return CommandResult::denied();
    }
    if let Some(client) = api {
        match client.get("/api/v1/volumes").await {
            Ok(val) => {
                let volumes = val.as_array().map(|a| a.len()).unwrap_or(0);
                return CommandResult {
                    text: format!("Volumes: {volumes}"),
                    parse_mode: ParseMode::Plain,
                };
            }
            Err(e) => tracing::warn!("stats API call failed: {e}"),
        }
    }
    CommandResult {
        text: "Stats unavailable (API not connected)".to_owned(),
        parse_mode: ParseMode::Plain,
    }
}

/// Handle `/mkdir <path>`: create a directory via the REST API. Requires the
/// `MkDir` permission; reports an error when no API is connected or the call
/// fails.
pub async fn handle_mkdir(
    store: &UserRoleStore,
    user_id: i64,
    path: &str,
    api: Option<&RestApiClient>,
) -> CommandResult {
    if !role_has_permission(store.get_role(user_id), BotPermission::MkDir) {
        return CommandResult::denied();
    }
    let Some(client) = api else {
        return CommandResult {
            text: "Cannot create directory: API not connected".to_owned(),
            parse_mode: ParseMode::Plain,
        };
    };
    match client
        .post(
            "/api/v1/files",
            serde_json::json!({ "type": "dir", "path": path }),
        )
        .await
    {
        Ok(_) => CommandResult {
            text: format!("Directory created: {path}"),
            parse_mode: ParseMode::Plain,
        },
        Err(e) => {
            tracing::warn!("mkdir API call failed: {e}");
            CommandResult {
                text: format!("Failed to create directory {path}: {e}"),
                parse_mode: ParseMode::Plain,
            }
        }
    }
}

/// Handle `/private <volume>`: set a volume's visibility to private via the
/// REST API. Requires the `ManageVolumes` permission; reports an error when no
/// API is connected or the call fails.
pub async fn handle_private(
    store: &UserRoleStore,
    user_id: i64,
    volume: &str,
    api: Option<&RestApiClient>,
) -> CommandResult {
    if !role_has_permission(store.get_role(user_id), BotPermission::ManageVolumes) {
        return CommandResult::denied();
    }
    let Some(client) = api else {
        return CommandResult {
            text: "Cannot change visibility: API not connected".to_owned(),
            parse_mode: ParseMode::Plain,
        };
    };
    match client
        .post(
            &format!("/api/v1/volumes/{}/visibility", url_encode(volume)),
            serde_json::json!({ "public": false }),
        )
        .await
    {
        Ok(_) => CommandResult {
            text: format!("Volume set to private: {volume}"),
            parse_mode: ParseMode::Plain,
        },
        Err(e) => {
            tracing::warn!("private API call failed: {e}");
            CommandResult {
                text: format!("Failed to set {volume} private: {e}"),
                parse_mode: ParseMode::Plain,
            }
        }
    }
}

/// Handle `/public <volume>`: set a volume's visibility to public via the REST
/// API. Requires the `ManageVolumes` permission; reports an error when no API
/// is connected or the call fails.
pub async fn handle_public(
    store: &UserRoleStore,
    user_id: i64,
    volume: &str,
    api: Option<&RestApiClient>,
) -> CommandResult {
    if !role_has_permission(store.get_role(user_id), BotPermission::ManageVolumes) {
        return CommandResult::denied();
    }
    let Some(client) = api else {
        return CommandResult {
            text: "Cannot change visibility: API not connected".to_owned(),
            parse_mode: ParseMode::Plain,
        };
    };
    match client
        .post(
            &format!("/api/v1/volumes/{}/visibility", url_encode(volume)),
            serde_json::json!({ "public": true }),
        )
        .await
    {
        Ok(_) => CommandResult {
            text: format!("Volume set to public: {volume}"),
            parse_mode: ParseMode::Plain,
        },
        Err(e) => {
            tracing::warn!("public API call failed: {e}");
            CommandResult {
                text: format!("Failed to set {volume} public: {e}"),
                parse_mode: ParseMode::Plain,
            }
        }
    }
}

/// Handle `/setrole <id> <role>`: assign `role` to `target_id` in the role
/// store. Requires the `ManageUsers` permission. Unlike the other handlers this
/// performs no network I/O and mutates the store in place.
pub async fn handle_set_role(
    store: &mut UserRoleStore,
    user_id: i64,
    target_id: i64,
    role: BotRole,
) -> CommandResult {
    if !role_has_permission(store.get_role(user_id), BotPermission::ManageUsers) {
        return CommandResult::denied();
    }
    store.set_role(target_id, role);
    CommandResult {
        text: format!("Role updated for user {target_id}: {role:?}"),
        parse_mode: ParseMode::Plain,
    }
}

/// Handle `/stop <volume-id>`: close an open volume session via the REST API.
/// Requires the `StopConnections` permission; replies with usage text on an
/// empty id and reports an error when no API is connected or the call fails.
pub async fn handle_stop(
    store: &UserRoleStore,
    user_id: i64,
    connection_id: &str,
    api: Option<&RestApiClient>,
) -> CommandResult {
    if !role_has_permission(store.get_role(user_id), BotPermission::StopConnections) {
        return CommandResult::denied();
    }
    if connection_id.is_empty() {
        return CommandResult {
            text: "Usage: /stop <volume-id>".to_owned(),
            parse_mode: ParseMode::Plain,
        };
    }
    let Some(client) = api else {
        return CommandResult {
            text: "Cannot stop connection: API not connected".to_owned(),
            parse_mode: ParseMode::Plain,
        };
    };
    // "/stop <id>" closes an open volume session via the REST API.
    match client
        .post(
            &format!("/api/v1/volumes/{}/close", url_encode(connection_id)),
            serde_json::json!({}),
        )
        .await
    {
        Ok(_) => CommandResult {
            text: format!("Connection stopped: {connection_id}"),
            parse_mode: ParseMode::Plain,
        },
        Err(e) => {
            tracing::warn!("stop API call failed: {e}");
            CommandResult {
                text: format!("Failed to stop {connection_id}: {e}"),
                parse_mode: ParseMode::Plain,
            }
        }
    }
}
