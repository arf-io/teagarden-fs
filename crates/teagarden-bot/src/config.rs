use std::path::PathBuf;

/// Runtime configuration for a bot instance.
#[derive(Debug, Clone)]
pub struct BotConfig {
    /// Telegram Bot API token used to authenticate with Telegram.
    pub bot_token: String,
    /// Telegram user id always granted the `Owner` role.
    pub owner_user_id: i64,
    /// Filesystem path where the JSON user-role store is persisted.
    pub role_store_path: PathBuf,
    /// Base URL of the teagarden REST API (empty disables REST calls).
    pub api_base_url: String,
    /// Bearer token used to authenticate REST API requests.
    pub api_token: String,
}

impl BotConfig {
    /// Construct a configuration from the bot token, owner user id, role-store
    /// path, REST API base URL, and REST API token.
    pub fn new(
        token: impl Into<String>,
        owner_id: i64,
        store_path: impl Into<PathBuf>,
        api_url: impl Into<String>,
        api_token: impl Into<String>,
    ) -> Self {
        Self {
            bot_token: token.into(),
            owner_user_id: owner_id,
            role_store_path: store_path.into(),
            api_base_url: api_url.into(),
            api_token: api_token.into(),
        }
    }
}
