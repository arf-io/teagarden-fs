use serde::{Deserialize, Serialize};

/// Minimal Telegram Bot API types for getUpdates / sendMessage.
#[derive(Debug, Clone, Deserialize)]
pub struct Update {
    /// Monotonic update id; the next poll offset is this value plus one.
    pub update_id: i64,
    /// The message carried by this update, if any.
    pub message: Option<Message>,
}

/// A Telegram message.
#[derive(Debug, Clone, Deserialize)]
pub struct Message {
    /// Unique id of the message within its chat.
    pub message_id: i64,
    /// The user who sent the message, if known.
    pub from: Option<User>,
    /// The chat the message belongs to.
    pub chat: Chat,
    /// The message text, if it is a text message.
    pub text: Option<String>,
}

/// A Telegram user.
#[derive(Debug, Clone, Deserialize)]
pub struct User {
    /// Telegram user id, used as the key for role lookups.
    pub id: i64,
    /// The user's first name.
    pub first_name: String,
    /// The user's @username, if set.
    pub username: Option<String>,
}

/// A Telegram chat.
#[derive(Debug, Clone, Deserialize)]
pub struct Chat {
    /// Chat id used as the target when sending replies.
    pub id: i64,
}

#[derive(Debug, Deserialize)]
struct TelegramResponse<T> {
    ok: bool,
    result: Option<T>,
    description: Option<String>,
}

/// Abstraction over the Telegram Bot API — mockable for tests.
#[async_trait::async_trait]
pub trait TelegramApi: Send + Sync {
    /// Call getUpdates with long-polling timeout. Returns new updates starting after `offset`.
    async fn get_updates(&self, offset: i64, timeout_secs: u32) -> anyhow::Result<Vec<Update>>;
    /// Send a text message to `chat_id`.
    async fn send_message(&self, chat_id: i64, text: &str) -> anyhow::Result<()>;
}

/// Real Telegram Bot API client via reqwest.
pub struct TelegramBotClient {
    /// The Telegram Bot API token embedded in request URLs.
    pub token: String,
    client: reqwest::Client,
}

impl TelegramBotClient {
    /// Construct a client for the given bot `token`, with bounded connect and
    /// overall request timeouts so a stuck upstream cannot block the worker.
    pub fn new(token: impl Into<String>) -> Self {
        // Bound connect + overall request time so a hung/unresponsive upstream (or a
        // proxy that silently swallows the long-poll) can't block the bot worker
        // forever. The overall timeout is generous (well above Telegram's max
        // getUpdates long-poll of ~50 s) so it only fires on a genuinely stuck request.
        // `.expect` rather than a fall back to `Client::new()`: a build failure is a
        // TLS/resolver init error that `Client::new()` would hit too (it panics
        // internally), so the only "fallback" would be a timeout-LESS client — exactly
        // the unbounded behavior we're removing. Fail loudly instead.
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .expect("build reqwest client with timeouts (TLS/resolver init)");
        Self {
            token: token.into(),
            client,
        }
    }

    fn url(&self, method: &str) -> String {
        format!("https://api.telegram.org/bot{}/{}", self.token, method)
    }

    /// Resolve this bot's own `@username` via the Bot API `getMe` method.
    /// Returns `None` if the token is invalid or the bot has no username.
    pub async fn get_me_username(&self) -> Option<String> {
        let resp = self.client.get(self.url("getMe")).send().await.ok()?;
        let json: serde_json::Value = resp.json().await.ok()?;
        json.get("result")?
            .get("username")?
            .as_str()
            .map(str::to_string)
    }
}

#[async_trait::async_trait]
impl TelegramApi for TelegramBotClient {
    async fn get_updates(&self, offset: i64, timeout_secs: u32) -> anyhow::Result<Vec<Update>> {
        let resp: TelegramResponse<Vec<Update>> = self
            .client
            .get(self.url("getUpdates"))
            .query(&[
                ("offset", offset.to_string()),
                ("timeout", timeout_secs.to_string()),
            ])
            .send()
            .await?
            .json()
            .await?;
        if !resp.ok {
            anyhow::bail!(
                "getUpdates failed: {}",
                resp.description.unwrap_or_default()
            );
        }
        Ok(resp.result.unwrap_or_default())
    }

    async fn send_message(&self, chat_id: i64, text: &str) -> anyhow::Result<()> {
        #[derive(Serialize)]
        struct Params<'a> {
            chat_id: i64,
            text: &'a str,
        }
        let resp: TelegramResponse<serde_json::Value> = self
            .client
            .post(self.url("sendMessage"))
            .json(&Params { chat_id, text })
            .send()
            .await?
            .json()
            .await?;
        if !resp.ok {
            anyhow::bail!(
                "sendMessage failed: {}",
                resp.description.unwrap_or_default()
            );
        }
        Ok(())
    }
}
