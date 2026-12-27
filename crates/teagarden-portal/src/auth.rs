/// Authentication and user-store for the teagarden portal.
///
/// Provides:
/// - Username/password auth backed by bcrypt hashes.
/// - HMAC-SHA256 session tokens with a 24-hour expiry.
/// - Email magic-link tokens (generation + validation via the [`EmailSender`] trait).
/// - Telegram user-id ↔ Role mapping stored inside each [`User`].
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use lettre::{
    message::header::ContentType, transport::smtp::authentication::Credentials, AsyncSmtpTransport,
    AsyncTransport, Message, Tokio1Executor,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::rbac::Role;

/// A fixed, valid cost-12 bcrypt hash, used only to equalize timing on the
/// user-not-found / password-disabled path in `login_password` so password login
/// cannot be used to enumerate usernames. (It is a hash of an arbitrary string; the
/// verify against it returns false for any real attempt — and even a chance match is
/// harmless because the surrounding match still requires a real user.)
const DUMMY_BCRYPT_HASH: &str = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A registered portal user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    /// Unique, stable identifier.
    pub id: Uuid,
    /// Login name (must be unique within the store).
    pub username: String,
    /// Optional email address used for magic-link auth.
    pub email: Option<String>,
    /// bcrypt hash of the user's password, `None` if password auth is disabled.
    pub password_hash: Option<String>,
    /// Telegram `user_id` associated with this account, if any.
    pub telegram_user_id: Option<i64>,
    /// The user's access role.
    pub role: Role,
    /// When the account was created (UTC).
    pub created_at: DateTime<Utc>,
}

/// An active session issued after successful authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    /// Opaque bearer token the client presents.
    pub token: String,
    /// The user this session belongs to.
    pub user_id: Uuid,
    /// Unix timestamp (seconds) at which this session expires.
    pub expires_at: u64,
}

/// Public, non-sensitive view of an active session for the admin UI.
///
/// `id` is the SHA-256 digest of the bearer token (the same value stored on
/// disk). It is safe to expose — it cannot be reversed to the live token — and
/// serves as the opaque handle the admin uses to revoke the session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    /// Opaque session handle (SHA-256 of the bearer token).
    pub id: String,
    /// The user this session belongs to.
    pub user_id: Uuid,
    /// Unix timestamp (seconds) at which this session expires.
    pub expires_at: u64,
}

/// Session record persisted to disk — stores only the SHA-256 hash of the
/// bearer token so that file disclosure does not expose live credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSession {
    /// SHA-256 hex digest of the raw bearer token.
    token_hash: String,
    user_id: Uuid,
    expires_at: u64,
}

/// Persistent state serialised to the JSON user-store file.
///
/// Token maps use SHA-256(token) as the key so that plaintext tokens are
/// never written to disk.
#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreData {
    users: Vec<User>,
    sessions: Vec<StoredSession>,
    /// Pending magic-link tokens: sha256(token) → (user_id, expires_at unix secs).
    magic_links: HashMap<String, (Uuid, u64)>,
    /// Pending Telegram link tokens: sha256(token) → (user_id, expires_at unix secs).
    telegram_link_tokens: HashMap<String, (Uuid, u64)>,
}

/// JSON-file-backed user store.
///
/// All mutations are flushed to disk immediately after each write so that
/// a restart preserves all accounts and sessions.
#[derive(Clone)]
pub struct UserStore {
    path: PathBuf,
    hmac_secret: Arc<Vec<u8>>,
    inner: Arc<RwLock<StoreData>>,
}

/// Trait for sending magic-link emails.
///
/// Implementors must deliver `magic_url` to the given `email` address.
/// Use [`SmtpEmailSender`] in production and [`LogEmailSender`] in dev/test.
#[async_trait::async_trait]
pub trait EmailSender: Send + Sync {
    /// Deliver the sign-in `magic_url` to the given `email` address.
    async fn send_magic_link(&self, email: &str, magic_url: &str) -> Result<()>;
}

/// Development-only `EmailSender` that logs the magic-link URL instead of sending it.
///
/// Use this only in development or testing. In production, configure
/// [`SmtpEmailSender`] via [`crate::config::PortalConfig`].
pub struct LogEmailSender;

#[async_trait::async_trait]
impl EmailSender for LogEmailSender {
    async fn send_magic_link(&self, email: &str, magic_url: &str) -> Result<()> {
        tracing::warn!(
            email,
            magic_url,
            "magic link not sent — log-only email mode (dev/test only)"
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SMTP email sender
// ---------------------------------------------------------------------------

/// TLS mode for [`SmtpEmailSender`].
#[derive(Clone, Debug)]
pub enum SmtpTlsMode {
    /// Implicit TLS on connect (port 465).
    Tls,
    /// STARTTLS upgrade (port 587).
    StartTls,
}

/// Configuration for [`SmtpEmailSender`].
#[derive(Clone)]
pub struct SmtpConfig {
    /// Hostname of the SMTP relay to connect to.
    pub host: String,
    /// TCP port of the SMTP relay (typically 465 for TLS, 587 for STARTTLS).
    pub port: u16,
    /// Username for SMTP authentication.
    pub username: String,
    /// Password for SMTP authentication.
    pub password: String,
    /// Address used in the `From:` header of outgoing magic-link emails.
    pub from_address: String,
    /// Whether to connect with implicit TLS or upgrade via STARTTLS.
    pub tls_mode: SmtpTlsMode,
}

// Manual Debug that redacts credentials so a stray `tracing::debug!(?config)`
// cannot exfiltrate the SMTP username/password.
impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("from_address", &self.from_address)
            .field("tls_mode", &self.tls_mode)
            .finish()
    }
}

/// Production `EmailSender` that delivers via SMTP with TLS.
pub struct SmtpEmailSender {
    config: SmtpConfig,
}

impl SmtpEmailSender {
    /// Create an `SmtpEmailSender` that delivers magic-link emails using `config`.
    pub fn new(config: SmtpConfig) -> Self {
        Self { config }
    }
}

#[async_trait::async_trait]
impl EmailSender for SmtpEmailSender {
    async fn send_magic_link(&self, email: &str, magic_url: &str) -> Result<()> {
        let from = self
            .config
            .from_address
            .parse()
            .context("invalid from_address in SMTP config")?;
        let to = email.parse().context("invalid recipient email address")?;

        let body = format!(
            "Click this link to sign in to teagarden portal:\n\n{magic_url}\n\n\
             This link expires in 15 minutes. If you did not request this, ignore it."
        );

        let message = Message::builder()
            .from(from)
            .to(to)
            .subject("Your teagarden portal sign-in link")
            .header(ContentType::TEXT_PLAIN)
            .body(body)
            .context("building magic-link email")?;

        let creds = Credentials::new(self.config.username.clone(), self.config.password.clone());

        let mailer: AsyncSmtpTransport<Tokio1Executor> = match self.config.tls_mode {
            SmtpTlsMode::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&self.config.host)
                .context("building SMTP relay")?
                .port(self.config.port)
                .credentials(creds)
                .build(),
            SmtpTlsMode::StartTls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&self.config.host)
                    .context("building SMTP STARTTLS relay")?
                    .port(self.config.port)
                    .credentials(creds)
                    .build()
            }
        };

        mailer
            .send(message)
            .await
            .context("sending magic-link email via SMTP")?;

        tracing::info!(email, "magic link email sent");
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Current Unix timestamp in seconds.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 24 hours in seconds.
const SESSION_TTL_SECS: u64 = 24 * 60 * 60;

/// Magic-link token lifetime: 15 minutes, matching the wording in the email
/// body. Magic links are single-use bearer credentials delivered over email, so
/// they must expire far sooner than a fully-authenticated session.
const MAGIC_LINK_TTL_SECS: u64 = 15 * 60;

/// HMAC-SHA256 a message with `key` and return the hex-encoded digest.
fn hmac_hex(key: &[u8], message: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Build a signed session token: `<user_id>.<expires_at>.<hmac>`.
fn make_session_token(key: &[u8], user_id: Uuid, expires_at: u64) -> String {
    let payload = format!("{}.{}", user_id, expires_at);
    let sig = hmac_hex(key, &payload);
    format!("{}.{}", payload, sig)
}

/// Parse and verify a session token produced by [`make_session_token`].
///
/// Returns `(user_id, expires_at)` on success.
fn verify_session_token(key: &[u8], token: &str) -> Result<(Uuid, u64)> {
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    if parts.len() != 3 {
        bail!("malformed session token");
    }
    let user_id: Uuid = parts[0].parse().context("bad user_id in token")?;
    let expires_at: u64 = parts[1].parse().context("bad expiry in token")?;
    let payload = format!("{}.{}", parts[0], parts[1]);
    let expected = hmac_hex(key, &payload);
    if !constant_time_eq(parts[2].as_bytes(), expected.as_bytes()) {
        bail!("invalid session token signature");
    }
    Ok((user_id, expires_at))
}

/// Constant-time byte comparison to prevent timing side-channels.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

/// SHA-256 hex digest of a string — used to hash tokens before persisting.
fn sha256_hex(s: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(s.as_bytes()))
}

// ---------------------------------------------------------------------------
// UserStore impl
// ---------------------------------------------------------------------------

impl UserStore {
    /// Open (or create) a user store at `path`, using `hmac_secret` for token signing.
    pub async fn open(path: impl Into<PathBuf>, hmac_secret: Vec<u8>) -> Result<Self> {
        let path = path.into();
        let inner: StoreData = if path.exists() {
            let raw = tokio::fs::read_to_string(&path)
                .await
                .context("reading user store")?;
            if raw.trim().is_empty() {
                StoreData::default()
            } else {
                serde_json::from_str(&raw).context("parsing user store JSON")?
            }
        } else {
            StoreData::default()
        };
        Ok(Self {
            path,
            hmac_secret: Arc::new(hmac_secret),
            inner: Arc::new(RwLock::new(inner)),
        })
    }

    /// Persist current state to disk.
    async fn flush(&self) -> Result<()> {
        let data = self.inner.read().await;
        let json = serde_json::to_string_pretty(&*data)?;
        drop(data);
        tokio::fs::write(&self.path, json)
            .await
            .context("writing user store")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            tokio::fs::set_permissions(&self.path, perms)
                .await
                .context("setting user store permissions")?;
        }
        Ok(())
    }

    // --- User management ---------------------------------------------------

    /// Create a new user. Returns an error if the username is already taken.
    pub async fn create_user(
        &self,
        username: impl Into<String>,
        email: Option<String>,
        password: Option<&str>,
        role: Role,
    ) -> Result<User> {
        let username = username.into();
        let password_hash = match password {
            Some(pw) => Some(bcrypt::hash(pw, bcrypt::DEFAULT_COST)?),
            None => None,
        };
        let user = User {
            id: Uuid::new_v4(),
            username: username.clone(),
            email,
            password_hash,
            telegram_user_id: None,
            role,
            created_at: Utc::now(),
        };
        let mut data = self.inner.write().await;
        if data.users.iter().any(|u| u.username == username) {
            bail!("username '{}' already exists", username);
        }
        data.users.push(user.clone());
        drop(data);
        self.flush().await?;
        Ok(user)
    }

    /// Look up a user by username.
    pub async fn find_by_username(&self, username: &str) -> Option<User> {
        let data = self.inner.read().await;
        data.users.iter().find(|u| u.username == username).cloned()
    }

    /// Look up a user by their Telegram `user_id`.
    pub async fn find_by_telegram_id(&self, telegram_user_id: i64) -> Option<User> {
        let data = self.inner.read().await;
        data.users
            .iter()
            .find(|u| u.telegram_user_id == Some(telegram_user_id))
            .cloned()
    }

    /// Look up a user by id.
    pub async fn find_by_id(&self, id: Uuid) -> Option<User> {
        let data = self.inner.read().await;
        data.users.iter().find(|u| u.id == id).cloned()
    }

    /// List all users.
    pub async fn list_users(&self) -> Vec<User> {
        self.inner.read().await.users.clone()
    }

    /// Count active (non-expired) sessions.
    pub async fn active_session_count(&self) -> usize {
        let now = now_secs();
        self.inner
            .read()
            .await
            .sessions
            .iter()
            .filter(|s| s.expires_at > now)
            .count()
    }

    /// Update a user's role, email, and/or password.
    ///
    /// Each `Some(..)` argument is applied; `None` leaves that field unchanged.
    /// `email` is `Option<Option<String>>` so an admin can explicitly clear it
    /// (`Some(None)`) versus leave it untouched (`None`). A non-empty `password`
    /// is bcrypt-hashed and replaces the stored hash.
    ///
    /// Refuses to demote the last remaining [`Role::Admin`], so an operator
    /// cannot accidentally lock every administrator out of the portal.
    pub async fn update_user(
        &self,
        id: Uuid,
        role: Option<Role>,
        email: Option<Option<String>>,
        password: Option<&str>,
    ) -> Result<User> {
        // bcrypt::hash is CPU-heavy; compute it before taking the write lock.
        let new_hash = match password {
            Some(pw) if !pw.is_empty() => Some(bcrypt::hash(pw, bcrypt::DEFAULT_COST)?),
            _ => None,
        };
        let mut data = self.inner.write().await;
        let admin_count = data.users.iter().filter(|u| u.role == Role::Admin).count();
        let user = data
            .users
            .iter_mut()
            .find(|u| u.id == id)
            .ok_or_else(|| anyhow::anyhow!("user not found"))?;
        // Lock-out guard: refuse to demote the only admin.
        if let Some(new_role) = role {
            if user.role == Role::Admin && new_role != Role::Admin && admin_count <= 1 {
                bail!("cannot demote the last remaining admin");
            }
            user.role = new_role;
        }
        if let Some(e) = email {
            user.email = e;
        }
        if let Some(h) = new_hash {
            user.password_hash = Some(h);
        }
        let updated = user.clone();
        drop(data);
        self.flush().await?;
        Ok(updated)
    }

    /// Delete a user and revoke all of their sessions.
    ///
    /// Refuses to delete the last remaining [`Role::Admin`] (lock-out guard).
    pub async fn delete_user(&self, id: Uuid) -> Result<()> {
        let mut data = self.inner.write().await;
        let target = data
            .users
            .iter()
            .find(|u| u.id == id)
            .ok_or_else(|| anyhow::anyhow!("user not found"))?;
        if target.role == Role::Admin {
            let admin_count = data.users.iter().filter(|u| u.role == Role::Admin).count();
            if admin_count <= 1 {
                bail!("cannot delete the last remaining admin");
            }
        }
        data.users.retain(|u| u.id != id);
        // Revoke any sessions the deleted user held.
        data.sessions.retain(|s| s.user_id != id);
        drop(data);
        self.flush().await
    }

    /// List all active (non-expired) sessions for the admin UI.
    pub async fn list_sessions(&self) -> Vec<SessionInfo> {
        let now = now_secs();
        self.inner
            .read()
            .await
            .sessions
            .iter()
            .filter(|s| s.expires_at > now)
            .map(|s| SessionInfo {
                id: s.token_hash.clone(),
                user_id: s.user_id,
                expires_at: s.expires_at,
            })
            .collect()
    }

    /// Revoke a session by its opaque [`SessionInfo::id`] (the token hash).
    ///
    /// Returns an error if no session with that id exists.
    pub async fn revoke_session_by_id(&self, id: &str) -> Result<()> {
        let mut data = self.inner.write().await;
        let before = data.sessions.len();
        data.sessions.retain(|s| s.token_hash != id);
        let removed = before != data.sessions.len();
        drop(data);
        if !removed {
            bail!("session not found");
        }
        self.flush().await
    }

    // --- Password auth -----------------------------------------------------

    /// Verify `password` against the user's stored hash and, if correct, issue
    /// a new 24-hour [`Session`].
    ///
    /// `/auth/login` is a PUBLIC route, and `bcrypt::verify` at `DEFAULT_COST` is
    /// ~250 ms of pure CPU — so it runs on the blocking pool, not a tokio worker (a
    /// flood of login attempts would otherwise stall the async runtime). The verify
    /// ALWAYS runs — against the real hash when present, else a fixed dummy hash — so
    /// a nonexistent or password-disabled user takes the same time as a real one,
    /// closing the username-enumeration timing side channel.
    pub async fn login_password(&self, username: &str, password: &str) -> Result<Session> {
        let user = self.find_by_username(username).await;
        let hash = user
            .as_ref()
            .and_then(|u| u.password_hash.clone())
            .unwrap_or_else(|| DUMMY_BCRYPT_HASH.to_string());
        let password = password.to_string();
        let verified = tokio::task::spawn_blocking(move || bcrypt::verify(&password, &hash))
            .await
            .context("bcrypt verify task")?
            .unwrap_or(false);

        match user {
            Some(u) if verified && u.password_hash.is_some() => self.issue_session(u.id).await,
            _ => bail!("incorrect username or password"),
        }
    }

    // --- Session management ------------------------------------------------

    /// Create and persist a new session for `user_id`.
    pub async fn issue_session(&self, user_id: Uuid) -> Result<Session> {
        let expires_at = now_secs() + SESSION_TTL_SECS;
        let token = make_session_token(&self.hmac_secret, user_id, expires_at);
        let stored = StoredSession {
            token_hash: sha256_hex(&token),
            user_id,
            expires_at,
        };
        let session = Session {
            token,
            user_id,
            expires_at,
        };
        let mut data = self.inner.write().await;
        // Expire old sessions for the same user.
        let now = now_secs();
        data.sessions
            .retain(|s| s.user_id != user_id || s.expires_at > now);
        data.sessions.push(stored);
        drop(data);
        self.flush().await?;
        Ok(session)
    }

    /// Validate a bearer token and return the associated [`User`], or `None`
    /// if the token is invalid, expired, or revoked.
    pub async fn validate_token(&self, token: &str) -> Option<User> {
        let (user_id, expires_at) = verify_session_token(&self.hmac_secret, token).ok()?;
        if expires_at < now_secs() {
            return None;
        }
        // Also check the session is still in the store (not revoked).
        let token_hash = sha256_hex(token);
        {
            let data = self.inner.read().await;
            if !data.sessions.iter().any(|s| s.token_hash == token_hash) {
                return None;
            }
        }
        self.find_by_id(user_id).await
    }

    /// Revoke a session token (logout).
    pub async fn revoke_token(&self, token: &str) -> Result<()> {
        let token_hash = sha256_hex(token);
        let mut data = self.inner.write().await;
        data.sessions.retain(|s| s.token_hash != token_hash);
        drop(data);
        self.flush().await
    }

    // --- Magic-link auth ---------------------------------------------------

    /// Generate a magic-link token for `email`, deliver it via `sender`, and
    /// return the raw token (useful for tests).
    pub async fn send_magic_link(
        &self,
        email: &str,
        base_url: &str,
        sender: &dyn EmailSender,
    ) -> Result<String> {
        // Find user by email.
        let user = {
            let data = self.inner.read().await;
            data.users
                .iter()
                .find(|u| u.email.as_deref() == Some(email))
                .cloned()
        }
        .context("no user with that email")?;

        let expires_at = now_secs() + MAGIC_LINK_TTL_SECS;
        let payload = format!("{}.{}", user.id, expires_at);
        let sig = hmac_hex(&self.hmac_secret, &payload);
        let token = format!("{}.{}", payload, sig);

        {
            let mut data = self.inner.write().await;
            data.magic_links
                .insert(sha256_hex(&token), (user.id, expires_at));
        }
        self.flush().await?;

        let url = format!("{}/auth/magic/{}", base_url.trim_end_matches('/'), token);
        sender.send_magic_link(email, &url).await?;
        Ok(token)
    }

    /// Consume a magic-link token and return a session if valid.
    pub async fn consume_magic_link(&self, token: &str) -> Result<Session> {
        let hash = sha256_hex(token);
        let (user_id, expires_at) = {
            let data = self.inner.read().await;
            *data
                .magic_links
                .get(&hash)
                .context("unknown magic-link token")?
        };
        if expires_at < now_secs() {
            bail!("magic link has expired");
        }
        {
            let mut data = self.inner.write().await;
            data.magic_links.remove(&hash);
        }
        self.flush().await?;
        self.issue_session(user_id).await
    }

    // --- Telegram linking --------------------------------------------------

    /// Generate a short-lived token that a Telegram bot can use to link the
    /// Telegram `user_id` to the portal account identified by `user_id`.
    pub async fn create_telegram_link_token(&self, user_id: Uuid) -> Result<String> {
        let expires_at = now_secs() + 600; // 10 minutes
        let payload = format!("tg.{}.{}", user_id, expires_at);
        let sig = hmac_hex(&self.hmac_secret, &payload);
        let token = format!("{}.{}", payload, sig);
        {
            let mut data = self.inner.write().await;
            data.telegram_link_tokens
                .insert(sha256_hex(&token), (user_id, expires_at));
        }
        self.flush().await?;
        Ok(token)
    }

    /// Consume a Telegram link token and associate `telegram_user_id` with
    /// the portal account, then return the updated [`User`].
    pub async fn consume_telegram_link_token(
        &self,
        token: &str,
        telegram_user_id: i64,
    ) -> Result<User> {
        let hash = sha256_hex(token);
        let (user_id, expires_at) = {
            let data = self.inner.read().await;
            *data
                .telegram_link_tokens
                .get(&hash)
                .context("unknown telegram link token")?
        };
        if expires_at < now_secs() {
            bail!("telegram link token has expired");
        }
        {
            let mut data = self.inner.write().await;
            data.telegram_link_tokens.remove(&hash);
            let user = data
                .users
                .iter_mut()
                .find(|u| u.id == user_id)
                .context("user not found")?;
            user.telegram_user_id = Some(telegram_user_id);
        }
        self.flush().await?;
        self.find_by_id(user_id)
            .await
            .context("user disappeared after linking")
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    async fn make_store() -> (NamedTempFile, UserStore) {
        let f = NamedTempFile::new().unwrap();
        let store = UserStore::open(f.path(), b"test-secret".to_vec())
            .await
            .unwrap();
        (f, store)
    }

    #[tokio::test]
    async fn create_user_and_login_with_password() {
        let (_f, store) = make_store().await;
        store
            .create_user("alice", None, Some("hunter2"), Role::Editor)
            .await
            .unwrap();
        let session = store.login_password("alice", "hunter2").await.unwrap();
        assert!(!session.token.is_empty());
    }

    #[tokio::test]
    async fn wrong_password_is_rejected() {
        let (_f, store) = make_store().await;
        store
            .create_user("bob", None, Some("secret"), Role::Viewer)
            .await
            .unwrap();
        let err = store.login_password("bob", "wrong").await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn nonexistent_user_is_rejected_via_constant_time_path() {
        let (_f, store) = make_store().await;
        // No users created. The login must still run a real bcrypt verify (against the
        // dummy hash) and reject — not short-circuit, which would leak that the user
        // does not exist via response timing.
        let err = store.login_password("ghost", "whatever").await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn password_disabled_user_is_rejected() {
        let (_f, store) = make_store().await;
        store
            .create_user("dave", None, None, Role::Viewer) // no password
            .await
            .unwrap();
        // Any password (even one that happens to verify against the dummy hash) must
        // be rejected for a password-disabled user.
        assert!(store.login_password("dave", "anything").await.is_err());
    }

    #[test]
    fn dummy_bcrypt_hash_is_valid() {
        // The timing-equalization path only does real work if the dummy hash parses;
        // a malformed hash would make bcrypt::verify return Err (→ fast false) and
        // defeat the constant-time property.
        assert!(
            bcrypt::verify("not-the-password", DUMMY_BCRYPT_HASH).is_ok(),
            "DUMMY_BCRYPT_HASH must be a parseable bcrypt hash"
        );
    }

    #[tokio::test]
    async fn session_token_validates() {
        let (_f, store) = make_store().await;
        store
            .create_user("carol", None, Some("pw"), Role::Admin)
            .await
            .unwrap();
        let session = store.login_password("carol", "pw").await.unwrap();
        let user = store.validate_token(&session.token).await.unwrap();
        assert_eq!(user.username, "carol");
    }

    #[tokio::test]
    async fn revoked_token_is_invalid() {
        let (_f, store) = make_store().await;
        store
            .create_user("dave", None, Some("pw"), Role::Viewer)
            .await
            .unwrap();
        let session = store.login_password("dave", "pw").await.unwrap();
        store.revoke_token(&session.token).await.unwrap();
        let user = store.validate_token(&session.token).await;
        assert!(user.is_none());
    }

    #[tokio::test]
    async fn duplicate_username_is_rejected() {
        let (_f, store) = make_store().await;
        store
            .create_user("eve", None, Some("pw"), Role::Viewer)
            .await
            .unwrap();
        let err = store
            .create_user("eve", None, Some("pw2"), Role::Editor)
            .await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn magic_link_flow() {
        let (_f, store) = make_store().await;
        store
            .create_user(
                "frank",
                Some("frank@example.com".into()),
                None,
                Role::Viewer,
            )
            .await
            .unwrap();
        let token = store
            .send_magic_link(
                "frank@example.com",
                "http://localhost:8080",
                &LogEmailSender,
            )
            .await
            .unwrap();
        let session = store.consume_magic_link(&token).await.unwrap();
        assert!(!session.token.is_empty());
    }

    #[tokio::test]
    async fn magic_link_is_single_use() {
        let (_f, store) = make_store().await;
        store
            .create_user(
                "grace",
                Some("grace@example.com".into()),
                None,
                Role::Viewer,
            )
            .await
            .unwrap();
        let token = store
            .send_magic_link("grace@example.com", "http://localhost", &LogEmailSender)
            .await
            .unwrap();
        store.consume_magic_link(&token).await.unwrap();
        // Second consume must fail.
        let err = store.consume_magic_link(&token).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn telegram_linking() {
        let (_f, store) = make_store().await;
        let user = store
            .create_user("henry", None, Some("pw"), Role::Viewer)
            .await
            .unwrap();
        let link_token = store.create_telegram_link_token(user.id).await.unwrap();
        let updated = store
            .consume_telegram_link_token(&link_token, 12345678)
            .await
            .unwrap();
        assert_eq!(updated.telegram_user_id, Some(12345678));
        // Can find by telegram id.
        let found = store.find_by_telegram_id(12345678).await.unwrap();
        assert_eq!(found.id, user.id);
    }
}
