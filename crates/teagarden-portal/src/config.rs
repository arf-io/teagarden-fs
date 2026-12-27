/// Portal configuration and server entry point.
///
/// [`PortalConfig`] carries all startup parameters. [`PortalServer`] wraps it
/// and exposes a single [`PortalServer::serve`] method that binds the listener
/// and drives the axum runtime.
use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use teagarden_s3::VolumeHandle;

use crate::auth::{EmailSender, LogEmailSender, SmtpConfig, SmtpEmailSender, UserStore};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for the teagarden portal server.
pub struct PortalConfig {
    /// Socket address to bind the HTTP server on (e.g. `0.0.0.0:8080`).
    pub bind: SocketAddr,
    /// Directory where the portal stores its data files (user store JSON, etc.).
    pub data_dir: PathBuf,
    /// The encrypted volume the portal exposes over HTTP and WebDAV.
    pub volume_handle: Arc<dyn VolumeHandle + Send + Sync>,
    /// HMAC secret used for session and share-link token signing.
    ///
    /// Should be at least 32 random bytes in production.
    pub hmac_secret: Vec<u8>,
    /// Base URL for magic-link emails (e.g. `https://my.teagarden.example.com`).
    pub base_url: String,
    /// SMTP configuration for magic-link email delivery.
    ///
    /// `None` uses [`LogEmailSender`] (dev/test only — links are only logged).
    pub smtp: Option<SmtpConfig>,
    /// Native TLS configuration. `None` serves plain HTTP (e.g. behind a reverse
    /// proxy); `Some` serves HTTPS directly with rustls.
    pub tls: Option<crate::tls::TlsConfig>,
}

// ---------------------------------------------------------------------------
// Shared state (passed through axum `State`)
// ---------------------------------------------------------------------------

/// Cloneable application state injected into every axum handler.
#[derive(Clone)]
pub struct PortalState {
    /// The underlying encrypted volume.
    pub volume: Arc<dyn VolumeHandle + Send + Sync>,
    /// User and session store.
    pub users: Arc<UserStore>,
    /// HMAC secret for token signing.
    pub hmac_secret: Arc<Vec<u8>>,
    /// Base URL for outbound links (magic links, share links).
    pub base_url: Arc<String>,
    /// Email sender for magic-link delivery.
    pub email_sender: Arc<dyn EmailSender + Send + Sync>,
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// The teagarden portal HTTP server.
///
/// Construct with [`PortalServer::new`] then call [`PortalServer::serve`] to
/// start accepting requests. The server runs until the process terminates or
/// `serve()` returns an error.
pub struct PortalServer {
    config: PortalConfig,
}

impl PortalServer {
    /// Create a new portal server from `config`.
    pub fn new(config: PortalConfig) -> Self {
        Self { config }
    }

    /// Bind the listener and start serving.
    ///
    /// This function blocks until the server shuts down.
    pub async fn serve(self) -> Result<()> {
        let cfg = self.config;

        // Ensure the data directory exists.
        tokio::fs::create_dir_all(&cfg.data_dir)
            .await
            .context("creating data_dir")?;

        let users_path = cfg.data_dir.join("users.json");
        let users = UserStore::open(users_path, cfg.hmac_secret.clone())
            .await
            .context("opening user store")?;

        // Bootstrap: magic-link login requires an existing user, and creating a
        // user requires an authenticated Admin session — with zero users on
        // disk that's a lock-out with no way in. On a genuinely empty store,
        // create one real Admin account with a fresh random password, printed
        // once (never persisted in plaintext), the same pattern this project
        // uses for a volume's recovery sentence.
        if users.list_users().await.is_empty() {
            use rand::Rng;
            const CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
            let password: String = {
                let mut rng = rand::thread_rng();
                (0..20)
                    .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
                    .collect()
            };
            users
                .create_user("admin", None, Some(&password), crate::rbac::Role::Admin)
                .await
                .context("bootstrapping the first admin user")?;
            println!();
            println!("No portal users existed yet — created the first one:");
            println!("  Username: admin");
            println!("  Password: {password}");
            println!("This is shown ONCE. Sign in and create named accounts for real users;");
            println!("consider changing or retiring this bootstrap account afterward.");
            println!();
        }

        let email_sender: Arc<dyn EmailSender + Send + Sync> = match cfg.smtp {
            Some(smtp_cfg) => Arc::new(SmtpEmailSender::new(smtp_cfg)),
            None => {
                tracing::warn!(
                    "no SMTP config provided — magic links will only be logged (dev mode)"
                );
                Arc::new(LogEmailSender)
            }
        };

        let state = PortalState {
            volume: cfg.volume_handle,
            users: Arc::new(users),
            hmac_secret: Arc::new(cfg.hmac_secret),
            base_url: Arc::new(cfg.base_url),
            email_sender,
        };

        let router = crate::router::build_router(state);

        match cfg.tls {
            Some(tls) => {
                let rustls = tls.into_rustls_config().await?;
                tracing::info!(addr = %cfg.bind, "teagarden portal listening (HTTPS)");
                axum_server::bind_rustls(cfg.bind, rustls)
                    .serve(router.into_make_service())
                    .await
                    .context("https serve error")?;
            }
            None => {
                let listener = tokio::net::TcpListener::bind(cfg.bind)
                    .await
                    .with_context(|| format!("binding {}", cfg.bind))?;
                tracing::info!(addr = %cfg.bind, "teagarden portal listening (HTTP)");
                axum::serve(listener, router)
                    .await
                    .context("axum serve error")?;
            }
        }
        Ok(())
    }
}
