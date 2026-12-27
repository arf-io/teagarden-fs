use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;

use teagarden_api::server::{self, Listen, ServerConfig};
use teagarden_api::service::auth::AuthService;
use teagarden_core::volume::manager;
use teagarden_telegram::types::TelegramConfig;

/// Where `serve` listens and how its bearer token is kept.
pub struct ServeOptions {
    /// TCP address (`host:port`); ignored when `unix_socket` is set.
    pub bind: String,
    /// Listen on this Unix domain socket instead of TCP.
    pub unix_socket: Option<PathBuf>,
    /// File holding the bearer token (created 0600 if absent).
    pub token_file: Option<PathBuf>,
    /// A bearer token given directly (prefer the token file).
    pub api_token: Option<String>,
}

pub async fn run(options: ServeOptions) -> Result<()> {
    let listen = match &options.unix_socket {
        Some(path) => Listen::Unix(path.clone()),
        None => Listen::Tcp(
            options
                .bind
                .parse::<SocketAddr>()
                .map_err(|e| anyhow::anyhow!("invalid bind address '{}': {e}", options.bind))?,
        ),
    };

    let volumes_dir = manager::default_volumes_dir();
    if !volumes_dir.exists() {
        std::fs::create_dir_all(&volumes_dir)?;
    }

    // The server only checks that a Telegram session exists (it opens none), so
    // the config carries the session path and whatever credentials are set.
    let (api_id, api_hash) =
        super::utils::load_telegram_credentials().unwrap_or((0, String::new()));
    let auth = AuthService::new(TelegramConfig {
        api_id,
        api_hash,
        session_path: super::utils::session_file_path()
            .to_string_lossy()
            .to_string(),
        client_profile: super::utils::client_profile_overrides(),
        ..Default::default()
    });

    match &listen {
        Listen::Tcp(addr) => println!("Starting TeaGarden API server on {addr}"),
        Listen::Unix(path) => println!(
            "Starting TeaGarden API server on the Unix socket {} (mode 0600)",
            path.display()
        ),
    }
    println!("  Volumes directory: {}", volumes_dir.display());
    println!();
    println!("Endpoints:");
    println!("  GET  /api/v1/status       (unauthenticated)");
    println!("  GET  /api/v1/version      (unauthenticated)");
    println!("  GET  /api/v1/auth/status");
    println!("  GET  /api/v1/volumes, /api/v1/volumes/:id");
    println!("  POST /api/v1/volumes/:id/open and /close  (local key sessions)");
    println!("  GET  /api/v1/deadman/status, POST /api/v1/deadman/disarm");
    println!();
    println!("Volume create/mount/delete and sharing mutations are not offered over this");
    println!("API (they answer with an error that says what to run instead); `deadman arm`");
    println!("is a CLI command. All endpoints except /status and /version require the");
    println!("bearer token.");
    println!("Press Ctrl+C to stop.");

    let config = ServerConfig {
        listen,
        volumes_dir,
        auth,
        bearer_token: options.api_token,
        token_file: options.token_file,
    };

    server::run_server(config)
        .await
        .map_err(|e| anyhow::anyhow!("server error: {e}"))?;

    Ok(())
}
