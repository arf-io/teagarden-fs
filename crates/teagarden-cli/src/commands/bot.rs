//! `teagarden bot start`: run the role-based (RBAC) Telegram control bot from
//! the `teagarden-bot` crate.
//!
//! This is not a storage bot. Storage bots are the upload-helper accounts added
//! with `teagarden volume add-bot` (see `bot_env.rs`); this bot answers chat
//! commands from Telegram users according to an owner/admin/member role store.
//! Its file and volume commands call the TeaGarden REST API at `--api-url`.

use anyhow::Result;
use tokio::sync::watch;

use teagarden_bot::{BotConfig, BotRunner, TelegramBotClient};

use crate::teagarden_fstab::expand_tilde;

/// Run the bot until SIGINT or SIGTERM.
///
/// `token` is the bot token from @BotFather. It is never printed.
pub async fn start(
    token: &str,
    owner_id: i64,
    role_store_path: &str,
    api_base_url: &str,
    api_token: &str,
) -> Result<()> {
    super::bot_env::validate_token(token)?;
    let store_path = expand_tilde(role_store_path);
    let config = BotConfig::new(
        token.to_string(),
        owner_id,
        store_path.clone(),
        api_base_url.to_string(),
        api_token.to_string(),
    );

    println!(
        "Telegram bot configured (bot id {})",
        super::bot_env::bot_id(token)
    );
    println!("  Owner ID:    {owner_id}");
    println!("  Role store:  {}", store_path.display());
    println!("  API URL:     {api_base_url}");
    println!();
    println!("[bot] Starting polling loop. Press Ctrl+C (or send SIGTERM) to stop.");

    let client = TelegramBotClient::new(&config.bot_token);
    let runner = BotRunner::new(config, client);

    let (tx, rx) = watch::channel(false);

    // Graceful shutdown on SIGINT (Ctrl+C) and, on Unix, SIGTERM (the signal
    // systemd/launchd send on `stop`).
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        tracing::info!("Received shutdown signal, stopping bot");
        let _ = tx.send(true);
    });

    runner.run(rx).await
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
