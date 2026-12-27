use std::sync::{Arc, Mutex};

use crate::{
    commands::{self, RestApiClient},
    config::BotConfig,
    rbac::UserRoleStore,
    telegram_api::{TelegramApi, Update},
};

/// Drives the bot: owns the Telegram API client, the user-role store, and the
/// optional REST client, and runs the long-polling update loop.
pub struct BotRunner<A: TelegramApi> {
    #[allow(dead_code)]
    config: BotConfig,
    api: Arc<A>,
    role_store: Mutex<UserRoleStore>,
    rest_client: Option<RestApiClient>,
}

impl<A: TelegramApi + 'static> BotRunner<A> {
    /// Build a runner from `config` and a Telegram API client. Loads (or
    /// initializes) the role store, guarantees the configured owner has the
    /// `Owner` role, and creates a REST client when an API base URL is set.
    pub fn new(config: BotConfig, api: A) -> Self {
        let mut role_store =
            UserRoleStore::load_or_new(&config.role_store_path).unwrap_or_default();
        // Ensure the configured owner always has Owner role even on a fresh store.
        if role_store.get_role(config.owner_user_id) != crate::rbac::BotRole::Owner {
            role_store.set_role(config.owner_user_id, crate::rbac::BotRole::Owner);
        }
        let rest_client = if !config.api_base_url.is_empty() {
            Some(RestApiClient::new(&config.api_base_url, &config.api_token))
        } else {
            None
        };
        Self {
            config,
            api: Arc::new(api),
            role_store: Mutex::new(role_store),
            rest_client,
        }
    }

    /// Run the long-polling loop until `shutdown` receives `true`.
    pub async fn run(
        &self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let mut offset: i64 = 0;
        tracing::info!("Bot polling loop started");

        loop {
            // Wait for either a shutdown signal or the next poll result.
            let updates = tokio::select! {
                // Shutdown channel fired.
                result = shutdown.changed() => {
                    // changed() resolves when the value changes; borrow() reads it.
                    let _ = result;
                    if *shutdown.borrow() {
                        break;
                    }
                    // Value changed but wasn't true — keep looping.
                    continue;
                }
                poll = self.api.get_updates(offset, 30) => {
                    match poll {
                        Ok(u) => u,
                        Err(e) => {
                            tracing::warn!(error = %e, "getUpdates failed, retrying in 5s");
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                            continue;
                        }
                    }
                }
            };

            for update in &updates {
                offset = update.update_id + 1;
                if let Err(e) = self.handle_update(update).await {
                    tracing::warn!(error = %e, "update handling error");
                }
            }
        }

        tracing::info!("Bot polling loop stopped");
        Ok(())
    }

    async fn handle_update(&self, update: &Update) -> anyhow::Result<()> {
        let msg = match &update.message {
            Some(m) => m,
            None => return Ok(()),
        };

        let user_id = match &msg.from {
            Some(u) => u.id,
            None => return Ok(()),
        };
        let chat_id = msg.chat.id;
        let text = match &msg.text {
            Some(t) => t.trim(),
            None => return Ok(()),
        };

        if !text.starts_with('/') {
            return Ok(());
        }

        // Parse /command [args...]
        let mut parts = text.splitn(2, ' ');
        let cmd = parts.next().unwrap_or("").to_lowercase();
        let args = parts.next().unwrap_or("").trim();

        let rest = self.rest_client.as_ref();

        // For /setrole we need to mutate the store synchronously, then drop the
        // lock before any await.  For all other commands we snapshot the role
        // store as a cheap clone so the lock is released before network I/O.
        let result = if cmd == "/setrole" {
            // handle_set_role has no I/O — apply it synchronously inside the lock
            // and return the result directly so no MutexGuard crosses an await point.
            let mut sp = args.splitn(2, ' ');
            let tid: i64 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let role_str = sp.next().unwrap_or("viewer");
            use crate::rbac::{role_has_permission, BotPermission, BotRole};
            let role = match role_str {
                "owner" => BotRole::Owner,
                "admin" => BotRole::Admin,
                "user" => BotRole::User,
                _ => BotRole::Guest,
            };
            // Poison-tolerant: a panic in any prior handler that held this lock must
            // not cascade into every subsequent command failing. The role store's
            // ops are simple synchronous get/set/snapshot with no partial-mutation
            // invariant, so recovering the inner guard is safe.
            let mut store = self
                .role_store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !role_has_permission(store.get_role(user_id), BotPermission::ManageUsers) {
                commands::CommandResult::denied()
            } else {
                store.set_role(tid, role);
                commands::CommandResult {
                    text: format!("Role updated for user {tid}: {role:?}"),
                    parse_mode: commands::ParseMode::Plain,
                }
            }
            // MutexGuard dropped here — before any await below.
        } else {
            // Snapshot the store so we can drop the lock before any await.
            // Poison-tolerant (see above): never let a prior panic wedge the bot.
            let store_snapshot = self
                .role_store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot();
            match cmd.as_str() {
                "/start" | "/help" => commands::CommandResult {
                    // Only advertise commands backed by an implemented REST route.
                    // /list, /mkdir, /private, /public depend on file/visibility
                    // endpoints the API does not expose yet and will report a
                    // failure rather than acting.
                    text: "Commands: /stats, /stop <volume-id>, /setrole <id> <role>, /help"
                        .to_owned(),
                    parse_mode: commands::ParseMode::Plain,
                },
                "/stats" => commands::handle_stats(&store_snapshot, user_id, rest).await,
                "/list" | "/search" => {
                    commands::handle_search(&store_snapshot, user_id, args, rest).await
                }
                "/mkdir" => commands::handle_mkdir(&store_snapshot, user_id, args, rest).await,
                "/private" => commands::handle_private(&store_snapshot, user_id, args, rest).await,
                "/public" => commands::handle_public(&store_snapshot, user_id, args, rest).await,
                "/stop" => commands::handle_stop(&store_snapshot, user_id, args, rest).await,
                _ => commands::CommandResult {
                    text: format!("Unknown command: {cmd}"),
                    parse_mode: commands::ParseMode::Plain,
                },
            }
        };

        self.api.send_message(chat_id, &result.text).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::BotConfig,
        telegram_api::{Chat, Message, Update, User},
    };
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;
    use tokio::sync::watch;

    // ---------------------------------------------------------------------------
    // Mock implementation
    // ---------------------------------------------------------------------------

    struct MockTelegramApi {
        updates: Vec<Update>,
        sent: Arc<Mutex<Vec<(i64, String)>>>,
        call_count: Arc<Mutex<u32>>,
    }

    #[async_trait]
    impl TelegramApi for MockTelegramApi {
        async fn get_updates(&self, offset: i64, _timeout: u32) -> anyhow::Result<Vec<Update>> {
            let count = {
                let mut c = self.call_count.lock().unwrap();
                *c += 1;
                *c
            };
            if count == 1 {
                // First call: deliver the pre-loaded updates.
                Ok(self
                    .updates
                    .iter()
                    .filter(|u| u.update_id >= offset)
                    .cloned()
                    .collect())
            } else {
                // Subsequent calls: simulate long-polling by sleeping until the
                // test shuts us down. This keeps the event loop free so the
                // shutdown watch fires normally via select!.
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                Ok(vec![])
            }
        }

        async fn send_message(&self, chat_id: i64, text: &str) -> anyhow::Result<()> {
            self.sent.lock().unwrap().push((chat_id, text.to_string()));
            Ok(())
        }
    }

    // ---------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------

    fn make_update(update_id: i64, user_id: i64, chat_id: i64, text: &str) -> Update {
        Update {
            update_id,
            message: Some(Message {
                message_id: 1,
                from: Some(User {
                    id: user_id,
                    first_name: "Test".to_string(),
                    username: None,
                }),
                chat: Chat { id: chat_id },
                text: Some(text.to_string()),
            }),
        }
    }

    #[allow(clippy::type_complexity)]
    fn make_runner_with_updates(
        updates: Vec<Update>,
        dir: &TempDir,
    ) -> (
        BotRunner<MockTelegramApi>,
        Arc<Mutex<Vec<(i64, String)>>>,
        Arc<Mutex<u32>>,
    ) {
        let sent = Arc::new(Mutex::new(vec![]));
        let call_count = Arc::new(Mutex::new(0u32));
        let api = MockTelegramApi {
            updates,
            sent: sent.clone(),
            call_count: call_count.clone(),
        };
        let config = BotConfig::new(
            "test-token",
            1, // owner_id
            dir.path().join("roles.json"),
            "",
            "",
        );
        (BotRunner::new(config, api), sent, call_count)
    }

    // ---------------------------------------------------------------------------
    // Tests
    // ---------------------------------------------------------------------------

    #[tokio::test]
    async fn help_command_sends_response() {
        let dir = TempDir::new().unwrap();
        let updates = vec![make_update(1, 1, 100, "/help")];
        let (runner, sent, _) = make_runner_with_updates(updates, &dir);

        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move { runner.run(rx).await.unwrap() });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();

        let msgs = sent.lock().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0, 100);
        assert!(
            msgs[0].1.contains("Commands:"),
            "expected help text, got: {}",
            msgs[0].1
        );
    }

    #[tokio::test]
    async fn start_command_sends_response() {
        let dir = TempDir::new().unwrap();
        let updates = vec![make_update(1, 1, 42, "/start")];
        let (runner, sent, _) = make_runner_with_updates(updates, &dir);

        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move { runner.run(rx).await.unwrap() });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();

        let msgs = sent.lock().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0, 42);
        assert!(msgs[0].1.contains("Commands:"));
    }

    #[tokio::test]
    async fn unknown_command_sends_error_message() {
        let dir = TempDir::new().unwrap();
        let updates = vec![make_update(1, 1, 10, "/notacommand")];
        let (runner, sent, _) = make_runner_with_updates(updates, &dir);

        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move { runner.run(rx).await.unwrap() });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();

        let msgs = sent.lock().unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(
            msgs[0].1.contains("Unknown command"),
            "expected unknown-command text, got: {}",
            msgs[0].1
        );
    }

    #[tokio::test]
    async fn stats_command_returns_fallback_when_no_api() {
        // user_id=1 is owner, so permission is granted.
        let dir = TempDir::new().unwrap();
        let updates = vec![make_update(1, 1, 20, "/stats")];
        let (runner, sent, _) = make_runner_with_updates(updates, &dir);

        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move { runner.run(rx).await.unwrap() });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();

        let msgs = sent.lock().unwrap();
        assert_eq!(msgs.len(), 1);
        // With no api_base_url, we get the fallback message.
        assert!(
            msgs[0].1.contains("API not connected"),
            "expected fallback stats, got: {}",
            msgs[0].1
        );
    }

    #[tokio::test]
    async fn non_command_message_is_ignored() {
        let dir = TempDir::new().unwrap();
        let updates = vec![make_update(1, 1, 30, "hello world")];
        let (runner, sent, _) = make_runner_with_updates(updates, &dir);

        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move { runner.run(rx).await.unwrap() });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();

        let msgs = sent.lock().unwrap();
        assert!(
            msgs.is_empty(),
            "expected no messages for non-command, got: {:?}",
            *msgs
        );
    }

    #[tokio::test]
    async fn denied_command_returns_access_denied() {
        // user_id=99 is a Guest; /stats requires ViewStats which Guest lacks.
        let dir = TempDir::new().unwrap();
        let updates = vec![make_update(1, 99, 40, "/stats")];
        let (runner, sent, _) = make_runner_with_updates(updates, &dir);

        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move { runner.run(rx).await.unwrap() });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();

        let msgs = sent.lock().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(
            msgs[0].1, "Access denied.",
            "expected denial, got: {}",
            msgs[0].1
        );
    }

    #[tokio::test]
    async fn setrole_command_updates_role() {
        // Owner (user 1) sets user 2 to Admin, then user 2 can call /stats.
        let dir = TempDir::new().unwrap();
        let updates = vec![
            make_update(1, 1, 50, "/setrole 2 admin"),
            make_update(2, 2, 50, "/stats"),
        ];
        let (runner, sent, _) = make_runner_with_updates(updates, &dir);

        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move { runner.run(rx).await.unwrap() });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();

        let msgs = sent.lock().unwrap();
        // First message: role update confirmation.
        assert_eq!(msgs.len(), 2, "expected 2 messages, got: {:?}", *msgs);
        assert!(
            msgs[0].1.contains("Role updated"),
            "expected role-update message, got: {}",
            msgs[0].1
        );
        // Second message: stats should NOT be "Access denied." because user 2
        // is now Admin.
        assert_ne!(
            msgs[1].1, "Access denied.",
            "admin should have stats access, got: {}",
            msgs[1].1
        );
    }

    #[tokio::test]
    async fn runner_stops_on_shutdown_signal() {
        let dir = TempDir::new().unwrap();
        let (runner, _, _) = make_runner_with_updates(vec![], &dir);

        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move { runner.run(rx).await });

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let _ = tx.send(true);

        let result = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        assert!(result.is_ok(), "runner should have stopped within 2s");
        result.unwrap().unwrap().unwrap();
    }
}
