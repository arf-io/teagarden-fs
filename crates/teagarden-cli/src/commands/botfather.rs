//! `volume create-bots`: the loop around the BotFather dialog.
//!
//! The dialog itself is `teagarden_telegram::botfather`. This module decides
//! what to ask it for and keeps the local record that stops a crash from
//! orphaning a bot:
//!
//! - `botfather.json` (mode 0600, in the config directory) lists the usernames
//!   sent to BotFather whose bot may exist (`pending`), and the bots this
//!   command created and registered (`created`). It holds no token. The token of
//!   a registered bot is in `.env` like every other storage bot's.
//! - A username is written to `pending` before it is sent. It leaves `pending`
//!   when BotFather refuses it, or when the bot is registered in the group.
//! - A run starts by recovering what an earlier run left `pending`: it asks
//!   BotFather (`/token`) for the bot's token, which BotFather only gives for
//!   bots this account owns, and registers the bot. A pending name BotFather
//!   does not list was never created and is dropped.
//! - A run holds an exclusive lock on the record, so two runs never talk to
//!   BotFather at once.
//!
//! Registering a bot (getMe, display name, promotion in the group, recording
//! the token under the `.env` lock) is the `volume add-bot` path, passed in as a
//! [`BotRegistrar`].

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use teagarden_telegram::botfather::{BotFatherChat, BotToken, Dialog, Ledger, BOTS_PER_ACCOUNT};
use teagarden_telegram::error::TelegramError;

use super::utils::telegram_err;

/// A bot after registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    /// The bot's username, without `@`.
    pub username: String,
    /// The bot's numeric id (the part of its token before `:`).
    pub bot_id: String,
}

/// The `volume add-bot` path: validate the token, make the bot an administrator
/// of the storage group with post rights only, and record the token in `.env`.
#[async_trait::async_trait]
pub trait BotRegistrar {
    /// Register the bot behind `token`. An error never contains the token.
    async fn register(&self, token: &BotToken) -> Result<Registered>;
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    pending: Vec<Pending>,
    #[serde(default)]
    created: Vec<Created>,
}

/// A username that was sent to BotFather and not yet registered.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    username: String,
    /// Unix seconds when it was sent.
    started: u64,
}

/// A bot this command made and registered.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Created {
    username: String,
    bot_id: String,
}

/// Where the record lives.
pub fn state_path(config_dir: &Path) -> PathBuf {
    config_dir.join("botfather.json")
}

impl State {
    fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).with_context(|| {
                format!(
                    "{} cannot be read as the bot record; it was left as it is. Fix or remove it, then run the command again",
                    path.display()
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        }
    }

    fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            teagarden_core::fsutil::ensure_private_dir(dir)
                .with_context(|| format!("create {}", dir.display()))?;
        }
        let json = serde_json::to_vec_pretty(self).context("encode the bot record")?;
        teagarden_core::fsutil::write_file_atomic(path, &json, "bot record")
            .map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))
    }
}

/// The exclusive run lock: held for the whole command, so two `create-bots`
/// never drive BotFather at once.
struct RunLock(#[allow(dead_code)] teagarden_core::fsutil::ScopedFileLock);

impl RunLock {
    fn acquire(state_path: &Path) -> Result<Self> {
        let mut name = state_path
            .file_name()
            .context("the bot record path has no file name")?
            .to_os_string();
        name.push(".lock");
        let lock_path = state_path.with_file_name(name);
        if let Some(dir) = lock_path.parent() {
            teagarden_core::fsutil::ensure_private_dir(dir)
                .with_context(|| format!("create {}", dir.display()))?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .with_context(|| format!("open {}", lock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd as _;
            // SAFETY: flock on a valid, owned fd.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    anyhow::bail!("another `volume create-bots` is running; wait for it to finish");
                }
                return Err(err).with_context(|| format!("lock {}", lock_path.display()));
            }
        }
        Ok(Self(
            teagarden_core::fsutil::ScopedFileLock::from_locked_file(file),
        ))
    }
}

/// Writes each username to the record before the dialog sends it.
struct RecordLedger<'a> {
    state: &'a mut State,
    path: &'a Path,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Ledger for RecordLedger<'_> {
    fn username_sent(&mut self, username: &str) -> teagarden_telegram::error::Result<()> {
        self.state.pending.push(Pending {
            username: username.to_string(),
            started: now_secs(),
        });
        self.state.save(self.path).map_err(|e| {
            TelegramError::BotFather(format!(
                "could not record the pending bot before sending its username: {e:#}"
            ))
        })
    }

    fn username_rejected(&mut self, username: &str) -> teagarden_telegram::error::Result<()> {
        self.state
            .pending
            .retain(|p| !p.username.eq_ignore_ascii_case(username));
        self.state.save(self.path).map_err(|e| {
            TelegramError::BotFather(format!("could not update the pending bots: {e:#}"))
        })
    }
}

/// What a run was asked to do.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Bots to add to the storage group in this run, counting any an earlier
    /// interrupted run left pending.
    pub count: usize,
    /// Also take bots this command created earlier that are no longer in the
    /// group's `.env`, before creating new ones.
    pub reuse: bool,
}

/// Run `create-bots`. `say` receives the progress lines, which never contain a
/// token. Returns the bots registered by this run.
pub async fn provision<C: BotFatherChat>(
    dialog: &mut Dialog<C>,
    registrar: &dyn BotRegistrar,
    state_path: &Path,
    env_path: &Path,
    options: Options,
    say: &mut dyn FnMut(&str),
) -> Result<Vec<Registered>> {
    let _run = RunLock::acquire(state_path)?;
    let mut state = State::load(state_path)?;
    let mut added: Vec<Registered> = Vec::new();
    let fail = |added: &[Registered], e: anyhow::Error| {
        e.context(format!(
            "stopped after adding {} of the requested bots; what was added stays",
            added.len()
        ))
    };

    // 1. Bots an interrupted run created and did not register.
    for pending in state.pending.clone() {
        say(&format!(
            "Recovering @{}, left by an interrupted run.",
            pending.username
        ));
        let token = dialog
            .token_for(&pending.username)
            .await
            .map_err(telegram_err)
            .map_err(|e| fail(&added, e))?;
        let Some(token) = token else {
            say(&format!(
                "@{} is not one of your bots at BotFather, so it was never created; dropping it.",
                pending.username
            ));
            state.pending.retain(|p| p.username != pending.username);
            state.save(state_path)?;
            continue;
        };
        let bot = registrar
            .register(&token)
            .await
            .map_err(|e| fail(&added, e))?;
        state.pending.retain(|p| p.username != pending.username);
        state.created.push(Created {
            username: bot.username.clone(),
            bot_id: bot.bot_id.clone(),
        });
        state.save(state_path)?;
        say(&format!("Recovered @{}.", bot.username));
        added.push(bot);
    }

    // 2. Bots this command made before, no longer in the group's .env.
    if options.reuse && added.len() < options.count {
        let in_env: Vec<String> = super::bot_env::list_bots(env_path)?
            .into_iter()
            .map(|(_, id)| id)
            .collect();
        for old in state.created.clone() {
            if added.len() >= options.count {
                break;
            }
            if in_env.contains(&old.bot_id) {
                continue;
            }
            say(&format!("Reusing @{}.", old.username));
            let token = dialog
                .token_for(&old.username)
                .await
                .map_err(telegram_err)
                .map_err(|e| fail(&added, e))?;
            let Some(token) = token else {
                say(&format!(
                    "@{} is no longer one of your bots at BotFather; dropping it from the record.",
                    old.username
                ));
                state.created.retain(|c| c.username != old.username);
                state.save(state_path)?;
                continue;
            };
            let bot = registrar
                .register(&token)
                .await
                .map_err(|e| fail(&added, e))?;
            say(&format!("Reused @{}.", bot.username));
            added.push(bot);
        }
    }

    // 3. New bots.
    while added.len() < options.count {
        let display = teagarden_telegram::bot_identity::random_bot_name();
        let mut next = || teagarden_telegram::bot_identity::random_bot_username(&display);
        say("Asking BotFather for a new bot.");
        let new = dialog
            .create_bot(
                &display,
                &mut next,
                &mut RecordLedger {
                    state: &mut state,
                    path: state_path,
                },
            )
            .await
            .map_err(|e| match e {
                TelegramError::BotLimit => fail(
                    &added,
                    telegram_err(e).context(format!(
                        "BotFather allows {BOTS_PER_ACCOUNT} bots per account"
                    )),
                ),
                e => fail(&added, telegram_err(e)),
            })?;
        // The bot exists and its username is pending. Registering it either
        // completes it or leaves it pending for the next run to recover.
        let bot = registrar
            .register(&new.token)
            .await
            .map_err(|e| fail(&added, e))?;
        state.pending.retain(|p| p.username != new.username);
        state.created.push(Created {
            username: bot.username.clone(),
            bot_id: bot.bot_id.clone(),
        });
        state.save(state_path)?;
        say(&format!("Created @{}.", bot.username));
        added.push(bot);
    }
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use teagarden_telegram::botfather::Reply;
    use teagarden_telegram::fake_botfather::{FakeBotFather, Fault};

    /// Registers a bot without Telegram: the getMe check and the promotion in
    /// the group need a live session, so this stands in for them and does the
    /// rest for real (the token shape check and the `.env` write under its
    /// lock). It can be told to fail the next registrations.
    struct OfflineRegistrar {
        fake: FakeBotFather,
        env_path: PathBuf,
        fail_next: Mutex<usize>,
    }

    impl OfflineRegistrar {
        fn new(fake: &FakeBotFather, env_path: &Path) -> Self {
            Self {
                fake: fake.clone(),
                env_path: env_path.to_path_buf(),
                fail_next: Mutex::new(0),
            }
        }
        fn fail_next(&self, n: usize) {
            *self.fail_next.lock().unwrap() = n;
        }
    }

    #[async_trait::async_trait]
    impl BotRegistrar for OfflineRegistrar {
        async fn register(&self, token: &BotToken) -> Result<Registered> {
            {
                let mut n = self.fail_next.lock().unwrap();
                if *n > 0 {
                    *n -= 1;
                    anyhow::bail!("the bot could not be made an administrator of the group");
                }
            }
            super::super::bot_env::validate_token(token.expose())?;
            let username = self
                .fake
                .username_of_token(token.expose())
                .context("no bot has this token")?;
            super::super::bot_env::add_token(&self.env_path, token.expose())?;
            Ok(Registered {
                username,
                bot_id: token.bot_id().to_string(),
            })
        }
    }

    /// A chat that checks, when a username is sent, that the record already
    /// holds it.
    struct CheckingChat {
        inner: FakeBotFather,
        state_path: PathBuf,
        names_checked: Arc<Mutex<Vec<(String, bool)>>>,
    }

    #[async_trait::async_trait]
    impl BotFatherChat for CheckingChat {
        async fn send(&mut self, text: &str) -> teagarden_telegram::error::Result<i32> {
            if text.to_ascii_lowercase().ends_with("bot") && !text.starts_with('/') {
                let recorded = std::fs::read_to_string(&self.state_path)
                    .map(|s| s.contains(text))
                    .unwrap_or(false);
                self.names_checked
                    .lock()
                    .unwrap()
                    .push((text.to_string(), recorded));
            }
            self.inner.send(text).await
        }
        async fn replies_after(
            &mut self,
            id: i32,
        ) -> teagarden_telegram::error::Result<Vec<Reply>> {
            self.inner.replies_after(id).await
        }
    }

    struct Rig {
        _dir: tempfile::TempDir,
        state: PathBuf,
        env: PathBuf,
        fake: FakeBotFather,
        registrar: OfflineRegistrar,
        said: Vec<String>,
    }

    impl Rig {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let state = dir.path().join("botfather.json");
            let env = dir.path().join(".env");
            let fake = FakeBotFather::new();
            let registrar = OfflineRegistrar::new(&fake, &env);
            Self {
                _dir: dir,
                state,
                env,
                fake,
                registrar,
                said: Vec::new(),
            }
        }

        async fn run(&mut self, count: usize, reuse: bool) -> Result<Vec<Registered>> {
            let mut dialog = Dialog::new(self.fake.clone());
            let said = &mut self.said;
            provision(
                &mut dialog,
                &self.registrar,
                &self.state,
                &self.env,
                Options { count, reuse },
                &mut |line| said.push(line.to_string()),
            )
            .await
        }

        fn record(&self) -> State {
            State::load(&self.state).unwrap()
        }

        fn env_ids(&self) -> Vec<String> {
            super::super::bot_env::list_bots(&self.env)
                .unwrap()
                .into_iter()
                .map(|(_, id)| id)
                .collect()
        }

        /// No token, and no token id, in anything shown or written.
        fn assert_no_secret_anywhere(&self, extra: &[&str]) {
            let mut seen: Vec<String> = self.said.clone();
            seen.extend(extra.iter().map(|s| s.to_string()));
            seen.push(std::fs::read_to_string(&self.state).unwrap_or_default());
            for text in seen {
                for name in self.fake.owned_usernames() {
                    let token = self.fake.current_token(&name).unwrap();
                    let secret = token.split_once(':').unwrap().1;
                    assert!(!text.contains(secret), "a token secret is in: {text}");
                }
                assert!(!text.contains("AA00000"), "token-shaped text in: {text}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn creates_bots_registers_them_and_keeps_no_token_in_the_record() {
        let mut rig = Rig::new();
        let added = rig.run(3, false).await.unwrap();
        assert_eq!(added.len(), 3);
        assert_eq!(rig.fake.owned_usernames().len(), 3);
        assert_eq!(rig.env_ids().len(), 3);
        for bot in &added {
            let token = rig.fake.current_token(&bot.username).unwrap();
            let found = super::super::bot_env::find_token(&rig.env, &bot.bot_id)
                .unwrap()
                .unwrap();
            assert_eq!(found.as_str(), token);
        }
        let record = rig.record();
        assert!(record.pending.is_empty());
        assert_eq!(record.created.len(), 3);
        rig.assert_no_secret_anywhere(&[]);
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&rig.state).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[tokio::test(start_paused = true)]
    async fn the_username_is_in_the_record_before_it_is_sent() {
        let rig = Rig::new();
        let checked = Arc::new(Mutex::new(Vec::new()));
        let mut dialog = Dialog::new(CheckingChat {
            inner: rig.fake.clone(),
            state_path: rig.state.clone(),
            names_checked: checked.clone(),
        });
        provision(
            &mut dialog,
            &rig.registrar,
            &rig.state,
            &rig.env,
            Options {
                count: 1,
                reuse: false,
            },
            &mut |_| {},
        )
        .await
        .unwrap();
        let checked = checked.lock().unwrap();
        assert_eq!(checked.len(), 1, "{checked:?}");
        assert!(
            checked[0].1,
            "{} was sent before it was recorded",
            checked[0].0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_bot_whose_reply_was_lost_is_recovered_on_the_next_run_not_orphaned() {
        let mut rig = Rig::new();
        rig.fake.inject(Fault::LoseUsernameReply);
        let err = rig.run(1, false).await.unwrap_err();
        let shown = format!("{err:#}");
        assert!(shown.contains("no reply"), "{shown}");
        // BotFather made the bot; the record names it; nothing is registered.
        assert_eq!(rig.fake.owned_usernames().len(), 1);
        let record = rig.record();
        assert_eq!(record.pending.len(), 1);
        assert_eq!(record.pending[0].username, rig.fake.owned_usernames()[0]);
        assert!(rig.env_ids().is_empty());
        rig.assert_no_secret_anywhere(&[&shown]);

        // The next run finds it again, with no second bot.
        let added = rig.run(1, false).await.unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].username, rig.fake.owned_usernames()[0]);
        assert_eq!(rig.fake.owned_usernames().len(), 1, "no second bot");
        assert!(rig.record().pending.is_empty());
        assert_eq!(rig.record().created.len(), 1);
        let recorded = super::super::bot_env::find_token(&rig.env, &added[0].bot_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            recorded.as_str(),
            rig.fake.current_token(&added[0].username).unwrap(),
            "the recorded token is the one that works now"
        );
        rig.assert_no_secret_anywhere(&[]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_registration_leaves_the_bot_pending_for_the_next_run() {
        let mut rig = Rig::new();
        rig.registrar.fail_next(1);
        let err = rig.run(1, false).await.unwrap_err();
        let shown = format!("{err:#}");
        assert!(shown.contains("administrator"), "{shown}");
        assert_eq!(rig.record().pending.len(), 1);
        assert!(rig.env_ids().is_empty());
        rig.assert_no_secret_anywhere(&[&shown]);

        let added = rig.run(1, false).await.unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(rig.fake.owned_usernames().len(), 1, "no second bot");
        assert!(rig.record().pending.is_empty());
        assert_eq!(rig.env_ids().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pending_bot_counts_toward_the_requested_number() {
        let mut rig = Rig::new();
        rig.fake.inject(Fault::LoseUsernameReply);
        rig.run(2, false).await.unwrap_err();
        let added = rig.run(2, false).await.unwrap();
        assert_eq!(added.len(), 2);
        assert_eq!(
            rig.fake.owned_usernames().len(),
            2,
            "one recovered, one new"
        );
        assert_eq!(rig.env_ids().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pending_name_botfather_does_not_know_is_dropped() {
        let mut rig = Rig::new();
        State {
            pending: vec![Pending {
                username: "never_made_bot".into(),
                started: 1,
            }],
            created: vec![],
        }
        .save(&rig.state)
        .unwrap();
        let added = rig.run(1, false).await.unwrap();
        assert_eq!(added.len(), 1);
        assert!(rig.record().pending.is_empty());
        assert!(rig.said.iter().any(|l| l.contains("never created")));
        assert_ne!(added[0].username, "never_made_bot");
    }

    #[tokio::test(start_paused = true)]
    async fn the_twenty_bot_limit_stops_with_a_clear_error_and_nothing_pending() {
        let mut rig = Rig::new();
        for n in 0..BOTS_PER_ACCOUNT {
            rig.fake.own_bot(&format!("someone_else_{n}_bot"));
        }
        let err = rig.run(2, false).await.unwrap_err();
        let shown = format!("{err:#}");
        assert!(shown.contains("limit"), "{shown}");
        assert!(shown.contains("20 bots per account"), "{shown}");
        assert!(rig.record().pending.is_empty());
        assert!(rig.env_ids().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_limit_after_some_bots_keeps_what_was_added() {
        let mut rig = Rig::new();
        rig.fake.set_limit(2);
        let err = rig.run(3, false).await.unwrap_err();
        let shown = format!("{err:#}");
        assert!(shown.contains("after adding 2"), "{shown}");
        assert_eq!(rig.env_ids().len(), 2);
        assert_eq!(rig.record().created.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn reuse_takes_bots_made_earlier_that_left_the_group_and_creates_none() {
        let mut rig = Rig::new();
        let first = rig.run(2, false).await.unwrap();
        // One leaves the group (`volume remove-bot`).
        super::super::bot_env::remove_bot(&rig.env, &first[0].bot_id).unwrap();
        assert_eq!(rig.env_ids().len(), 1);
        let before = rig.fake.sent_texts().len();

        let again = rig.run(1, true).await.unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].username, first[0].username);
        assert_eq!(rig.fake.owned_usernames().len(), 2, "no new bot");
        let sent = rig.fake.sent_texts();
        assert!(!sent[before..].iter().any(|t| t == "/newbot"), "{sent:?}");
        assert_eq!(rig.env_ids().len(), 2);
        // The old token was replaced by the new one: only the fresh token works.
        assert_eq!(rig.fake.revoked_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn without_reuse_a_new_bot_is_created() {
        let mut rig = Rig::new();
        let first = rig.run(1, false).await.unwrap();
        super::super::bot_env::remove_bot(&rig.env, &first[0].bot_id).unwrap();
        rig.run(1, false).await.unwrap();
        assert_eq!(rig.fake.owned_usernames().len(), 2);
        assert_eq!(rig.fake.revoked_count(), 0, "no token was regenerated");
    }

    #[tokio::test(start_paused = true)]
    async fn reuse_never_touches_a_bot_this_command_did_not_make() {
        let mut rig = Rig::new();
        rig.fake.own_bot("my_other_project_bot");
        let added = rig.run(1, true).await.unwrap();
        assert_eq!(added.len(), 1);
        assert_ne!(added[0].username, "my_other_project_bot");
        assert_eq!(rig.fake.revoked_count(), 0, "the other bot kept its token");
        let sent = rig.fake.sent_texts();
        assert!(
            !sent.iter().any(|t| t.contains("my_other_project")),
            "{sent:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reuse_drops_a_recorded_bot_botfather_no_longer_lists() {
        let mut rig = Rig::new();
        State {
            pending: vec![],
            created: vec![Created {
                username: "deleted_bot".into(),
                bot_id: "1".into(),
            }],
        }
        .save(&rig.state)
        .unwrap();
        let added = rig.run(1, true).await.unwrap();
        assert_eq!(added.len(), 1);
        let record = rig.record();
        assert!(!record.created.iter().any(|c| c.username == "deleted_bot"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_wait_is_honoured_through_the_whole_run() {
        let mut rig = Rig::new();
        rig.fake.inject(Fault::FloodOnNewBot(90));
        let start = tokio::time::Instant::now();
        rig.run(1, false).await.unwrap();
        let log = rig.fake.sent_log();
        assert_eq!(log[1].0 - log[0].0, std::time::Duration::from_secs(90));
        assert!(start.elapsed() >= std::time::Duration::from_secs(90));
    }

    #[tokio::test(start_paused = true)]
    async fn the_bot_record_that_cannot_be_read_is_not_overwritten() {
        let mut rig = Rig::new();
        std::fs::write(&rig.state, "{ not json").unwrap();
        let err = rig.run(1, false).await.unwrap_err();
        assert!(format!("{err:#}").contains("left as it is"));
        assert_eq!(std::fs::read_to_string(&rig.state).unwrap(), "{ not json");
        assert!(rig.fake.sent_texts().is_empty(), "BotFather was not asked");
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_run_at_the_same_time_is_refused() {
        let rig = Rig::new();
        let _first = RunLock::acquire(&rig.state).unwrap();
        let err = RunLock::acquire(&rig.state).err().expect("refused");
        assert!(err.to_string().contains("another"), "{err}");
    }
}
