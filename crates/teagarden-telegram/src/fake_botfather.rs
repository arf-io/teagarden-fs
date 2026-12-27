//! An in-process FAKE of the @BotFather conversation, for tests. It is not
//! Telegram and not the live BotFather: it answers with the reply texts in
//! [`crate::botfather::fixtures`] and follows the dialog as this project
//! understands it (`/newbot`, name, username, token; `/token`; `/cancel`), with
//! faults a test can queue (a flood wait, the help menu, a lost reply).
//!
//! It implements [`BotFatherChat`], the boundary the real dialog uses, so the
//! same [`Dialog`](crate::botfather::Dialog) runs over it and over a session.
//! Compiled only for tests or with the `test-util` feature.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use tokio::time::Instant;

use crate::botfather::{fixtures, BotFatherChat, Reply, BOTS_PER_ACCOUNT};
use crate::error::{Result, TelegramError};

/// Something the fake does on purpose, once, to the next matching message.
#[derive(Debug, Clone)]
pub enum Fault {
    /// Answer the next `/newbot` with a flood wait of this many seconds.
    FloodOnNewBot(u64),
    /// Answer the next username with a flood wait; no bot is created.
    FloodOnUsername(u64),
    /// Fail the next send with an MTProto flood wait of this many seconds.
    RateLimitSend(u32),
    /// Answer the next display name with the help menu and forget the dialog.
    HelpMenuOnName,
    /// Answer the next `/newbot` with the help menu.
    HelpMenuOnNewBot,
    /// Create the bot for the next accepted username but never deliver the
    /// reply: the window in which a crash orphans a bot.
    LoseUsernameReply,
    /// Answer the next `/newbot` with this text.
    ReplyToNewBot(String),
    /// Answer the next accepted username with this text; no bot is created.
    ReplyToUsername(String),
    /// Never answer the next `/newbot`.
    SilentOnNewBot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Idle,
    AwaitName,
    AwaitUsername,
    AwaitTokenPick,
}

struct Owned {
    username: String,
    token: String,
}

struct State {
    step: Step,
    inbox: Vec<Reply>,
    next_id: i32,
    taken: HashSet<String>,
    owned: Vec<Owned>,
    revoked: Vec<String>,
    limit: usize,
    issued: u64,
    faults: VecDeque<Fault>,
    sent: Vec<(Instant, String)>,
}

/// The fake. Clones share one conversation, so a test can keep a handle while
/// the dialog owns another.
#[derive(Clone)]
pub struct FakeBotFather {
    state: Arc<Mutex<State>>,
}

impl Default for FakeBotFather {
    fn default() -> Self {
        Self::new()
    }
}

fn is_valid_username(u: &str) -> bool {
    (5..=32).contains(&u.len())
        && u.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl State {
    fn push(&mut self, text: &str, buttons: Vec<String>) {
        self.next_id += 1;
        let id = self.next_id;
        self.inbox.push(Reply {
            id,
            text: text.to_string(),
            buttons,
        });
    }

    fn flood_text(seconds: u64) -> String {
        format!("Sorry, too many attempts. Please try again in {seconds} seconds.")
    }

    fn new_token(&mut self) -> String {
        self.issued += 1;
        format!(
            "{}:AA{:033x}",
            7_000_000_000 + self.issued,
            0x5eed_0000_0000_0000_u128 + u128::from(self.issued) * 0x9e37_79b9
        )
    }

    fn take_fault(&mut self, wanted: fn(&Fault) -> bool) -> Option<Fault> {
        let at = self.faults.iter().position(wanted)?;
        self.faults.remove(at)
    }

    fn handle(&mut self, text: &str) {
        let lower = text.to_ascii_lowercase();
        if lower == "/cancel" {
            self.step = Step::Idle;
            self.push(
                "The command has been cancelled. Anything else I can do for you?\n\nSend /help for a list of commands.",
                vec![],
            );
            return;
        }
        if lower == "/newbot" {
            if let Some(Fault::FloodOnNewBot(n)) =
                self.take_fault(|f| matches!(f, Fault::FloodOnNewBot(_)))
            {
                self.step = Step::Idle;
                self.push(&Self::flood_text(n), vec![]);
                return;
            }
            if self
                .take_fault(|f| matches!(f, Fault::HelpMenuOnNewBot))
                .is_some()
            {
                self.step = Step::Idle;
                self.push(fixtures::HELP_MENU, vec![]);
                return;
            }
            if self
                .take_fault(|f| matches!(f, Fault::SilentOnNewBot))
                .is_some()
            {
                return;
            }
            if let Some(Fault::ReplyToNewBot(t)) =
                self.take_fault(|f| matches!(f, Fault::ReplyToNewBot(_)))
            {
                self.push(&t, vec![]);
                return;
            }
            if self.owned.len() >= self.limit {
                self.push(fixtures::BOT_LIMIT, vec![]);
                return;
            }
            self.step = Step::AwaitName;
            self.push(fixtures::NAME_PROMPT, vec![]);
            return;
        }
        if lower == "/token" {
            self.step = Step::AwaitTokenPick;
            if self.owned.is_empty() {
                self.push(
                    "You have currently no bots. Use /newbot to create one.",
                    vec![],
                );
            } else {
                let buttons = self
                    .owned
                    .iter()
                    .map(|b| format!("@{}", b.username))
                    .collect();
                self.push("Choose a bot to generate a new token.", buttons);
            }
            return;
        }
        match self.step.clone() {
            Step::AwaitName => {
                if self
                    .take_fault(|f| matches!(f, Fault::HelpMenuOnName))
                    .is_some()
                {
                    self.step = Step::Idle;
                    self.push(fixtures::HELP_MENU, vec![]);
                    return;
                }
                self.step = Step::AwaitUsername;
                self.push(fixtures::USERNAME_PROMPT, vec![]);
            }
            Step::AwaitUsername => self.handle_username(text),
            Step::AwaitTokenPick => {
                self.step = Step::Idle;
                let wanted = text.trim_start_matches('@').to_ascii_lowercase();
                let Some(at) = self
                    .owned
                    .iter()
                    .position(|b| b.username.to_ascii_lowercase() == wanted)
                else {
                    self.push("Invalid bot selected.", vec![]);
                    return;
                };
                let fresh = self.new_token();
                let old = std::mem::replace(&mut self.owned[at].token, fresh.clone());
                self.revoked.push(old);
                self.push(
                    &format!(
                        "You can use this token to access HTTP API:\n{fresh}\n\nFor a description of the Bot API, see this page: https://core.telegram.org/bots/api"
                    ),
                    vec![],
                );
            }
            Step::Idle => self.push(fixtures::HELP_MENU, vec![]),
        }
    }

    fn handle_username(&mut self, username: &str) {
        if let Some(Fault::FloodOnUsername(n)) =
            self.take_fault(|f| matches!(f, Fault::FloodOnUsername(_)))
        {
            self.step = Step::Idle;
            self.push(&Self::flood_text(n), vec![]);
            return;
        }
        let lower = username.to_ascii_lowercase();
        if !lower.ends_with("bot") {
            self.push(fixtures::MUST_END, vec![]);
            return;
        }
        if !is_valid_username(username) {
            self.push(fixtures::INVALID, vec![]);
            return;
        }
        if self.taken.contains(&lower)
            || self
                .owned
                .iter()
                .any(|b| b.username.to_ascii_lowercase() == lower)
        {
            self.push(fixtures::TAKEN, vec![]);
            return;
        }
        if let Some(Fault::ReplyToUsername(t)) =
            self.take_fault(|f| matches!(f, Fault::ReplyToUsername(_)))
        {
            self.push(&t, vec![]);
            return;
        }
        let token = self.new_token();
        self.owned.push(Owned {
            username: username.to_string(),
            token: token.clone(),
        });
        self.step = Step::Idle;
        if self
            .take_fault(|f| matches!(f, Fault::LoseUsernameReply))
            .is_some()
        {
            return;
        }
        let text = fixtures::SUCCESS
            .replace("t.me/example_bot", &format!("t.me/{username}"))
            .replace("123456789:AAEjustanexampletokenstringvalue12345", &token);
        self.push(&text, vec![]);
    }
}

impl FakeBotFather {
    /// A fake with no bots, the 20-bot limit and no faults queued.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                step: Step::Idle,
                inbox: Vec::new(),
                next_id: 1000,
                taken: HashSet::new(),
                owned: Vec::new(),
                revoked: Vec::new(),
                limit: BOTS_PER_ACCOUNT,
                issued: 0,
                faults: VecDeque::new(),
                sent: Vec::new(),
            })),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("fake BotFather state")
    }

    /// Queue a fault.
    pub fn inject(&self, fault: Fault) {
        self.state().faults.push_back(fault);
    }

    /// Make a username taken by somebody else.
    pub fn take_username(&self, username: &str) {
        self.state().taken.insert(username.to_ascii_lowercase());
    }

    /// Change how many bots the account may own.
    pub fn set_limit(&self, limit: usize) {
        self.state().limit = limit;
    }

    /// Give the account a bot, as if created earlier.
    pub fn own_bot(&self, username: &str) {
        let mut st = self.state();
        let token = st.new_token();
        st.owned.push(Owned {
            username: username.to_string(),
            token,
        });
    }

    /// The usernames the account owns, in creation order.
    pub fn owned_usernames(&self) -> Vec<String> {
        self.state()
            .owned
            .iter()
            .map(|b| b.username.clone())
            .collect()
    }

    /// The token currently valid for a bot (a test reads it to check what was
    /// recorded; do not print it).
    pub fn current_token(&self, username: &str) -> Option<String> {
        self.state()
            .owned
            .iter()
            .find(|b| b.username.eq_ignore_ascii_case(username))
            .map(|b| b.token.clone())
    }

    /// The bot a token currently belongs to (a revoked token belongs to none).
    pub fn username_of_token(&self, token: &str) -> Option<String> {
        self.state()
            .owned
            .iter()
            .find(|b| b.token == token)
            .map(|b| b.username.clone())
    }

    /// How many tokens were revoked by a `/token` request.
    pub fn revoked_count(&self) -> usize {
        self.state().revoked.len()
    }

    /// Every message received, with the (tokio) instant it arrived.
    pub fn sent_log(&self) -> Vec<(Instant, String)> {
        self.state().sent.clone()
    }

    /// Every message received.
    pub fn sent_texts(&self) -> Vec<String> {
        self.state().sent.iter().map(|(_, t)| t.clone()).collect()
    }
}

#[async_trait::async_trait]
impl BotFatherChat for FakeBotFather {
    async fn send(&mut self, text: &str) -> Result<i32> {
        let mut st = self.state();
        if let Some(Fault::RateLimitSend(seconds)) =
            st.take_fault(|f| matches!(f, Fault::RateLimitSend(_)))
        {
            return Err(TelegramError::RateLimited { seconds });
        }
        st.sent.push((Instant::now(), text.to_string()));
        st.next_id += 1;
        let id = st.next_id;
        st.handle(text);
        Ok(id)
    }

    async fn replies_after(&mut self, id: i32) -> Result<Vec<Reply>> {
        Ok(self
            .state()
            .inbox
            .iter()
            .filter(|r| r.id > id)
            .cloned()
            .collect())
    }
}
