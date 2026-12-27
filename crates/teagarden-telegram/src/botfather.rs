//! Creating storage bots through @BotFather, using the user's own session.
//!
//! The dialog is `/newbot`, a display name, a username; BotFather answers the
//! last message with the bot's token. This module has three parts:
//!
//! - pure parsers that classify a BotFather reply ([`Reply::kind`](crate::botfather::Reply::kind),
//!   [`parse_flood_wait`](crate::botfather::parse_flood_wait), [`extract_token`](crate::botfather::extract_token), [`redact`](crate::botfather::redact));
//! - [`BotFatherChat`](crate::botfather::BotFatherChat), the two operations the dialog needs from a session
//!   (send a message, read the replies to it), implemented over grammers by
//!   [`TelegramClient::botfather_chat`](crate::client::TelegramClient::botfather_chat)
//!   and by an in-process fake in `mock::FakeBotFather` for tests;
//! - [`Dialog`](crate::botfather::Dialog), which drives the conversation.
//!
//! Pacing is set by BotFather's replies and Telegram's limits, not by
//! imitating a person. The dialog sends one message, waits for BotFather's
//! reply to it, and only then sends the next, never closer than [`MIN_GAP`](crate::botfather::MIN_GAP)
//! to the previous one. A flood wait (BotFather's "try again in N seconds" or
//! an MTProto `FLOOD_WAIT_N`) is waited out for exactly N seconds. Every retry
//! loop has a bound, and a wait longer than [`MAX_WAIT_SECS`](crate::botfather::MAX_WAIT_SECS) is reported to
//! the caller instead of being shortened.
//!
//! A bot token is a secret. [`BotToken`](crate::botfather::BotToken) prints as redacted, a [`Reply`](crate::botfather::Reply)'s
//! `Debug` shows no text, and every error that quotes BotFather goes through
//! [`redact`](crate::botfather::redact). Nothing here logs a reply.

use std::fmt;
use std::time::Duration;

use tokio::time::{sleep, Instant};
use zeroize::Zeroizing;

use crate::error::{Result, TelegramError};

/// Telegram's user id for @BotFather.
pub const BOTFATHER_USER_ID: i64 = 93_372_553;

/// The most bots one account may own without Telegram Premium. @BotFather
/// refuses `/newbot` beyond this.
pub const BOTS_PER_ACCOUNT: usize = 20;

/// The shortest time between two messages this dialog sends. A fixed floor, not
/// a randomised delay.
pub const MIN_GAP: Duration = Duration::from_secs(2);

/// How often the history is read while waiting for BotFather's reply.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How long one reply is waited for before the dialog stops.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(60);

/// The longest flood wait the dialog sits out. A longer one stops the command
/// with the seconds BotFather named, so the user can run it again later.
pub const MAX_WAIT_SECS: u64 = 15 * 60;

/// Used when a flood-wait reply names no number.
pub const DEFAULT_WAIT_SECS: u64 = 60;

/// Flood waits one operation sits out before it gives up.
pub const MAX_FLOOD_WAITS: usize = 4;

/// Times one operation restarts after BotFather answers with its help menu.
pub const MAX_DESYNCS: usize = 3;

/// Fixed pause after `/cancel` when BotFather answered with its help menu
/// instead of the next prompt. The earlier tool used 30 seconds against the
/// live service; it is a constant, not a random delay.
pub const DESYNC_BACKOFF: Duration = Duration::from_secs(30);

/// Usernames tried for one bot before the dialog stops.
pub const MAX_USERNAME_ATTEMPTS: usize = 5;

/// A bot's HTTP API token. A secret: `Debug` prints it redacted, the memory is
/// zeroed on drop, and the only way to the text is [`BotToken::expose`].
pub struct BotToken(Zeroizing<String>);

impl BotToken {
    /// Wrap a token.
    pub fn new(token: String) -> Self {
        Self(Zeroizing::new(token))
    }

    /// The token text. Pass it to the Bot API or the env file; never format it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The part before `:`, the bot's public numeric id.
    pub fn bot_id(&self) -> &str {
        self.0.split_once(':').map_or("", |(id, _)| id)
    }
}

impl fmt::Debug for BotToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BotToken(<redacted>)")
    }
}

/// One message from BotFather.
#[derive(Clone)]
pub struct Reply {
    /// The message id in the BotFather dialog.
    pub id: i32,
    /// The message text.
    pub text: String,
    /// The labels of the buttons under the message (reply or inline keyboard),
    /// in order. `/token` lists the account's bots this way.
    pub buttons: Vec<String>,
}

impl fmt::Debug for Reply {
    // A reply can carry a token, so its text is never shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reply")
            .field("id", &self.id)
            .field("text_chars", &self.text.chars().count())
            .field("buttons", &self.buttons.len())
            .finish()
    }
}

/// What a BotFather reply says, as far as this dialog needs to know.
pub enum ReplyKind {
    /// "Sorry, too many attempts. Please try again in N seconds." `None` when
    /// the reply names no number.
    FloodWait(Option<u64>),
    /// The bot was created, or its token was shown.
    Token(BotToken),
    /// The account cannot own more bots.
    BotLimit,
    /// The generic help menu BotFather sends when it has lost the dialog.
    HelpMenu,
    /// The username is taken.
    UsernameTaken,
    /// The username is not allowed.
    UsernameInvalid,
    /// BotFather asks for the bot's username.
    UsernamePrompt,
    /// BotFather asks for the bot's display name.
    NamePrompt,
    /// Anything else.
    Other,
}

impl fmt::Debug for ReplyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FloodWait(n) => write!(f, "FloodWait({n:?})"),
            Self::Token(_) => write!(f, "Token(<redacted>)"),
            Self::BotLimit => write!(f, "BotLimit"),
            Self::HelpMenu => write!(f, "HelpMenu"),
            Self::UsernameTaken => write!(f, "UsernameTaken"),
            Self::UsernameInvalid => write!(f, "UsernameInvalid"),
            Self::UsernamePrompt => write!(f, "UsernamePrompt"),
            Self::NamePrompt => write!(f, "NamePrompt"),
            Self::Other => write!(f, "Other"),
        }
    }
}

impl Reply {
    /// Classify the reply.
    pub fn kind(&self) -> ReplyKind {
        classify(&self.text)
    }
}

/// Classify a BotFather reply. Checked in this order: flood wait, token, bot
/// limit, help menu, taken, prompts, invalid.
pub fn classify(text: &str) -> ReplyKind {
    if let Some(wait) = parse_flood_wait(text) {
        return ReplyKind::FloodWait(wait);
    }
    if let Some(token) = extract_token(text) {
        return ReplyKind::Token(token);
    }
    let lower = text.to_lowercase();
    if is_bot_limit(&lower) {
        return ReplyKind::BotLimit;
    }
    if is_help_menu(text) {
        return ReplyKind::HelpMenu;
    }
    if lower.contains("already taken") || lower.contains("is taken") {
        return ReplyKind::UsernameTaken;
    }
    if lower.contains("choose a username") {
        return ReplyKind::UsernamePrompt;
    }
    if lower.contains("choose a name") || lower.contains("how are we going to call it") {
        return ReplyKind::NamePrompt;
    }
    let sorry = lower.trim_start().starts_with("sorry");
    if sorry
        && (lower.contains("username") || lower.contains("invalid") || lower.contains("must end"))
    {
        return ReplyKind::UsernameInvalid;
    }
    ReplyKind::Other
}

/// Parse BotFather's flood-wait reply, e.g. "Sorry, too many attempts. Please
/// try again in 177 seconds." Returns `None` when the reply is not a flood
/// wait, `Some(None)` when it is one that names no number, and
/// `Some(Some(seconds))` otherwise. The number is the one that follows "try
/// again in", with an optional unit ("minutes", "hours"); the value is not
/// clamped.
pub fn parse_flood_wait(text: &str) -> Option<Option<u64>> {
    let lower = text.to_lowercase();
    if !(lower.contains("too many attempts") || lower.contains("try again in")) {
        return None;
    }
    let Some(at) = lower.find("try again in") else {
        return Some(None);
    };
    let rest = lower[at + "try again in".len()..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let Ok(n) = digits.parse::<u64>() else {
        return Some(None);
    };
    let unit = rest[digits.len()..].trim_start();
    let seconds = if unit.starts_with("hour") {
        n.saturating_mul(3600)
    } else if unit.starts_with("minute") {
        n.saturating_mul(60)
    } else {
        n
    };
    Some(Some(seconds))
}

/// Whether the reply is BotFather's generic command menu, which it sends
/// instead of the next prompt when it is rate-limiting `/newbot` or has lost
/// the dialog. The menu lists `/newbot` and `/mybots`.
pub fn is_help_menu(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("/newbot") && (lower.contains("/mybots") || lower.contains("i can help you"))
}

/// Whether the (lower-cased) reply says the account cannot own more bots.
///
/// The wording is not confirmed against the live service; these are the
/// phrasings such a refusal would use. A reply that matches none of them stops
/// the dialog as an unexpected reply and is shown to the user (redacted), so a
/// different wording is never mistaken for success.
fn is_bot_limit(lower: &str) -> bool {
    [
        "too many bots",
        "reached the limit",
        "reached the maximum",
        "maximum number of bots",
        "limit of bots",
        "limit for the number of bots",
        "can't create more",
        "cannot create more",
        "can not create more",
    ]
    .iter()
    .any(|phrase| lower.contains(phrase))
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Byte ranges of `<digits>:<secret>` runs: 5 to 20 digits, then at least
/// `min_secret` token characters, not preceded by a token character.
fn token_spans(text: &str, min_secret: usize) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut from = 0;
    for (colon, _) in text.match_indices(':') {
        if colon < from {
            continue;
        }
        let mut start = colon;
        while start > from && bytes[start - 1].is_ascii_digit() {
            start -= 1;
        }
        let digits = colon - start;
        if !(5..=20).contains(&digits) || (start > 0 && is_token_byte(bytes[start - 1])) {
            continue;
        }
        let mut end = colon + 1;
        while end < bytes.len() && is_token_byte(bytes[end]) {
            end += 1;
        }
        if end - colon > min_secret {
            spans.push((start, end));
            from = end;
        }
    }
    spans
}

/// The bot token in a reply, if it has one: the first `<digits>:<secret>` with
/// a secret of at least 30 characters (real secrets have 35).
pub fn extract_token(text: &str) -> Option<BotToken> {
    token_spans(text, 30)
        .first()
        .map(|&(s, e)| BotToken::new(text[s..e].to_string()))
}

/// A reply made safe to quote in an error: token-shaped runs and any other long
/// unbroken run of token characters are replaced, and the text is cut to 240
/// characters.
pub fn redact(text: &str) -> String {
    let mut out = String::new();
    let mut last = 0;
    for (s, e) in token_spans(text, 8) {
        out.push_str(&text[last..s]);
        out.push_str("<token redacted>");
        last = e;
    }
    out.push_str(&text[last..]);
    // A bare secret without its id.
    let mut cleaned = String::new();
    let mut run = String::new();
    for c in out.chars().chain(std::iter::once('\n')) {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':' {
            run.push(c);
        } else {
            if run.len() >= 24 && !run.starts_with('<') {
                cleaned.push_str("<redacted>");
            } else {
                cleaned.push_str(&run);
            }
            run.clear();
            cleaned.push(c);
        }
    }
    cleaned.pop();
    let one_line: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() > 240 {
        let cut: String = one_line.chars().take(240).collect();
        format!("{cut}...")
    } else {
        one_line
    }
}

/// The two operations the dialog needs from a Telegram session.
#[async_trait::async_trait]
pub trait BotFatherChat: Send {
    /// Send `text` to BotFather; returns the message's id. An MTProto flood
    /// wait is returned as [`TelegramError::RateLimited`].
    async fn send(&mut self, text: &str) -> Result<i32>;

    /// BotFather's messages with an id greater than `id`, oldest first. Empty
    /// when it has not answered yet.
    async fn replies_after(&mut self, id: i32) -> Result<Vec<Reply>>;
}

/// What the caller keeps while a bot is being created, so a crash does not
/// orphan it. The username is recorded before it is sent.
pub trait Ledger {
    /// The dialog is about to send `username`. A bot of that name may exist
    /// from this point until [`Ledger::username_rejected`] or the token is
    /// returned.
    fn username_sent(&mut self, username: &str) -> Result<()>;

    /// BotFather did not create a bot named `username`.
    fn username_rejected(&mut self, username: &str) -> Result<()>;
}

/// A newly created bot.
#[derive(Debug)]
pub struct NewBot {
    /// The bot's username, without `@`.
    pub username: String,
    /// The bot's token.
    pub token: BotToken,
}

#[derive(Default)]
struct Budget {
    floods: usize,
    desyncs: usize,
    names: usize,
}

/// Drives the BotFather dialog over a [`BotFatherChat`].
pub struct Dialog<C: BotFatherChat> {
    chat: C,
    last_sent: Option<Instant>,
    notice: Box<dyn FnMut(&str) + Send>,
}

fn unexpected(step: &str, reply: &Reply) -> TelegramError {
    TelegramError::BotFather(format!(
        "unexpected reply {step}: \"{}\"",
        redact(&reply.text)
    ))
}

impl<C: BotFatherChat> Dialog<C> {
    /// A dialog over `chat`.
    pub fn new(chat: C) -> Self {
        Self {
            chat,
            last_sent: None,
            notice: Box::new(|_| {}),
        }
    }

    /// Report waits and restarts to the user. The text never contains a token.
    pub fn with_notice(mut self, notice: impl FnMut(&str) + Send + 'static) -> Self {
        self.notice = Box::new(notice);
        self
    }

    /// The chat, for tests that look at what it received.
    pub fn into_chat(self) -> C {
        self.chat
    }

    async fn wait_flood(&mut self, seconds: Option<u64>, budget: &mut Budget) -> Result<()> {
        budget.floods += 1;
        if budget.floods > MAX_FLOOD_WAITS {
            return Err(TelegramError::BotFather(format!(
                "still rate-limited after {MAX_FLOOD_WAITS} waits; try again later"
            )));
        }
        let seconds = seconds.unwrap_or(DEFAULT_WAIT_SECS);
        if seconds > MAX_WAIT_SECS {
            return Err(TelegramError::RateLimited {
                seconds: u32::try_from(seconds).unwrap_or(u32::MAX),
            });
        }
        (self.notice)(&format!(
            "BotFather asks to wait {seconds} seconds; waiting."
        ));
        sleep(Duration::from_secs(seconds)).await;
        Ok(())
    }

    /// Send one message and wait for BotFather's reply to it. A flood wait on the
    /// send itself is waited out and the send repeated.
    async fn say(&mut self, text: &str, budget: &mut Budget) -> Result<Reply> {
        let id = loop {
            if let Some(last) = self.last_sent {
                let since = last.elapsed();
                if since < MIN_GAP {
                    sleep(MIN_GAP - since).await;
                }
            }
            let sent = self.chat.send(text).await;
            self.last_sent = Some(Instant::now());
            match sent {
                Ok(id) => break id,
                Err(TelegramError::RateLimited { seconds }) => {
                    self.wait_flood(Some(u64::from(seconds)), budget).await?;
                }
                Err(e) => return Err(e),
            }
        };
        let deadline = Instant::now() + REPLY_TIMEOUT;
        loop {
            if let Some(reply) = self.chat.replies_after(id).await?.into_iter().next() {
                return Ok(reply);
            }
            if Instant::now() >= deadline {
                return Err(TelegramError::BotFather(format!(
                    "no reply within {} seconds",
                    REPLY_TIMEOUT.as_secs()
                )));
            }
            sleep(POLL_INTERVAL).await;
        }
    }

    /// As [`Dialog::say`], waiting out and repeating on a flood-wait reply.
    async fn ask(&mut self, text: &str, budget: &mut Budget) -> Result<Reply> {
        loop {
            let reply = self.say(text, budget).await?;
            match reply.kind() {
                ReplyKind::FloodWait(seconds) => self.wait_flood(seconds, budget).await?,
                _ => return Ok(reply),
            }
        }
    }

    /// BotFather answered with its help menu: it has lost the dialog. Cancel,
    /// pause for a fixed time, and let the caller start over.
    async fn recover_desync(&mut self, budget: &mut Budget) -> Result<()> {
        budget.desyncs += 1;
        if budget.desyncs > MAX_DESYNCS {
            return Err(TelegramError::BotFather(
                "BotFather keeps answering with its help menu instead of the next step; try again later"
                    .into(),
            ));
        }
        (self.notice)("BotFather lost the dialog (it sent its help menu); starting over.");
        self.ask("/cancel", budget).await?;
        sleep(DESYNC_BACKOFF).await;
        Ok(())
    }

    /// Create one bot: `/newbot`, `display_name`, then usernames from
    /// `next_username` until BotFather accepts one. Each username is reported to
    /// `ledger` before it is sent.
    pub async fn create_bot(
        &mut self,
        display_name: &str,
        next_username: &mut dyn FnMut() -> String,
        ledger: &mut dyn Ledger,
    ) -> Result<NewBot> {
        let mut budget = Budget::default();
        'slot: loop {
            let reply = self.ask("/newbot", &mut budget).await?;
            match reply.kind() {
                ReplyKind::NamePrompt => {}
                ReplyKind::HelpMenu => {
                    self.recover_desync(&mut budget).await?;
                    continue 'slot;
                }
                ReplyKind::BotLimit => return Err(TelegramError::BotLimit),
                _ => return Err(unexpected("to /newbot", &reply)),
            }

            let reply = self.say(display_name, &mut budget).await?;
            match reply.kind() {
                ReplyKind::UsernamePrompt => {}
                ReplyKind::FloodWait(seconds) => {
                    self.wait_flood(seconds, &mut budget).await?;
                    continue 'slot;
                }
                ReplyKind::HelpMenu => {
                    self.recover_desync(&mut budget).await?;
                    continue 'slot;
                }
                ReplyKind::BotLimit => return Err(TelegramError::BotLimit),
                _ => return Err(unexpected("to the display name", &reply)),
            }

            loop {
                let username = next_username();
                ledger.username_sent(&username)?;
                let reply = self.say(&username, &mut budget).await?;
                match reply.kind() {
                    ReplyKind::Token(token) => {
                        return Ok(NewBot { username, token });
                    }
                    ReplyKind::UsernameTaken | ReplyKind::UsernameInvalid => {
                        ledger.username_rejected(&username)?;
                        budget.names += 1;
                        if budget.names >= MAX_USERNAME_ATTEMPTS {
                            return Err(TelegramError::BotFather(format!(
                                "BotFather refused {MAX_USERNAME_ATTEMPTS} usernames in a row"
                            )));
                        }
                    }
                    ReplyKind::FloodWait(seconds) => {
                        ledger.username_rejected(&username)?;
                        self.wait_flood(seconds, &mut budget).await?;
                        continue 'slot;
                    }
                    ReplyKind::HelpMenu => {
                        ledger.username_rejected(&username)?;
                        self.recover_desync(&mut budget).await?;
                        continue 'slot;
                    }
                    ReplyKind::BotLimit => {
                        ledger.username_rejected(&username)?;
                        return Err(TelegramError::BotLimit);
                    }
                    // The username stays recorded: the bot may exist.
                    _ => return Err(unexpected("to the username", &reply)),
                }
            }
        }
    }

    /// Ask BotFather for the token of a bot this account owns, with `/token`.
    ///
    /// `/token` issues a NEW token and revokes the old one (Telegram's bot
    /// features page: "use the /token command to generate a new one"), so call
    /// this only for a bot whose current token nothing uses: one created a
    /// moment ago whose token was lost, or one this tool made and removed.
    ///
    /// `Ok(None)` when BotFather does not list the bot.
    pub async fn token_for(&mut self, username: &str) -> Result<Option<BotToken>> {
        let mut budget = Budget::default();
        let wanted = username.trim_start_matches('@');
        self.ask("/cancel", &mut budget).await?;
        let list = loop {
            let reply = self.ask("/token", &mut budget).await?;
            if matches!(reply.kind(), ReplyKind::HelpMenu) {
                self.recover_desync(&mut budget).await?;
                continue;
            }
            break reply;
        };
        let Some(label) = list
            .buttons
            .iter()
            .find(|b| b.trim_start_matches('@').eq_ignore_ascii_case(wanted))
        else {
            if list.buttons.is_empty() && list.text.to_lowercase().contains("choose a bot") {
                return Err(TelegramError::BotFather(
                    "BotFather offered a list of bots but its buttons could not be read".into(),
                ));
            }
            return Ok(None);
        };
        let label = label.clone();
        let reply = self.ask(&label, &mut budget).await?;
        match reply.kind() {
            ReplyKind::Token(token) => Ok(Some(token)),
            _ => Err(unexpected("to the bot selection", &reply)),
        }
    }
}

/// The real chat: BotFather's dialog over a logged-in grammers client.
pub(crate) struct GrammersBotFather {
    client: grammers_client::Client,
    peer: grammers_session::types::PeerRef,
}

impl GrammersBotFather {
    /// Resolve @BotFather and check it is the account with Telegram's known id.
    pub(crate) async fn open(client: grammers_client::Client) -> Result<Self> {
        use grammers_client::peer::Peer;
        let found = client
            .resolve_username("BotFather")
            .await
            .map_err(|e| TelegramError::Api(format!("resolve @BotFather: {e}")))?;
        let Some(Peer::User(user)) = found else {
            return Err(TelegramError::BotFather(
                "@BotFather did not resolve".into(),
            ));
        };
        if user.id().bare_id() != Some(BOTFATHER_USER_ID) || !user.is_bot() {
            return Err(TelegramError::BotFather(
                "@BotFather resolved to a different account; refusing to send it anything".into(),
            ));
        }
        let peer = user
            .to_ref()
            .await
            .map_err(|e| TelegramError::Api(format!("resolve @BotFather reference: {e}")))?
            .ok_or_else(|| TelegramError::BotFather("@BotFather has no access hash".into()))?;
        Ok(Self { client, peer })
    }
}

fn invocation_error(what: &str, error: grammers_mtsender::InvocationError) -> TelegramError {
    use grammers_mtsender::InvocationError;
    match error {
        InvocationError::Rpc(e) if e.code == 420 => match e.value {
            Some(seconds) => TelegramError::RateLimited { seconds },
            None => TelegramError::Api(format!("{what}: {e}")),
        },
        other => TelegramError::Api(format!("{what}: {other}")),
    }
}

fn button_label(button: &grammers_tl_types::enums::KeyboardButton) -> Option<String> {
    use grammers_tl_types::enums::KeyboardButton as B;
    match button {
        B::Button(b) => Some(b.text.clone()),
        B::Url(b) => Some(b.text.clone()),
        B::Callback(b) => Some(b.text.clone()),
        B::SwitchInline(b) => Some(b.text.clone()),
        _ => None,
    }
}

fn reply_buttons(markup: Option<&grammers_tl_types::enums::ReplyMarkup>) -> Vec<String> {
    use grammers_tl_types::enums::ReplyMarkup as M;
    let rows = match markup {
        Some(M::ReplyKeyboardMarkup(m)) => &m.rows,
        Some(M::ReplyInlineMarkup(m)) => &m.rows,
        _ => return Vec::new(),
    };
    rows.iter()
        .flat_map(|row| {
            let grammers_tl_types::enums::KeyboardButtonRow::Row(row) = row;
            row.buttons.iter().filter_map(button_label)
        })
        .collect()
}

#[async_trait::async_trait]
impl BotFatherChat for GrammersBotFather {
    async fn send(&mut self, text: &str) -> Result<i32> {
        let message = self
            .client
            .send_message(self.peer, text)
            .await
            .map_err(|e| invocation_error("send to @BotFather", e))?;
        Ok(message.id())
    }

    async fn replies_after(&mut self, id: i32) -> Result<Vec<Reply>> {
        use grammers_tl_types as tl;
        let result = self
            .client
            .invoke(&tl::functions::messages::GetHistory {
                peer: self.peer.into(),
                offset_id: 0,
                offset_date: 0,
                add_offset: 0,
                limit: 20,
                max_id: 0,
                min_id: id,
                hash: 0,
            })
            .await
            .map_err(|e| invocation_error("read the @BotFather dialog", e))?;
        let messages = match result {
            tl::enums::messages::Messages::Messages(m) => m.messages,
            tl::enums::messages::Messages::Slice(m) => m.messages,
            tl::enums::messages::Messages::ChannelMessages(m) => m.messages,
            tl::enums::messages::Messages::NotModified(_) => Vec::new(),
        };
        let mut replies: Vec<Reply> = messages
            .into_iter()
            .filter_map(|m| match m {
                tl::enums::Message::Message(m) if !m.out && m.id > id => Some(Reply {
                    id: m.id,
                    buttons: reply_buttons(m.reply_markup.as_ref()),
                    text: m.message,
                }),
                _ => None,
            })
            .collect();
        replies.sort_by_key(|r| r.id);
        Ok(replies)
    }
}

/// BotFather's reply texts, for the fake and the tests (test builds only).
///
/// `FLOOD_WAIT`, `HELP_MENU`, `NAME_PROMPT`, `SUCCESS` (apart from its example
/// token) and `TAKEN` are the texts the earlier tool's tests used, written down
/// when it ran against the live service. The others are the standard
/// BotFather wording as widely quoted, not captured by this project.
/// `BOT_LIMIT` is a construction: its exact wording is not known.
#[cfg(any(test, feature = "test-util"))]
#[allow(missing_docs)]
pub mod fixtures {
    pub const FLOOD_WAIT: &str = "Sorry, too many attempts. Please try again in 177 seconds.";
    pub const HELP_MENU: &str = "I can help you create and manage Telegram bots.\n\nYou can control me by sending these commands:\n\n/newbot - create a new bot\n/mybots - edit your bots";
    pub const NAME_PROMPT: &str =
        "Alright, a new bot. How are we going to call it? Please choose a name for your bot.";
    pub const USERNAME_PROMPT: &str = "Good. Now let's choose a username for your bot. It must end in `bot`. Like this, for example: TetrisBot or tetris_bot.";
    pub const SUCCESS: &str = "Done! Congratulations on your new bot. You will find it at t.me/example_bot. You can now add a description, about section and profile picture for your bot, see /help for a list of commands.\n\nUse this token to access the HTTP API:\n123456789:AAEjustanexampletokenstringvalue12345\nKeep your token secure and store it safely, it can be used by anyone to control your bot.\n\nFor a description of the Bot API, see this page: https://core.telegram.org/bots/api";
    pub const TAKEN: &str = "Sorry, this username is already taken.";
    pub const INVALID: &str = "Sorry, this username is invalid.";
    pub const MUST_END: &str =
        "Sorry, the username must end in 'bot'. E.g. 'Tetris_bot' or 'TetrisBot'";
    pub const BOT_LIMIT: &str = "Sorry, you have reached the limit of bots you can create.";
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::fixtures::*;
    const TOKEN: &str = "123456789:AAEjustanexampletokenstringvalue12345";

    fn kind(text: &str) -> String {
        format!("{:?}", classify(text))
    }

    #[test]
    fn flood_wait_seconds_are_parsed_exactly() {
        assert_eq!(parse_flood_wait(FLOOD_WAIT), Some(Some(177)));
        // Not clamped: the caller decides what is too long.
        assert_eq!(
            parse_flood_wait("too many attempts, try again in 99999 seconds"),
            Some(Some(99999))
        );
        assert_eq!(
            parse_flood_wait("Sorry, too many attempts. Please try again in 3 minutes."),
            Some(Some(180))
        );
        assert_eq!(
            parse_flood_wait("Please try again in 1 hour."),
            Some(Some(3600))
        );
    }

    #[test]
    fn the_wait_is_the_number_after_try_again_in_not_the_first_number() {
        assert_eq!(
            parse_flood_wait("Attempt 7 of 20: too many attempts. Please try again in 31 seconds."),
            Some(Some(31))
        );
    }

    #[test]
    fn a_flood_wait_without_a_number_is_still_a_flood_wait() {
        assert_eq!(
            parse_flood_wait("Sorry, too many attempts. Please try again later."),
            Some(None)
        );
    }

    #[test]
    fn success_taken_and_prompts_are_not_flood_waits() {
        for text in [SUCCESS, TAKEN, NAME_PROMPT, USERNAME_PROMPT, HELP_MENU] {
            assert_eq!(parse_flood_wait(text), None, "{text}");
        }
    }

    #[test]
    fn the_help_menu_is_recognised_and_nothing_else_is() {
        assert!(is_help_menu(HELP_MENU));
        for text in [NAME_PROMPT, USERNAME_PROMPT, SUCCESS, TAKEN, FLOOD_WAIT] {
            assert!(!is_help_menu(text), "{text}");
        }
    }

    #[test]
    fn every_reply_text_gets_its_own_class() {
        assert_eq!(kind(FLOOD_WAIT), "FloodWait(Some(177))");
        assert_eq!(kind(HELP_MENU), "HelpMenu");
        assert_eq!(kind(NAME_PROMPT), "NamePrompt");
        assert_eq!(kind(USERNAME_PROMPT), "UsernamePrompt");
        assert_eq!(kind(SUCCESS), "Token(<redacted>)");
        assert_eq!(kind(TAKEN), "UsernameTaken");
        assert_eq!(kind(INVALID), "UsernameInvalid");
        assert_eq!(kind(MUST_END), "UsernameInvalid");
        assert_eq!(kind(BOT_LIMIT), "BotLimit");
        assert_eq!(kind("Use /newbot to create a new bot."), "Other");
    }

    #[test]
    fn the_token_is_extracted_from_the_success_reply() {
        let token = extract_token(SUCCESS).expect("a token");
        assert_eq!(token.expose(), TOKEN);
        assert_eq!(token.bot_id(), "123456789");
        assert!(extract_token(NAME_PROMPT).is_none());
        assert!(extract_token(FLOOD_WAIT).is_none());
        // A time or a ratio is not a token.
        assert!(extract_token("It is 12:30:45 now, ratio 3:4").is_none());
    }

    #[test]
    fn a_token_shows_nowhere_in_debug_output() {
        let reply = Reply {
            id: 5,
            text: SUCCESS.into(),
            buttons: vec![],
        };
        let shown = format!("{reply:?} {:?} {:?}", reply.kind(), extract_token(SUCCESS));
        assert!(!shown.contains("AAEjust"), "{shown}");
        assert!(!shown.contains("123456789"), "{shown}");
    }

    #[test]
    fn redact_removes_tokens_and_bare_secrets_and_cuts_long_text() {
        let red = redact(SUCCESS);
        assert!(!red.contains("AAEjust"), "{red}");
        assert!(!red.contains("123456789:"), "{red}");
        assert!(red.contains("Done! Congratulations"), "{red}");
        let early = redact("Use this token: 123456789:AAEjustanexampletokenstringvalue12345 now");
        assert_eq!(early, "Use this token: <token redacted> now");
        // A secret on its own, as `/token` could show it.
        let bare = redact("Your secret is AAEjustanexampletokenstringvalue12345 ok");
        assert!(!bare.contains("AAEjust"), "{bare}");
        // Backticks and punctuation around a token do not hide it.
        let wrapped = redact("token: `123456789:AAEjustanexampletokenstringvalue12345`.");
        assert!(!wrapped.contains("AAEjust"), "{wrapped}");
        let long = redact(&"word ".repeat(200));
        assert!(long.chars().count() <= 243, "{}", long.len());
        assert_eq!(redact(NAME_PROMPT), NAME_PROMPT);
    }

    #[test]
    fn an_unexpected_reply_error_never_holds_the_token() {
        let reply = Reply {
            id: 1,
            text: SUCCESS.into(),
            buttons: vec![],
        };
        let shown = format!("{:#}", unexpected("to /newbot", &reply));
        assert!(!shown.contains("AAEjust"), "{shown}");
        assert!(!shown.contains("123456789:"), "{shown}");
        assert!(shown.contains("Done!"), "{shown}");
    }
}

#[cfg(test)]
mod dialog_tests {
    use super::fixtures::*;
    use super::*;
    use crate::fake_botfather::{FakeBotFather, Fault};

    #[derive(Default)]
    struct TestLedger {
        sent: Vec<String>,
        rejected: Vec<String>,
    }

    impl Ledger for TestLedger {
        fn username_sent(&mut self, username: &str) -> Result<()> {
            self.sent.push(username.to_string());
            Ok(())
        }
        fn username_rejected(&mut self, username: &str) -> Result<()> {
            self.rejected.push(username.to_string());
            Ok(())
        }
    }

    impl TestLedger {
        fn pending(&self) -> Vec<&String> {
            self.sent
                .iter()
                .filter(|u| !self.rejected.contains(u))
                .collect()
        }
    }

    /// Hands out `names` in order, then `fallback_N`bot names.
    fn names(list: &[&str]) -> impl FnMut() -> String {
        let mut queue: std::collections::VecDeque<String> =
            list.iter().map(|s| s.to_string()).collect();
        let mut n = 0;
        move || {
            queue.pop_front().unwrap_or_else(|| {
                n += 1;
                format!("fresh_name_{n}_bot")
            })
        }
    }

    fn assert_no_token(shown: &str) {
        assert!(!shown.contains("AA00"), "a token is in: {shown}");
        assert!(!shown.contains("7000000"), "a token id is in: {shown}");
        assert!(!shown.contains("AAEjust"), "a token is in: {shown}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_bot_is_created_one_message_at_a_time_with_the_minimum_gap() {
        let fake = FakeBotFather::new();
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        let bot = dialog
            .create_bot("Maya Brooks", &mut names(&["jwalsh_bot"]), &mut ledger)
            .await
            .unwrap();
        assert_eq!(bot.username, "jwalsh_bot");
        assert_eq!(bot.token.bot_id(), "7000000001");
        assert_eq!(
            fake.current_token("jwalsh_bot").unwrap(),
            bot.token.expose()
        );
        assert_eq!(fake.sent_texts(), ["/newbot", "Maya Brooks", "jwalsh_bot"]);
        let log = fake.sent_log();
        for pair in log.windows(2) {
            assert!(pair[1].0 - pair[0].0 >= MIN_GAP, "{pair:?}");
        }
        assert_eq!(ledger.pending(), ["jwalsh_bot"]);
        assert_no_token(&format!("{bot:?}"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_pace_is_fixed_not_random() {
        // Two runs from the same state take the same virtual time.
        let mut elapsed = Vec::new();
        for _ in 0..2 {
            let start = Instant::now();
            let mut dialog = Dialog::new(FakeBotFather::new());
            dialog
                .create_bot("A B", &mut names(&["abcdebot"]), &mut TestLedger::default())
                .await
                .unwrap();
            elapsed.push(start.elapsed());
        }
        assert_eq!(elapsed[0], elapsed[1]);
        // Three messages with the fixed gap between them and nothing more.
        assert_eq!(elapsed[0], MIN_GAP * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_wait_is_waited_for_exactly_the_seconds_named() {
        let fake = FakeBotFather::new();
        fake.inject(Fault::FloodOnNewBot(177));
        let mut dialog = Dialog::new(fake.clone());
        dialog
            .create_bot("A B", &mut names(&["abcdebot"]), &mut TestLedger::default())
            .await
            .unwrap();
        let log = fake.sent_log();
        assert_eq!(log[0].1, "/newbot");
        assert_eq!(log[1].1, "/newbot");
        assert_eq!(log[1].0 - log[0].0, Duration::from_secs(177));
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_wait_at_the_username_restarts_the_bot_and_frees_the_name() {
        let fake = FakeBotFather::new();
        fake.inject(Fault::FloodOnUsername(31));
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        let bot = dialog
            .create_bot("A B", &mut names(&["first_bot", "second_bot"]), &mut ledger)
            .await
            .unwrap();
        assert_eq!(bot.username, "second_bot");
        assert_eq!(ledger.sent, ["first_bot", "second_bot"]);
        assert_eq!(ledger.rejected, ["first_bot"]);
        assert_eq!(
            fake.sent_texts(),
            [
                "/newbot",
                "A B",
                "first_bot",
                "/newbot",
                "A B",
                "second_bot"
            ]
        );
        let log = fake.sent_log();
        assert_eq!(log[3].0 - log[2].0, Duration::from_secs(31));
    }

    #[tokio::test(start_paused = true)]
    async fn an_mtproto_flood_wait_on_send_is_waited_out_too() {
        let fake = FakeBotFather::new();
        fake.inject(Fault::RateLimitSend(45));
        let mut dialog = Dialog::new(fake.clone());
        let start = Instant::now();
        dialog
            .create_bot("A B", &mut names(&["abcdebot"]), &mut TestLedger::default())
            .await
            .unwrap();
        let log = fake.sent_log();
        assert_eq!(log[0].0 - start, Duration::from_secs(45));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_longer_than_the_cap_stops_with_the_seconds_named() {
        let fake = FakeBotFather::new();
        fake.inject(Fault::FloodOnNewBot(MAX_WAIT_SECS + 1));
        let mut dialog = Dialog::new(fake.clone());
        let start = Instant::now();
        let err = dialog
            .create_bot("A B", &mut names(&["abcdebot"]), &mut TestLedger::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, TelegramError::RateLimited { seconds } if u64::from(seconds) == MAX_WAIT_SECS + 1),
            "{err:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(5), "it slept");
    }

    #[tokio::test(start_paused = true)]
    async fn flood_waits_are_bounded() {
        let fake = FakeBotFather::new();
        for _ in 0..=MAX_FLOOD_WAITS {
            fake.inject(Fault::FloodOnNewBot(5));
        }
        let mut dialog = Dialog::new(fake.clone());
        let err = dialog
            .create_bot("A B", &mut names(&[]), &mut TestLedger::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("still rate-limited"), "{err}");
        let newbots = fake.sent_texts().iter().filter(|t| *t == "/newbot").count();
        assert_eq!(newbots, MAX_FLOOD_WAITS + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_help_menu_desync_cancels_waits_and_starts_over() {
        let fake = FakeBotFather::new();
        fake.inject(Fault::HelpMenuOnName);
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        let bot = dialog
            .create_bot("A B", &mut names(&["abcdebot"]), &mut ledger)
            .await
            .unwrap();
        assert_eq!(bot.username, "abcdebot");
        // The display name was not followed by a username until the dialog
        // was started again.
        assert_eq!(
            fake.sent_texts(),
            ["/newbot", "A B", "/cancel", "/newbot", "A B", "abcdebot"]
        );
        let log = fake.sent_log();
        assert!(log[3].0 - log[2].0 >= DESYNC_BACKOFF);
        assert_eq!(ledger.sent, ["abcdebot"]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_help_menu_is_bounded() {
        let fake = FakeBotFather::new();
        for _ in 0..=MAX_DESYNCS {
            fake.inject(Fault::HelpMenuOnNewBot);
        }
        let mut dialog = Dialog::new(fake.clone());
        let err = dialog
            .create_bot("A B", &mut names(&[]), &mut TestLedger::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("help menu"), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_username_is_replaced_with_a_new_one() {
        let fake = FakeBotFather::new();
        fake.take_username("taken_one_bot");
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        let bot = dialog
            .create_bot(
                "A B",
                // taken, not ending in bot (BotFather: invalid), too short, ok
                &mut names(&["taken_one_bot", "nopenope", "xbot", "good_name_bot"]),
                &mut ledger,
            )
            .await
            .unwrap();
        assert_eq!(bot.username, "good_name_bot");
        assert_eq!(
            ledger.rejected,
            ["taken_one_bot", "nopenope", "xbot"],
            "every refused name is released"
        );
        assert_eq!(ledger.pending(), ["good_name_bot"]);
        // BotFather keeps asking for a username: no new /newbot in between.
        let newbots = fake.sent_texts().iter().filter(|t| *t == "/newbot").count();
        assert_eq!(newbots, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn username_retries_are_bounded() {
        let fake = FakeBotFather::new();
        let all: Vec<String> = (0..10).map(|n| format!("name_{n}_bot")).collect();
        for n in &all {
            fake.take_username(n);
        }
        let refs: Vec<&str> = all.iter().map(String::as_str).collect();
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        let err = dialog
            .create_bot("A B", &mut names(&refs), &mut ledger)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("refused"), "{err}");
        assert_eq!(ledger.sent.len(), MAX_USERNAME_ATTEMPTS);
        assert!(ledger.pending().is_empty());
        assert!(fake.owned_usernames().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_bot_limit_stops_with_a_clear_error() {
        let fake = FakeBotFather::new();
        for n in 0..BOTS_PER_ACCOUNT {
            fake.own_bot(&format!("old_{n}_bot"));
        }
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        let err = dialog
            .create_bot("A B", &mut names(&["abcdebot"]), &mut ledger)
            .await
            .unwrap_err();
        assert!(matches!(err, TelegramError::BotLimit), "{err:?}");
        assert!(err.to_string().contains("limit"), "{err}");
        assert!(ledger.sent.is_empty(), "no username was sent");
        assert_eq!(fake.sent_texts(), ["/newbot"], "it did not push on");
    }

    #[tokio::test(start_paused = true)]
    async fn the_limit_is_noticed_after_the_last_bot_that_fits() {
        let fake = FakeBotFather::new();
        fake.set_limit(2);
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        for n in 0..2 {
            dialog
                .create_bot("A B", &mut names(&[&format!("name_{n}_bot")]), &mut ledger)
                .await
                .unwrap();
        }
        let err = dialog
            .create_bot("A B", &mut names(&["name_9_bot"]), &mut ledger)
            .await
            .unwrap_err();
        assert!(matches!(err, TelegramError::BotLimit), "{err:?}");
        assert_eq!(fake.owned_usernames().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_reply_times_out_and_leaves_the_username_recorded() {
        let fake = FakeBotFather::new();
        fake.inject(Fault::LoseUsernameReply);
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        let start = Instant::now();
        let err = dialog
            .create_bot("A B", &mut names(&["lost_bot"]), &mut ledger)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no reply"), "{err}");
        assert!(start.elapsed() >= REPLY_TIMEOUT);
        // The bot exists at BotFather, and the username is still pending.
        assert_eq!(fake.owned_usernames(), ["lost_bot"]);
        assert_eq!(ledger.pending(), ["lost_bot"]);
        assert_no_token(&format!("{err:?}"));
    }

    #[tokio::test(start_paused = true)]
    async fn an_unexpected_reply_stops_without_the_token_in_the_error() {
        // BotFather shows a token where the name prompt should be.
        let fake = FakeBotFather::new();
        fake.inject(Fault::ReplyToNewBot(SUCCESS.replace(
            "123456789:AAEjustanexampletokenstringvalue12345",
            "7123456789:AA00deadbeefcafe00deadbeefcafe0011223",
        )));
        let mut dialog = Dialog::new(fake.clone());
        let err = dialog
            .create_bot("A B", &mut names(&["abcdebot"]), &mut TestLedger::default())
            .await
            .unwrap_err();
        let shown = format!("{err} | {err:?} | {err:#}");
        assert!(shown.contains("unexpected reply"), "{shown}");
        assert!(!shown.contains("deadbeef"), "{shown}");
        assert!(!shown.contains("7123456789"), "{shown}");
        // And at the username step an unknown reply stops, keeps the name
        // recorded (the bot may exist) and does not retry.
        let fake = FakeBotFather::new();
        fake.inject(Fault::ReplyToUsername(
            "I do not understand 9999999999:AAfaketokenfaketokenfaketokenfake1234".into(),
        ));
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        let err = dialog
            .create_bot("A B", &mut names(&["abcdebot", "other_bot"]), &mut ledger)
            .await;
        // A token-shaped string in a reply is a token, so this one succeeds
        // with it; the plain unknown reply below does not.
        assert!(err.is_ok());
        let fake = FakeBotFather::new();
        fake.inject(Fault::ReplyToUsername("Hmm, that is odd.".into()));
        let mut dialog = Dialog::new(fake.clone());
        let mut ledger = TestLedger::default();
        let err = dialog
            .create_bot("A B", &mut names(&["abcdebot", "other_bot"]), &mut ledger)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Hmm, that is odd."), "{err}");
        assert_eq!(ledger.pending(), ["abcdebot"]);
        assert_eq!(ledger.sent.len(), 1, "no second username was tried");
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_is_recovered_for_a_bot_the_account_owns() {
        let fake = FakeBotFather::new();
        fake.own_bot("mine_bot");
        fake.own_bot("other_bot");
        let before = fake.current_token("mine_bot").unwrap();
        let mut dialog = Dialog::new(fake.clone());
        let token = dialog
            .token_for("@Mine_Bot")
            .await
            .unwrap()
            .expect("listed");
        assert_eq!(token.expose(), fake.current_token("mine_bot").unwrap());
        // `/token` issues a new token: the old one no longer works.
        assert_ne!(token.expose(), before);
        assert_eq!(fake.revoked_count(), 1);
        // The other bot is untouched.
        assert_eq!(fake.sent_texts(), ["/cancel", "/token", "@mine_bot"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_bot_botfather_does_not_list_has_no_token_to_recover() {
        let fake = FakeBotFather::new();
        fake.own_bot("mine_bot");
        let mut dialog = Dialog::new(fake.clone());
        assert!(dialog.token_for("ghost_bot").await.unwrap().is_none());
        assert_eq!(fake.revoked_count(), 0, "nothing was selected");
        let empty = FakeBotFather::new();
        let mut dialog = Dialog::new(empty);
        assert!(dialog.token_for("ghost_bot").await.unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn the_notice_hears_waits_and_never_a_token() {
        let fake = FakeBotFather::new();
        fake.inject(Fault::FloodOnNewBot(12));
        let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = heard.clone();
        let mut dialog = Dialog::new(fake.clone())
            .with_notice(move |m| sink.lock().unwrap().push(m.to_string()));
        dialog
            .create_bot("A B", &mut names(&["abcdebot"]), &mut TestLedger::default())
            .await
            .unwrap();
        let heard = heard.lock().unwrap();
        assert_eq!(heard.len(), 1);
        assert!(heard[0].contains("12 seconds"), "{heard:?}");
    }
}
