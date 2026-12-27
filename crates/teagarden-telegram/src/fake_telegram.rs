//! A controlled local FAKE of a Telegram server, for tests. It is not Telegram:
//! it is a TCP listener on the loopback address that speaks MTProto to the real
//! [`TelegramClient`], so the code that builds, encrypts, sends, retries and
//! parses real requests runs unchanged, with no account and no network.
//!
//! How the client gets here: [`FakeTelegram::client`] writes a session file
//! whose five datacenters all are this listener, with an authorization key both
//! sides know. The key exchange of a first login is therefore not exercised.
//!
//! What it does:
//! - keeps every request as Telegram would see it: decrypted, taken out of its
//!   container and **unpacked** (the client compresses requests over 512 bytes,
//!   so a search in the packed bytes would miss what they hold);
//! - stores what is sent and gives it back: one forum group, topics, documents;
//! - refuses what Telegram documents as errors for file parts and ranged reads
//!   (`https://core.telegram.org/api/files`), an unknown topic, a wrong checksum;
//! - fails a chosen call once, when a test asks for it ([`FakeTelegram::fail_next`]),
//!   or leaves a method's calls unanswered ([`FakeTelegram::stop_answering`]);
//! - refuses a `random_id` that it has already published, with the error that Telegram
//!   documents (`https://core.telegram.org/method/messages.sendMedia`).
//!
//! What it does not do: login, bots, several accounts, pushed updates, rate
//! limits of its own accord. A request it
//! does not know is answered with an error and listed by
//! [`FakeTelegram::unanswered`], so that a test cannot miss the gap.
//!
//! Compiled only for tests or with the `test-util` feature.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use grammers_crypto::{aes, DequeBuffer};
use grammers_mtproto::transport::{Error as FrameError, Full, Transport};
use grammers_session::types::DcOption;
use grammers_session::Session;
use grammers_tl_types as tl;
use sha2::{Digest, Sha256};
use tl::{Deserializable, Identifiable, Serializable};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::client::TelegramClient;
use crate::error::{Result, TelegramError};
use crate::session::SqliteSession;
use crate::types::{AuthState, TelegramConfig};

/// Id of the one group the fake can hold.
pub const GROUP_ID: i64 = 1_700_000_001;
/// Access hash of that group; a request with another one is refused.
pub const GROUP_ACCESS_HASH: i64 = 0x5EED_0001;
const HOME_DC: i32 = 2;
const PART_LIMIT: usize = 512 * 1024;
const RANGE_LIMIT: i64 = 1024 * 1024;

// Service messages the schema crate does not export as types.
const MSG_CONTAINER: u32 = 0x73f1_f8dc;
const MSGS_ACK: u32 = 0x62d6_b459;
const GZIP_PACKED: u32 = 0x3072_cfa1;
const RPC_RESULT: u32 = 0xf35c_6d01;
const RPC_ERROR: u32 = 0x2144_ca19;
const VECTOR: u32 = 0x1cb5_c415;

/// One request, as the server read it.
#[derive(Clone)]
pub struct Request {
    /// The method's name in Telegram's schema, or its number if unknown here.
    pub method: String,
    /// The whole serialized request, decrypted and unpacked.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({} bytes)", self.method, self.body.len())
    }
}

/// One document in the group, as Telegram would hold it.
#[derive(Debug, Clone)]
pub struct Document {
    /// Message that carries it.
    pub message_id: i64,
    /// Topic it was sent to.
    pub topic_id: i64,
    /// File name sent with it.
    pub file_name: String,
    /// MIME type sent with it.
    pub mime_type: String,
    /// Text sent with it.
    pub caption: String,
    /// The bytes sent.
    pub bytes: Arc<Vec<u8>>,
}

struct Group {
    title: String,
    about: String,
}

#[derive(Default)]
struct State {
    requests: Vec<Request>,
    unanswered: Vec<String>,
    faults: VecDeque<(String, i32, String)>,
    silent: Option<String>,
    lost_answers: Option<(String, usize)>,
    hang_up: bool,
    published: std::collections::HashSet<i64>,
    group: Option<Group>,
    topics: BTreeMap<i32, String>,
    parts: HashMap<i64, BTreeMap<i32, Vec<u8>>>,
    documents: BTreeMap<i32, Document>,
    last_message_id: i32,
    pts: i32,
    /// File references given out before the last change are refused.
    reference: u8,
}

/// The server. It stops, and its connections close, when it is dropped.
pub struct FakeTelegram {
    address: SocketAddrV4,
    key: [u8; 256],
    state: Arc<Mutex<State>>,
    listener: tokio::task::JoinHandle<()>,
}

impl Drop for FakeTelegram {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

impl FakeTelegram {
    /// Listen on a free loopback port.
    pub async fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr()?.port());
        let mut key = [0u8; 256];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key);
        let state = Arc::new(Mutex::new(State {
            // Id 1 is a forum's General topic.
            last_message_id: 1,
            pts: 1,
            ..State::default()
        }));
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            // Dropped with the task, which closes every connection.
            let mut connections = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                connections.spawn(serve(stream, key, Arc::clone(&shared)));
            }
        });
        Ok(Self {
            address,
            key,
            state,
            listener: task,
        })
    }

    /// Write a logged-in session file whose every datacenter is this server, so
    /// a client that uses it cannot reach Telegram.
    pub async fn write_session(&self, path: &Path) -> Result<()> {
        let fail = |e: crate::session::SqliteSessionError| TelegramError::Session(e.to_string());
        let session = SqliteSession::open(path).map_err(fail)?;
        for id in 1..=5 {
            session
                .set_dc_option(&DcOption {
                    id,
                    ipv4: self.address,
                    ipv6: SocketAddrV6::new(
                        self.address.ip().to_ipv6_mapped(),
                        self.address.port(),
                        0,
                        0,
                    ),
                    auth_key: Some(self.key),
                })
                .await
                .map_err(fail)?;
        }
        session.set_home_dc_id(HOME_DC).await.map_err(fail)
    }

    /// The real client, connected to this server through a new session file.
    pub async fn client(&self, session: &Path) -> Result<TelegramClient> {
        self.write_session(session).await?;
        let client = TelegramClient::new(TelegramConfig {
            api_id: 1,
            session_path: session.to_string_lossy().into_owned(),
            retry_base_delay_ms: 10,
            ..TelegramConfig::default()
        });
        match client.connect().await? {
            AuthState::Authenticated => Ok(client),
            other => Err(TelegramError::Session(format!("not logged in: {other:?}"))),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("fake Telegram state")
    }

    /// Every request received, in order, but for acknowledgements and
    /// keep-alives.
    pub fn requests(&self) -> Vec<Request> {
        self.state().requests.clone()
    }

    /// Forget the requests received so far; what they stored stays.
    pub fn forget_requests(&self) {
        self.state().requests.clear();
    }

    /// How many requests of `method` were received.
    pub fn count(&self, method: &str) -> usize {
        let state = self.state();
        state.requests.iter().filter(|r| r.method == method).count()
    }

    /// Methods this fake has no answer for that were called all the same.
    pub fn unanswered(&self) -> Vec<String> {
        self.state().unanswered.clone()
    }

    /// Every document the group holds, oldest first.
    pub fn documents(&self) -> Vec<Document> {
        self.state().documents.values().cloned().collect()
    }

    /// The group's title and description, once it was created.
    pub fn group(&self) -> Option<(String, String)> {
        let state = self.state();
        let group = state.group.as_ref()?;
        Some((group.title.clone(), group.about.clone()))
    }

    /// Topic titles by topic id.
    pub fn topics(&self) -> BTreeMap<i64, String> {
        let state = self.state();
        let topics = state.topics.iter();
        topics.map(|(&id, t)| (i64::from(id), t.clone())).collect()
    }

    /// The methods of the requests that hold `text`, in any of [`forms`].
    pub fn requests_holding(&self, text: &str) -> Vec<String> {
        let forms = forms(text);
        let state = self.state();
        let holding = state.requests.iter().filter_map(|request| {
            let lower = request.body.to_ascii_lowercase();
            let (form, _) = forms.iter().find(|(form, bytes)| {
                let body = if form.ignores_case() {
                    &lower
                } else {
                    &request.body
                };
                body.windows(bytes.len()).any(|part| part == bytes)
            })?;
            Some(format!("{} ({form:?})", request.method))
        });
        holding.collect()
    }

    /// Refuse every file reference given out so far, as Telegram does after some
    /// hours.
    pub fn expire_file_references(&self) {
        let mut state = self.state();
        state.reference = state.reference.wrapping_add(1);
    }

    /// Answer the next call of `method` with this error instead of serving it.
    pub fn fail_next(&self, method: &str, code: i32, message: &str) {
        self.state()
            .faults
            .push_back((method.into(), code, message.into()));
    }

    /// End what [`Self::fail_next`] still holds.
    pub fn stop_failing(&self) {
        self.state().faults.clear();
    }

    /// Take calls of `method` and neither carry them out nor answer them, until
    /// [`Self::answer_again`]: a connection that goes dead in the middle.
    pub fn stop_answering(&self, method: &str) {
        self.state().silent = Some(method.to_string());
    }

    /// Carry out the next `count` calls of `method`, but close the connection instead
    /// of answering: it broke after the request arrived. The client may connect again.
    pub fn lose_answers(&self, method: &str, count: usize) {
        self.state().lost_answers = Some((method.to_string(), count));
    }

    /// Forget which `random_id`s were published, as Telegram does after some time.
    pub fn forget_random_ids(&self) {
        self.state().published.clear();
    }

    /// End [`Self::stop_answering`]. What was not answered stays so.
    pub fn answer_again(&self) {
        self.state().silent = None;
    }

    /// Put other bytes in the place of a document's, as if it had been sent that way.
    pub fn replace_document(&self, message_id: i64, bytes: Vec<u8>) {
        let mut state = self.state();
        let document = state.documents.get_mut(&(message_id as i32)).unwrap();
        document.bytes = Arc::new(bytes);
    }

    /// Delete a topic behind the client's back, with what it holds.
    pub fn remove_topic(&self, topic_id: i64) {
        self.state().remove_topic(topic_id as i32);
    }
}

/// How a text can stand in a request and still be read by anyone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// As it is, in capitals or small letters.
    Text,
    /// Two bytes for each character.
    Utf16,
    /// Hexadecimal digits.
    Hex,
    /// Base64, starting at any of its three offsets.
    Base64,
}

impl Form {
    fn ignores_case(self) -> bool {
        matches!(self, Form::Text | Form::Hex)
    }
}

/// `text` in every [`Form`]; those that ignore case in small letters.
fn forms(text: &str) -> Vec<(Form, Vec<u8>)> {
    let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
    let mut forms = vec![
        (Form::Text, text.as_bytes().to_ascii_lowercase()),
        (
            Form::Utf16,
            text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ),
        (Form::Hex, hex.into_bytes()),
    ];
    for skipped in 0..3usize {
        // Only the characters that depend on `text` alone: whole groups of
        // three bytes, after the bytes that share a group with what precedes.
        let whole = text.as_bytes().get(skipped..).unwrap_or_default();
        let mut encoded = Vec::new();
        for group in whole.as_chunks::<3>().0 {
            let bits = u32::from(group[0]) << 16 | u32::from(group[1]) << 8 | u32::from(group[2]);
            for shift in [18, 12, 6, 0] {
                encoded.push(BASE64[(bits >> shift & 63) as usize]);
            }
        }
        if encoded.len() >= 8 {
            forms.push((Form::Base64, encoded));
        }
    }
    forms
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// ---------------------------------------------------------------------------
// Connection: frames, encryption, service messages
// ---------------------------------------------------------------------------

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// MTProto 2.0's AES key and IV; `x` is 0 for what the client encrypted and 8
/// for what the server did.
fn message_keys(key: &[u8; 256], msg_key: &[u8], x: usize) -> ([u8; 32], [u8; 32]) {
    let a = sha256(&[msg_key, &key[x..x + 36]]);
    let b = sha256(&[&key[40 + x..76 + x], msg_key]);
    let mix = |p: &[u8; 32], q: &[u8; 32]| {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&p[..8]);
        out[8..24].copy_from_slice(&q[8..24]);
        out[24..].copy_from_slice(&p[24..]);
        out
    };
    (mix(&a, &b), mix(&b, &a))
}

fn message_key(key: &[u8; 256], plain: &[u8], x: usize) -> [u8; 16] {
    let large = sha256(&[&key[88 + x..120 + x], plain]);
    large[8..24].try_into().expect("16 bytes")
}

/// Open one packet of the client: the key id it names and the plain bytes.
fn open_packet(key: &[u8; 256], packet: &[u8]) -> Option<([u8; 8], Vec<u8>)> {
    if packet.len() < 24 || !(packet.len() - 24).is_multiple_of(16) {
        return None;
    }
    let (aes_key, iv) = message_keys(key, &packet[8..24], 0);
    let mut plain = packet[24..].to_vec();
    aes::ige_decrypt(&mut plain, &aes_key, &iv);
    (message_key(key, &plain, 0) == packet[8..24])
        .then(|| (packet[..8].try_into().expect("8 bytes"), plain))
}

fn seal_packet(key: &[u8; 256], key_id: &[u8; 8], mut plain: Vec<u8>) -> Vec<u8> {
    let padding = 16 + (16 - plain.len() % 16) % 16;
    plain.extend(std::iter::repeat_n(0u8, padding));
    let msg_key = message_key(key, &plain, 8);
    let (aes_key, iv) = message_keys(key, &msg_key, 8);
    aes::ige_encrypt(&mut plain, &aes_key, &iv);
    [key_id.as_slice(), &msg_key, &plain].concat()
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn i64_at(bytes: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// The messages in `body`, taken out of containers and unpacked.
fn unwrap_messages(id: i64, body: &[u8], out: &mut Vec<(i64, Vec<u8>)>) -> Option<()> {
    match u32_at(body, 0)? {
        MSG_CONTAINER => {
            let mut at = 8;
            for _ in 0..u32_at(body, 4)? {
                let length = u32_at(body, at + 12)? as usize;
                let inner = body.get(at + 16..at + 16 + length)?;
                unwrap_messages(i64_at(body, at)?, inner, out)?;
                at += 16 + length;
            }
        }
        GZIP_PACKED => {
            let packed = Vec::<u8>::from_bytes(&body[4..]).ok()?;
            let mut plain = Vec::new();
            flate2::read::GzDecoder::new(packed.as_slice())
                .read_to_end(&mut plain)
                .ok()?;
            unwrap_messages(id, &plain, out)?;
        }
        _ => out.push((id, body.to_vec())),
    }
    Some(())
}

/// Serve one connection until it closes or breaks the protocol.
async fn serve(mut stream: TcpStream, key: [u8; 256], state: Arc<Mutex<State>>) {
    let mut frames = Full::new();
    let mut received = Vec::new();
    let mut last_id = 0i64;
    loop {
        let (range, next) = match frames.unpack(&mut received) {
            Ok(frame) => (frame.data_range, frame.next_offset),
            Err(FrameError::MissingBytes) => match stream.read_buf(&mut received).await {
                Ok(1..) => continue,
                _ => return,
            },
            Err(_) => return,
        };
        let packet = open_packet(&key, &received[range]);
        received.drain(..next);
        let Some((key_id, plain)) = packet else {
            return;
        };
        // salt, session id, message id, sequence number, length, body
        let (Some(message_id), Some(length)) = (i64_at(&plain, 16), u32_at(&plain, 28)) else {
            return;
        };
        let mut messages = Vec::new();
        let unwrapped = plain
            .get(32..32 + length as usize)
            .and_then(|body| unwrap_messages(message_id, body, &mut messages));
        if unwrapped.is_none() {
            return;
        }
        for (id, body) in messages {
            let answer = {
                let mut state = state.lock().expect("fake Telegram state");
                let answer = state.answer(id, &body);
                if std::mem::take(&mut state.hang_up) {
                    return;
                }
                answer
            };
            let Some(answer) = answer else { continue };
            // Ids grow, and an odd remainder marks an answer from the server.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            last_id = ((now << 32) | 1).max(last_id + 4);
            let mut plain = plain[..16].to_vec();
            last_id.serialize(&mut plain);
            1i32.serialize(&mut plain);
            (answer.len() as i32).serialize(&mut plain);
            plain.extend(answer);
            let mut frame = DequeBuffer::with_capacity(0, 16);
            frame.extend(seal_packet(&key, &key_id, plain));
            frames.pack(&mut frame);
            if stream.write_all(frame.as_ref()).await.is_err() {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/// A Telegram error: code and text.
type Refusal = (i32, String);
type Answer = std::result::Result<Vec<u8>, Refusal>;

fn refuse<T>(text: impl Into<String>) -> std::result::Result<T, Refusal> {
    Err((400, text.into()))
}

/// Decode a request whose number was already read.
fn read<T: Deserializable>(body: &[u8]) -> std::result::Result<T, Refusal> {
    T::from_bytes(&body[4..]).or_else(|e| refuse(format!("INPUT_REQUEST_INVALID: {e}")))
}

/// Bytes of a reply, field by field in schema order.
#[derive(Default)]
struct Reply(Vec<u8>);

impl Reply {
    fn new(constructor: u32) -> Self {
        Self::default().put(&constructor)
    }

    fn put(mut self, value: &impl Serializable) -> Self {
        value.serialize(&mut self.0);
        self
    }

    fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn list(mut self, items: &[Vec<u8>]) -> Self {
        self = self.put(&VECTOR).put(&(items.len() as i32));
        items.iter().fold(self, |reply, item| reply.raw(item))
    }
}

macro_rules! methods {
    ($($name:ident = $path:path => $schema:literal),* $(,)?) => {
        #[derive(Clone, Copy, PartialEq)]
        enum Method { $($name),* }

        fn method_of(constructor: u32) -> Option<(Method, &'static str)> {
            $(if constructor == <$path as Identifiable>::CONSTRUCTOR_ID {
                return Some((Method::$name, $schema));
            })*
            None
        }
    };
}

methods! {
    Connect = tl::functions::InvokeWithLayer<tl::functions::help::GetConfig> => "invokeWithLayer",
    GetState = tl::functions::updates::GetState => "updates.getState",
    GetDifference = tl::functions::updates::GetDifference => "updates.getDifference",
    ChannelDifference = tl::functions::updates::GetChannelDifference => "updates.getChannelDifference",
    GetUsers = tl::functions::users::GetUsers => "users.getUsers",
    GetFullUser = tl::functions::users::GetFullUser => "users.getFullUser",
    Authorizations = tl::functions::account::GetAuthorizations => "account.getAuthorizations",
    CreateChannel = tl::functions::channels::CreateChannel => "channels.createChannel",
    SetHistoryTtl = tl::functions::messages::SetHistoryTtl => "messages.setHistoryTTL",
    EditChatAbout = tl::functions::messages::EditChatAbout => "messages.editChatAbout",
    GetFullChannel = tl::functions::channels::GetFullChannel => "channels.getFullChannel",
    EditFolders = tl::functions::folders::EditPeerFolders => "folders.editPeerFolders",
    NotifySettings = tl::functions::account::UpdateNotifySettings => "account.updateNotifySettings",
    GetDialogs = tl::functions::messages::GetDialogs => "messages.getDialogs",
    CreateTopic = tl::functions::messages::CreateForumTopic => "messages.createForumTopic",
    DeleteTopic = tl::functions::messages::DeleteTopicHistory => "messages.deleteTopicHistory",
    SaveFilePart = tl::functions::upload::SaveFilePart => "upload.saveFilePart",
    SaveBigFilePart = tl::functions::upload::SaveBigFilePart => "upload.saveBigFilePart",
    SendMedia = tl::functions::messages::SendMedia => "messages.sendMedia",
    GetReplies = tl::functions::messages::GetReplies => "messages.getReplies",
    GetHistory = tl::functions::messages::GetHistory => "messages.getHistory",
    GetMessages = tl::functions::channels::GetMessages => "channels.getMessages",
    DeleteMessages = tl::functions::channels::DeleteMessages => "channels.deleteMessages",
    GetFile = tl::functions::upload::GetFile => "upload.getFile",
}

/// Bounds of one page of messages.
struct Page {
    offset_id: i32,
    max_id: i32,
    min_id: i32,
    limit: i32,
}

impl State {
    /// Record one request and answer it. Acknowledgements want no answer, and
    /// they and keep-alives, which hold only numbers, are not recorded.
    fn answer(&mut self, id: i64, body: &[u8]) -> Option<Vec<u8>> {
        let constructor = u32_at(body, 0)?;
        if constructor == MSGS_ACK {
            return None;
        }
        if constructor == tl::functions::PingDelayDisconnect::CONSTRUCTOR_ID {
            let pong = Reply::new(tl::types::Pong::CONSTRUCTOR_ID).put(&id);
            return Some(pong.raw(body.get(4..12)?).0);
        }
        let known = method_of(constructor);
        let name = known.map_or_else(|| format!("#{constructor:08x}"), |(_, n)| n.to_string());
        self.requests.push(Request {
            method: name.clone(),
            body: body.to_vec(),
        });
        if self.silent.as_ref() == Some(&name) {
            return None;
        }
        let name_of_call = name.clone();
        let fault = self.faults.iter().position(|(m, ..)| *m == name);
        let answer = match (fault.and_then(|at| self.faults.remove(at)), known) {
            (Some((_, code, text)), _) => Err((code, text)),
            (None, Some((method, _))) => self.serve(method, body),
            (None, None) => {
                self.unanswered.push(name);
                refuse("METHOD_INVALID")
            }
        };
        if let Some((method, count)) = &mut self.lost_answers {
            if *method == name_of_call && *count > 0 {
                *count -= 1;
                self.hang_up = true;
                return None;
            }
        }
        let reply = Reply::new(RPC_RESULT).put(&id);
        Some(match answer {
            Ok(result) => reply.raw(&result).0,
            Err((code, text)) => reply.put(&RPC_ERROR).put(&code).put(&text).0,
        })
    }

    fn serve(&mut self, method: Method, body: &[u8]) -> Answer {
        use tl::functions as f;
        match method {
            Method::Connect => Ok(config()),
            Method::GetState => Ok(tl::enums::updates::State::from(tl::types::updates::State {
                pts: 1,
                qts: 0,
                date: 1,
                seq: 0,
                unread_count: 0,
            })
            .to_bytes()),
            Method::GetDifference => Ok(Reply::new(
                tl::types::updates::DifferenceEmpty::CONSTRUCTOR_ID,
            )
            .put(&1i32)
            .put(&0i32)
            .0),
            // Flag 0: nothing further to fetch.
            Method::ChannelDifference => Ok(Reply::new(
                tl::types::updates::ChannelDifferenceEmpty::CONSTRUCTOR_ID,
            )
            .put(&1u32)
            .put(&self.pts)
            .0),
            Method::GetUsers => Ok(Reply::default().list(&[account()]).0),
            Method::GetFullUser => Ok(full_account()),
            Method::Authorizations => Ok(authorizations()),
            Method::CreateChannel => {
                let request: f::channels::CreateChannel = read(body)?;
                self.group = Some(Group {
                    title: request.title,
                    about: request.about,
                });
                Ok(self.updates(&[]))
            }
            Method::SetHistoryTtl => {
                self.check_peer(&read::<f::messages::SetHistoryTtl>(body)?.peer)?;
                Ok(self.updates(&[]))
            }
            Method::EditChatAbout => {
                let request: f::messages::EditChatAbout = read(body)?;
                self.check_peer(&request.peer)?;
                let group = self.group.as_mut().expect("checked");
                if group.about == request.about {
                    return refuse("CHAT_ABOUT_NOT_MODIFIED");
                }
                group.about = request.about;
                Ok(true.to_bytes())
            }
            Method::GetFullChannel => {
                self.check_channel(&read::<f::channels::GetFullChannel>(body)?.channel)?;
                Ok(self.full_channel())
            }
            Method::GetDialogs => Ok(self.dialogs()),
            Method::EditFolders => Ok(self.updates(&[])),
            Method::NotifySettings => Ok(true.to_bytes()),
            Method::CreateTopic => {
                let request: f::messages::CreateForumTopic = read(body)?;
                self.check_peer(&request.peer)?;
                self.last_message_id += 1;
                let id = self.last_message_id;
                self.topics.insert(id, request.title);
                let update = Reply::new(tl::types::UpdateMessageId::CONSTRUCTOR_ID)
                    .put(&id)
                    .put(&request.random_id);
                Ok(self.updates(&[update.0]))
            }
            Method::DeleteTopic => {
                let request: f::messages::DeleteTopicHistory = read(body)?;
                self.check_peer(&request.peer)?;
                if !self.remove_topic(request.top_msg_id) {
                    return refuse("TOPIC_ID_INVALID");
                }
                Ok(
                    Reply::new(tl::types::messages::AffectedHistory::CONSTRUCTOR_ID)
                        .put(&self.pts)
                        .put(&0i32)
                        .put(&0i32)
                        .0,
                )
            }
            Method::SaveFilePart => {
                let request: f::upload::SaveFilePart = read(body)?;
                self.save_part(request.file_id, request.file_part, request.bytes)
            }
            Method::SaveBigFilePart => {
                let request: f::upload::SaveBigFilePart = read(body)?;
                self.save_part(request.file_id, request.file_part, request.bytes)
            }
            Method::SendMedia => self.send_media(read(body)?),
            Method::GetReplies => {
                let request: f::messages::GetReplies = read(body)?;
                self.check_peer(&request.peer)?;
                if !self.topics.contains_key(&request.msg_id) {
                    return refuse("TOPIC_ID_INVALID");
                }
                let page = Page {
                    offset_id: request.offset_id,
                    max_id: request.max_id,
                    min_id: request.min_id,
                    limit: request.limit,
                };
                Ok(self.page(Some(request.msg_id), &page))
            }
            Method::GetHistory => {
                let request: f::messages::GetHistory = read(body)?;
                self.check_peer(&request.peer)?;
                let page = Page {
                    offset_id: request.offset_id,
                    max_id: request.max_id,
                    min_id: request.min_id,
                    limit: request.limit,
                };
                Ok(self.page(None, &page))
            }
            Method::GetMessages => {
                let request: f::channels::GetMessages = read(body)?;
                self.check_channel(&request.channel)?;
                let mut messages = Vec::new();
                for id in request.id {
                    let tl::enums::InputMessage::Id(id) = id else {
                        return refuse("MESSAGE_IDS_EMPTY");
                    };
                    messages.push(match self.documents.get(&id.id) {
                        Some(document) => message(document, self.reference),
                        None => {
                            Reply::new(tl::types::MessageEmpty::CONSTRUCTOR_ID)
                                .put(&0u32)
                                .put(&id.id)
                                .0
                        }
                    });
                }
                Ok(self.messages(&messages, messages.len()))
            }
            Method::DeleteMessages => {
                let request: f::channels::DeleteMessages = read(body)?;
                self.check_channel(&request.channel)?;
                for id in &request.id {
                    self.documents.remove(id);
                }
                self.pts += request.id.len() as i32;
                Ok(
                    Reply::new(tl::types::messages::AffectedMessages::CONSTRUCTOR_ID)
                        .put(&self.pts)
                        .put(&(request.id.len() as i32))
                        .0,
                )
            }
            Method::GetFile => self.get_file(&read(body)?),
        }
    }

    fn check_group(&self, id: i64, access_hash: i64) -> std::result::Result<(), Refusal> {
        if self.group.is_none() || id != GROUP_ID || access_hash != GROUP_ACCESS_HASH {
            return refuse("CHANNEL_INVALID");
        }
        Ok(())
    }

    fn check_peer(&self, peer: &tl::enums::InputPeer) -> std::result::Result<(), Refusal> {
        match peer {
            tl::enums::InputPeer::Channel(c) => self.check_group(c.channel_id, c.access_hash),
            _ => refuse("PEER_ID_INVALID"),
        }
    }

    fn check_channel(&self, channel: &tl::enums::InputChannel) -> std::result::Result<(), Refusal> {
        match channel {
            tl::enums::InputChannel::Channel(c) => self.check_group(c.channel_id, c.access_hash),
            _ => refuse("CHANNEL_INVALID"),
        }
    }

    fn remove_topic(&mut self, topic: i32) -> bool {
        let id = i64::from(topic);
        self.documents.retain(|_, d| d.topic_id != id);
        self.topics.remove(&topic).is_some()
    }

    fn save_part(&mut self, file: i64, part: i32, bytes: Vec<u8>) -> Answer {
        if bytes.is_empty() {
            return refuse("FILE_PART_EMPTY");
        }
        if bytes.len() > PART_LIMIT {
            return refuse("FILE_PART_TOO_BIG");
        }
        if !(0..8000).contains(&part) {
            return refuse("FILE_PART_INVALID");
        }
        self.parts.entry(file).or_default().insert(part, bytes);
        Ok(true.to_bytes())
    }

    /// Put a file together from its parts, as `messages.sendMedia` names it.
    fn take_file(&mut self, file: &tl::enums::InputFile) -> std::result::Result<Vec<u8>, Refusal> {
        let (id, count, md5) = match file {
            tl::enums::InputFile::File(f) => (f.id, f.parts, Some(&f.md5_checksum)),
            tl::enums::InputFile::Big(f) => (f.id, f.parts, None),
            _ => return refuse("FILE_ID_INVALID"),
        };
        let Some(parts) = self.parts.get(&id) else {
            return refuse("FILE_PARTS_INVALID");
        };
        let mut bytes = Vec::new();
        for part in 0..count {
            let Some(data) = parts.get(&part) else {
                return refuse(format!("FILE_PART_{part}_MISSING"));
            };
            // Every part but the last is full: 512 KiB must be a multiple of it.
            if part + 1 < count && !PART_LIMIT.is_multiple_of(data.len()) {
                return refuse("FILE_PART_SIZE_INVALID");
            }
            bytes.extend_from_slice(data);
        }
        if parts.len() != count as usize {
            return refuse("FILE_PARTS_INVALID");
        }
        let sum = format!("{:x}", md5::compute(&bytes));
        if md5.is_some_and(|md5| !md5.is_empty() && *md5 != sum) {
            return refuse("MD5_CHECKSUM_INVALID");
        }
        self.parts.remove(&id);
        Ok(bytes)
    }

    fn send_media(&mut self, request: tl::functions::messages::SendMedia) -> Answer {
        self.check_peer(&request.peer)?;
        let topic = match &request.reply_to {
            Some(tl::enums::InputReplyTo::Message(m)) => m.top_msg_id.unwrap_or(m.reply_to_msg_id),
            _ => 1,
        };
        if topic != 1 && !self.topics.contains_key(&topic) {
            return Err((406, "TOPIC_DELETED".into()));
        }
        let tl::enums::InputMedia::UploadedDocument(media) = request.media else {
            return refuse("MEDIA_INVALID");
        };
        if self.published.contains(&request.random_id) {
            return Err((500, "RANDOM_ID_DUPLICATE".into()));
        }
        let bytes = self.take_file(&media.file)?;
        self.published.insert(request.random_id);
        let file_name = media.attributes.iter().find_map(|a| match a {
            tl::enums::DocumentAttribute::Filename(name) => Some(name.file_name.clone()),
            _ => None,
        });
        self.last_message_id += 1;
        self.pts += 1;
        let document = Document {
            message_id: i64::from(self.last_message_id),
            topic_id: i64::from(topic),
            file_name: file_name.unwrap_or_default(),
            mime_type: media.mime_type,
            caption: request.message,
            bytes: Arc::new(bytes),
        };
        let update = Reply::new(tl::types::UpdateNewChannelMessage::CONSTRUCTOR_ID)
            .raw(&message(&document, self.reference))
            .put(&self.pts)
            .put(&1i32);
        self.documents.insert(self.last_message_id, document);
        Ok(self.updates(&[update.0]))
    }

    fn get_file(&self, request: &tl::functions::upload::GetFile) -> Answer {
        let tl::enums::InputFileLocation::InputDocumentFileLocation(place) = &request.location
        else {
            return refuse("LOCATION_INVALID");
        };
        let (offset, limit) = (request.offset, i64::from(request.limit));
        let step = if request.precise { 1024 } else { 4096 };
        if offset < 0 || offset % step != 0 {
            return refuse("OFFSET_INVALID");
        }
        let fits = if request.precise {
            limit % step == 0
        } else {
            limit % step == 0 && RANGE_LIMIT % limit.max(1) == 0
        };
        let one_mebibyte = offset / RANGE_LIMIT == (offset + limit - 1) / RANGE_LIMIT;
        if !(1..=RANGE_LIMIT).contains(&limit) || !fits || !one_mebibyte {
            return refuse("LIMIT_INVALID");
        }
        if place.file_reference != [self.reference] {
            return refuse("FILE_REFERENCE_EXPIRED");
        }
        let Some(document) = self.documents.get(&(place.id as i32)) else {
            return refuse("FILE_REFERENCE_EXPIRED");
        };
        let length = document.bytes.len();
        let start = (offset as usize).min(length);
        let bytes = document.bytes[start..(start + limit as usize).min(length)].to_vec();
        Ok(Reply::new(tl::types::upload::File::CONSTRUCTOR_ID)
            .put(&tl::types::storage::FileUnknown::CONSTRUCTOR_ID)
            .put(&1i32)
            .put(&bytes)
            .0)
    }

    // -- replies ------------------------------------------------------------

    fn channel(&self) -> Vec<u8> {
        let title = self.group.as_ref().map_or("", |g| g.title.as_str());
        // Flags: megagroup, access hash, forum.
        Reply::new(tl::types::Channel::CONSTRUCTOR_ID)
            .put(&(1u32 << 8 | 1 << 13 | 1 << 30))
            .put(&0u32)
            .put(&GROUP_ID)
            .put(&GROUP_ACCESS_HASH)
            .put(&title.to_string())
            .put(&tl::types::ChatPhotoEmpty::CONSTRUCTOR_ID)
            .put(&1i32)
            .0
    }

    /// The account's chats: the group, if there is one.
    fn dialogs(&self) -> Vec<u8> {
        let mut dialogs = Vec::new();
        let mut chats = Vec::new();
        if self.group.is_some() {
            let counters = Reply::new(tl::types::Dialog::CONSTRUCTOR_ID)
                .put(&0u32)
                .put(&tl::types::PeerChannel::CONSTRUCTOR_ID)
                .put(&GROUP_ID);
            // From the last message to the number of unread poll votes.
            let counters = zeros(counters, 7)
                .put(&tl::types::PeerNotifySettings::CONSTRUCTOR_ID)
                .put(&0u32);
            dialogs.push(counters.0);
            chats.push(self.channel());
        }
        Reply::new(tl::types::messages::Dialogs::CONSTRUCTOR_ID)
            .list(&dialogs)
            .list(&[])
            .list(&chats)
            .list(&[])
            .0
    }

    fn updates(&self, updates: &[Vec<u8>]) -> Vec<u8> {
        Reply::new(tl::types::Updates::CONSTRUCTOR_ID)
            .list(updates)
            .list(&[])
            .list(&[self.channel()])
            .put(&1i32)
            .put(&0i32)
            .0
    }

    fn messages(&self, messages: &[Vec<u8>], count: usize) -> Vec<u8> {
        Reply::new(tl::types::messages::ChannelMessages::CONSTRUCTOR_ID)
            .put(&0u32)
            .put(&self.pts)
            .put(&(count as i32))
            .list(messages)
            .list(&[])
            .list(&[self.channel()])
            .list(&[])
            .0
    }

    /// Newest first: below `offset_id` and `max_id`, above `min_id` (0: no bound).
    fn page(&self, topic: Option<i32>, page: &Page) -> Vec<u8> {
        let below = |bound: i32, id: i32| bound == 0 || id < bound;
        let of_topic = |d: &Document| topic.is_none_or(|t| d.topic_id == i64::from(t));
        let count = self.documents.values().filter(|d| of_topic(d)).count();
        let found: Vec<_> = self
            .documents
            .iter()
            .rev()
            .filter(|(&id, d)| {
                of_topic(d)
                    && below(page.offset_id, id)
                    && below(page.max_id, id)
                    && id > page.min_id
            })
            .take(page.limit.clamp(0, 100) as usize)
            .map(|(_, d)| message(d, self.reference))
            .collect();
        self.messages(&found, count)
    }

    fn full_channel(&self) -> Vec<u8> {
        let about = self.group.as_ref().map_or("", |g| g.about.as_str());
        let channel = Reply::new(tl::types::ChannelFull::CONSTRUCTOR_ID)
            .put(&0u32)
            .put(&0u32)
            .put(&GROUP_ID)
            .put(&about.to_string())
            .put(&0i32)
            .put(&0i32)
            .put(&0i32)
            .put(&tl::types::PhotoEmpty::CONSTRUCTOR_ID)
            .put(&0i64)
            .put(&tl::types::PeerNotifySettings::CONSTRUCTOR_ID)
            .put(&0u32)
            .list(&[])
            .put(&self.pts);
        Reply::new(tl::types::messages::ChatFull::CONSTRUCTOR_ID)
            .raw(&channel.0)
            .list(&[self.channel()])
            .list(&[])
            .0
    }
}

/// `count` numbers that say nothing.
fn zeros(reply: Reply, count: usize) -> Reply {
    (0..count).fold(reply, |reply, _| reply.put(&0i32))
}

fn message(document: &Document, reference: u8) -> Vec<u8> {
    let topic = document.topic_id as i32;
    let name = Reply::new(tl::types::DocumentAttributeFilename::CONSTRUCTOR_ID)
        .put(&document.file_name)
        .0;
    let file = Reply::new(tl::types::Document::CONSTRUCTOR_ID)
        .put(&0u32)
        .put(&document.message_id)
        .put(&1i64)
        .put(&vec![reference])
        .put(&1i32)
        .put(&document.mime_type)
        .put(&(document.bytes.len() as i64))
        .put(&HOME_DC)
        .list(&[name]);
    // Flags of the message: reply header, media.
    Reply::new(tl::types::Message::CONSTRUCTOR_ID)
        .put(&(1u32 << 3 | 1 << 9))
        .put(&0u32)
        .put(&(document.message_id as i32))
        .put(&tl::types::PeerChannel::CONSTRUCTOR_ID)
        .put(&GROUP_ID)
        // Flags of the header: forum topic, message replied to.
        .put(&tl::types::MessageReplyHeader::CONSTRUCTOR_ID)
        .put(&(1u32 << 3 | 1 << 4))
        .put(&topic)
        .put(&1i32)
        .put(&document.caption)
        .put(&tl::types::MessageMediaDocument::CONSTRUCTOR_ID)
        .put(&1u32)
        .raw(&file.0)
        .0
}

fn account() -> Vec<u8> {
    // Flags: access hash, self.
    Reply::new(tl::types::User::CONSTRUCTOR_ID)
        .put(&(1u32 | 1 << 10))
        .put(&0u32)
        .put(&1000i64)
        .put(&1i64)
        .0
}

fn full_account() -> Vec<u8> {
    let user = Reply::new(tl::types::UserFull::CONSTRUCTOR_ID)
        .put(&0u32)
        .put(&0u32)
        .put(&1000i64)
        .put(&tl::types::PeerSettings::CONSTRUCTOR_ID)
        .put(&0u32)
        .put(&tl::types::PeerNotifySettings::CONSTRUCTOR_ID)
        .put(&0u32)
        .put(&0i32);
    Reply::new(tl::types::users::UserFull::CONSTRUCTOR_ID)
        .raw(&user.0)
        .list(&[])
        .list(&[account()])
        .0
}

/// One login: the current one.
fn authorizations() -> Vec<u8> {
    let text = "fake".to_string();
    let current = Reply::new(tl::types::Authorization::CONSTRUCTOR_ID)
        .put(&1u32)
        .put(&0i64)
        .put(&text)
        .put(&text)
        .put(&text)
        .put(&1i32)
        .put(&text)
        .put(&text)
        .put(&1i32)
        .put(&1i32)
        .put(&text)
        .put(&text)
        .put(&text);
    Reply::new(tl::types::account::Authorizations::CONSTRUCTOR_ID)
        .put(&180i32)
        .list(&[current.0])
        .0
}

/// The connection's configuration. It names no datacenter, so the client keeps
/// the addresses of its session.
fn config() -> Vec<u8> {
    let reply = Reply::new(tl::types::Config::CONSTRUCTOR_ID)
        .put(&0u32)
        .put(&1i32)
        .put(&i32::MAX)
        .put(&false)
        .put(&HOME_DC)
        .list(&[])
        .put(&String::new());
    // chat_size_max to channels_read_media_period, then the four call times.
    let reply = zeros(reply, 17 + 4).put(&String::new());
    // caption_length_max, message_length_max, webfile_dc_id
    zeros(reply, 3).0
}
