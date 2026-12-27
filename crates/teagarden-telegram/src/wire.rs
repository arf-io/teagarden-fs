//! What every transport sends: a random UUID as the document name and, once a
//! volume's keys are installed, sealed bytes (see `teagarden_core::wire`).
//!
//! Callers keep passing a descriptive label to the upload methods (tests use it
//! to gate and find uploads); no transport ever sends it. Readers keep working
//! on inner-document offsets: a transport with keys installed opens sealed
//! documents on download, including byte ranges, and passes legacy plaintext
//! documents through unchanged so existing volumes stay readable.
//!
//! A transport without keys refuses every upload, so a command path that
//! forgets to install them fails instead of publishing what it holds. A caller
//! whose documents cannot be sealed asks for that by name
//! ([`allow_unsealed`](crate::wire::WireState::allow_unsealed)); even then nothing that starts with a
//! plaintext inner format (TGHD, TGFV, TGKU) goes out.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use teagarden_core::wire::{
    self, WireKeys, WireLayout, WireStream, LENGTH_FIELD_LEN, MAX_FRONT_PAD, SEAL_PREFIX_LEN,
};

use crate::error::{Result, TelegramError};
use crate::transfer::UploadSource;

/// MIME type of every uploaded document: what Telegram's apps send for a file
/// whose type they do not recognise.
pub const DOCUMENT_MIME_TYPE: &str = "application/octet-stream";

/// Largest document the Bot API accepts through `sendDocument` (50 MB).
pub const BOT_API_DOCUMENT_LIMIT: u64 = 50 * 1024 * 1024;

/// The name every uploaded document carries on the wire: a fresh random UUID,
/// no extension. The caller's label is never sent.
pub fn wire_document_name() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Upper bound on remembered per-message seal classifications.
const STREAM_CACHE_LIMIT: usize = 4096;

/// How much of each inner document's start is read at once and kept. The headers
/// of file and device records fit; a longer one costs a second request.
const KEPT_HEAD_LEN: u32 = 4 * 1024;

/// Upper bound on kept starts: at most 64 MiB.
const KEPT_HEADS_LIMIT: usize = 16_384;

/// The start of a document as Telegram holds it, so still sealed.
struct KeptHead {
    opened: Option<Opened>,
    /// Stored bytes from the inner document's first byte on.
    bytes: Vec<u8>,
}

/// Kept starts by message, and the order they came in.
#[derive(Default)]
struct KeptHeads {
    heads: HashMap<i64, KeptHead>,
    order: VecDeque<i64>,
}

/// What is known about one sealed message: its keystream and inner length.
#[derive(Clone)]
struct Opened {
    stream: WireStream,
    inner_len: u64,
}

/// What the start of a stored document says about it.
enum Head {
    /// Sealed for these keys, with a verified inner length.
    Sealed(Opened),
    /// Not sealed for these keys. `known` is false when the head was shorter
    /// than a seal head, so a later, complete read may still find a seal.
    Plain { known: bool },
    /// The prefix opens but the length field is cut short or does not verify.
    Damaged,
}

impl Head {
    /// The classification to cache, if the head settles it.
    fn cacheable(&self) -> Option<Option<Opened>> {
        match self {
            Head::Sealed(opened) => Some(Some(opened.clone())),
            Head::Plain { known: true } => Some(None),
            Head::Plain { known: false } | Head::Damaged => None,
        }
    }
}

/// Classify a document by the bytes at its start.
fn open_head(keys: &WireKeys, head: &[u8]) -> Head {
    let Some(stream) = keys.open_prefix(head) else {
        return Head::Plain {
            known: head.len() >= SEAL_PREFIX_LEN + LENGTH_FIELD_LEN as usize,
        };
    };
    match head
        .get(SEAL_PREFIX_LEN..)
        .map(|field| stream.inner_len(field))
    {
        Some(Ok(inner_len)) => Head::Sealed(Opened { stream, inner_len }),
        _ => Head::Damaged,
    }
}

fn damaged() -> TelegramError {
    TelegramError::Download(
        "a sealed document is truncated or its length field does not verify".into(),
    )
}

fn short_read() -> TelegramError {
    TelegramError::Download("a sealed document returned fewer bytes than it holds".into())
}

/// Bytes at the start of a sealed document that hold the prefix, the length
/// field and the largest front padding.
const HEAD_LEN: u64 = SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN + MAX_FRONT_PAD;

/// Installed seal keys plus the per-message classification cache.
#[derive(Default)]
pub struct WireState {
    keys: RwLock<Option<Arc<WireKeys>>>,
    /// Without keys: whether the caller asked to send documents as they are.
    unsealed: AtomicBool,
    streams: Mutex<HashMap<i64, Option<Opened>>>,
    /// The transport's document size limit; `None` follows the user-session
    /// limits (`wire::default_document_cap`).
    cap: Option<u64>,
    /// Starts of documents, for a transport where each read costs a round trip.
    kept: Option<Mutex<KeptHeads>>,
}

impl WireState {
    /// State for a transport that reads over a network: the start of a document is
    /// read once, with a fixed length, and later reads of it are answered from
    /// memory. The caller reports replaced and deleted messages with
    /// [`WireState::forget`].
    pub fn keeping_heads() -> Self {
        Self {
            kept: Some(Mutex::default()),
            ..Self::default()
        }
    }

    /// State for a transport whose documents may not exceed `cap` bytes.
    pub fn with_document_cap(cap: u64) -> Self {
        Self {
            cap: Some(cap),
            ..Self::default()
        }
    }

    fn cap_for(&self, inner_len: u64) -> u64 {
        self.cap
            .unwrap_or_else(|| wire::default_document_cap(inner_len))
    }

    /// Install (or replace) the keys for this transport's volume.
    /// The same keys again change nothing, and what was read with them stays known.
    pub fn install(&self, keys: WireKeys) -> Result<()> {
        if !keys.can_open() {
            return Err(TelegramError::Upload(
                "wire seal keys are empty; refusing to install".into(),
            ));
        }
        let mut installed = self.keys.write().expect("wire keys lock");
        if installed.as_ref().is_some_and(|old| old.same_as(&keys)) {
            return Ok(());
        }
        *installed = Some(Arc::new(keys));
        drop(installed);
        self.streams.lock().expect("wire stream cache").clear();
        if let Some(kept) = &self.kept {
            *kept.lock().expect("kept heads") = KeptHeads::default();
        }
        Ok(())
    }

    /// The installed keys, if any.
    pub fn keys(&self) -> Option<Arc<WireKeys>> {
        self.keys.read().expect("wire keys lock").clone()
    }

    /// Let documents go out as they are while no keys are installed, except
    /// the plaintext inner formats. For documents that are ciphertext already
    /// and whose readers cannot open a seal: their exact sizes show.
    pub fn allow_unsealed(&self) {
        self.unsealed.store(true, Ordering::SeqCst);
    }

    /// Take the permission back, for tests of who asks for it.
    #[cfg(any(test, feature = "test-util"))]
    pub fn refuse_unsealed(&self) {
        self.unsealed.store(false, Ordering::SeqCst);
    }

    fn check_unsealed_allowed(&self) -> Result<()> {
        if self.unsealed.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(refuse_unsealed())
        }
    }

    /// Bytes to send for an in-memory upload: sealed when keys are installed.
    /// Without keys an error, unless the caller asked for unsealed uploads and
    /// the bytes are not a plaintext inner format; then they are unchanged.
    pub fn prepare_upload<'a>(&self, data: &'a [u8]) -> Result<std::borrow::Cow<'a, [u8]>> {
        match self.keys() {
            Some(keys) => {
                if !keys.can_seal() {
                    return Err(TelegramError::Upload(
                        "this computer has only opening keys for the volume's wire seal and \
                         cannot publish; run `teagarden volume seal VOLUME`"
                            .into(),
                    ));
                }
                let sealed = wire::seal(&keys, data, self.cap_for(data.len() as u64))
                    .map_err(|e| TelegramError::Upload(format!("wire seal: {e}")))?;
                Ok(std::borrow::Cow::Owned(sealed))
            }
            None => {
                self.check_unsealed_allowed()?;
                if wire::is_plaintext_object(data) {
                    return Err(refuse_plaintext());
                }
                Ok(std::borrow::Cow::Borrowed(data))
            }
        }
    }

    /// Wrap a streamed upload: seal it, or, if the caller asked for unsealed
    /// uploads, guard it against plaintext.
    pub fn prepare_source<'a>(
        &self,
        source: &'a mut (dyn UploadSource + 'a),
    ) -> Result<Box<dyn UploadSource + 'a>> {
        match self.keys() {
            Some(keys) => {
                // Parts an earlier, unsealed attempt acknowledged are
                // plaintext on Telegram's side: the source restarts first.
                source
                    .begin_sealed()
                    .map_err(|e| TelegramError::Upload(format!("prepare sealed upload: {e}")))?;
                let cap = self.cap_for(source.size());
                Ok(Box::new(SealedSource::new(&keys, source, cap)?))
            }
            None => {
                self.check_unsealed_allowed()?;
                Ok(Box::new(GuardedSource::new(source)))
            }
        }
    }

    /// Open a complete downloaded document. Documents these keys do not open
    /// (legacy plaintext, or nothing installed) are returned unchanged.
    pub fn open_download(&self, message_id: i64, raw: Vec<u8>) -> Vec<u8> {
        let Some(keys) = self.keys() else {
            return raw;
        };
        let head = open_head(&keys, &raw);
        if let Some(known) = head.cacheable() {
            self.remember(message_id, known);
        }
        match head {
            Head::Sealed(opened) => {
                let start = opened.stream.inner_start();
                let inner = start.checked_add(opened.inner_len).and_then(|end| {
                    raw.get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
                });
                // A truncated document is returned as it is; its inner
                // format's own authentication rejects it.
                let Some(inner) = inner else { return raw };
                let mut inner = inner.to_vec();
                if opened.stream.apply(0, &mut inner).is_err() {
                    return raw;
                }
                inner
            }
            // A damaged sealed document is returned as it is; its inner
            // format's own authentication rejects it.
            Head::Plain { .. } | Head::Damaged => raw,
        }
    }

    /// Read inner bytes `[offset, offset + len)` through `raw`, a reader of the
    /// stored document's bytes.
    pub async fn read_range<F, Fut>(
        &self,
        message_id: i64,
        offset: u64,
        len: u32,
        raw: F,
    ) -> Result<Vec<u8>>
    where
        F: Fn(u64, u32) -> Fut,
        Fut: Future<Output = Result<Vec<u8>>>,
    {
        let Some(keys) = self.keys() else {
            return raw(offset, len).await;
        };
        if let Some(inner) = self.kept_bytes(message_id, offset, len)? {
            return Ok(inner);
        }
        let opened = match self.cached(message_id) {
            Some(known) => known,
            None if offset == 0 => {
                // One request covers the prefix, the length field, the largest
                // front padding and the requested start. Where starts are kept
                // it has one length for all, which says nothing about the
                // length of a header, and so of a path.
                let start = match self.kept {
                    Some(_) => len.max(KEPT_HEAD_LEN),
                    None => len,
                };
                let want = u32::try_from(HEAD_LEN)
                    .ok()
                    .and_then(|head| start.checked_add(head))
                    .ok_or_else(|| {
                        TelegramError::Download("range too large for a sealed document".into())
                    })?;
                let mut bytes = raw(0, want).await?;
                let head = open_head(&keys, &bytes);
                if let Some(known) = head.cacheable() {
                    self.keep(message_id, known.clone(), &bytes);
                    self.remember(message_id, known);
                }
                return match head {
                    Head::Sealed(opened) => {
                        let start = opened.stream.inner_start() as usize;
                        let take = (len as u64).min(opened.inner_len) as usize;
                        let mut inner = bytes
                            .get(start..start + take)
                            .ok_or_else(short_read)?
                            .to_vec();
                        opened
                            .stream
                            .apply(0, &mut inner)
                            .map_err(|e| TelegramError::Download(e.to_string()))?;
                        Ok(inner)
                    }
                    Head::Plain { .. } => {
                        bytes.truncate(len as usize);
                        Ok(bytes)
                    }
                    Head::Damaged => Err(damaged()),
                };
            }
            None => {
                let bytes = raw(0, (SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN) as u32).await?;
                let head = open_head(&keys, &bytes);
                if let Some(known) = head.cacheable() {
                    self.remember(message_id, known);
                }
                match head {
                    Head::Sealed(opened) => Some(opened),
                    Head::Plain { .. } => None,
                    Head::Damaged => return Err(damaged()),
                }
            }
        };
        match opened {
            Some(opened) => {
                // Check the range before fetching anything.
                if !WireStream::range_fits(offset, u64::from(len)) {
                    return Err(TelegramError::Download(
                        "range is beyond any sealed document".into(),
                    ));
                }
                // Bytes past the inner document are padding: a read there
                // ends where the document ends, as on an unsealed one.
                if offset >= opened.inner_len {
                    return Ok(Vec::new());
                }
                let len = u64::from(len).min(opened.inner_len - offset) as u32;
                let start = opened
                    .stream
                    .inner_start()
                    .checked_add(offset)
                    .ok_or_else(damaged)?;
                let mut bytes = raw(start, len).await?;
                if bytes.len() < len as usize {
                    return Err(short_read());
                }
                opened
                    .stream
                    .apply(offset, &mut bytes)
                    .map_err(|e| TelegramError::Download(e.to_string()))?;
                Ok(bytes)
            }
            None => raw(offset, len).await,
        }
    }

    /// Read the last `len` inner bytes of a document (fewer if it is
    /// shorter), through `range`, a reader of stored bytes, or `tail`, a reader
    /// of the stored document's last bytes. A sealed document's tail is its
    /// inner end, found through the stored inner length, not its padding.
    /// Documents these keys do not open are read with `tail` unchanged.
    pub async fn read_tail<R, RFut, T, TFut>(
        &self,
        message_id: i64,
        len: u32,
        range: R,
        tail: T,
    ) -> Result<Vec<u8>>
    where
        R: Fn(u64, u32) -> RFut,
        RFut: std::future::Future<Output = Result<Vec<u8>>>,
        T: FnOnce(u32) -> TFut,
        TFut: std::future::Future<Output = Result<Vec<u8>>>,
    {
        let Some(keys) = self.keys() else {
            return tail(len).await;
        };
        let opened = match self.cached(message_id) {
            Some(known) => known,
            None => {
                let bytes = range(0, (SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN) as u32).await?;
                let head = open_head(&keys, &bytes);
                if let Some(known) = head.cacheable() {
                    self.remember(message_id, known);
                }
                match head {
                    Head::Sealed(opened) => Some(opened),
                    Head::Plain { .. } => None,
                    Head::Damaged => return Err(damaged()),
                }
            }
        };
        let Some(opened) = opened else {
            return tail(len).await;
        };
        let take = u64::from(len).min(opened.inner_len);
        let offset = opened.inner_len - take;
        if !WireStream::range_fits(offset, take) {
            return Err(damaged());
        }
        let start = opened
            .stream
            .inner_start()
            .checked_add(offset)
            .ok_or_else(damaged)?;
        let mut bytes = range(start, take as u32).await?;
        if bytes.len() as u64 != take {
            return Err(short_read());
        }
        opened
            .stream
            .apply(offset, &mut bytes)
            .map_err(|e| TelegramError::Download(e.to_string()))?;
        Ok(bytes)
    }

    fn cached(&self, message_id: i64) -> Option<Option<Opened>> {
        self.streams
            .lock()
            .expect("wire stream cache")
            .get(&message_id)
            .cloned()
    }

    /// Whether a message this transport has read opened under the installed
    /// keys: `Some(true)` for a sealed document, `Some(false)` for one the
    /// keys do not open (legacy plaintext, or sealed for another volume),
    /// `None` when it was not read or the head did not settle it.
    pub fn was_sealed(&self, message_id: i64) -> Option<bool> {
        self.cached(message_id).map(|opened| opened.is_some())
    }

    /// Drop what is known about a message's seal, for a message whose bytes
    /// were replaced.
    pub fn forget(&self, message_id: i64) {
        self.streams
            .lock()
            .expect("wire stream cache")
            .remove(&message_id);
        if let Some(kept) = &self.kept {
            kept.lock().expect("kept heads").heads.remove(&message_id);
        }
    }

    /// Keep the start of a document whose stored bytes begin with `stored`.
    fn keep(&self, message_id: i64, opened: Option<Opened>, stored: &[u8]) {
        let Some(kept) = &self.kept else { return };
        let start = opened
            .as_ref()
            .map_or(0, |opened| opened.stream.inner_start() as usize);
        let Some(bytes) = stored.get(start..) else {
            return;
        };
        let bytes = bytes[..bytes.len().min(KEPT_HEAD_LEN as usize)].to_vec();
        let mut kept = kept.lock().expect("kept heads");
        while kept.order.len() >= KEPT_HEADS_LIMIT {
            if let Some(oldest) = kept.order.pop_front() {
                kept.heads.remove(&oldest);
            }
        }
        let head = KeptHead { opened, bytes };
        kept.heads.insert(message_id, head);
        kept.order.push_back(message_id);
    }

    /// Inner bytes `[offset, offset + len)`, if the kept start holds all of them.
    fn kept_bytes(&self, message_id: i64, offset: u64, len: u32) -> Result<Option<Vec<u8>>> {
        let Some(kept) = &self.kept else {
            return Ok(None);
        };
        let (opened, inner) = {
            let kept = kept.lock().expect("kept heads");
            let Some(head) = kept.heads.get(&message_id) else {
                return Ok(None);
            };
            let mut end = offset.saturating_add(u64::from(len));
            if let Some(opened) = &head.opened {
                end = end.min(opened.inner_len);
            }
            let range = (offset.min(end) as usize)..(end as usize);
            let Some(inner) = head.bytes.get(range) else {
                return Ok(None);
            };
            (head.opened.clone(), inner.to_vec())
        };
        let mut inner = inner;
        if let Some(opened) = &opened {
            opened
                .stream
                .apply(offset, &mut inner)
                .map_err(|e| TelegramError::Download(e.to_string()))?;
        }
        // The classification has a bound of its own and may be gone.
        self.remember(message_id, opened);
        Ok(Some(inner))
    }

    fn remember(&self, message_id: i64, stream: Option<Opened>) {
        let mut streams = self.streams.lock().expect("wire stream cache");
        if streams.len() >= STREAM_CACHE_LIMIT && !streams.contains_key(&message_id) {
            streams.clear();
        }
        streams.insert(message_id, stream);
    }
}

fn refuse_unsealed() -> TelegramError {
    TelegramError::Upload(
        "refusing to upload an unsealed document: this volume's wire seal keys are not \
         installed (run `teagarden volume seal` for a volume created before sealing)"
            .into(),
    )
}

fn refuse_plaintext() -> TelegramError {
    TelegramError::Upload(
        "refusing to upload a plaintext-framed document: this volume's wire seal keys are \
         not installed (run `teagarden volume seal` for a volume created before sealing)"
            .into(),
    )
}

/// A streamed upload with the seal prefix in front and the body keystream
/// applied. The nonce is derived from the source's durable upload and
/// publication ids, so a resumed upload produces byte-identical parts.
pub struct SealedSource<'a> {
    inner: &'a mut (dyn UploadSource + 'a),
    prefix: [u8; SEAL_PREFIX_LEN],
    stream: WireStream,
    layout: WireLayout,
    position: u64,
}

impl<'a> SealedSource<'a> {
    /// Seal `inner` with `keys`, padded within `cap` bytes.
    pub fn new(keys: &WireKeys, inner: &'a mut (dyn UploadSource + 'a), cap: u64) -> Result<Self> {
        if !keys.can_seal() {
            return Err(TelegramError::Upload(
                "this computer has only opening keys for the volume's wire seal and \
                 cannot publish; run `teagarden volume seal VOLUME`"
                    .into(),
            ));
        }
        let mut seed = Vec::with_capacity(24);
        seed.extend_from_slice(&inner.upload_id().to_le_bytes());
        seed.extend_from_slice(&inner.publication_id().to_le_bytes());
        seed.extend_from_slice(&inner.size().to_le_bytes());
        let prefix = keys
            .seal_prefix(&seed)
            .map_err(|e| TelegramError::Upload(format!("wire seal: {e}")))?;
        let stream = keys
            .open_prefix(&prefix)
            .ok_or_else(|| TelegramError::Upload("wire seal prefix does not open".into()))?;
        let layout = stream
            .layout(inner.size(), cap)
            .map_err(|e| TelegramError::Upload(format!("wire seal: {e}")))?;
        Ok(Self {
            inner,
            prefix,
            stream,
            layout,
            position: 0,
        })
    }
}

impl Read for SealedSource<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let prefix_len = SEAL_PREFIX_LEN as u64;
        if self.position >= self.layout.total_len() {
            return Ok(0);
        }
        if self.position < prefix_len {
            let start = self.position as usize;
            let n = out.len().min(SEAL_PREFIX_LEN - start);
            out[..n].copy_from_slice(&self.prefix[start..start + n]);
            self.position += n as u64;
            return Ok(n);
        }
        let seal_err = |e: teagarden_core::error::CoreError| io::Error::other(e.to_string());
        // Body regions: length field, front padding, inner, back padding.
        let body = self.position - prefix_len;
        let inner_from = LENGTH_FIELD_LEN + self.layout.front;
        let inner_to = inner_from + self.layout.inner;
        let body_end = inner_to + self.layout.back;
        let n = if body < LENGTH_FIELD_LEN {
            let field = self
                .stream
                .length_field(self.layout.inner)
                .map_err(seal_err)?;
            let from = body as usize;
            let n = out.len().min(field.len() - from);
            out[..n].copy_from_slice(&field[from..from + n]);
            n
        } else if (inner_from..inner_to).contains(&body) {
            let room = out.len().min((inner_to - body) as usize);
            let n = self.inner.read(&mut out[..room])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upload source ended before its declared size",
                ));
            }
            self.stream
                .apply_body(body, &mut out[..n])
                .map_err(seal_err)?;
            n
        } else {
            // Padding: keystream over zeros.
            let region_end = if body < inner_from {
                inner_from
            } else {
                body_end
            };
            let n = out.len().min((region_end - body) as usize);
            out[..n].fill(0);
            self.stream
                .apply_body(body, &mut out[..n])
                .map_err(seal_err)?;
            n
        };
        self.position += n as u64;
        Ok(n)
    }
}

impl UploadSource for SealedSource<'_> {
    fn size(&self) -> u64 {
        self.layout.total_len()
    }
    fn upload_id(&self) -> i64 {
        self.inner.upload_id()
    }
    fn publication_id(&self) -> i64 {
        self.inner.publication_id()
    }
    fn acknowledged(&self, part: usize) -> bool {
        self.inner.acknowledged(part)
    }
    fn acknowledge(&mut self, part: usize) -> io::Result<()> {
        self.inner.acknowledge(part)
    }
    fn local_write_meter(&self) -> Option<Arc<crate::transfer::LocalWriteStats>> {
        self.inner.local_write_meter()
    }
}

/// A streamed upload the caller asked to send unsealed: passes bytes through, but
/// fails the upload if they start with a plaintext inner format.
pub struct GuardedSource<'a> {
    inner: &'a mut (dyn UploadSource + 'a),
    head: Vec<u8>,
    checked: bool,
}

impl<'a> GuardedSource<'a> {
    /// Guard `inner`.
    pub fn new(inner: &'a mut (dyn UploadSource + 'a)) -> Self {
        Self {
            inner,
            head: Vec::with_capacity(4),
            checked: false,
        }
    }
}

impl Read for GuardedSource<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        if !self.checked {
            let take = (4 - self.head.len()).min(n);
            self.head.extend_from_slice(&out[..take]);
            if self.head.len() == 4 || n == 0 {
                self.checked = true;
                if wire::is_plaintext_object(&self.head) {
                    return Err(io::Error::other(refuse_plaintext().to_string()));
                }
            }
        }
        Ok(n)
    }
}

impl UploadSource for GuardedSource<'_> {
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn upload_id(&self) -> i64 {
        self.inner.upload_id()
    }
    fn publication_id(&self) -> i64 {
        self.inner.publication_id()
    }
    fn acknowledged(&self, part: usize) -> bool {
        self.inner.acknowledged(part)
    }
    fn acknowledge(&mut self, part: usize) -> io::Result<()> {
        self.inner.acknowledge(part)
    }
    fn local_write_meter(&self) -> Option<Arc<crate::transfer::LocalWriteStats>> {
        self.inner.local_write_meter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::SliceSource;

    fn keys() -> WireKeys {
        WireKeys::new(Some([1; 32]), Some([2; 32]), None, Some([4; 32]))
    }

    #[tokio::test]
    async fn a_kept_start_answers_what_a_read_would() {
        let inner: Vec<u8> = (0..60_000u32).map(|i| (i * 7 % 253) as u8).collect();
        let sealed = wire::seal(&keys(), &inner, wire::default_document_cap(60_000)).unwrap();
        for stored in [sealed, inner.clone()] {
            let keeping = WireState::keeping_heads();
            keeping.install(keys()).unwrap();
            let asked = std::cell::RefCell::new(Vec::new());
            let raw = |offset: u64, len: u32| {
                asked.borrow_mut().push((offset, len));
                let start = (offset as usize).min(stored.len());
                let end = (start + len as usize).min(stored.len());
                let bytes = stored[start..end].to_vec();
                async move { Ok(bytes) }
            };
            let whole = KEPT_HEAD_LEN;
            for (offset, len) in [(0, 4), (0, 34), (0, 2000), (500, 100), (0, whole)] {
                let read = keeping.read_range(1, offset, len, raw).await.unwrap();
                let offset = offset as usize;
                assert_eq!(read, inner[offset..offset + len as usize]);
            }
            // One read, of one length for all documents.
            assert_eq!(*asked.borrow(), [(0, HEAD_LEN as u32 + KEPT_HEAD_LEN)]);
            // What lies behind the start is read, and so is the end.
            let read = keeping.read_range(1, 4000, 1000, raw).await.unwrap();
            assert_eq!(read, inner[4000..5000]);
            assert_eq!(asked.borrow().len(), 2);
            // The seal is known as long as the start is.
            let sealed = keeping.was_sealed(1);
            keeping.streams.lock().unwrap().clear();
            keeping.read_range(1, 0, 4, raw).await.unwrap();
            assert_eq!(keeping.was_sealed(1), sealed);
            assert_eq!(asked.borrow().len(), 2);
            // Another document in the message is read anew.
            keeping.forget(1);
            assert_eq!(keeping.was_sealed(1), None);
            keeping.read_range(1, 0, 4, raw).await.unwrap();
            assert_eq!(asked.borrow().len(), 3);
        }
    }

    #[tokio::test]
    async fn only_other_keys_make_a_start_be_read_again() {
        let stored = wire::seal(&keys(), b"inner", wire::default_document_cap(5)).unwrap();
        let state = WireState::keeping_heads();
        let asked = std::cell::Cell::new(0);
        let raw = |offset: u64, len: u32| {
            asked.set(asked.get() + 1);
            let start = (offset as usize).min(stored.len());
            let end = (start + len as usize).min(stored.len());
            let bytes = stored[start..end].to_vec();
            async move { Ok(bytes) }
        };
        for _ in 0..3 {
            state.install(keys()).unwrap();
            assert_eq!(state.read_range(1, 0, 5, raw).await.unwrap(), b"inner");
        }
        assert_eq!(asked.get(), 1);
        // These keys do not open the document, so it is read again and stays shut.
        let others = WireKeys::new(Some([7; 32]), Some([8; 32]), None, Some([9; 32]));
        state.install(others).unwrap();
        assert_ne!(state.read_range(1, 0, 5, raw).await.unwrap(), b"inner");
        assert_eq!(asked.get(), 2);
        assert_eq!(state.was_sealed(1), Some(false));
    }

    #[test]
    fn kept_starts_have_a_bound() {
        let state = WireState::keeping_heads();
        for id in 0..KEPT_HEADS_LIMIT as i64 + 3 {
            state.keep(id, None, b"start");
        }
        let kept = state.kept.as_ref().unwrap().lock().unwrap();
        assert_eq!(kept.heads.len(), KEPT_HEADS_LIMIT);
        assert!(!kept.heads.contains_key(&2) && kept.heads.contains_key(&3));
    }

    #[test]
    fn names_are_uuids_without_extension() {
        let name = wire_document_name();
        assert!(uuid::Uuid::parse_str(&name).is_ok(), "{name}");
        assert!(!name.contains('.'));
        assert_ne!(name, wire_document_name());
    }

    #[test]
    fn without_keys_everything_is_refused_until_the_caller_asks() {
        let state = WireState::default();
        let opaque = [9u8; 40];
        assert!(state.prepare_upload(&opaque).is_err());
        assert!(state
            .prepare_source(&mut SliceSource::new(&opaque))
            .is_err());

        state.allow_unsealed();
        assert_eq!(&*state.prepare_upload(&opaque).unwrap(), &opaque[..]);
        let mut sent = Vec::new();
        let mut source = SliceSource::new(&opaque);
        let mut source = state.prepare_source(&mut source).unwrap();
        source.read_to_end(&mut sent).unwrap();
        assert_eq!(sent, opaque);

        // Asking opens no way for the formats that hold readable framing, and
        // keys that arrive later seal all the same.
        assert!(state.prepare_upload(b"TGFV\x03\x00rest").is_err());
        assert!(state.prepare_upload(b"TGHD\x02\x00{}").is_err());
        assert!(state.prepare_upload(b"TGKU....").is_err());
        state.install(keys()).unwrap();
        assert_ne!(&*state.prepare_upload(&opaque).unwrap(), &opaque[..]);
    }

    #[test]
    fn streamed_seal_matches_buffer_open_and_is_deterministic() {
        let inner: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let state = WireState::default();
        state.install(keys()).unwrap();
        let read_all = |source: &mut SliceSource<'_>| {
            let mut sealed = SealedSource::new(&keys(), source, wire::MAX_DOCUMENT_LEN).unwrap();
            let size = sealed.size();
            let least = inner.len() as u64 + SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN;
            assert!(size >= least + wire::MIN_TOTAL_PAD, "{size}");
            assert!(size <= wire::max_sealed_len(inner.len() as u64), "{size}");
            let mut out = Vec::new();
            let mut chunk = vec![0u8; 512 * 1024 + 3];
            loop {
                let n = sealed.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(out.len() as u64, size);
            out
        };
        let mut source = SliceSource::new(&inner);
        let first = read_all(&mut source);
        // Same durable ids give the same bytes (resumed uploads).
        let mut again = SliceSource::with_ids(&inner, source.upload_id(), source.publication_id());
        assert_eq!(read_all(&mut again), first);
        assert_eq!(state.open_download(7, first.clone()), inner);
        assert!(!wire::is_plaintext_object(&first));
    }

    #[test]
    fn guarded_source_fails_on_plaintext_head() {
        let doc = b"TGFV\x03\x00 body".to_vec();
        let mut source = SliceSource::new(&doc);
        let mut guarded = GuardedSource::new(&mut source);
        let mut out = [0u8; 64];
        assert!(guarded.read(&mut out).is_err());
        let opaque = vec![0x55u8; 100];
        let mut source = SliceSource::new(&opaque);
        let mut guarded = GuardedSource::new(&mut source);
        assert_eq!(guarded.read(&mut out).unwrap(), 64);
    }

    #[tokio::test]
    async fn range_reads_open_sealed_and_pass_legacy_documents() {
        let inner: Vec<u8> = (0..20_000u32).map(|i| (i * 13) as u8).collect();
        let sealed = wire::seal(&keys(), &inner, wire::MAX_DOCUMENT_LEN).unwrap();
        let legacy = b"TGFV\x03\x00legacy body".to_vec();
        let state = WireState::default();
        state.install(keys()).unwrap();
        let reader = |doc: Vec<u8>| {
            move |offset: u64, len: u32| {
                let doc = doc.clone();
                async move {
                    let start = (offset as usize).min(doc.len());
                    let end = (start + len as usize).min(doc.len());
                    Ok(doc[start..end].to_vec())
                }
            }
        };
        let head = state
            .read_range(1, 0, 4, reader(sealed.clone()))
            .await
            .unwrap();
        assert_eq!(head, inner[..4]);
        for (offset, len) in [(0u64, 20_000u32), (5, 100), (19_990, 50)] {
            let got = state
                .read_range(1, offset, len, reader(sealed.clone()))
                .await
                .unwrap();
            let end = (offset as usize + len as usize).min(inner.len());
            assert_eq!(got, inner[offset as usize..end]);
        }
        assert_eq!(
            state
                .read_range(2, 0, 4, reader(legacy.clone()))
                .await
                .unwrap(),
            b"TGFV"
        );
        assert_eq!(
            state
                .read_range(2, 6, 6, reader(legacy.clone()))
                .await
                .unwrap(),
            b"legacy"
        );
        assert_eq!(state.open_download(3, legacy.clone()), legacy);

        // A first read at a nonzero offset opens the head, then reads the range.
        for (id, offset) in [(4i64, 777u64), (5, 19_999), (6, 0)] {
            let got = state
                .read_range(id, offset, 10, reader(sealed.clone()))
                .await
                .unwrap();
            let end = (offset as usize + 10).min(inner.len());
            assert_eq!(got, inner[offset as usize..end]);
        }
        // Past the inner end there is nothing, not padding.
        assert!(state
            .read_range(1, 20_000, 10, reader(sealed.clone()))
            .await
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_capped_transport_never_sends_more_than_its_limit() {
        let cap = 100_000u64;
        let state = WireState::with_document_cap(cap);
        state.install(keys()).unwrap();
        let near = vec![7u8; (cap - wire::SEAL_RESERVED_LEN) as usize];
        for _ in 0..20 {
            let sealed = state.prepare_upload(&near).unwrap();
            assert!(sealed.len() as u64 <= cap, "{}", sealed.len());
            assert_eq!(state.open_download(9, sealed.into_owned()), near);
        }
        let over = vec![7u8; cap as usize];
        assert!(state.prepare_upload(&over).is_err());
    }
    #[tokio::test]
    async fn tail_reads_return_the_inner_end_of_sealed_documents() {
        let inner: Vec<u8> = (0..30_000u32).map(|i| (i * 7) as u8).collect();
        let sealed = wire::seal(&keys(), &inner, wire::MAX_DOCUMENT_LEN).unwrap();
        let legacy: Vec<u8> = (0..5_000u32).map(|i| (i * 3) as u8).collect();
        let state = WireState::default();
        state.install(keys()).unwrap();
        let range = |doc: Vec<u8>| {
            move |offset: u64, len: u32| {
                let doc = doc.clone();
                async move {
                    let start = (offset as usize).min(doc.len());
                    let end = (start + len as usize).min(doc.len());
                    Ok(doc[start..end].to_vec())
                }
            }
        };
        let tail = |doc: Vec<u8>| {
            move |len: u32| async move { Ok(doc[doc.len().saturating_sub(len as usize)..].to_vec()) }
        };
        for (id, len) in [(1i64, 100u32), (1, 4096), (2, 30_000), (3, 1_000_000)] {
            let got = state
                .read_tail(id, len, range(sealed.clone()), tail(sealed.clone()))
                .await
                .unwrap();
            let take = (len as usize).min(inner.len());
            assert_eq!(got, inner[inner.len() - take..], "id {id} len {len}");
        }
        // A document the keys do not open is read as stored.
        let got = state
            .read_tail(9, 64, range(legacy.clone()), tail(legacy.clone()))
            .await
            .unwrap();
        assert_eq!(got, legacy[legacy.len() - 64..]);
        // A sealed document cut short is an error, not padding or a short read.
        let inner_end = keys().open_prefix(&sealed).unwrap().inner_start() as usize + inner.len();
        let cut = sealed[..inner_end - 1].to_vec();
        assert!(state
            .read_tail(10, 64, range(cut.clone()), tail(cut))
            .await
            .is_err());
        // A forged length is an error, never a panic or a read of the padding.
        for bit in [0u8, 7] {
            let mut forged = sealed.clone();
            forged[SEAL_PREFIX_LEN + 7] ^= 1 << bit;
            assert!(state
                .read_tail(20 + i64::from(bit), 64, range(forged.clone()), tail(forged))
                .await
                .is_err());
        }
        // Without keys, tails pass through.
        let plain = WireState::default();
        let got = plain
            .read_tail(1, 8, range(sealed.clone()), tail(sealed.clone()))
            .await
            .unwrap();
        assert_eq!(got, sealed[sealed.len() - 8..]);
    }

    /// A read cut short is never remembered as "not sealed", a forged length
    /// is an error rather than padding or plaintext, and a sealed range that
    /// comes back short is an error.
    #[tokio::test]
    async fn short_and_forged_reads_are_errors_not_plaintext() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let inner: Vec<u8> = (0..20_000u32).map(|i| (i * 11) as u8).collect();
        let sealed = wire::seal(&keys(), &inner, wire::MAX_DOCUMENT_LEN).unwrap();
        let state = WireState::default();
        state.install(keys()).unwrap();

        // The first request returns 50 bytes; later ones are complete.
        let cut_once = Arc::new(AtomicBool::new(true));
        let flaky = |doc: Vec<u8>, cut: Arc<AtomicBool>| {
            move |offset: u64, len: u32| {
                let doc = doc.clone();
                let cut = cut.clone();
                async move {
                    let start = (offset as usize).min(doc.len());
                    let mut end = (start + len as usize).min(doc.len());
                    if cut.swap(false, Ordering::SeqCst) {
                        end = end.min(start + 50);
                    }
                    Ok(doc[start..end].to_vec())
                }
            }
        };
        let first = state
            .read_range(1, 100, 10, flaky(sealed.clone(), cut_once.clone()))
            .await
            .unwrap();
        // Too short to classify: returned as stored, and not remembered.
        assert_eq!(first, sealed[100..110]);
        let second = state
            .read_range(1, 100, 10, flaky(sealed.clone(), cut_once.clone()))
            .await
            .unwrap();
        assert_eq!(second, inner[100..110]);

        // A sealed range that comes back short is an error.
        let cut = Arc::new(AtomicBool::new(false));
        state
            .read_range(2, 0, 4, flaky(sealed.clone(), cut.clone()))
            .await
            .unwrap();
        cut.store(true, Ordering::SeqCst);
        assert!(state
            .read_range(2, 1000, 5000, flaky(sealed.clone(), cut.clone()))
            .await
            .is_err());

        // A forged length field: an error for ranges, the raw bytes (which the
        // inner format rejects) for whole downloads, and never remembered.
        let mut forged = sealed.clone();
        forged[SEAL_PREFIX_LEN] ^= 1;
        let never = Arc::new(AtomicBool::new(false));
        for offset in [0u64, 500] {
            assert!(state
                .read_range(3, offset, 10, flaky(forged.clone(), never.clone()))
                .await
                .is_err());
        }
        assert_eq!(state.open_download(3, forged.clone()), forged);
        assert!(state.cached(3).is_none());
    }
}
