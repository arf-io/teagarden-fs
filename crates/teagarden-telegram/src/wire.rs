//! What every transport sends: a random UUID as the document name and, once a
//! volume's keys are installed, sealed bytes (see `teagarden_core::wire`).
//!
//! Callers keep passing a descriptive label to the upload methods (tests use it
//! to gate and find uploads); no transport ever sends it. Readers keep working
//! on inner-document offsets: a transport with keys installed opens sealed
//! documents on download, including byte ranges, and passes legacy plaintext
//! documents through unchanged so existing volumes stay readable.
//!
//! A transport without keys refuses to upload anything that starts with a
//! plaintext inner format (TGHD, TGFV, TGKU). A command path that forgets to
//! install keys therefore fails instead of publishing cleartext.

use std::collections::HashMap;
use std::future::Future;
use std::io::{self, Read};
use std::sync::{Arc, Mutex, RwLock};

use teagarden_core::wire::{self, WireKeys, WireStream, SEAL_PREFIX_LEN};

use crate::error::{Result, TelegramError};
use crate::transfer::UploadSource;

/// The name every uploaded document carries on the wire: a fresh random UUID,
/// no extension. The caller's label is never sent.
pub fn wire_document_name() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Upper bound on remembered per-message seal classifications.
const STREAM_CACHE_LIMIT: usize = 4096;

/// Installed seal keys plus the per-message classification cache.
#[derive(Default)]
pub struct WireState {
    keys: RwLock<Option<Arc<WireKeys>>>,
    streams: Mutex<HashMap<i64, Option<WireStream>>>,
}

impl WireState {
    /// Install (or replace) the keys for this transport's volume.
    pub fn install(&self, keys: WireKeys) -> Result<()> {
        if !keys.can_open() {
            return Err(TelegramError::Upload(
                "wire seal keys are empty; refusing to install".into(),
            ));
        }
        *self.keys.write().expect("wire keys lock") = Some(Arc::new(keys));
        self.streams.lock().expect("wire stream cache").clear();
        Ok(())
    }

    /// The installed keys, if any.
    pub fn keys(&self) -> Option<Arc<WireKeys>> {
        self.keys.read().expect("wire keys lock").clone()
    }

    /// Bytes to send for an in-memory upload: sealed when keys are installed;
    /// unchanged when none are installed and the bytes are not a plaintext
    /// inner format; otherwise an error.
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
                let sealed = wire::seal(&keys, data)
                    .map_err(|e| TelegramError::Upload(format!("wire seal: {e}")))?;
                Ok(std::borrow::Cow::Owned(sealed))
            }
            None if wire::is_plaintext_object(data) => Err(refuse_plaintext()),
            None => Ok(std::borrow::Cow::Borrowed(data)),
        }
    }

    /// Wrap a streamed upload: seal it, or guard it against plaintext.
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
                Ok(Box::new(SealedSource::new(&keys, source)?))
            }
            None => Ok(Box::new(GuardedSource::new(source))),
        }
    }

    /// Open a complete downloaded document. Documents these keys do not open
    /// (legacy plaintext, or nothing installed) are returned unchanged.
    pub fn open_download(&self, message_id: i64, raw: Vec<u8>) -> Vec<u8> {
        let Some(keys) = self.keys() else {
            return raw;
        };
        match keys.open_prefix(&raw) {
            Some(stream) => {
                let mut inner = raw[SEAL_PREFIX_LEN..].to_vec();
                if stream.apply(0, &mut inner).is_err() {
                    return raw;
                }
                self.remember(message_id, Some(stream));
                inner
            }
            None => {
                self.remember(message_id, None);
                raw
            }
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
        let stream = match self.cached(message_id) {
            Some(known) => known,
            None if offset == 0 => {
                // One request covers the seal prefix and the requested start.
                let want = len.checked_add(SEAL_PREFIX_LEN as u32).ok_or_else(|| {
                    TelegramError::Download("range too large for a sealed document".into())
                })?;
                let mut bytes = raw(0, want).await?;
                let stream = keys.open_prefix(&bytes);
                self.remember(message_id, stream.clone());
                return Ok(match stream {
                    Some(stream) => {
                        let mut inner = bytes.split_off(SEAL_PREFIX_LEN.min(bytes.len()));
                        stream
                            .apply(0, &mut inner)
                            .map_err(|e| TelegramError::Download(e.to_string()))?;
                        inner
                    }
                    None => {
                        bytes.truncate(len as usize);
                        bytes
                    }
                });
            }
            None => {
                let prefix = raw(0, SEAL_PREFIX_LEN as u32).await?;
                let stream = keys.open_prefix(&prefix);
                self.remember(message_id, stream.clone());
                stream
            }
        };
        match stream {
            Some(stream) => {
                let start = offset.checked_add(SEAL_PREFIX_LEN as u64).ok_or_else(|| {
                    TelegramError::Download("range offset overflows a sealed document".into())
                })?;
                // Check the range before fetching anything.
                if !WireStream::range_fits(offset, u64::from(len)) {
                    return Err(TelegramError::Download(
                        "range is beyond any sealed document".into(),
                    ));
                }
                let mut bytes = raw(start, len).await?;
                stream
                    .apply(offset, &mut bytes)
                    .map_err(|e| TelegramError::Download(e.to_string()))?;
                Ok(bytes)
            }
            None => raw(offset, len).await,
        }
    }

    /// Tail reads serve the block device, whose segments are never sealed.
    pub fn check_tail_read(&self) -> Result<()> {
        if self.keys().is_some() {
            return Err(TelegramError::Download(
                "tail reads are not available on a transport carrying sealed documents".into(),
            ));
        }
        Ok(())
    }

    fn cached(&self, message_id: i64) -> Option<Option<WireStream>> {
        self.streams
            .lock()
            .expect("wire stream cache")
            .get(&message_id)
            .cloned()
    }

    /// Drop what is known about a message's seal, for a message whose bytes
    /// were replaced.
    pub fn forget(&self, message_id: i64) {
        self.streams
            .lock()
            .expect("wire stream cache")
            .remove(&message_id);
    }

    fn remember(&self, message_id: i64, stream: Option<WireStream>) {
        let mut streams = self.streams.lock().expect("wire stream cache");
        if streams.len() >= STREAM_CACHE_LIMIT && !streams.contains_key(&message_id) {
            streams.clear();
        }
        streams.insert(message_id, stream);
    }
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
    position: u64,
}

impl<'a> SealedSource<'a> {
    /// Seal `inner` with `keys`.
    pub fn new(keys: &WireKeys, inner: &'a mut (dyn UploadSource + 'a)) -> Result<Self> {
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
        Ok(Self {
            inner,
            prefix,
            stream,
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
        if self.position < prefix_len {
            let start = self.position as usize;
            let n = out.len().min(SEAL_PREFIX_LEN - start);
            out[..n].copy_from_slice(&self.prefix[start..start + n]);
            self.position += n as u64;
            return Ok(n);
        }
        let n = self.inner.read(out)?;
        self.stream
            .apply(self.position - prefix_len, &mut out[..n])
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.position += n as u64;
        Ok(n)
    }
}

impl UploadSource for SealedSource<'_> {
    fn size(&self) -> u64 {
        self.inner.size() + SEAL_PREFIX_LEN as u64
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

/// A streamed upload on a transport without keys: passes bytes through, but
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

    #[test]
    fn names_are_uuids_without_extension() {
        let name = wire_document_name();
        assert!(uuid::Uuid::parse_str(&name).is_ok(), "{name}");
        assert!(!name.contains('.'));
        assert_ne!(name, wire_document_name());
    }

    #[test]
    fn without_keys_plaintext_formats_are_refused_and_opaque_bytes_pass() {
        let state = WireState::default();
        assert!(state.prepare_upload(b"TGFV\x03\x00rest").is_err());
        assert!(state.prepare_upload(b"TGHD\x02\x00{}").is_err());
        assert!(state.prepare_upload(b"TGKU....").is_err());
        assert_eq!(&*state.prepare_upload(&[9u8; 40]).unwrap(), &[9u8; 40][..]);
    }

    #[test]
    fn streamed_seal_matches_buffer_open_and_is_deterministic() {
        let inner: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let state = WireState::default();
        state.install(keys()).unwrap();
        let read_all = |source: &mut SliceSource<'_>| {
            let mut sealed = SealedSource::new(&keys(), source).unwrap();
            assert_eq!(sealed.size(), inner.len() as u64 + SEAL_PREFIX_LEN as u64);
            let mut out = Vec::new();
            let mut chunk = vec![0u8; 512 * 1024 + 3];
            loop {
                let n = sealed.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&chunk[..n]);
            }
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
        let sealed = wire::seal(&keys(), &inner).unwrap();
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
    }
}
