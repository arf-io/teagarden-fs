//! Opaque wire seal for every document a volume stores in Telegram.
//!
//! A sealed document has no plaintext structure: no magic, no version, no
//! volume identifier, no JSON and no length field. Every byte is either a keyed
//! pseudorandom value or ciphertext under a key that only the volume's members
//! and credential holders can derive.
//!
//! ```text
//! offset       length  field
//!      0           24  nonce            keyed BLAKE3(volume key, "nonce" || seed)[..24]
//!     24            8  check            keyed BLAKE3(volume key, "check" || nonce)[..8]
//!     32           32  password wrap    volume key XOR keyed BLAKE3(password key, "password" || nonce)
//!     64           32  recovery wrap    volume key XOR keyed BLAKE3(recovery key, "recovery" || nonce)
//!     96           32  root wrap        volume key XOR keyed BLAKE3(root key, "root" || nonce)
//!    128            8  inner length N   ┐
//!    136            F  front padding    │ (length ‖ zeros ‖ inner ‖ zeros)
//!  136+F            N  inner document   │ XOR XChaCha20(stream key, nonce)
//! 136+F+N           B  back padding     ┘
//! ```
//!
//! `F` and `B` come from keyed BLAKE3(volume key, "pad" || nonce): `F` is
//! uniform in [0, 16 KiB) and depends on nothing else, so a reader that has
//! opened the prefix can seek to any inner offset; the total padding `F + B`
//! is uniform in [16 KiB, 16 KiB + max(64 KiB, N / 8)], cut short only where
//! the document would exceed the transport's size limit.
//!
//! The inner document is one of the existing authenticated formats (TGHD,
//! TGFV, TGKU); the seal adds confidentiality of the framing and nothing else,
//! because every inner format already authenticates its own bytes. A wrap whose
//! key the writer does not have is filled with random bytes, so the layout is
//! the same for every volume.
//!
//! The body keystream is seekable, so a reader can decrypt any byte range of
//! the inner document from the 24-byte nonce plus that range.

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::XChaCha20;
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::kdf::derive_root_key;
use crate::crypto::keys::Argon2Params;
use crate::error::{CoreError, Result};

/// Bytes the seal adds in front of every inner document.
pub const SEAL_PREFIX_LEN: usize = 128;

/// The encrypted inner-length field after the prefix: the length (8 bytes,
/// little-endian) and an 8-byte tag over it, so whoever stores the document
/// cannot change the length unnoticed.
pub const LENGTH_FIELD_LEN: u64 = 16;

/// Front padding is uniform in `[0, MAX_FRONT_PAD)`.
pub const MAX_FRONT_PAD: u64 = 16 * 1024;

/// Least total padding (front plus back) on any document.
pub const MIN_TOTAL_PAD: u64 = 16 * 1024;

/// Smallest sealed size: the lower edge of the first size bucket.
pub const MIN_BUCKET: u64 = 64 * 1024;

/// The size bucket `[low, high)` a document of `inner_len` bytes is drawn
/// from. The edges are a fixed grid, `MIN_BUCKET` and then each edge plus an
/// eighth of it (rounded down), so a sealed size shows which bucket the inner
/// document fell in and nothing finer. The bucket is the first whose lower
/// edge leaves room for the prefix, the length field, the largest front
/// padding and the inner document; every document is padded by at least
/// [`MIN_TOTAL_PAD`].
pub fn size_bucket(inner_len: u64) -> (u64, u64) {
    let need = SEAL_RESERVED_LEN.saturating_add(inner_len);
    let mut low = MIN_BUCKET;
    while low < need {
        low = low.saturating_add(low / 8);
    }
    (low, low.saturating_add(low / 8))
}

/// Bytes the plaintext maxima reserve for the seal: the prefix, the length
/// field and the largest front padding. The back padding is cut to fit.
pub const SEAL_RESERVED_LEN: u64 = SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN + MAX_FRONT_PAD;

/// Largest document an ordinary account can upload (4000 parts of 512 KiB).
pub const MAX_DOCUMENT_LEN: u64 = 2_097_152_000;

/// Largest document a Premium account can upload (8000 parts of 512 KiB).
pub const MAX_PREMIUM_DOCUMENT_LEN: u64 = 4_194_304_000;

/// The document limit for an inner document of `inner_len` bytes on a user
/// session: the ordinary limit when the unpadded document fits under it,
/// otherwise the Premium limit (only Premium accounts send such documents).
pub fn default_document_cap(inner_len: u64) -> u64 {
    if inner_len.saturating_add(SEAL_RESERVED_LEN) <= MAX_DOCUMENT_LEN {
        MAX_DOCUMENT_LEN
    } else {
        MAX_PREMIUM_DOCUMENT_LEN
    }
}

/// The largest sealed size an inner document of `inner_len` bytes can have.
pub fn max_sealed_len(inner_len: u64) -> u64 {
    size_bucket(inner_len).1 - 1
}

const NONCE_LEN: usize = 24;
const CHECK_LEN: usize = 8;
const PASSWORD_WRAP: std::ops::Range<usize> = 32..64;
const RECOVERY_WRAP: std::ops::Range<usize> = 64..96;
const ROOT_WRAP: std::ops::Range<usize> = 96..128;

const PASSWORD_SALT_CONTEXT: &str = "TeaGarden 2026-12-15 wire seal v1 password salt";
const PASSWORD_KEY_CONTEXT: &str = "TeaGarden 2026-12-15 wire seal v1 password key";
const RECOVERY_KEY_CONTEXT: &str = "TeaGarden 2026-12-15 wire seal v1 recovery-slot key";
const ROOT_KEY_CONTEXT: &str = "TeaGarden 2026-12-15 wire seal v1 hierarchy-root key";
const STREAM_KEY_CONTEXT: &str = "TeaGarden 2026-12-15 wire seal v1 stream key";
const DEVICE_VOLUME_KEY_CONTEXT: &str = "TeaGarden 2026-12-15 wire seal v1 device volume key";
const DEVICE_PASSWORD_KEY_CONTEXT: &str = "TeaGarden 2026-12-15 wire seal v1 device password key";
const PAD_LABEL: &[u8] = b"pad";
const LENGTH_LABEL: &[u8] = b"length";

/// Inner formats that must never reach Telegram without a seal.
const PLAINTEXT_MAGICS: [&[u8; 4]; 3] = [b"TGHD", b"TGFV", b"TGKU"];

/// The keys one installation or credential holder has for a volume's seal.
///
/// * `volume` is the random per-volume key. Members hold it; it opens every
///   sealed document directly and is required to write.
/// * `password` is Argon2id of the volume password with a salt derived from
///   the Telegram group and topic. A password holder uses it to unwrap the
///   volume key.
/// * `recovery` is derived from a key-protected volume's recovery-slot sentence.
/// * `root` is derived from the 32-byte hierarchy root that `teagarden key
///   export` prints as a sentence.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct WireKeys {
    volume: Option<[u8; 32]>,
    password: Option<[u8; 32]>,
    recovery: Option<[u8; 32]>,
    root: Option<[u8; 32]>,
}

impl std::fmt::Debug for WireKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireKeys")
            .field("volume", &self.volume.is_some())
            .field("password", &self.password.is_some())
            .field("recovery", &self.recovery.is_some())
            .field("root", &self.root.is_some())
            .finish()
    }
}

impl WireKeys {
    /// A fresh random volume key for a newly sealed volume.
    pub fn generate_volume_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        key
    }

    /// Assemble the keys an installation or credential holder has.
    pub fn new(
        volume: Option<[u8; 32]>,
        password: Option<[u8; 32]>,
        recovery: Option<[u8; 32]>,
        root: Option<[u8; 32]>,
    ) -> Self {
        Self {
            volume,
            password,
            recovery,
            root,
        }
    }

    /// The per-volume key, if known.
    pub fn volume_key(&self) -> Option<&[u8; 32]> {
        self.volume.as_ref()
    }

    /// The password-derived key, if known.
    pub fn password_key(&self) -> Option<&[u8; 32]> {
        self.password.as_ref()
    }

    /// The recovery-slot-derived key, if known.
    pub fn recovery_key(&self) -> Option<&[u8; 32]> {
        self.recovery.as_ref()
    }

    /// The hierarchy-root-derived key, if known.
    pub fn root_key(&self) -> Option<&[u8; 32]> {
        self.root.as_ref()
    }

    /// Replace the volume key (learned from an opened document or header).
    pub fn set_volume_key(&mut self, key: [u8; 32]) {
        self.volume = Some(key);
    }

    /// Writers need the volume key, the password key and the root key, so that
    /// every document they publish opens with the password, the exported root
    /// and (when the volume has one) the recovery slot.
    pub fn can_seal(&self) -> bool {
        self.volume.is_some() && self.password.is_some() && self.root.is_some()
    }

    /// Whether these keys can open anything at all.
    pub fn can_open(&self) -> bool {
        self.volume.is_some()
            || self.password.is_some()
            || self.recovery.is_some()
            || self.root.is_some()
    }

    /// Whether `other` holds exactly these keys. Which key differs does not show
    /// in the time this takes.
    pub fn same_as(&self, other: &Self) -> bool {
        let same = |a: &Option<[u8; 32]>, b: &Option<[u8; 32]>| match (a, b) {
            (Some(a), Some(b)) => ct_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        same(&self.volume, &other.volume)
            & same(&self.password, &other.password)
            & same(&self.recovery, &other.recovery)
            & same(&self.root, &other.root)
    }

    /// Build a seal prefix whose nonce is derived from `seed`. The same keys
    /// and seed always give the same prefix, so a retried upload of the same
    /// inner bytes produces byte-identical parts.
    pub fn seal_prefix(&self, seed: &[u8]) -> Result<[u8; SEAL_PREFIX_LEN]> {
        if !self.can_seal() {
            return Err(CoreError::Encryption(
                "wire seal needs the volume, password and root keys".into(),
            ));
        }
        let volume = self.volume.as_ref().expect("checked");
        let mut prefix = [0u8; SEAL_PREFIX_LEN];
        let nonce = keyed(volume, &[b"nonce".as_slice(), seed]);
        prefix[..NONCE_LEN].copy_from_slice(&nonce[..NONCE_LEN]);
        let nonce: [u8; NONCE_LEN] = prefix[..NONCE_LEN].try_into().expect("24 bytes");
        prefix[NONCE_LEN..NONCE_LEN + CHECK_LEN].copy_from_slice(&check(volume, &nonce));
        let wraps = [
            (
                PASSWORD_WRAP,
                self.password.as_ref(),
                b"password".as_slice(),
            ),
            (
                RECOVERY_WRAP,
                self.recovery.as_ref(),
                b"recovery".as_slice(),
            ),
            (ROOT_WRAP, self.root.as_ref(), b"root".as_slice()),
        ];
        for (range, key, label) in wraps {
            match key {
                Some(key) => {
                    let pad = keyed(key, &[label, &nonce]);
                    for (i, byte) in prefix[range].iter_mut().enumerate() {
                        *byte = volume[i] ^ pad[i];
                    }
                }
                // A missing opener is indistinguishable filler. Derived from
                // the seed so retries stay byte-identical.
                None => {
                    let filler = keyed(volume, &[b"filler".as_slice(), label, &nonce]);
                    prefix[range].copy_from_slice(filler.as_slice());
                }
            }
        }
        Ok(prefix)
    }

    /// Return the body stream for `prefix` if any of these keys opens it.
    /// `None` means the document is not sealed for this volume (for example a
    /// legacy plaintext object).
    pub fn open_prefix(&self, prefix: &[u8]) -> Option<WireStream> {
        if prefix.len() < SEAL_PREFIX_LEN {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = prefix[..NONCE_LEN].try_into().ok()?;
        let expected = &prefix[NONCE_LEN..NONCE_LEN + CHECK_LEN];
        if let Some(volume) = self.volume.as_ref() {
            if ct_eq(&check(volume, &nonce), expected) {
                return Some(WireStream::new(volume, nonce));
            }
        }
        let openers = [
            (
                PASSWORD_WRAP,
                self.password.as_ref(),
                b"password".as_slice(),
            ),
            (
                RECOVERY_WRAP,
                self.recovery.as_ref(),
                b"recovery".as_slice(),
            ),
            (ROOT_WRAP, self.root.as_ref(), b"root".as_slice()),
        ];
        for (range, key, label) in openers {
            let Some(key) = key else { continue };
            let pad = keyed(key, &[label, &nonce]);
            let mut candidate = [0u8; 32];
            for (i, byte) in prefix[range].iter().enumerate() {
                candidate[i] = byte ^ pad[i];
            }
            if ct_eq(&check(&candidate, &nonce), expected) {
                let stream = WireStream::new(&candidate, nonce);
                candidate.zeroize();
                return Some(stream);
            }
            candidate.zeroize();
        }
        None
    }

    /// Like [`Self::open_prefix`], and also return the volume key that opened
    /// it, so a credential holder learns the key for later documents.
    pub fn open_volume_key(&self, prefix: &[u8]) -> Option<[u8; 32]> {
        self.open_prefix(prefix).map(|stream| stream.volume_key)
    }
}

/// Seekable body keystream and padding layout of one sealed document.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WireStream {
    volume_key: [u8; 32],
    stream_key: [u8; 32],
    nonce: [u8; NONCE_LEN],
    pad: [u8; 32],
    length_key: [u8; 32],
}

/// Where the parts of one sealed document lie, as wire offsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireLayout {
    /// Front padding length.
    pub front: u64,
    /// Inner document length.
    pub inner: u64,
    /// Back padding length.
    pub back: u64,
}

impl WireLayout {
    /// Wire offset of the first inner byte.
    pub fn inner_start(&self) -> u64 {
        SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN + self.front
    }

    /// Total sealed document length.
    pub fn total_len(&self) -> u64 {
        self.inner_start() + self.inner + self.back
    }
}

impl std::fmt::Debug for WireStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WireStream")
    }
}

impl WireStream {
    fn new(volume_key: &[u8; 32], nonce: [u8; NONCE_LEN]) -> Self {
        Self {
            volume_key: *volume_key,
            stream_key: blake3::derive_key(STREAM_KEY_CONTEXT, volume_key),
            nonce,
            pad: *keyed(volume_key, &[PAD_LABEL, &nonce]),
            length_key: *keyed(volume_key, &[LENGTH_LABEL, &nonce]),
        }
    }

    /// Whether inner bytes `[offset, offset + len)` lie within the keystream
    /// whatever the front padding. No document comes near the limit; a larger
    /// range is corrupt or hostile.
    pub fn range_fits(offset: u64, len: u64) -> bool {
        offset
            .checked_add(len)
            .is_some_and(|end| end <= MAX_KEYSTREAM_BYTES - LENGTH_FIELD_LEN - MAX_FRONT_PAD)
    }

    fn pad_word(&self, index: usize) -> u64 {
        u64::from_le_bytes(
            self.pad[index * 8..index * 8 + 8]
                .try_into()
                .expect("8 bytes"),
        )
    }

    /// Front padding length: known as soon as the prefix opens.
    pub fn front_pad(&self) -> u64 {
        self.pad_word(0) % MAX_FRONT_PAD
    }

    /// Wire offset of the first inner byte.
    pub fn inner_start(&self) -> u64 {
        SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN + self.front_pad()
    }

    /// Layout of a document carrying `inner_len` bytes, never longer than
    /// `cap`. The total size is uniform within the inner document's size
    /// bucket ([`size_bucket`]); a bucket reaching past `cap` is cut at it,
    /// and a document whose bucket starts past `cap` is uniform between its
    /// unpadded size and `cap`. Fails when even the unpadded document exceeds
    /// `cap`.
    pub fn layout(&self, inner_len: u64, cap: u64) -> Result<WireLayout> {
        let front = self.front_pad();
        let base = SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN + front;
        let unpadded = base
            .checked_add(inner_len)
            .filter(|&n| n <= cap)
            .ok_or_else(|| {
                CoreError::Encryption(format!(
                    "a sealed document of {inner_len} bytes would exceed the {cap}-byte limit"
                ))
            })?;
        let (mut low, high) = size_bucket(inner_len);
        let high = high.min(cap.saturating_add(1));
        if low >= high {
            low = unpadded;
        }
        let total = low + self.pad_word(1) % (high - low);
        Ok(WireLayout {
            front,
            inner: inner_len,
            back: total - unpadded,
        })
    }

    /// XOR the keystream into `buf`, where `buf[0]` is body byte `offset`
    /// (wire offset `128 + offset`). Fails beyond the keystream (256 GiB).
    pub fn apply_body(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let out_of_range =
            || CoreError::Encryption("wire seal range is beyond the keystream".into());
        let mut cipher = XChaCha20::new((&self.stream_key).into(), (&self.nonce).into());
        cipher.try_seek(offset).map_err(|_| out_of_range())?;
        cipher.try_apply_keystream(buf).map_err(|_| out_of_range())
    }

    /// XOR the keystream into `buf`, where `buf[0]` is inner-document byte
    /// `offset`. Sealing and opening are the same operation.
    pub fn apply(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let body = offset
            .checked_add(LENGTH_FIELD_LEN + self.front_pad())
            .ok_or_else(|| CoreError::Encryption("wire seal offset overflows".into()))?;
        self.apply_body(body, buf)
    }

    fn length_tag(&self, inner_len: u64) -> [u8; 8] {
        keyed(&self.length_key, &[&inner_len.to_le_bytes()])[..8]
            .try_into()
            .expect("8 bytes")
    }

    /// The inner-length field for `inner_len` before encryption: the length
    /// and its tag.
    pub fn length_plain(&self, inner_len: u64) -> [u8; LENGTH_FIELD_LEN as usize] {
        let mut field = [0u8; LENGTH_FIELD_LEN as usize];
        field[..8].copy_from_slice(&inner_len.to_le_bytes());
        field[8..].copy_from_slice(&self.length_tag(inner_len));
        field
    }

    /// The encrypted inner-length field for `inner_len`.
    pub fn length_field(&self, inner_len: u64) -> Result<[u8; LENGTH_FIELD_LEN as usize]> {
        let mut field = self.length_plain(inner_len);
        self.apply_body(0, &mut field)?;
        Ok(field)
    }

    /// Decrypt and check the inner-length field (the body bytes after the
    /// prefix). Fails when it is truncated or its tag does not match.
    pub fn inner_len(&self, field: &[u8]) -> Result<u64> {
        let mut bytes: [u8; LENGTH_FIELD_LEN as usize] = field
            .get(..LENGTH_FIELD_LEN as usize)
            .and_then(|f| f.try_into().ok())
            .ok_or_else(|| CoreError::Encryption("sealed document is truncated".into()))?;
        self.apply_body(0, &mut bytes)?;
        let inner_len = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
        if !ct_eq(&self.length_tag(inner_len), &bytes[8..]) {
            return Err(CoreError::Encryption(
                "sealed document's length field does not verify".into(),
            ));
        }
        Ok(inner_len)
    }
}

/// Seal `inner` with a random nonce, within `cap` bytes.
pub fn seal(keys: &WireKeys, inner: &[u8], cap: u64) -> Result<Vec<u8>> {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    seal_with_seed(keys, &seed, inner, cap)
}

/// Seal `inner` with a nonce derived from `seed`, within `cap` bytes.
pub fn seal_with_seed(keys: &WireKeys, seed: &[u8], inner: &[u8], cap: u64) -> Result<Vec<u8>> {
    let prefix = keys.seal_prefix(seed)?;
    let stream = keys
        .open_prefix(&prefix)
        .ok_or_else(|| CoreError::Encryption("wire seal prefix does not open".into()))?;
    let layout = stream.layout(inner.len() as u64, cap)?;
    let total = usize::try_from(layout.total_len())
        .map_err(|_| CoreError::Encryption("sealed document too large".into()))?;
    let start = layout.inner_start() as usize;
    let mut wire = vec![0u8; total];
    wire[..SEAL_PREFIX_LEN].copy_from_slice(&prefix);
    wire[SEAL_PREFIX_LEN..SEAL_PREFIX_LEN + LENGTH_FIELD_LEN as usize]
        .copy_from_slice(&stream.length_plain(inner.len() as u64));
    wire[start..start + inner.len()].copy_from_slice(inner);
    stream.apply_body(0, &mut wire[SEAL_PREFIX_LEN..])?;
    Ok(wire)
}

/// Open a complete sealed document. `None` means these keys do not open it,
/// or that it is truncated.
pub fn open(keys: &WireKeys, wire: &[u8]) -> Option<Vec<u8>> {
    let stream = keys.open_prefix(wire)?;
    let inner_len = stream.inner_len(wire.get(SEAL_PREFIX_LEN..)?).ok()?;
    let start = stream.inner_start();
    let end = start.checked_add(inner_len)?;
    let mut inner = wire
        .get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)?
        .to_vec();
    stream.apply(0, &mut inner).ok()?;
    Some(inner)
}

/// Bytes an XChaCha20 keystream covers (2^32 blocks of 64 bytes).
pub const MAX_KEYSTREAM_BYTES: u64 = 1 << 38;

/// Fixed Argon2id cost of the password opener. It cannot be stored on the wire
/// (that would be plaintext), so it is part of the format and must not follow
/// the project's default cost if that ever changes.
pub fn password_kdf_params() -> Argon2Params {
    Argon2Params {
        memory_kib: 262_144,
        iterations: 4,
        parallelism: 4,
        output_len: 32,
    }
}

/// Derive the password opener from the volume password and the volume's
/// Telegram location. The location is the salt: it is unique per volume, it is
/// known to everyone who attaches, and nothing about it has to be written into
/// the documents.
pub fn password_key(password: &[u8], group_id: i64, topic_id: i64) -> Result<[u8; 32]> {
    password_key_with_params(password, group_id, topic_id, &password_kdf_params())
}

pub(crate) fn password_key_with_params(
    password: &[u8],
    group_id: i64,
    topic_id: i64,
    params: &Argon2Params,
) -> Result<[u8; 32]> {
    let mut location = [0u8; 16];
    location[..8].copy_from_slice(&group_id.to_le_bytes());
    location[8..].copy_from_slice(&topic_id.to_le_bytes());
    let salt = blake3::derive_key(PASSWORD_SALT_CONTEXT, &location);
    let stretched = derive_root_key(password, &salt, params)?;
    Ok(blake3::derive_key(
        PASSWORD_KEY_CONTEXT,
        stretched.as_bytes(),
    ))
}

/// Derive the recovery-slot opener from the 32 bytes a recovery-slot sentence
/// decodes to.
pub fn recovery_key(recovery_secret: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(RECOVERY_KEY_CONTEXT, recovery_secret)
}

/// Derive the root opener from the 32-byte hierarchy root.
pub fn root_key(root: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(ROOT_KEY_CONTEXT, root)
}

/// Seal keys for a block device, all derived from its hierarchy root. A device
/// has no password or recovery slot of its own (its credential is its root),
/// and every computer that opens it derives the same keys, so nothing has to
/// be stored or carried in a header. The volume key is derived rather than
/// random: its secrecy is the root's.
pub fn device_keys(root: &[u8; 32]) -> WireKeys {
    WireKeys::new(
        Some(blake3::derive_key(DEVICE_VOLUME_KEY_CONTEXT, root)),
        Some(blake3::derive_key(DEVICE_PASSWORD_KEY_CONTEXT, root)),
        None,
        Some(root_key(root)),
    )
}

/// Whether `prefix` starts with an inner format that must never be uploaded
/// unsealed. Transports refuse such uploads when no seal is installed.
pub fn is_plaintext_object(prefix: &[u8]) -> bool {
    PLAINTEXT_MAGICS
        .iter()
        .any(|magic| prefix.get(..4) == Some(magic.as_slice()))
}

fn keyed(key: &[u8; 32], parts: &[&[u8]]) -> zeroize::Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(key);
    for part in parts {
        hasher.update(part);
    }
    zeroize::Zeroizing::new(*hasher.finalize().as_bytes())
}

fn check(volume: &[u8; 32], nonce: &[u8; NONCE_LEN]) -> [u8; CHECK_LEN] {
    let full = keyed(volume, &[b"check".as_slice(), nonce]);
    full[..CHECK_LEN].try_into().expect("8 bytes")
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq as _;
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap() -> Argon2Params {
        Argon2Params {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
            output_len: 32,
        }
    }

    fn member(recovery: bool) -> WireKeys {
        WireKeys::new(
            Some([1; 32]),
            Some([2; 32]),
            recovery.then_some([3; 32]),
            Some([4; 32]),
        )
    }

    const INNER: &[u8] = b"TGFV\x03\x00 some inner document bytes that are long enough to matter";
    const CAP: u64 = MAX_DOCUMENT_LEN;

    #[test]
    fn every_opener_recovers_the_exact_inner_bytes() {
        let wire = seal(&member(true), INNER, CAP).unwrap();
        let least = SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN + INNER.len() as u64 + MIN_TOTAL_PAD;
        assert!(wire.len() as u64 >= least);
        assert!(wire.len() as u64 <= max_sealed_len(INNER.len() as u64));
        for opener in [
            WireKeys::new(Some([1; 32]), None, None, None),
            WireKeys::new(None, Some([2; 32]), None, None),
            WireKeys::new(None, None, Some([3; 32]), None),
            WireKeys::new(None, None, None, Some([4; 32])),
        ] {
            assert_eq!(open(&opener, &wire).as_deref(), Some(INNER), "{opener:?}");
            assert_eq!(opener.open_volume_key(&wire), Some([1; 32]));
        }
    }

    /// A root rotation keeps the volume key and replaces the password,
    /// recovery and root openers. Documents sealed before it must open with the
    /// kept volume key under the rotated openers, yet not with a rotated
    /// opener alone (their wraps are under the old openers).
    #[test]
    fn documents_sealed_before_a_rotation_open_with_the_kept_volume_key() {
        let before = seal(&member(true), INNER, CAP).unwrap();
        let rotated = WireKeys::new(
            Some([1; 32]),
            Some([12; 32]),
            Some([13; 32]),
            Some([14; 32]),
        );
        assert_eq!(open(&rotated, &before).as_deref(), Some(INNER));
        for alone in [
            WireKeys::new(None, Some([12; 32]), None, None),
            WireKeys::new(None, None, Some([13; 32]), None),
            WireKeys::new(None, None, None, Some([14; 32])),
        ] {
            assert!(open(&alone, &before).is_none(), "{alone:?}");
        }
        // And what the rotated writer seals opens with each new opener, but
        // not with an old one.
        let after = seal(&rotated, INNER, CAP).unwrap();
        for opener in [
            WireKeys::new(None, Some([12; 32]), None, None),
            WireKeys::new(None, None, Some([13; 32]), None),
            WireKeys::new(None, None, None, Some([14; 32])),
        ] {
            assert_eq!(open(&opener, &after).as_deref(), Some(INNER));
        }
        for old in [
            WireKeys::new(None, Some([2; 32]), None, None),
            WireKeys::new(None, None, Some([3; 32]), None),
            WireKeys::new(None, None, None, Some([4; 32])),
        ] {
            assert!(open(&old, &after).is_none(), "{old:?}");
        }
    }

    #[test]
    fn wrong_keys_and_plaintext_do_not_open() {
        let wire = seal(&member(true), INNER, CAP).unwrap();
        let stranger = WireKeys::new(Some([9; 32]), Some([9; 32]), Some([9; 32]), Some([9; 32]));
        assert!(open(&stranger, &wire).is_none());
        let mut legacy = INNER.to_vec();
        legacy.resize(SEAL_PREFIX_LEN + 10, 0);
        assert!(open(&member(true), &legacy).is_none());
        assert!(open(&member(true), &wire[..SEAL_PREFIX_LEN - 1]).is_none());
        // Truncated inside the inner document.
        let stream = member(true).open_prefix(&wire).unwrap();
        let end = (stream.inner_start() as usize) + INNER.len();
        assert!(open(&member(true), &wire[..end - 1]).is_none());
        assert_eq!(open(&member(true), &wire[..end]).as_deref(), Some(INNER));
    }

    #[test]
    fn a_volume_without_a_recovery_slot_fills_that_wrap() {
        let wire = seal(&member(false), INNER, CAP).unwrap();
        assert!(open(&WireKeys::new(None, None, Some([3; 32]), None), &wire).is_none());
        assert_eq!(
            open(&WireKeys::new(None, Some([2; 32]), None, None), &wire).as_deref(),
            Some(INNER)
        );
    }

    #[test]
    fn writers_need_volume_password_and_root_keys() {
        for keys in [
            WireKeys::new(None, Some([2; 32]), None, Some([4; 32])),
            WireKeys::new(Some([1; 32]), None, None, Some([4; 32])),
            WireKeys::new(Some([1; 32]), Some([2; 32]), None, None),
        ] {
            assert!(seal(&keys, INNER, CAP).is_err(), "{keys:?}");
        }
    }

    #[test]
    fn the_same_keys_are_told_from_all_others() {
        let all = [Some([1; 32]), Some([2; 32]), Some([3; 32]), Some([4; 32])];
        let keys = |k: [Option<[u8; 32]>; 4]| WireKeys::new(k[0], k[1], k[2], k[3]);
        assert!(keys(all).same_as(&keys(all)));
        assert!(WireKeys::default().same_as(&WireKeys::default()));
        for place in 0..all.len() {
            let mut other = all;
            other[place].as_mut().unwrap()[31] ^= 1;
            assert!(!keys(all).same_as(&keys(other)), "changed key {place}");
            other[place] = None;
            assert!(!keys(all).same_as(&keys(other)), "missing key {place}");
            assert!(!keys(other).same_as(&keys(all)), "added key {place}");
        }
    }

    #[test]
    fn same_seed_is_byte_identical_and_fresh_seeds_share_no_prefix() {
        let keys = member(true);
        assert_eq!(
            seal_with_seed(&keys, b"upload 7", INNER, CAP).unwrap(),
            seal_with_seed(&keys, b"upload 7", INNER, CAP).unwrap()
        );
        let a = seal(&keys, INNER, CAP).unwrap();
        let b = seal(&keys, INNER, CAP).unwrap();
        // Two seals of the same document under the same volume key share no
        // byte position by construction beyond chance.
        let equal = a.iter().zip(&b).filter(|(x, y)| x == y).count();
        assert!(equal < a.len() / 16, "{equal} equal bytes of {}", a.len());
        assert_ne!(a[..4], b[..4]);
    }

    #[test]
    fn range_decryption_matches_whole_decryption() {
        let inner: Vec<u8> = (0..10_000u32).map(|i| (i * 7 + 3) as u8).collect();
        let keys = member(true);
        let wire = seal(&keys, &inner, CAP).unwrap();
        let stream = keys.open_prefix(&wire).unwrap();
        let start = stream.inner_start() as usize;
        for (offset, len) in [
            (0usize, 4usize),
            (1, 63),
            (64, 1),
            (4095, 2),
            (9_000, 1_000),
        ] {
            let mut part = wire[start + offset..start + offset + len].to_vec();
            stream.apply(offset as u64, &mut part).unwrap();
            assert_eq!(part, inner[offset..offset + len]);
        }
        // Beyond the 256 GiB keystream: an error, not a panic.
        let room = MAX_KEYSTREAM_BYTES - LENGTH_FIELD_LEN - MAX_FRONT_PAD;
        assert!(WireStream::range_fits(room - 8, 8));
        assert!(!WireStream::range_fits(room - 8, 9));
        assert!(!WireStream::range_fits(u64::MAX, 1));
        assert!(stream.apply(1 << 38, &mut [0u8; 1]).is_err());
        assert!(stream.apply(u64::MAX, &mut [0u8; 1]).is_err());
    }

    /// Known answers: the format must not drift. A change here breaks every
    /// sealed volume's documents.
    #[test]
    fn known_answers() {
        let keys = WireKeys::new(Some([1; 32]), Some([2; 32]), Some([3; 32]), Some([4; 32]));
        let sealed = seal_with_seed(&keys, b"seed", b"TGFV inner", CAP).unwrap();
        assert_eq!(hex::encode(&sealed[..SEAL_PREFIX_LEN]), KAT_SEALED_PREFIX);
        assert_eq!(sealed.len(), KAT_SEALED_LEN);
        assert_eq!(blake3::hash(&sealed).to_hex().as_str(), KAT_SEALED_HASH);
        assert_eq!(
            hex::encode(password_key(b"correct horse", 5_676_181_807, 4).unwrap()),
            KAT_PASSWORD_KEY
        );
        assert_eq!(hex::encode(recovery_key(&[5; 32])), KAT_RECOVERY_KEY);
        assert_eq!(hex::encode(root_key(&[6; 32])), KAT_ROOT_KEY);
    }
    // The prefix is unchanged by padding (it does not depend on the inner
    // document), so its value is the one pinned before padding was added.
    const KAT_SEALED_PREFIX: &str =
        "314f54ed07924e6140754ff0332c4c9e5a2e02a6ad1a23c5375023bdc7c7943d97e98f7fe7e9418485042a9dc59da4b7da033a1afea50c8cd084789135e060db881c686ec9f8e0070f8a5c99bc3d6c2cb3eb7ead1a8be3587040c12200d5c5325543b28ea139968990e734ca51a11003bda13526311f2490879329140ab61de0";
    const KAT_SEALED_LEN: usize = 71757;
    const KAT_SEALED_HASH: &str =
        "daea35ea0d882dc165b8dab0d50fa8accd55e31c58e927d971ce8e15bf6b62e7";
    const KAT_PASSWORD_KEY: &str =
        "62fa22749893f5241cdcf966c8b66b3cfa3e47010178fc623a44c97bd9ac2825";
    const KAT_RECOVERY_KEY: &str =
        "a2be9a38d781ad05ae0185e2baa6ce6d4afe888f24f1ff5edc560ffe15f767c6";
    const KAT_ROOT_KEY: &str = "99ca2bd1a381840a19d983b55ceb7ae5ab4548354eb9d8837d0da55bd559e9e1";

    /// Sizes vary, the padding stays inside its bounds, and the cap holds.
    /// The size grid: fixed edges growing by an eighth, every bucket leaves
    /// room for the reserve, and the size of a document shows only its
    /// bucket: two different inner lengths in one bucket draw from the same
    /// range of sizes.
    #[test]
    fn sizes_show_only_a_fixed_bucket() {
        assert_eq!(size_bucket(0), (MIN_BUCKET, MIN_BUCKET + MIN_BUCKET / 8));
        let mut previous = size_bucket(0);
        for inner in [1u64, 1000, 47_000, 100_000, 8 << 20, 1 << 30] {
            let (low, high) = size_bucket(inner);
            assert!(low >= inner + SEAL_RESERVED_LEN, "{inner}");
            assert_eq!(high, low + low / 8);
            assert!(low >= previous.0);
            previous = (low, high);
        }
        let keys = member(true);
        let segment = 8u64 << 20;
        assert_eq!(size_bucket(segment), size_bucket(segment - 4096));
        let (low, high) = size_bucket(segment);
        let sizes = |inner: u64| -> Vec<u64> {
            (0..400u32)
                .map(|n| {
                    let stream = keys
                        .open_prefix(&keys.seal_prefix(&n.to_le_bytes()).unwrap())
                        .unwrap();
                    stream.layout(inner, CAP).unwrap().total_len()
                })
                .collect()
        };
        for inner in [segment, segment - 4096] {
            let drawn = sizes(inner);
            assert!(drawn.iter().all(|size| (low..high).contains(size)));
            // Both cover the whole bucket, so neither edge tracks the inner size.
            let span = high - low;
            assert!(*drawn.iter().min().unwrap() < low + span / 50);
            assert!(*drawn.iter().max().unwrap() > high - span / 50);
        }
    }

    /// Whoever stores a document cannot change its inner length: every bit of
    /// the length field is covered by its tag.
    #[test]
    fn every_bit_of_the_length_field_is_authenticated() {
        let keys = member(true);
        let wire = seal_with_seed(&keys, b"length", INNER, CAP).unwrap();
        assert_eq!(open(&keys, &wire).as_deref(), Some(INNER));
        let field = SEAL_PREFIX_LEN..SEAL_PREFIX_LEN + LENGTH_FIELD_LEN as usize;
        for byte in field {
            for bit in 0..8 {
                let mut forged = wire.clone();
                forged[byte] ^= 1 << bit;
                assert!(open(&keys, &forged).is_none(), "byte {byte} bit {bit}");
                let stream = keys.open_prefix(&forged).unwrap();
                assert!(stream.inner_len(&forged[SEAL_PREFIX_LEN..]).is_err());
            }
        }
    }

    #[test]
    fn padding_is_random_bounded_and_capped() {
        let keys = member(true);
        let mut lengths = std::collections::HashSet::new();
        let mut fronts = std::collections::HashSet::new();
        let (low, high) = size_bucket(INNER.len() as u64);
        for n in 0..200u32 {
            let wire = seal_with_seed(&keys, &n.to_le_bytes(), INNER, CAP).unwrap();
            let stream = keys.open_prefix(&wire).unwrap();
            let front = stream.front_pad();
            assert!(front < MAX_FRONT_PAD);
            let size = wire.len() as u64;
            assert!(
                (low..high).contains(&size),
                "{size} outside [{low}, {high})"
            );
            let pad = size - SEAL_PREFIX_LEN as u64 - LENGTH_FIELD_LEN - INNER.len() as u64;
            assert!(pad >= MIN_TOTAL_PAD, "{pad}");
            assert_eq!(
                stream.inner_len(&wire[SEAL_PREFIX_LEN..]).unwrap(),
                INNER.len() as u64
            );
            lengths.insert(wire.len());
            fronts.insert(front);
        }
        assert!(
            lengths.len() > 190,
            "{} distinct sizes of 200",
            lengths.len()
        );
        assert!(
            fronts.len() > 190,
            "{} distinct front pads of 200",
            fronts.len()
        );

        let stream = keys
            .open_prefix(&keys.seal_prefix(b"big").unwrap())
            .unwrap();
        let layout = stream.layout(800_000_000, CAP).unwrap();
        let (low, high) = size_bucket(800_000_000);
        assert!((low..high).contains(&layout.total_len()));

        // The cap cuts the back padding, never the inner bytes.
        let front = stream.front_pad();
        let tight = SEAL_PREFIX_LEN as u64 + LENGTH_FIELD_LEN + front + INNER.len() as u64 + 10;
        let wire = seal_with_seed(&keys, b"big", INNER, tight).unwrap();
        assert!(wire.len() as u64 <= tight);
        assert_eq!(open(&keys, &wire).as_deref(), Some(INNER));
        assert!(seal_with_seed(&keys, b"big", INNER, tight - 11).is_err());
        // The reserve always admits an unpadded document at the limit.
        let at_limit = MAX_DOCUMENT_LEN - SEAL_RESERVED_LEN;
        assert!(stream.layout(at_limit, MAX_DOCUMENT_LEN).is_ok());
        assert_eq!(default_document_cap(at_limit), MAX_DOCUMENT_LEN);
        assert_eq!(default_document_cap(at_limit + 1), MAX_PREMIUM_DOCUMENT_LEN);
    }

    #[test]
    fn sealed_bytes_carry_no_plaintext_structure() {
        let inner = br#"TGHD{"format":2,"volume_id":"fc42d25a-2e91-41c8-ad92-28d2eacc0565"}"#;
        // A fixed seed: about 70 KB of padded output would contain a given
        // two-byte string by chance, so the needles are four bytes or more.
        let wire = seal_with_seed(&member(true), b"no structure", inner, CAP).unwrap();
        assert!(!is_plaintext_object(&wire));
        for needle in [&b"TGHD"[..], b"format", b"volume_id", b"fc42d25a", b"{\"fo"] {
            assert!(
                !wire.windows(needle.len()).any(|w| w == needle),
                "{:?} visible",
                String::from_utf8_lossy(needle)
            );
        }
    }

    #[test]
    fn password_key_depends_on_password_and_location() {
        let p = |pw: &[u8], g, t| password_key_with_params(pw, g, t, &cheap()).unwrap();
        let base = p(b"pw", 5676181807, 4);
        assert_eq!(base, p(b"pw", 5676181807, 4));
        assert_ne!(base, p(b"pw2", 5676181807, 4));
        assert_ne!(base, p(b"pw", 5676181808, 4));
        assert_ne!(base, p(b"pw", 5676181807, 5));
        assert_ne!(recovery_key(&[7; 32]), root_key(&[7; 32]));
    }

    #[test]
    fn plaintext_guard_names_every_inner_format() {
        for magic in [&b"TGHD"[..], b"TGFV", b"TGKU"] {
            let mut doc = magic.to_vec();
            doc.extend_from_slice(b"rest");
            assert!(is_plaintext_object(&doc));
        }
        assert!(!is_plaintext_object(b"TGF"));
        assert!(!is_plaintext_object(&[0x1c, 0x08, 0x83, 0x43]));
    }
    #[test]
    fn device_keys_seal_open_and_differ_per_root() {
        let keys = device_keys(&[7; 32]);
        assert!(keys.can_seal());
        let inner = vec![0x42u8; 9000];
        let sealed = seal(&keys, &inner, CAP).unwrap();
        assert_eq!(open(&device_keys(&[7; 32]), &sealed).unwrap(), inner);
        assert!(open(&device_keys(&[8; 32]), &sealed).is_none());
        // The root slot alone opens it, as for a volume.
        let root_only = WireKeys::new(None, None, None, Some(root_key(&[7; 32])));
        assert_eq!(open(&root_only, &sealed).unwrap(), inner);
    }
}
