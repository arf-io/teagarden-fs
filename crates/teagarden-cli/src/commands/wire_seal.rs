//! A volume's wire-seal keys: how they are created, kept on this computer,
//! carried inside the (sealed) volume header, and installed on a transport.
//!
//! See `teagarden_core::wire` for the format and `docs/design/TDD-wire-seal.md`
//! for the design.

use anyhow::{Context, Result};
use std::path::Path;
use teagarden_core::crypto::keys::{KeyHierarchy, SymmetricKey};
use teagarden_core::sdo::{HeaderDocument, HeaderWireKeys, WireMemberKeys};
use teagarden_core::volume::manager;
use teagarden_core::wire::{self, WireKeys};
use teagarden_telegram::client::BlockTransport;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// File in the volume directory holding this computer's copy of the keys,
/// encrypted under the volume's wrapping key.
pub(crate) const LOCAL_FILE: &str = "wire-seal.bin";
const LOCAL_AAD: &[u8] = b"teagarden.wire.local.v1";
const STAGED_NAME_CONTEXT: &[u8] = b"teagarden.wire.local.staged-name.v1";

/// Message for a volume that has no seal keys on this computer.
pub(crate) const NOT_SEALED: &str = "this volume has no wire-seal keys on this computer, so \
     nothing can be published to Telegram without exposing plaintext framing. Run \
     `teagarden volume seal VOLUME` once: on the owner's computer it seals a volume created \
     with 1.0.0; on any other computer it fetches the keys from the sealed header";

/// The keys every member of a sealed volume holds. The root opener is not
/// stored: each member derives it from the hierarchy root.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SealKeys {
    pub(crate) volume: [u8; 32],
    pub(crate) password: [u8; 32],
    pub(crate) recovery: Option<[u8; 32]>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    volume_key: String,
    password_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_key: Option<String>,
}

impl SealKeys {
    /// Fresh keys for a volume being created or sealed. `password` is the
    /// volume password; `recovery_secret` is the 32 bytes the recovery-slot
    /// sentence decodes to, for a key-protected volume.
    pub(crate) fn generate(
        password: &[u8],
        recovery_secret: Option<&[u8; 32]>,
        group_id: i64,
        topic_id: i64,
    ) -> Result<Self> {
        Ok(Self {
            volume: WireKeys::generate_volume_key(),
            password: wire::password_key(password, group_id, topic_id)
                .context("derive the wire-seal password key")?,
            recovery: recovery_secret.map(wire::recovery_key),
        })
    }

    #[cfg(feature = "key-rotation")]
    /// The keys after a root rotation: the volume key is kept, so documents
    /// sealed before the rotation still open for every member, and the
    /// password and recovery openers are recomputed from the new credentials,
    /// so a fresh attach with the new password or the new recovery sentence
    /// finds the rotated headers. `recovery_secret` is what the new recovery
    /// sentence decodes to; `None` leaves the volume without a recovery opener.
    pub(crate) fn rotated(
        &self,
        new_password: &[u8],
        recovery_secret: Option<&[u8; 32]>,
        group_id: i64,
        topic_id: i64,
    ) -> Result<Self> {
        Ok(Self {
            volume: self.volume,
            password: wire::password_key(new_password, group_id, topic_id)
                .context("derive the rotated wire-seal password key")?,
            recovery: recovery_secret.map(wire::recovery_key),
        })
    }

    /// The header member that carries these keys to other members,
    /// encrypted so only someone who unlocks the volume can read it.
    pub(crate) fn to_header(
        &self,
        hierarchy: &KeyHierarchy,
        volume_id: uuid::Uuid,
    ) -> Result<HeaderWireKeys> {
        HeaderWireKeys::seal(
            &WireMemberKeys {
                volume: self.volume,
                password: self.password,
                recovery: self.recovery,
            },
            &hierarchy.root,
            volume_id,
        )
        .context("encrypt the header's wire-seal keys")
    }

    /// Keys from an authenticated header's member.
    pub(crate) fn from_header(
        member: &HeaderWireKeys,
        hierarchy: &KeyHierarchy,
        volume_id: uuid::Uuid,
    ) -> Result<Self> {
        let keys = member
            .open(&hierarchy.root, volume_id)
            .context("open the header's wire-seal keys")?;
        Ok(Self {
            volume: keys.volume,
            password: keys.password,
            recovery: keys.recovery,
        })
    }

    fn from_hex(volume: &str, password: &str, recovery: Option<&str>) -> Result<Self> {
        fn key(value: &str) -> Result<[u8; 32]> {
            anyhow::ensure!(
                value.len() == 64 && !value.bytes().any(|b| b.is_ascii_uppercase()),
                "a wire-seal key must be 64 lowercase hex characters"
            );
            hex::decode(value)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .context("a wire-seal key is not hexadecimal")
        }
        Ok(Self {
            volume: key(volume)?,
            password: key(password)?,
            recovery: recovery.map(key).transpose()?,
        })
    }

    #[cfg(feature = "key-rotation")]
    /// Whether `other` holds the same keys.
    pub(crate) fn same_keys(&self, other: &Self) -> bool {
        self.volume == other.volume
            && self.password == other.password
            && self.recovery == other.recovery
    }

    /// Everything a writer installs on its transport.
    pub(crate) fn wire_keys(&self, hierarchy: &KeyHierarchy) -> WireKeys {
        WireKeys::new(
            Some(self.volume),
            Some(self.password),
            self.recovery,
            Some(wire::root_key(hierarchy.root.as_bytes())),
        )
    }
}

fn local_aad(volume_id: uuid::Uuid) -> Vec<u8> {
    let mut aad = LOCAL_AAD.to_vec();
    aad.extend_from_slice(volume_id.as_bytes());
    aad
}

fn write_sealed(
    path: &Path,
    wrapping: &SymmetricKey,
    volume_id: uuid::Uuid,
    keys: &SealKeys,
) -> Result<()> {
    let stored = Zeroizing::new(serde_json::to_vec(&Stored {
        volume_key: hex::encode(keys.volume),
        password_key: hex::encode(keys.password),
        recovery_key: keys.recovery.map(hex::encode),
    })?);
    let sealed = teagarden_core::crypto::aead::encrypt(wrapping, &stored, &local_aad(volume_id))
        .context("encrypt the local wire-seal keys")?;
    teagarden_core::fsutil::write_file_atomic(path, &sealed, "wire-seal keys")
        .context("write the local wire-seal keys")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn open_sealed(sealed: &[u8], wrapping: &SymmetricKey, volume_id: uuid::Uuid) -> Result<SealKeys> {
    let plain = Zeroizing::new(
        teagarden_core::crypto::aead::decrypt(wrapping, sealed, &local_aad(volume_id))
            .context("the local wire-seal keys do not authenticate for this volume")?,
    );
    let stored: Stored =
        serde_json::from_slice(&plain).context("parse the local wire-seal keys")?;
    SealKeys::from_hex(
        &stored.volume_key,
        &stored.password_key,
        stored.recovery_key.as_deref(),
    )
}

/// Where the keys for `wrapping` are staged beside [`LOCAL_FILE`]: a name
/// derived from the wrapping key, so a different wrapping key finds a
/// different file and nothing about the key is readable from it.
fn staged_path(base_dir: &Path, wrapping: &SymmetricKey) -> std::path::PathBuf {
    let id = blake3::keyed_hash(wrapping.as_bytes(), STAGED_NAME_CONTEXT).to_hex();
    base_dir.join(format!("wire-seal.{}.bin", &id.as_str()[..16]))
}

fn read_staged(
    base_dir: &Path,
    wrapping: &SymmetricKey,
    volume_id: uuid::Uuid,
) -> Option<SealKeys> {
    let sealed = std::fs::read(staged_path(base_dir, wrapping)).ok()?;
    open_sealed(&sealed, wrapping, volume_id).ok()
}

/// Keep `keys` in `base_dir`, encrypted under the volume's wrapping key.
pub(crate) fn store(
    base_dir: &Path,
    wrapping: &SymmetricKey,
    volume_id: uuid::Uuid,
    keys: &SealKeys,
) -> Result<()> {
    write_sealed(&base_dir.join(LOCAL_FILE), wrapping, volume_id, keys)
}

#[cfg(feature = "key-rotation")]
/// Keep `keys` for a wrapping key this volume does not use yet, in a file of
/// its own, leaving [`LOCAL_FILE`] (and so the current wrapping key) working.
/// [`load`] with `wrapping` finds them there.
///
/// This is how a rotation stores the new keys: the new wrapping key derives
/// from a master key that is only persisted when the rotated config is saved,
/// and a computer that adopts a rotation keeps its old config. Overwriting
/// [`LOCAL_FILE`] first would leave it unreadable under whichever config is
/// still on disk if the process died in between.
pub(crate) fn stage(
    base_dir: &Path,
    wrapping: &SymmetricKey,
    volume_id: uuid::Uuid,
    keys: &SealKeys,
) -> Result<()> {
    write_sealed(&staged_path(base_dir, wrapping), wrapping, volume_id, keys)
}

#[cfg(feature = "key-rotation")]
/// Make `wrapping` the wrapping key of [`LOCAL_FILE`] and drop every staged
/// copy (this one, and those of rotations that never got as far as saving
/// their config). For the owner, once the rotated config (the only thing that
/// still names the old wrapping key) is saved. A computer that keeps its old
/// config never calls this.
pub(crate) fn promote(
    base_dir: &Path,
    wrapping: &SymmetricKey,
    volume_id: uuid::Uuid,
    keys: &SealKeys,
) -> Result<()> {
    store(base_dir, wrapping, volume_id, keys)?;
    for entry in std::fs::read_dir(base_dir).context("list the volume directory")? {
        let entry = entry?;
        let name = entry.file_name();
        let is_staged = name.to_str().is_some_and(|name| {
            name.strip_prefix("wire-seal.")
                .and_then(|rest| rest.strip_suffix(".bin"))
                .is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        });
        if is_staged {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("remove a staged wire-seal file"),
            }
        }
    }
    Ok(())
}

#[cfg(feature = "key-rotation")]
/// [`promote`] whatever [`stage`] left for `wrapping`, if [`LOCAL_FILE`] does
/// not authenticate under it. Used when a rotation is resumed.
pub(crate) fn settle(
    base_dir: &Path,
    wrapping: &SymmetricKey,
    volume_id: uuid::Uuid,
) -> Result<()> {
    let current = std::fs::read(base_dir.join(LOCAL_FILE))
        .ok()
        .is_some_and(|sealed| open_sealed(&sealed, wrapping, volume_id).is_ok());
    if !current {
        if let Some(keys) = read_staged(base_dir, wrapping, volume_id) {
            promote(base_dir, wrapping, volume_id, &keys)?;
        }
    }
    Ok(())
}

/// This computer's keys for the volume, if it has any. [`LOCAL_FILE`] first;
/// if it does not authenticate under `wrapping`, the copy `stage` wrote for it.
pub(crate) fn load(
    base_dir: &Path,
    wrapping: &SymmetricKey,
    volume_id: uuid::Uuid,
) -> Result<Option<SealKeys>> {
    let path = base_dir.join(LOCAL_FILE);
    let sealed = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("read the local wire-seal keys"),
    };
    match open_sealed(&sealed, wrapping, volume_id) {
        Ok(keys) => Ok(Some(keys)),
        Err(error) => read_staged(base_dir, wrapping, volume_id)
            .map(Some)
            .ok_or(error),
    }
}

/// Opening key every member holds: the one derived from the hierarchy root.
pub(crate) fn root_opener(hierarchy: &KeyHierarchy) -> WireKeys {
    WireKeys::new(
        None,
        None,
        None,
        Some(wire::root_key(hierarchy.root.as_bytes())),
    )
}

/// Install this computer's keys for a volume on `transport`. Returns whether
/// the volume is sealed here. Without local keys the root opener is installed
/// instead, so sealed documents still open but nothing can be uploaded.
pub(crate) fn install_parts(
    transport: &dyn BlockTransport,
    base_dir: &Path,
    hierarchy: &KeyHierarchy,
    volume_id: uuid::Uuid,
) -> Result<bool> {
    let (keys, sealed) = match load(base_dir, &hierarchy.wrapping, volume_id)? {
        Some(keys) => (keys.wire_keys(hierarchy), true),
        None => (root_opener(hierarchy), false),
    };
    transport
        .install_wire_keys(keys)
        .map_err(|e| anyhow::anyhow!("install wire-seal keys: {e}"))?;
    Ok(sealed)
}

/// Install the volume's topic set on `transport`, so what it uploads is spread
/// over every topic of the volume. For a command that uploads without sealing
/// (legacy `key rotate`): [`install`] does this and installs the keys too.
pub(crate) fn install_topics(
    transport: &dyn BlockTransport,
    opened: &manager::OpenVolumeResult,
) -> Result<()> {
    transport
        .set_upload_topics(opened.config.topic_set()?)
        .map_err(|e| anyhow::anyhow!("install the volume's topics: {e}"))
}

/// [`install_parts`] for an opened volume. Also installs the volume's topic
/// set, so every command that can publish spreads its documents the same way.
pub(crate) fn install(
    transport: &dyn BlockTransport,
    opened: &manager::OpenVolumeResult,
) -> Result<bool> {
    install_topics(transport, opened)?;
    install_parts(
        transport,
        &opened.paths.base_dir,
        &opened.hierarchy,
        opened.config.volume_id,
    )
}

/// Install the keys, or refuse with the command that fixes it.
/// Refuse a command that will publish when this computer has no wire-seal
/// keys for the volume. Reads only local state, so it runs before any
/// connection to Telegram and before any local change.
pub(crate) fn require_local(
    base_dir: &Path,
    wrapping: &SymmetricKey,
    volume_id: uuid::Uuid,
) -> Result<()> {
    anyhow::ensure!(
        load(base_dir, wrapping, volume_id)?.is_some(),
        "{NOT_SEALED}"
    );
    Ok(())
}

/// [`require_local`] for an opened volume.
pub(crate) fn require_local_opened(opened: &manager::OpenVolumeResult) -> Result<()> {
    require_local(
        &opened.paths.base_dir,
        &opened.hierarchy.wrapping,
        opened.config.volume_id,
    )
}

pub(crate) fn require(
    transport: &dyn BlockTransport,
    opened: &manager::OpenVolumeResult,
) -> Result<()> {
    anyhow::ensure!(install(transport, opened)?, "{NOT_SEALED}");
    Ok(())
}

/// Decode any 22-word sentence (recovery slot or exported root) to its 32 bytes.
pub(crate) fn sentence_secret(sentence: &str) -> Result<Zeroizing<[u8; 32]>> {
    let lists = teagarden_core::sentence::wordlists::production_wordlists();
    let reverse = core::array::from_fn(|i| {
        teagarden_core::sentence::wordlists::build_reverse_lookup(&lists[i])
    });
    let bytes = Zeroizing::new(teagarden_core::sentence::decode::decode_ref_string(
        sentence.trim(),
        &lists,
        &reverse,
    )?);
    let secret: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("a recovery sentence must decode to 32 bytes"))?;
    Ok(Zeroizing::new(secret))
}

/// Opening keys for someone holding only a credential: the password opener
/// for a password, or both sentence openers for a sentence (it may be a
/// recovery-slot sentence or an exported root, and nothing on the wire says
/// which).
pub(crate) fn credential_openers(
    credential: &[u8],
    recovery: bool,
    group_id: i64,
    topic_id: i64,
) -> Result<WireKeys> {
    if recovery {
        let sentence = std::str::from_utf8(credential).context("recovery sentence is not UTF-8")?;
        let secret = sentence_secret(sentence)?;
        Ok(WireKeys::new(
            None,
            None,
            Some(wire::recovery_key(&secret)),
            Some(wire::root_key(&secret)),
        ))
    } else {
        Ok(WireKeys::new(
            None,
            Some(
                wire::password_key(credential, group_id, topic_id)
                    .context("derive the wire-seal password key")?,
            ),
            None,
            None,
        ))
    }
}

/// The keys an authenticated header carries, if it is sealed.
pub(crate) fn from_authenticated_header(
    header: &HeaderDocument,
    hierarchy: &KeyHierarchy,
) -> Result<Option<SealKeys>> {
    header
        .wire
        .as_ref()
        .map(|member| SealKeys::from_header(member, hierarchy, header.volume_id))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_keys_round_trip_and_bind_to_the_volume() {
        let dir = tempfile::tempdir().unwrap();
        let wrapping = SymmetricKey::from_bytes([5; 32]);
        let volume_id = uuid::Uuid::new_v4();
        let keys = SealKeys {
            volume: [1; 32],
            password: [2; 32],
            recovery: Some([3; 32]),
        };
        assert!(load(dir.path(), &wrapping, volume_id).unwrap().is_none());
        store(dir.path(), &wrapping, volume_id, &keys).unwrap();
        let loaded = load(dir.path(), &wrapping, volume_id).unwrap().unwrap();
        assert_eq!(loaded.volume, keys.volume);
        assert_eq!(loaded.password, keys.password);
        assert_eq!(loaded.recovery, keys.recovery);
        assert!(load(dir.path(), &wrapping, uuid::Uuid::new_v4()).is_err());
        assert!(load(dir.path(), &SymmetricKey::from_bytes([6; 32]), volume_id).is_err());
        let raw = std::fs::read(dir.path().join(LOCAL_FILE)).unwrap();
        assert!(!raw
            .windows(64)
            .any(|w| w == hex::encode([1u8; 32]).as_bytes()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(LOCAL_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[cfg(feature = "key-rotation")]
    fn sample(tag: u8) -> SealKeys {
        SealKeys {
            volume: [1; 32],
            password: [tag; 32],
            recovery: Some([tag + 1; 32]),
        }
    }

    #[cfg(feature = "key-rotation")]
    /// A rotation stages the new keys beside the old file: until the rotated
    /// config is saved the old wrapping key keeps working, afterwards the new
    /// one does, whichever step a crash stopped at.
    #[test]
    fn staged_keys_leave_the_current_file_working_until_promoted() {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (
            SymmetricKey::from_bytes([5; 32]),
            SymmetricKey::from_bytes([6; 32]),
        );
        let volume_id = uuid::Uuid::new_v4();
        store(dir.path(), &old, volume_id, &sample(2)).unwrap();
        stage(dir.path(), &new, volume_id, &sample(8)).unwrap();

        // Crash before the rotated config is saved: the old config still works.
        let kept = load(dir.path(), &old, volume_id).unwrap().unwrap();
        assert_eq!(kept.password, [2; 32]);
        // Crash after it: the new wrapping key finds its own keys.
        let staged = load(dir.path(), &new, volume_id).unwrap().unwrap();
        assert_eq!(staged.password, [8; 32]);
        assert_eq!(staged.recovery, Some([9; 32]));
        // An unrelated wrapping key finds neither, and says why.
        let error = load(dir.path(), &SymmetricKey::from_bytes([7; 32]), volume_id)
            .err()
            .unwrap();
        assert!(
            format!("{error:#}").contains("do not authenticate"),
            "{error:#}"
        );
        // The staged file is bound to the volume as well.
        assert!(load(dir.path(), &new, uuid::Uuid::new_v4()).is_err());

        // Resuming settles the staged keys into the main file, and only then
        // does the old wrapping key stop working.
        settle(dir.path(), &new, volume_id).unwrap();
        assert!(load(dir.path(), &old, volume_id).is_err());
        assert_eq!(
            load(dir.path(), &new, volume_id).unwrap().unwrap().password,
            [8; 32]
        );
        let leftovers = std::fs::read_dir(dir.path())
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().file_name() != LOCAL_FILE)
            .count();
        assert_eq!(leftovers, 0, "staged file removed once promoted");
    }

    #[cfg(feature = "key-rotation")]
    #[test]
    fn promote_drops_staged_files_of_rotations_that_never_saved() {
        let dir = tempfile::tempdir().unwrap();
        let (old, aborted, new) = (
            SymmetricKey::from_bytes([5; 32]),
            SymmetricKey::from_bytes([6; 32]),
            SymmetricKey::from_bytes([7; 32]),
        );
        let volume_id = uuid::Uuid::new_v4();
        store(dir.path(), &old, volume_id, &sample(2)).unwrap();
        stage(dir.path(), &aborted, volume_id, &sample(4)).unwrap();
        stage(dir.path(), &new, volume_id, &sample(8)).unwrap();
        std::fs::write(dir.path().join("wire-seal.notes.bin"), b"unrelated").unwrap();
        promote(dir.path(), &new, volume_id, &sample(8)).unwrap();
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["wire-seal.bin", "wire-seal.notes.bin"]);
        assert_eq!(
            load(dir.path(), &new, volume_id).unwrap().unwrap().password,
            [8; 32]
        );
    }

    #[cfg(feature = "key-rotation")]
    #[test]
    fn rotated_keeps_the_volume_key_and_recomputes_the_openers() {
        let keys = SealKeys {
            volume: [1; 32],
            password: [2; 32],
            recovery: None,
        };
        let secret = [9u8; 32];
        let next = keys
            .rotated(b"a brand new password", Some(&secret), 5, 6)
            .unwrap();
        assert_eq!(next.volume, keys.volume);
        assert_eq!(
            next.password,
            wire::password_key(b"a brand new password", 5, 6).unwrap()
        );
        assert_ne!(next.password, keys.password);
        assert_eq!(next.recovery, Some(wire::recovery_key(&secret)));
        let without = keys.rotated(b"a brand new password", None, 5, 6).unwrap();
        assert_eq!(without.recovery, None);
    }

    #[test]
    fn header_member_opens_only_with_the_volume_root() {
        let derive = |root: u8| {
            teagarden_core::crypto::kdf::derive_hierarchy(
                SymmetricKey::from_bytes([root; 32]),
                &[3; 32],
            )
            .unwrap()
        };
        let (hierarchy, other) = (derive(1), derive(2));
        let volume_id = uuid::Uuid::new_v4();
        for recovery in [None, Some([9; 32])] {
            let keys = SealKeys {
                volume: [7; 32],
                password: [8; 32],
                recovery,
            };
            let member = keys.to_header(&hierarchy, volume_id).unwrap();
            for secret in [[7u8; 32], [8; 32], [9; 32]] {
                assert!(!member.sealed.contains(&hex::encode(secret)));
            }
            let back = SealKeys::from_header(&member, &hierarchy, volume_id).unwrap();
            assert_eq!(back.volume, [7; 32]);
            assert_eq!(back.password, [8; 32]);
            assert_eq!(back.recovery, recovery);
            assert!(SealKeys::from_header(&member, &other, volume_id).is_err());
            assert!(SealKeys::from_header(&member, &hierarchy, uuid::Uuid::new_v4()).is_err());
        }
    }
}
