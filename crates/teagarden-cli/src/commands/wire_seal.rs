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

/// Keep `keys` in `base_dir`, encrypted under the volume's wrapping key.
pub(crate) fn store(
    base_dir: &Path,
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
    let path = base_dir.join(LOCAL_FILE);
    teagarden_core::fsutil::write_file_atomic(&path, &sealed, "wire-seal keys")
        .context("write the local wire-seal keys")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// This computer's keys for the volume, if it has any.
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
    let plain = Zeroizing::new(
        teagarden_core::crypto::aead::decrypt(wrapping, &sealed, &local_aad(volume_id))
            .context("the local wire-seal keys do not authenticate for this volume")?,
    );
    let stored: Stored =
        serde_json::from_slice(&plain).context("parse the local wire-seal keys")?;
    Ok(Some(SealKeys::from_hex(
        &stored.volume_key,
        &stored.password_key,
        stored.recovery_key.as_deref(),
    )?))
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
