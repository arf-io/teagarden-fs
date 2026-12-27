//! A credential added after a volume was created (a second password, a
//! replacement recovery sentence) has to be able to find the volume's sealed
//! headers on a computer that has nothing yet.
//!
//! Every document is sealed with one password wrap (the creation password's
//! opener) and one recovery wrap, so a new credential opens none of the
//! documents that already exist, nor the ones other computers keep writing.
//! The owner therefore publishes a **bootstrap copy**: the exact bytes of the
//! newest header, sealed with a one-off [`WireKeys`] whose password (or
//! recovery) wrap is the new credential's opener. An attach with the new
//! credential finds only that copy, authenticates it, takes the volume key
//! from its `wire` member, and reads the topic again with it
//! (`volume::attach_command`).
//!
//! See `docs/design/TDD-multi-device.md`, "Per-computer credentials".

use anyhow::{Context, Result};
use teagarden_core::sdo::HeaderDocument;
use teagarden_core::volume::manager;
use teagarden_core::wire::{self, WireKeys};
use teagarden_mfa::unlock::{self, UnlockInputs};
use teagarden_telegram::client::{BlockTransport, ForumAdmin};
use zeroize::Zeroizing;

/// The opener a bootstrap copy is sealed for.
pub(crate) enum Opener {
    /// The password opener (`wire::password_key`) of an enrolled password.
    Password([u8; 32]),
    /// The recovery opener (`wire::recovery_key`) of a replacement sentence.
    Recovery([u8; 32]),
}

/// Publish the newest acknowledged header again, sealed for `opener`, and put
/// this computer's own keys back on the transport (also when the upload
/// fails). Returns the message id of the copy.
pub(crate) async fn publish(
    transport: &dyn BlockTransport,
    opened: &manager::OpenVolumeResult,
    opener: &Opener,
) -> Result<i64> {
    let base = &opened.paths.base_dir;
    let seal = super::wire_seal::load(base, &opened.hierarchy.wrapping, opened.config.volume_id)?
        .context(super::wire_seal::NOT_SEALED)?;
    anyhow::ensure!(
        !opened.config.sdo_header_pending,
        "a header revision is still pending publication; mount the volume to finish it"
    );
    let bytes = std::fs::read(base.join(manager::OWNER_HEADER_FILENAME))
        .context("read the newest acknowledged owner header")?;
    let header = HeaderDocument::decode_pinned(
        &bytes,
        &opened.hierarchy.integrity,
        opened.config.sdo_owner_public_key.as_deref(),
    )
    .context("authenticate the newest acknowledged owner header")?;
    anyhow::ensure!(
        header.revision == opened.config.sdo_header_revision_published
            && header.group_id == opened.config.telegram_group_id
            && header.topic_id == opened.config.telegram_topic_id,
        "the acknowledged owner header is not the volume's newest published revision"
    );
    let root = wire::root_key(opened.hierarchy.root.as_bytes());
    let keys = match opener {
        Opener::Password(password) => WireKeys::new(
            Some(seal.volume),
            Some(*password),
            seal.recovery,
            Some(root),
        ),
        Opener::Recovery(recovery) => WireKeys::new(
            Some(seal.volume),
            Some(seal.password),
            Some(*recovery),
            Some(root),
        ),
    };
    transport
        .install_wire_keys(keys)
        .map_err(|e| anyhow::anyhow!("install the bootstrap seal keys: {e}"))?;
    let uploaded = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        transport.upload_home(&bytes, "teagarden-header-v1.tgh"),
    )
    .await;
    // Whatever happened, the transport goes back to this computer's keys.
    let restored = transport
        .install_wire_keys(seal.wire_keys(&opened.hierarchy))
        .map_err(|e| anyhow::anyhow!("restore the wire-seal keys: {e}"));
    let uploaded = uploaded
        .map_err(|_| anyhow::anyhow!("the bootstrap upload timed out"))?
        .context("upload the bootstrap copy of the header")?;
    restored?;
    tracing::info!(
        message_id = uploaded.message_id,
        revision = header.revision,
        "published a bootstrap copy of the header"
    );
    Ok(uploaded.message_id)
}

/// What a fresh computer needs, besides the credential, to attach.
pub(crate) struct AttachTarget {
    pub(crate) group_id: i64,
    pub(crate) topic_id: i64,
    pub(crate) owner_public_key: String,
}

fn attach_target(opened: &manager::OpenVolumeResult) -> Result<AttachTarget> {
    Ok(AttachTarget {
        group_id: opened.config.telegram_group_id,
        topic_id: opened.config.telegram_topic_id,
        owner_public_key: opened
            .config
            .sdo_owner_public_key
            .clone()
            .context("the volume has no pinned owner key")?,
    })
}

/// What an enrollment did.
pub(crate) struct Enrolled {
    pub(crate) target: AttachTarget,
    /// The new slot, or `None` when the password was already enrolled and only
    /// its bootstrap copy was published again.
    pub(crate) slot_id: Option<teagarden_mfa::kslot::SlotId>,
}

fn reload_config(opened: &mut manager::OpenVolumeResult) -> Result<()> {
    // A slot change touches the vault and the config's anchors and header
    // state, not the hierarchy (the master key is the same).
    opened.config = serde_json::from_slice(
        &std::fs::read(&opened.paths.config_path).context("read the volume config")?,
    )
    .context("parse the volume config")?;
    Ok(())
}

/// What a slot command may touch: a key-protected volume with an owner header.
fn require_publishable(opened: &manager::OpenVolumeResult, what: &str) -> Result<()> {
    anyhow::ensure!(
        opened.config.key_protection.is_some(),
        "{what} needs a key-protected volume (`volume create --key-protection`). This volume's \
         one password is what its keys are derived from, so a second password cannot open it. \
         `key rotate` changes that password"
    );
    anyhow::ensure!(
        opened.config.sdo_owner_public_key.is_some(),
        "{what} publishes a header to Telegram, and this volume has no owner-signed header"
    );
    super::wire_seal::require_local_opened(opened)
}

/// Add a password to a key-protected volume and publish what a fresh computer
/// needs to attach with it: the changed header (sealed as every document is)
/// and its bootstrap copy. Run again with the same password it finishes a
/// bootstrap copy an earlier run did not publish.
pub(crate) async fn enroll_password(
    volumes_dir: &std::path::Path,
    volume_id: &str,
    existing: &UnlockInputs<'_>,
    new_password: &[u8],
    label: &str,
    transport: &dyn ForumAdmin,
    admin: &manager::OwnerAdminLock,
) -> Result<Enrolled> {
    let mut opened = unlock::open_volume(volume_id, existing, volumes_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    require_publishable(&opened, "an additional password")?;
    anyhow::ensure!(
        new_password.len() >= unlock::MIN_PASSPHRASE_LEN,
        "a password must be at least {} characters",
        unlock::MIN_PASSPHRASE_LEN
    );
    // One Argon2id run (the fixed seal cost); attach does the same once.
    let opener = wire::password_key(
        new_password,
        opened.config.telegram_group_id,
        opened.config.telegram_topic_id,
    )
    .context("derive the new password's seal opener")?;
    let already = unlock::open_volume(
        volume_id,
        &UnlockInputs {
            password: Some(new_password),
            ..Default::default()
        },
        volumes_dir,
    )
    .is_ok();

    super::volume::prepare_slot_header_update(transport, &opened, admin).await?;
    let slot_id = if already {
        None
    } else {
        let slot = unlock::enroll_factor_in_transaction(
            volume_id,
            existing,
            unlock::EnrollFactor::Passphrase {
                password: Zeroizing::new(new_password.to_vec()),
                label: label.to_owned(),
            },
            volumes_dir,
            admin,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        reload_config(&mut opened)?;
        super::volume::publish_slot_header_update_in_transaction(transport, &opened, admin).await?;
        reload_config(&mut opened)?;
        Some(slot)
    };
    publish(transport, &opened, &Opener::Password(opener))
        .await
        .context(
            "the password is enrolled and its header is published, but the bootstrap copy that \
             lets a fresh computer attach with it was not; run the same command again",
        )?;
    Ok(Enrolled {
        target: attach_target(&opened)?,
        slot_id,
    })
}

/// What a recovery replacement did.
pub(crate) struct ReplacedRecovery {
    pub(crate) target: AttachTarget,
    pub(crate) removed: usize,
}

/// Replace the recovery sentence and publish the changed header and the
/// bootstrap copy for the new sentence. `show` receives the sentence as soon as
/// it exists locally, before anything is published: it is not stored anywhere
/// else.
pub(crate) async fn replace_recovery(
    volumes_dir: &std::path::Path,
    volume_id: &str,
    existing: &UnlockInputs<'_>,
    transport: &dyn ForumAdmin,
    admin: &manager::OwnerAdminLock,
    show: impl FnOnce(&str),
) -> Result<ReplacedRecovery> {
    let mut opened = unlock::open_volume(volume_id, existing, volumes_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    require_publishable(&opened, "a replacement recovery sentence")?;
    super::volume::prepare_slot_header_update(transport, &opened, admin).await?;
    let replaced =
        unlock::replace_recovery_slot_in_transaction(volume_id, existing, volumes_dir, admin)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    show(replaced.sentence.as_str());
    let secret = super::wire_seal::sentence_secret(replaced.sentence.as_str())?;
    reload_config(&mut opened)?;
    super::volume::publish_slot_header_update_in_transaction(transport, &opened, admin).await?;
    reload_config(&mut opened)?;
    publish(
        transport,
        &opened,
        &Opener::Recovery(wire::recovery_key(&secret)),
    )
    .await
    .context(
        "the new sentence is enrolled and its header is published, but the bootstrap copy that \
         lets a fresh computer attach with it was not; run `keyslot replace-recovery` again for \
         a new sentence",
    )?;
    Ok(ReplacedRecovery {
        target: attach_target(&opened)?,
        removed: replaced.removed.len(),
    })
}
