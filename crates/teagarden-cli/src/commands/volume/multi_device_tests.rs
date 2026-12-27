//! Per-computer credentials, end to end over `MockTransport`: an owner enrolls
//! a password (or replaces the recovery sentence), and a computer with nothing
//! of the volume attaches with it. See docs/design/TDD-multi-device.md.

use super::super::wire_bootstrap;
use super::super::wire_seal;
use super::*;
use teagarden_core::wire::{self, WireKeys};
use teagarden_mfa::unlock::{self, UnlockInputs};
use teagarden_telegram::mock::MockTransport;

const OWNER: &str = "the-owners-password";
const LAPTOP: &str = "laptop-password-1";
const DESKTOP: &str = "desktop-password-2";
const PHONE: &str = "phone-password-3";
const WRONG: &str = "never-enrolled-password";

struct Fixture {
    volumes: tempfile::TempDir,
    _cfg: tempfile::TempDir,
    mock: Arc<MockTransport>,
    id: String,
    /// The recovery sentence printed at creation.
    sentence: String,
    group: i64,
    topic: i64,
    owner_key: Option<String>,
}

impl Fixture {
    async fn new(key_protection: bool) -> Self {
        crate::commands::test_volume::cheap_hashes();
        let volumes = tempfile::tempdir().unwrap();
        let cfg = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockTransport::new_unbound());
        let (id, _) = create_command(
            mock.as_ref(),
            &cfg.path().join("group.json"),
            volumes.path(),
            "many-computers",
            OWNER,
            None,
            key_protection,
            crate::commands::group::GroupOptions::named(None),
        )
        .await
        .unwrap();
        let sentence = tests::CREATED_RECOVERY_SENTENCE
            .with(|slot| slot.borrow_mut().take())
            .unwrap_or_default();
        let opened = unlock::open_volume(&id, &Self::inputs(OWNER), volumes.path()).unwrap();
        Self {
            group: opened.config.telegram_group_id,
            topic: opened.config.telegram_topic_id,
            owner_key: opened.config.sdo_owner_public_key.clone(),
            volumes,
            _cfg: cfg,
            mock,
            id,
            sentence,
        }
    }

    fn inputs<'a>(password: &'a str) -> UnlockInputs<'a> {
        UnlockInputs {
            password: Some(password.as_bytes()),
            ..Default::default()
        }
    }

    fn open(&self, password: &str) -> manager::OpenVolumeResult {
        unlock::open_volume(&self.id, &Self::inputs(password), self.volumes.path()).unwrap()
    }

    fn admin(&self) -> manager::OwnerAdminLock {
        manager::OwnerAdminLock::acquire(&self.volumes.path().join(&self.id)).unwrap()
    }

    fn documents(&self) -> usize {
        self.mock.message_count()
    }

    /// The owner enrolls `password`, authorised by `existing`.
    async fn enroll(&self, existing: &str, password: &str) -> Result<wire_bootstrap::Enrolled> {
        wire_bootstrap::enroll_password(
            self.volumes.path(),
            &self.id,
            &Self::inputs(existing),
            password.as_bytes(),
            "laptop",
            self.mock.as_ref(),
            &self.admin(),
        )
        .await
    }

    /// The owner removes slot `slot`, authorised by `existing` (the commands
    /// `keyslot remove-slot` runs: prepare, change, publish).
    async fn remove_slot(&self, existing: &str, slot: teagarden_mfa::kslot::SlotId) {
        let admin = self.admin();
        let mut opened = self.open(existing);
        prepare_slot_header_update(self.mock.as_ref(), &opened, &admin)
            .await
            .unwrap();
        unlock::remove_factor_slot_in_transaction(
            &self.id,
            &Self::inputs(existing),
            slot,
            self.volumes.path(),
            &admin,
        )
        .unwrap();
        opened.config =
            serde_json::from_slice(&std::fs::read(&opened.paths.config_path).unwrap()).unwrap();
        publish_slot_header_update_in_transaction(self.mock.as_ref(), &opened, &admin)
            .await
            .unwrap();
    }

    /// A computer with nothing of the volume attaches with a credential.
    async fn attach(
        &self,
        credential: &str,
        recovery: bool,
    ) -> (Result<manager::OpenVolumeResult>, tempfile::TempDir) {
        let fresh = tempfile::tempdir().unwrap();
        let stranger = self.mock.fork_session();
        let attached = attach_command(
            &stranger,
            self.group,
            self.topic,
            credential.as_bytes(),
            recovery,
            fresh.path(),
            self.owner_key.as_deref(),
        )
        .await;
        (attached, fresh)
    }

    fn published_revision(&self) -> u64 {
        self.open(OWNER).config.sdo_header_revision_published
    }
}

fn root_bytes(opened: &manager::OpenVolumeResult) -> Vec<u8> {
    opened.hierarchy.root.as_bytes().to_vec()
}

fn error_text<T>(result: Result<T>) -> String {
    format!("{:#}", result.err().expect("expected an error"))
}

fn slot_count(f: &Fixture) -> usize {
    teagarden_mfa::kslot::SlotVault::load(
        f.volumes
            .path()
            .join(&f.id)
            .join(unlock::SLOT_VAULT_FILENAME),
    )
    .unwrap()
    .slot_count()
}

/// The headline: a password added later attaches on a computer that has
/// nothing, and it is the same volume.
#[tokio::test]
async fn an_enrolled_password_attaches_on_a_fresh_computer() {
    let f = Fixture::new(true).await;
    let owner = f.open(OWNER);

    // Before the enrollment the password means nothing to Telegram or the volume.
    let (before, _dir) = f.attach(LAPTOP, false).await;
    assert!(error_text(before).contains("no TGHD header found"));

    let enrolled = f.enroll(OWNER, LAPTOP).await.unwrap();
    assert!(enrolled.slot_id.is_some());
    assert_eq!(enrolled.target.group_id, owner.config.telegram_group_id);

    let (attached, _dir) = f.attach(LAPTOP, false).await;
    let attached = attached.unwrap();
    assert_eq!(attached.config.volume_id, owner.config.volume_id);
    assert_eq!(root_bytes(&attached), root_bytes(&owner));
    assert_eq!(
        attached.config.sdo_header_revision_published,
        f.published_revision()
    );
    // The new computer holds the volume's seal keys, so it can write.
    let keys = wire_seal::load(
        &attached.paths.base_dir,
        &attached.hierarchy.wrapping,
        attached.config.volume_id,
    )
    .unwrap()
    .expect("an attached computer stores the seal keys");
    let owner_keys = wire_seal::load(
        &owner.paths.base_dir,
        &owner.hierarchy.wrapping,
        owner.config.volume_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(keys.volume, owner_keys.volume);

    // The owner's own password is untouched, and so is the recovery sentence.
    assert!(f.attach(OWNER, false).await.0.is_ok());
    assert!(f.attach(&f.sentence, true).await.0.is_ok());
}

/// One bootstrap copy per enrolled password: the seal prefix has one password
/// wrap. Each attaches, each lands on the newest header, and none of them opens
/// another's copy.
#[tokio::test]
async fn three_enrolled_passwords_each_attach_at_the_newest_revision() {
    let f = Fixture::new(true).await;
    let baseline = f.documents();
    f.enroll(OWNER, LAPTOP).await.unwrap();
    f.enroll(LAPTOP, DESKTOP).await.unwrap();
    f.enroll(OWNER, PHONE).await.unwrap();
    // Each enrollment is one header revision and one bootstrap copy.
    assert_eq!(f.documents(), baseline + 6);
    let newest = f.published_revision();
    assert_eq!(slot_count(&f), 5, "owner, recovery and three passwords");

    for password in [OWNER, LAPTOP, DESKTOP, PHONE] {
        let (attached, _dir) = f.attach(password, false).await;
        let attached = attached.unwrap_or_else(|e| panic!("{password} must attach: {e:#}"));
        assert_eq!(
            attached.config.sdo_header_revision_published, newest,
            "{password} lands on the newest header, not on its bootstrap copy"
        );
    }
    let (attached, _dir) = f.attach(WRONG, false).await;
    assert!(error_text(attached).contains("no TGHD header found"));
}

/// An enrolled password opens only its own copy; a later header carries only
/// the creation wraps. The attach has to take the volume key from the copy and
/// read the topic again.
#[tokio::test]
async fn a_password_enrolled_before_later_revisions_still_attaches_at_the_newest() {
    let f = Fixture::new(true).await;
    f.enroll(OWNER, LAPTOP).await.unwrap();
    let laptop_revision = f.published_revision();
    f.enroll(OWNER, DESKTOP).await.unwrap();
    f.enroll(OWNER, PHONE).await.unwrap();
    assert!(f.published_revision() > laptop_revision);

    let (attached, _dir) = f.attach(LAPTOP, false).await;
    let attached = attached.unwrap();
    assert_eq!(
        attached.config.sdo_header_revision_published,
        f.published_revision()
    );
    // What it attached to is the newest vault: it knows all five slots.
    let vault = teagarden_mfa::kslot::SlotVault::load(
        attached
            .paths
            .base_dir
            .join(teagarden_mfa::unlock::SLOT_VAULT_FILENAME),
    )
    .unwrap();
    assert_eq!(vault.slot_count(), 5);
}

/// The wire seal's contract for the copy: only the enrolled password (and the
/// volume's own keys) open it, and no other enrolled password does.
#[tokio::test]
async fn a_bootstrap_copy_opens_with_its_password_and_with_no_other() {
    let f = Fixture::new(true).await;
    let owner = f.open(OWNER);
    let (group, topic) = (
        owner.config.telegram_group_id,
        owner.config.telegram_topic_id,
    );
    let baseline = f.mock.message_ids();
    f.enroll(OWNER, LAPTOP).await.unwrap();
    let after_laptop = f.mock.message_ids();
    f.enroll(OWNER, DESKTOP).await.unwrap();
    let after_desktop = f.mock.message_ids();
    let new_ids = |from: &[i64], to: &[i64]| -> Vec<i64> {
        to.iter().filter(|id| !from.contains(id)).copied().collect()
    };
    let laptop_docs = new_ids(&baseline, &after_laptop);
    let desktop_docs = new_ids(&after_laptop, &after_desktop);
    assert_eq!(laptop_docs.len(), 2);
    assert_eq!(desktop_docs.len(), 2);

    let only = |password: &str| {
        WireKeys::new(
            None,
            Some(wire::password_key(password.as_bytes(), group, topic).unwrap()),
            None,
            None,
        )
    };
    let opens = |password: &str, docs: &[i64]| {
        docs.iter()
            .filter(|id| wire::open(&only(password), &f.mock.get_raw(**id).unwrap()).is_some())
            .count()
    };
    // Exactly one of each enrollment's two documents (its bootstrap copy)
    // opens with that password, and none opens with another's.
    assert_eq!(opens(LAPTOP, &laptop_docs), 1);
    assert_eq!(opens(DESKTOP, &desktop_docs), 1);
    assert_eq!(opens(LAPTOP, &desktop_docs), 0);
    assert_eq!(opens(DESKTOP, &laptop_docs), 0);
    assert_eq!(opens(WRONG, &laptop_docs), 0);
    assert_eq!(
        opens(OWNER, &laptop_docs),
        1,
        "the header itself opens with the creation password"
    );
}

/// A computer that holds the volume's keys reads the copy as a plain duplicate
/// of the newest header.
#[tokio::test]
async fn the_owner_reads_the_newest_header_through_a_bootstrap_copy() {
    let f = Fixture::new(true).await;
    f.enroll(OWNER, LAPTOP).await.unwrap();
    let owner = f.open(OWNER);
    let (_, header, _) = discover_latest_header(
        f.mock.as_ref(),
        owner.config.telegram_group_id,
        owner.config.telegram_topic_id,
        &owner.hierarchy.integrity,
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(header.revision, f.published_revision());
    // And the wire member is the one the volume started with: the bootstrap
    // changed nothing the successor rule looks at.
    let before = wire_seal::load(
        &owner.paths.base_dir,
        &owner.hierarchy.wrapping,
        owner.config.volume_id,
    )
    .unwrap()
    .unwrap();
    let carried = wire_seal::from_authenticated_header(&header, &owner.hierarchy)
        .unwrap()
        .unwrap();
    assert_eq!(carried.volume, before.volume);
    assert_eq!(carried.password, before.password);
}

/// Removing the slot ends attaches with the password. It does not change the
/// volume's keys, and it does not delete the bootstrap copy.
#[tokio::test]
async fn removing_an_enrolled_password_stops_attaches_but_leaves_the_old_copy_readable() {
    let f = Fixture::new(true).await;
    let owner = f.open(OWNER);
    let (group, topic) = (
        owner.config.telegram_group_id,
        owner.config.telegram_topic_id,
    );
    let baseline = f.mock.message_ids();
    let slot = f.enroll(OWNER, LAPTOP).await.unwrap().slot_id.unwrap();
    assert!(f.attach(LAPTOP, false).await.0.is_ok());
    let copies: Vec<i64> = f
        .mock
        .message_ids()
        .into_iter()
        .filter(|id| !baseline.contains(id))
        .collect();

    f.remove_slot(OWNER, slot).await;

    let (attached, dir) = f.attach(LAPTOP, false).await;
    let message = error_text(attached);
    assert!(
        message.contains("does not open the newest header"),
        "{message}"
    );
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "a refused attach leaves nothing behind"
    );
    // The owner's password and the recovery sentence are unaffected.
    assert!(f.attach(OWNER, false).await.0.is_ok());
    assert!(f.attach(&f.sentence, true).await.0.is_ok());

    // The honest part: the copy is still in Telegram and still opens with the
    // removed password's opener, and the header inside still lists its slot.
    let only = WireKeys::new(
        None,
        Some(wire::password_key(LAPTOP.as_bytes(), group, topic).unwrap()),
        None,
        None,
    );
    let readable: Vec<_> = copies
        .iter()
        .filter_map(|id| wire::open(&only, &f.mock.get_raw(*id)?))
        .collect();
    assert_eq!(readable.len(), 1);
    let inner = HeaderDocument::decode(&readable[0], &owner.hierarchy.integrity).unwrap();
    assert!(
        super::super::decrypt::derive_header_hierarchy(&inner, LAPTOP.as_bytes(), false).is_ok()
    );
}

#[tokio::test]
async fn a_wrong_password_fails_cleanly_everywhere() {
    let f = Fixture::new(true).await;
    f.enroll(OWNER, LAPTOP).await.unwrap();
    let documents = f.documents();

    // Attach: nothing found, nothing left on disk.
    let (attached, dir) = f.attach(WRONG, false).await;
    assert!(error_text(attached).contains("no TGHD header found"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

    // A wrong authorising password refuses the enrollment before anything is
    // published or changed.
    let vault = std::fs::read(
        f.volumes
            .path()
            .join(&f.id)
            .join(unlock::SLOT_VAULT_FILENAME),
    )
    .unwrap();
    assert!(f.enroll(WRONG, DESKTOP).await.is_err());
    assert_eq!(f.documents(), documents);
    assert_eq!(
        std::fs::read(
            f.volumes
                .path()
                .join(&f.id)
                .join(unlock::SLOT_VAULT_FILENAME)
        )
        .unwrap(),
        vault
    );

    // A password that is too short is refused the same way.
    let error = error_text(f.enroll(OWNER, "short").await);
    assert!(error.contains("at least 8"), "{error}");
    assert_eq!(f.documents(), documents);
}

/// A password-rooted volume's keys come from its one password; a second
/// password cannot open it, so the command refuses and says what to do.
#[tokio::test]
async fn a_password_rooted_volume_takes_no_second_password() {
    let f = Fixture::new(false).await;
    let documents = f.documents();
    let error = error_text(f.enroll(OWNER, LAPTOP).await);
    assert!(error.contains("key-protected"), "{error}");
    assert!(error.contains("key rotate"), "{error}");
    assert_eq!(f.documents(), documents);
}

/// The slot is added in one step and the bootstrap copy in a second. When the
/// copy's upload fails, running the command again with the same password
/// publishes it and adds no second slot.
#[tokio::test]
async fn running_the_enrollment_again_publishes_a_missing_bootstrap_copy() {
    let f = Fixture::new(true).await;
    // The header revision uploads; the bootstrap copy after it does not.
    f.mock.set_fail_uploads_after(f.documents() + 1);
    let error = error_text(f.enroll(OWNER, LAPTOP).await);
    assert!(error.contains("run the same command again"), "{error}");
    f.mock.set_fail_uploads_after(usize::MAX);
    let (attached, _dir) = f.attach(LAPTOP, false).await;
    assert!(attached.is_err(), "no copy, no attach");
    let slots = slot_count(&f);
    let revision = f.published_revision();

    let again = f.enroll(OWNER, LAPTOP).await.unwrap();
    assert!(again.slot_id.is_none(), "the password is already enrolled");
    assert_eq!(slot_count(&f), slots);
    assert_eq!(f.published_revision(), revision, "no new header revision");
    assert!(f.attach(LAPTOP, false).await.0.is_ok());
    // The failed upload did not leave the transport on the one-off keys.
    f.enroll(OWNER, DESKTOP).await.unwrap();
    assert!(f.attach(OWNER, false).await.0.is_ok());
}

#[tokio::test]
async fn replacing_the_recovery_sentence_attaches_with_the_new_one_only() {
    let f = Fixture::new(true).await;
    assert!(f.attach(&f.sentence, true).await.0.is_ok());
    let owner = f.open(OWNER);

    let old_secret = wire_seal::sentence_secret(&f.sentence).unwrap();
    let old_only = WireKeys::new(None, None, Some(wire::recovery_key(&old_secret)), None);
    let before = f.mock.message_ids();
    let seal_before = wire_seal::load(
        &owner.paths.base_dir,
        &owner.hierarchy.wrapping,
        owner.config.volume_id,
    )
    .unwrap()
    .unwrap();

    // The old sentence authorises its own replacement (the password is lost).
    let mut shown = None;
    let done = wire_bootstrap::replace_recovery(
        f.volumes.path(),
        &f.id,
        &UnlockInputs {
            recovery_sentence: Some(&f.sentence),
            ..Default::default()
        },
        f.mock.as_ref(),
        &f.admin(),
        |sentence| shown = Some(sentence.to_owned()),
    )
    .await
    .unwrap();
    let new_sentence = shown.expect("the sentence is shown once");
    assert_ne!(new_sentence, f.sentence);
    assert_eq!(done.removed, 1);

    let (attached, _dir) = f.attach(&new_sentence, true).await;
    let attached = attached.unwrap();
    assert_eq!(root_bytes(&attached), root_bytes(&owner));
    assert_eq!(
        attached.config.sdo_header_revision_published,
        f.published_revision()
    );
    // What the replacement uploaded: the header revision, then its bootstrap
    // copy. The seal keys of this computer and of the header did not change,
    // so the revision is sealed for the creation sentence's opener still, and
    // only the copy is sealed for the new one.
    let uploaded: Vec<i64> = f
        .mock
        .message_ids()
        .into_iter()
        .filter(|id| !before.contains(id))
        .collect();
    assert_eq!(uploaded.len(), 2);
    let new_secret = wire_seal::sentence_secret(&new_sentence).unwrap();
    let new_only = WireKeys::new(None, None, Some(wire::recovery_key(&new_secret)), None);
    let (revision, copy) = (
        f.mock.get_raw(uploaded[0]).unwrap(),
        f.mock.get_raw(uploaded[1]).unwrap(),
    );
    assert!(wire::open(&old_only, &revision).is_some());
    assert!(wire::open(&new_only, &revision).is_none());
    assert!(wire::open(&new_only, &copy).is_some());
    assert!(wire::open(&old_only, &copy).is_none());
    let seal_after = wire_seal::load(
        &owner.paths.base_dir,
        &owner.hierarchy.wrapping,
        owner.config.volume_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(seal_after.recovery, seal_before.recovery);
    assert_eq!(
        seal_after.recovery,
        Some(wire::recovery_key(&old_secret)),
        "the seal's recovery opener stays the creation sentence's until a rotation"
    );

    // The old sentence opens the newest header's framing, but a recovery
    // sentence that fails to unlock the vault is then read as an exported root
    // (as for every attach), which authenticates nothing here: it fails at the
    // header's integrity check and leaves nothing on disk.
    let (old, dir) = f.attach(&f.sentence, true).await;
    assert_eq!(
        error_text(old),
        "authenticate newest Telegram header: integrity check failed: hash mismatch"
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    assert!(f.attach(OWNER, false).await.0.is_ok());
    assert_eq!(slot_count(&f), 2, "password and the one new recovery slot");
}

#[tokio::test]
async fn a_recovery_sentence_cannot_be_replaced_on_a_password_rooted_volume() {
    let f = Fixture::new(false).await;
    let documents = f.documents();
    let error = error_text(
        wire_bootstrap::replace_recovery(
            f.volumes.path(),
            &f.id,
            &Fixture::inputs(OWNER),
            f.mock.as_ref(),
            &f.admin(),
            |_| panic!("no sentence may be made"),
        )
        .await,
    );
    assert!(error.contains("key-protected"), "{error}");
    assert_eq!(f.documents(), documents);
}

/// A rotation replaces the vault with one that has the new password and a new
/// sentence only, re-seals the headers for them and deletes the superseded
/// ones, bootstrap copies included. No enrolled password survives it; each can
/// be enrolled again on the rotated volume.
#[cfg(feature = "key-rotation")]
#[tokio::test]
async fn a_rotation_ends_every_enrolled_password_and_they_can_be_enrolled_again() {
    const NEXT: &str = "the-rotated-password";
    let f = Fixture::new(true).await;
    f.enroll(OWNER, LAPTOP).await.unwrap();
    f.enroll(OWNER, DESKTOP).await.unwrap();
    for password in [OWNER, LAPTOP, DESKTOP] {
        assert!(f.attach(password, false).await.0.is_ok());
    }

    let old_path = f.volumes.path().join("old-password");
    let next_path = f.volumes.path().join("next-password");
    std::fs::write(&old_path, OWNER).unwrap();
    std::fs::write(&next_path, NEXT).unwrap();
    f.mock.clear_channel_binding();
    super::super::key::TEST_PORTABLE_TRANSPORT
        .scope(
            f.mock.clone(),
            super::super::key::rotate_in(
                f.volumes.path(),
                &f.id,
                Some(old_path.to_str().unwrap()),
                None,
                Some(next_path.to_str().unwrap()),
                false,
            ),
        )
        .await
        .unwrap();
    let rotated_sentence = tests::ROTATED_RECOVERY_SENTENCE
        .with(|slot| slot.borrow_mut().take())
        .expect("a rotation records its sentence for tests");

    // Only the rotation's own credentials attach.
    for password in [OWNER, LAPTOP, DESKTOP] {
        let (attached, _dir) = f.attach(password, false).await;
        assert!(
            attached.is_err(),
            "{password} must not attach after a rotation"
        );
    }
    let (attached, _dir) = f.attach(NEXT, false).await;
    attached.unwrap();
    let (by_sentence, _dir) = f.attach(&rotated_sentence, true).await;
    by_sentence.unwrap();

    // Enrolling after the rotation works the same way.
    wire_bootstrap::enroll_password(
        f.volumes.path(),
        &f.id,
        &Fixture::inputs(NEXT),
        PHONE.as_bytes(),
        "phone",
        f.mock.as_ref(),
        &f.admin(),
    )
    .await
    .unwrap();
    let (attached, _dir) = f.attach(PHONE, false).await;
    attached.unwrap();
    for password in [LAPTOP, DESKTOP] {
        assert!(f.attach(password, false).await.0.is_err());
    }
}
