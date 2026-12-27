//! A second (third, ...) password and a replacement recovery sentence for a
//! key-protected volume. Both change only the slot vault: the master key, and
//! so every key derived from it, stays the same.

use teagarden_core::volume::manager;
use teagarden_mfa::kslot::{SlotType, SlotVault};
use teagarden_mfa::unlock::{
    self, create_protected_volume, open_volume, EnrollFactor, UnlockInputs, SLOT_VAULT_FILENAME,
};
use zeroize::Zeroizing;

const PW: &[u8] = b"correct-horse-battery-staple";
const LAPTOP: &[u8] = b"a-laptop-password";

fn volume(dir: &std::path::Path) -> (String, String) {
    let pc = create_protected_volume(Some("slots"), PW, dir, 0, 0, 0, None).unwrap();
    (
        pc.created.config.volume_id.to_string(),
        pc.recovery_sentence.to_string(),
    )
}

fn root_of(id: &str, inputs: &UnlockInputs<'_>, dir: &std::path::Path) -> Vec<u8> {
    open_volume(id, inputs, dir)
        .unwrap()
        .hierarchy
        .root
        .as_bytes()
        .to_vec()
}

fn password(bytes: &[u8]) -> UnlockInputs<'_> {
    UnlockInputs {
        password: Some(bytes),
        ..Default::default()
    }
}

#[test]
fn an_enrolled_password_opens_the_same_volume_and_leaves_the_others_working() {
    let dir = tempfile::tempdir().unwrap();
    let (id, sentence) = volume(dir.path());
    let before = root_of(&id, &password(PW), dir.path());
    assert!(open_volume(&id, &password(LAPTOP), dir.path()).is_err());

    let admin = manager::OwnerAdminLock::acquire(&dir.path().join(&id)).unwrap();
    let slot = unlock::enroll_factor_in_transaction(
        &id,
        &password(PW),
        EnrollFactor::Passphrase {
            password: Zeroizing::new(LAPTOP.to_vec()),
            label: "laptop".into(),
        },
        dir.path(),
        &admin,
    )
    .unwrap();
    drop(admin);

    assert_eq!(root_of(&id, &password(LAPTOP), dir.path()), before);
    assert_eq!(root_of(&id, &password(PW), dir.path()), before);
    let recovery = UnlockInputs {
        recovery_sentence: Some(&sentence),
        ..Default::default()
    };
    assert_eq!(root_of(&id, &recovery, dir.path()), before);
    let vault = SlotVault::load(dir.path().join(&id).join(SLOT_VAULT_FILENAME)).unwrap();
    let listed = vault
        .slots()
        .into_iter()
        .find(|s| s.slot_id == slot)
        .unwrap();
    assert_eq!(listed.label, "laptop");
    assert_eq!(listed.slot_type, SlotType::Passphrase);
}

#[test]
fn a_password_that_is_too_short_is_refused_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (id, _) = volume(dir.path());
    let path = dir.path().join(&id).join(SLOT_VAULT_FILENAME);
    let before = std::fs::read(&path).unwrap();
    let admin = manager::OwnerAdminLock::acquire(&dir.path().join(&id)).unwrap();
    let error = unlock::enroll_factor_in_transaction(
        &id,
        &password(PW),
        EnrollFactor::Passphrase {
            password: Zeroizing::new(b"short".to_vec()),
            label: "x".into(),
        },
        dir.path(),
        &admin,
    )
    .unwrap_err();
    assert!(format!("{error}").contains("at least 8"), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn replacing_the_recovery_sentence_retires_the_old_one_and_keeps_the_master_key() {
    let dir = tempfile::tempdir().unwrap();
    let (id, old_sentence) = volume(dir.path());
    let before = root_of(&id, &password(PW), dir.path());

    // The old sentence authorises its own replacement (the password is lost).
    let admin = manager::OwnerAdminLock::acquire(&dir.path().join(&id)).unwrap();
    let replaced = unlock::replace_recovery_slot_in_transaction(
        &id,
        &UnlockInputs {
            recovery_sentence: Some(&old_sentence),
            ..Default::default()
        },
        dir.path(),
        &admin,
    )
    .unwrap();
    drop(admin);
    assert_eq!(replaced.removed.len(), 1);
    assert_ne!(replaced.slot_id, replaced.removed[0].slot_id);
    assert_ne!(replaced.sentence.as_str(), old_sentence);

    let new = UnlockInputs {
        recovery_sentence: Some(replaced.sentence.as_str()),
        ..Default::default()
    };
    assert_eq!(root_of(&id, &new, dir.path()), before);
    assert_eq!(root_of(&id, &password(PW), dir.path()), before);
    let old = UnlockInputs {
        recovery_sentence: Some(&old_sentence),
        ..Default::default()
    };
    assert!(open_volume(&id, &old, dir.path()).is_err());
    let vault = SlotVault::load(dir.path().join(&id).join(SLOT_VAULT_FILENAME)).unwrap();
    let recovery_slots = vault
        .slots()
        .into_iter()
        .filter(|s| s.slot_type == SlotType::Recovery)
        .count();
    assert_eq!(recovery_slots, 1);
}
