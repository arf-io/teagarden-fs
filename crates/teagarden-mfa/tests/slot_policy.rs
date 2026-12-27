#![cfg(feature = "slot-policy")]
//! Threshold policy, rotation and one-slot proofs on a real key-protected volume
//! (`teagarden_mfa::slot_ops`), driven through the same library calls the CLI
//! makes. Device factors are software protectors reporting a device-bound slot
//! type: no FIDO2 key, TPM or HSM is involved, so these prove the vault, policy
//! and transaction logic, not any device driver.

use std::path::Path;

use zeroize::Zeroizing;

use teagarden_core::volume::manager;
use teagarden_mfa::kslot::{
    Enrollment, Kek, KekTransport, PassphraseProtector, SlotProtector, SlotType, SlotVault,
};
use teagarden_mfa::slot_ops::{prove_slot, rotate_slot, set_group_policy, GroupRequest, NewFactor};
use teagarden_mfa::unlock::{
    create_protected_volume, enroll_factor, open_volume, remove_factor_slot, EnrollFactor,
    UnlockInputs, SLOT_VAULT_FILENAME,
};

const PW: &[u8] = b"correct-horse-battery-staple";
const NEW_PW: &[u8] = b"a-second-passphrase-for-the-group";

/// A software stand-in for a device factor: a fixed secret gives the KEK, and
/// `ty` is the slot kind it reports (so FIDO2 / TPM2 rules apply to it).
#[derive(Clone)]
struct SoftDevice {
    secret: [u8; 32],
    ty: SlotType,
}

impl SoftDevice {
    fn new(seed: u8, ty: SlotType) -> Self {
        Self {
            secret: [seed; 32],
            ty,
        }
    }
    fn kek(&self) -> Kek {
        Kek::from_bytes(blake3::derive_key("slot-policy-test", &self.secret))
    }
}

impl SlotProtector for SoftDevice {
    fn slot_type(&self) -> SlotType {
        self.ty
    }
    fn enroll(&mut self) -> teagarden_mfa::error::Result<Enrollment> {
        Ok(Enrollment {
            params: serde_json::json!({ "soft": true }),
            transport: KekTransport::Derived,
            kek: self.kek(),
        })
    }
    fn recover_kek(
        &self,
        _params: &serde_json::Value,
        _transport: &KekTransport,
    ) -> teagarden_mfa::error::Result<Kek> {
        Ok(self.kek())
    }
}

/// A device that counts how often it is enrolled, so a test can show hardware
/// was not touched.
struct CountingDevice {
    inner: SoftDevice,
    enrolled: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl SlotProtector for CountingDevice {
    fn slot_type(&self) -> SlotType {
        self.inner.ty
    }
    fn enroll(&mut self) -> teagarden_mfa::error::Result<Enrollment> {
        self.enrolled
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.enroll()
    }
    fn recover_kek(
        &self,
        p: &serde_json::Value,
        t: &KekTransport,
    ) -> teagarden_mfa::error::Result<Kek> {
        self.inner.recover_kek(p, t)
    }
}

/// A device whose unlock never reproduces the KEK it enrolled with (a token
/// that enrolled but cannot unlock). A proof must catch it.
struct BrokenDevice(SoftDevice);

impl SlotProtector for BrokenDevice {
    fn slot_type(&self) -> SlotType {
        self.0.ty
    }
    fn enroll(&mut self) -> teagarden_mfa::error::Result<Enrollment> {
        self.0.enroll()
    }
    fn recover_kek(
        &self,
        _p: &serde_json::Value,
        _t: &KekTransport,
    ) -> teagarden_mfa::error::Result<Kek> {
        Ok(Kek::from_bytes([0xEE; 32]))
    }
}

fn device(seed: u8, ty: SlotType) -> NewFactor {
    NewFactor::Device(EnrollFactor::Test(Box::new(SoftDevice::new(seed, ty))))
}

struct Fixture {
    dir: tempfile::TempDir,
    id: String,
    sentence: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let pc = create_protected_volume(Some("policy"), PW, dir.path(), 0, 0, 0, None).unwrap();
        Self {
            id: pc.created.config.volume_id.to_string(),
            sentence: pc.recovery_sentence.to_string(),
            dir,
        }
    }
    fn path(&self) -> &Path {
        self.dir.path()
    }
    fn vault_path(&self) -> std::path::PathBuf {
        self.path().join(&self.id).join(SLOT_VAULT_FILENAME)
    }
    fn vault(&self) -> SlotVault {
        SlotVault::load(self.vault_path()).unwrap()
    }
    fn pw_inputs(&self) -> UnlockInputs<'static> {
        UnlockInputs {
            password: Some(PW),
            ..Default::default()
        }
    }
    fn opens_with_password(&self, pw: &'static [u8]) -> bool {
        open_volume(
            &self.id,
            &UnlockInputs {
                password: Some(pw),
                ..Default::default()
            },
            self.path(),
        )
        .is_ok()
    }
    fn opens_with_recovery(&self) -> bool {
        open_volume(
            &self.id,
            &UnlockInputs {
                recovery_sentence: Some(&self.sentence),
                ..Default::default()
            },
            self.path(),
        )
        .is_ok()
    }
    /// Mark the pending header revision published, as the CLI does after the
    /// upload, so the next slot change may start. (No Telegram here.)
    fn acknowledge(&self) {
        let path = self.path().join(&self.id).join("volume.json");
        let mut config: teagarden_core::volume::config::VolumeConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let vault = self.vault();
        let pw = pw_protector(PW);
        let mk = vault.unlock(&[&pw]).unwrap();
        let hierarchy = manager::derive_master_key_hierarchy(&config, mk.as_bytes()).unwrap();
        config.sdo_header_revision_published = config.sdo_header_revision_reserved;
        config.sdo_header_pending = false;
        config.sdo_header_pending_sha256 = None;
        config.sdo_header_pending_bytes = None;
        let admin = manager::OwnerAdminLock::acquire(&self.path().join(&self.id)).unwrap();
        manager::save_config_resealed_in_transaction(&mut config, &hierarchy, &path, &admin)
            .unwrap();
    }
    /// Disk state a refused change must leave alone.
    fn snapshot(&self) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(self.vault_path()).unwrap(),
            std::fs::read(self.path().join(&self.id).join("volume.json")).unwrap(),
        )
    }
    /// Open the volume with the master key `vault` yields for `protectors`
    /// (targeted), proving the vault and the volume agree.
    fn opens_with_vault(&self, protectors: &[&dyn SlotProtector]) -> bool {
        let vault = self.vault();
        match vault.unlock_targeted(protectors) {
            Ok(mk) => manager::open_volume_with_master_key(
                &self.id,
                mk.as_bytes(),
                vault.generation(),
                &vault.state_digest(),
                self.path(),
            )
            .is_ok(),
            Err(_) => false,
        }
    }
}

fn pw_protector(pw: &[u8]) -> PassphraseProtector {
    PassphraseProtector::new(pw.to_vec(), teagarden_mfa::kslot::Argon2Cost::default())
}

fn require_passphrase_and_fido2(f: &Fixture) -> teagarden_mfa::slot_ops::PolicyOutcome {
    set_group_policy(
        &f.id,
        &f.pw_inputs(),
        GroupRequest {
            members: vec![
                (
                    "passphrase".into(),
                    NewFactor::Passphrase(Zeroizing::new(NEW_PW.to_vec())),
                ),
                ("fido2".into(), device(7, SlotType::Fido2Hmac)),
            ],
            threshold: 2,
            keep: vec![],
        },
        f.path(),
    )
    .expect("policy must be accepted")
}

#[test]
fn requiring_passphrase_and_fido2_stops_the_passphrase_alone_and_keeps_recovery() {
    let f = Fixture::new();
    assert!(f.opens_with_password(PW), "precondition: password opens");
    let out = require_passphrase_and_fido2(&f);

    // The old standalone passphrase slot is gone: it would have bypassed the group.
    assert_eq!(out.removed.len(), 1);
    assert_eq!(out.removed[0].slot_type, SlotType::Passphrase);
    assert!(!f.opens_with_password(PW), "old passphrase alone must fail");
    // The group's own passphrase alone is not enough either.
    assert!(
        !f.opens_with_password(NEW_PW),
        "the group's passphrase alone must fail"
    );
    // Only the recovery slot stays standalone, and it still opens (break-glass).
    assert_eq!(out.kept.len(), 1);
    assert_eq!(out.kept[0].slot_type, SlotType::Recovery);
    assert!(f.opens_with_recovery());

    // Passphrase AND device together open the volume; either alone does not.
    let pw = pw_protector(NEW_PW);
    let dev = SoftDevice::new(7, SlotType::Fido2Hmac);
    assert!(f.opens_with_vault(&[&pw, &dev]));
    assert!(!f.opens_with_vault(&[&pw]));
    assert!(!f.opens_with_vault(&[&dev]));
    // A different device is not the enrolled one.
    let other = SoftDevice::new(8, SlotType::Fido2Hmac);
    assert!(!f.opens_with_vault(&[&pw, &other]));
}

#[test]
fn two_of_three_threshold_opens_with_any_two() {
    let f = Fixture::new();
    set_group_policy(
        &f.id,
        &f.pw_inputs(),
        GroupRequest {
            members: vec![
                (
                    "passphrase".into(),
                    NewFactor::Passphrase(Zeroizing::new(NEW_PW.to_vec())),
                ),
                ("fido2".into(), device(7, SlotType::Fido2Hmac)),
                ("tpm2".into(), device(9, SlotType::Tpm2)),
            ],
            threshold: 2,
            keep: vec![],
        },
        f.path(),
    )
    .unwrap();
    let pw = pw_protector(NEW_PW);
    let fido = SoftDevice::new(7, SlotType::Fido2Hmac);
    let tpm = SoftDevice::new(9, SlotType::Tpm2);
    assert!(f.opens_with_vault(&[&pw, &fido]));
    assert!(f.opens_with_vault(&[&pw, &tpm]));
    assert!(f.opens_with_vault(&[&fido, &tpm]));
    assert!(!f.opens_with_vault(&[&pw]));
    assert!(!f.opens_with_vault(&[&fido]));
    assert!(!f.opens_with_vault(&[&tpm]));
}

#[test]
fn a_policy_no_durable_factor_could_open_is_refused_and_writes_nothing() {
    let f = Fixture::new();
    // Drop the recovery slot (the passphrase slot remains, so this is allowed),
    // leaving the passphrase as the only durable opener.
    let recovery_id = f
        .vault()
        .slots()
        .into_iter()
        .find(|s| s.slot_type == SlotType::Recovery)
        .unwrap()
        .slot_id;
    remove_factor_slot(&f.id, &f.pw_inputs(), recovery_id, f.path()).unwrap();
    f.acknowledge();
    let before = f.snapshot();

    // A policy of two devices would replace the passphrase: only hardware left.
    let enrolled = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = |seed, ty| {
        NewFactor::Device(EnrollFactor::Test(Box::new(CountingDevice {
            inner: SoftDevice::new(seed, ty),
            enrolled: enrolled.clone(),
        })))
    };
    let req = |keep| GroupRequest {
        members: vec![
            ("fido2".into(), counted(7, SlotType::Fido2Hmac)),
            ("tpm2".into(), counted(9, SlotType::Tpm2)),
        ],
        threshold: 2,
        keep,
    };
    let err = match set_group_policy(&f.id, &f.pw_inputs(), req(vec![]), f.path()) {
        Ok(_) => panic!("a device-only policy must be refused"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("device-bound"), "{err}");
    assert_eq!(f.snapshot(), before, "a refusal must write nothing");
    assert_eq!(
        enrolled.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the refusal must come before any device is enrolled"
    );
    assert!(f.opens_with_password(PW), "the passphrase must still open");

    // Keeping the passphrase slot is the explicit way through: it stays an opener.
    let pass_id = f.vault().slots()[0].slot_id;
    let out = set_group_policy(&f.id, &f.pw_inputs(), req(vec![pass_id]), f.path()).unwrap();
    assert_eq!(out.kept.len(), 1);
    assert_eq!(out.kept[0].slot_id, pass_id);
    assert!(f.opens_with_password(PW));
}

#[test]
fn a_group_with_too_few_durable_members_is_not_a_durable_opener() {
    // {k:2, [passphrase, fido2]} has one durable member: losing the key would
    // strand the volume, so it cannot be the only way in.
    let f = Fixture::new();
    let recovery_id = f
        .vault()
        .slots()
        .into_iter()
        .find(|s| s.slot_type == SlotType::Recovery)
        .unwrap()
        .slot_id;
    remove_factor_slot(&f.id, &f.pw_inputs(), recovery_id, f.path()).unwrap();
    f.acknowledge();
    let err = match set_group_policy(
        &f.id,
        &f.pw_inputs(),
        GroupRequest {
            members: vec![
                (
                    "passphrase".into(),
                    NewFactor::Passphrase(Zeroizing::new(NEW_PW.to_vec())),
                ),
                ("fido2".into(), device(7, SlotType::Fido2Hmac)),
            ],
            threshold: 2,
            keep: vec![],
        },
        f.path(),
    ) {
        Ok(_) => panic!("must be refused"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("device-bound"), "{err}");
}

#[test]
fn bad_thresholds_and_single_factor_policies_are_refused() {
    let f = Fixture::new();
    let before = f.snapshot();
    let one = vec![("fido2".to_string(), device(7, SlotType::Fido2Hmac))];
    assert!(set_group_policy(
        &f.id,
        &f.pw_inputs(),
        GroupRequest {
            members: one,
            threshold: 1,
            keep: vec![]
        },
        f.path()
    )
    .is_err());
    for threshold in [0u32, 3] {
        let members = vec![
            ("a".to_string(), device(1, SlotType::Fido2Hmac)),
            ("b".to_string(), device(2, SlotType::Tpm2)),
        ];
        assert!(
            set_group_policy(
                &f.id,
                &f.pw_inputs(),
                GroupRequest {
                    members,
                    threshold,
                    keep: vec![]
                },
                f.path()
            )
            .is_err(),
            "threshold {threshold} of 2 must be refused"
        );
    }
    assert_eq!(f.snapshot(), before);
}

#[test]
fn a_member_that_enrolls_but_cannot_unlock_aborts_the_policy_untouched() {
    let f = Fixture::new();
    let before = f.snapshot();
    let broken = NewFactor::Device(EnrollFactor::Test(Box::new(BrokenDevice(SoftDevice::new(
        7,
        SlotType::Fido2Hmac,
    )))));
    let err = match set_group_policy(
        &f.id,
        &f.pw_inputs(),
        GroupRequest {
            members: vec![
                (
                    "passphrase".into(),
                    NewFactor::Passphrase(Zeroizing::new(NEW_PW.to_vec())),
                ),
                ("fido2".into(), broken),
            ],
            threshold: 2,
            keep: vec![],
        },
        f.path(),
    ) {
        Ok(_) => panic!("an unprovable member must abort the policy"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("did not open slot"),
        "the failing member is named: {err}"
    );
    assert_eq!(f.snapshot(), before, "nothing may be written");
    assert!(f.opens_with_password(PW), "the old passphrase still opens");
}

#[test]
fn rotating_a_device_slot_replaces_its_credential_after_proving_the_new_one() {
    let f = Fixture::new();
    enroll_factor(
        &f.id,
        &f.pw_inputs(),
        EnrollFactor::Test(Box::new(SoftDevice::new(1, SlotType::Fido2Hmac))),
        f.path(),
    )
    .unwrap();
    f.acknowledge();
    let old = SoftDevice::new(1, SlotType::Fido2Hmac);
    let new = SoftDevice::new(2, SlotType::Fido2Hmac);
    let slot = f
        .vault()
        .slots()
        .into_iter()
        .find(|s| s.slot_type == SlotType::Fido2Hmac)
        .unwrap();
    assert!(f.opens_with_vault(&[&old]));

    let out = rotate_slot(
        &f.id,
        &f.pw_inputs(),
        slot.slot_id,
        device(2, SlotType::Fido2Hmac),
        f.path(),
    )
    .unwrap();
    assert_eq!(out.old.slot_id, slot.slot_id);
    assert_ne!(out.new_slot_id, slot.slot_id);
    assert!(f.opens_with_vault(&[&new]), "the new credential opens");
    assert!(
        !f.opens_with_vault(&[&old]),
        "the old credential is revoked"
    );
    let after = f.vault().slots();
    assert!(after.iter().all(|s| s.slot_id != slot.slot_id));
    assert!(
        after
            .iter()
            .any(|s| s.slot_id == out.new_slot_id && s.label == slot.label),
        "the label carries over"
    );
    assert!(f.opens_with_password(PW), "other slots are untouched");
}

#[test]
fn a_rotation_whose_new_credential_does_not_open_keeps_the_old_slot() {
    let f = Fixture::new();
    enroll_factor(
        &f.id,
        &f.pw_inputs(),
        EnrollFactor::Test(Box::new(SoftDevice::new(1, SlotType::Fido2Hmac))),
        f.path(),
    )
    .unwrap();
    f.acknowledge();
    let slot = f
        .vault()
        .slots()
        .into_iter()
        .find(|s| s.slot_type == SlotType::Fido2Hmac)
        .unwrap();
    let before = f.snapshot();
    let broken = NewFactor::Device(EnrollFactor::Test(Box::new(BrokenDevice(SoftDevice::new(
        2,
        SlotType::Fido2Hmac,
    )))));
    assert!(rotate_slot(&f.id, &f.pw_inputs(), slot.slot_id, broken, f.path()).is_err());
    assert_eq!(f.snapshot(), before, "a failed rotation changes nothing");
    assert!(f.opens_with_vault(&[&SoftDevice::new(1, SlotType::Fido2Hmac)]));
}

#[test]
fn rotation_refuses_groups_sealed_credentials_and_a_change_of_kind() {
    let f = Fixture::new();
    let slots = f.vault().slots();
    let pass = slots
        .iter()
        .find(|s| s.slot_type == SlotType::Passphrase)
        .unwrap()
        .slot_id;
    let rec = slots
        .iter()
        .find(|s| s.slot_type == SlotType::Recovery)
        .unwrap()
        .slot_id;
    // Refusals come before authorisation: the same answer whatever opens it.
    let rotate = |slot, new| rotate_slot(&f.id, &f.pw_inputs(), slot, new, f.path());
    let expect_err = |r: teagarden_mfa::error::Result<_>, needle: &str| match r {
        Ok(_) => panic!("must be refused ({needle})"),
        Err(e) => assert!(e.to_string().contains(needle), "{e}: wanted {needle}"),
    };
    // Passphrase and recovery slots belong to the wire seal's openers.
    expect_err(
        rotate(
            pass,
            NewFactor::Passphrase(Zeroizing::new(b"another".to_vec())),
        ),
        "wire seal",
    );
    expect_err(rotate(rec, NewFactor::Recovery), "wire seal");

    // A different kind.
    enroll_factor(
        &f.id,
        &f.pw_inputs(),
        EnrollFactor::Test(Box::new(SoftDevice::new(1, SlotType::Fido2Hmac))),
        f.path(),
    )
    .unwrap();
    f.acknowledge();
    let fido = f
        .vault()
        .slots()
        .into_iter()
        .find(|s| s.slot_type == SlotType::Fido2Hmac)
        .unwrap()
        .slot_id;
    expect_err(rotate(fido, device(3, SlotType::Tpm2)), "same kind");
    expect_err(rotate(999, device(3, SlotType::Fido2Hmac)), "no slot 999");

    // A group member.
    require_passphrase_and_fido2(&f);
    let member = f
        .vault()
        .slots()
        .into_iter()
        .find(|s| s.in_group && s.slot_type == SlotType::Fido2Hmac)
        .unwrap()
        .slot_id;
    expect_err(
        rotate(member, device(5, SlotType::Fido2Hmac)),
        "threshold group",
    );
}

#[test]
fn prove_slot_opens_exactly_the_named_slot() {
    let f = Fixture::new();
    let slots = f.vault().slots();
    let pass = slots
        .iter()
        .find(|s| s.slot_type == SlotType::Passphrase)
        .unwrap()
        .slot_id;
    let rec = slots
        .iter()
        .find(|s| s.slot_type == SlotType::Recovery)
        .unwrap()
        .slot_id;
    // The passphrase opens the passphrase slot.
    prove_slot(&f.id, pass, &f.pw_inputs(), f.path()).expect("passphrase proves its own slot");
    // ... and says nothing about the recovery slot, which the password cannot open.
    assert!(prove_slot(&f.id, rec, &f.pw_inputs(), f.path()).is_err());
    // A wrong passphrase proves nothing.
    assert!(prove_slot(
        &f.id,
        pass,
        &UnlockInputs {
            password: Some(b"wrong"),
            ..Default::default()
        },
        f.path()
    )
    .is_err());
    // The recovery sentence proves the recovery slot, not the passphrase slot.
    let rec_inputs = UnlockInputs {
        recovery_sentence: Some(&f.sentence),
        ..Default::default()
    };
    prove_slot(&f.id, rec, &rec_inputs, f.path()).unwrap();
    assert!(prove_slot(&f.id, pass, &rec_inputs, f.path()).is_err());
}

#[test]
fn a_group_whose_members_are_all_durable_may_be_the_only_opener() {
    // {k:2, [passphrase, recovery]}: both members survive the loss of any
    // device, so the group is itself a durable opener and no standalone slot
    // has to stay.
    let f = Fixture::new();
    let recovery_id = f
        .vault()
        .slots()
        .into_iter()
        .find(|s| s.slot_type == SlotType::Recovery)
        .unwrap()
        .slot_id;
    remove_factor_slot(&f.id, &f.pw_inputs(), recovery_id, f.path()).unwrap();
    f.acknowledge();
    let out = set_group_policy(
        &f.id,
        &f.pw_inputs(),
        GroupRequest {
            members: vec![
                (
                    "passphrase".into(),
                    NewFactor::Passphrase(Zeroizing::new(NEW_PW.to_vec())),
                ),
                ("recovery".into(), NewFactor::Recovery),
            ],
            threshold: 2,
            keep: vec![],
        },
        f.path(),
    )
    .expect("an all-durable group is a durable opener");
    assert_eq!(out.new_recovery_sentences.len(), 1);
    assert!(out.kept.is_empty(), "no standalone opener remains");
    assert!(!f.opens_with_password(PW));
    assert!(!f.opens_with_password(NEW_PW), "one of two is not enough");
    let pw = pw_protector(NEW_PW);
    let rec = teagarden_mfa::kslot::RecoveryProtector::from_sentence(
        out.new_recovery_sentences[0].1.as_str(),
    )
    .unwrap();
    assert!(f.opens_with_vault(&[&pw, &rec]));
}

#[test]
fn prove_group_needs_the_threshold_of_working_factors() {
    let f = Fixture::new();
    set_group_policy(
        &f.id,
        &f.pw_inputs(),
        GroupRequest {
            members: vec![
                (
                    "passphrase".into(),
                    NewFactor::Passphrase(Zeroizing::new(NEW_PW.to_vec())),
                ),
                ("fido2".into(), device(7, SlotType::Fido2Hmac)),
            ],
            threshold: 2,
            keep: vec![],
        },
        f.path(),
    )
    .unwrap();
    let vault = f.vault();
    let ids: Vec<u32> = vault
        .slots()
        .into_iter()
        .filter(|s| s.in_group)
        .map(|s| s.slot_id)
        .collect();
    let pw = pw_protector(NEW_PW);
    let dev = SoftDevice::new(7, SlotType::Fido2Hmac);
    vault.prove_group(&ids, &[&pw, &dev]).expect("both open it");
    assert!(vault.prove_group(&ids, &[&pw]).is_err(), "one of two");
    assert!(vault.prove_group(&ids, &[&dev]).is_err(), "one of two");
    let wrong = SoftDevice::new(8, SlotType::Fido2Hmac);
    assert!(vault.prove_group(&ids, &[&pw, &wrong]).is_err());
}
