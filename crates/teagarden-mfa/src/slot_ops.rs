//! Policy, rotation and proof operations on a key-protected volume's slot vault.
//!
//! These sit beside [`crate::unlock`]'s enroll/remove pair and use the same
//! owner-administration transaction: unlock, verify the volume, change the
//! vault in memory, reserve the signed header revision, save the vault, reseal
//! the anchor. Nothing is written unless the whole change (including every
//! proof) succeeded; the vault object is only persisted at the end.
//!
//! * [`set_group_policy`](crate::slot_ops::set_group_policy): make unlocking require `k` of `n` factors together
//!   (`keyslot policy --require ... --threshold N`).
//! * [`rotate_slot`](crate::slot_ops::rotate_slot): replace one slot with a freshly enrolled one of the same
//!   kind, after proving the new one opens (`keyslot rotate`).
//! * [`prove_slot`](crate::slot_ops::prove_slot): open exactly one slot with the given factor inputs
//!   (`keyslot setup` uses it to show each enrolled factor works).
//!
//! Design and the guards are in `docs/design/TDD-keyslot-policy.md`.

use std::path::Path;

use zeroize::Zeroizing;

use teagarden_core::volume::manager;
use teagarden_core::volume::shared::SharedOrigin;

use crate::error::{MfaError, Result};
#[cfg(feature = "factor-fido2")]
use crate::kslot::protectors::Fido2HmacProtector;
#[cfg(feature = "factor-pkcs11")]
use crate::kslot::protectors::Pkcs11Protector;
use crate::kslot::protectors::{
    Argon2Cost, PassphraseProtector, RecoveryProtector, TangProtector, Tpm2SealProtector,
};
use crate::kslot::{group_has_durable_quorum, PolicyEntry, SlotId, SlotInfo, SlotProtector};
use crate::kslot::{SlotType, SlotVault};
use crate::unlock::{
    build_protectors, load_config, reseal_after_slot_change_in_transaction,
    reserve_pending_header_revision, slot_header_base, unlock_vault_master_key_excluding,
    verify_before_slot_change, EnrollFactor, UnlockInputs, MIN_PASSPHRASE_LEN, SLOT_VAULT_FILENAME,
};

/// A factor to enroll as a new slot: a group member, or the replacement in a
/// rotation.
pub enum NewFactor {
    /// A passphrase slot, stretched with the default Argon2id cost.
    Passphrase(Zeroizing<Vec<u8>>),
    /// A recovery slot with a freshly generated sentence (returned to the caller).
    Recovery,
    /// A device factor, enrolled exactly as `keyslot enroll` enrolls it.
    Device(EnrollFactor),
}

impl NewFactor {
    /// The kind of slot this factor makes.
    pub fn slot_type(&self) -> SlotType {
        match self {
            NewFactor::Passphrase(_) => SlotType::Passphrase,
            NewFactor::Recovery => SlotType::Recovery,
            NewFactor::Device(f) => match f {
                #[cfg(feature = "test-util")]
                EnrollFactor::Test(p) => p.slot_type(),
                EnrollFactor::Passphrase { .. } => SlotType::Passphrase,
                EnrollFactor::Tpm2 { .. } => SlotType::Tpm2,
                EnrollFactor::Tang { .. } => SlotType::Tang,
                #[cfg(feature = "factor-pkcs11")]
                EnrollFactor::Pkcs11(_) => SlotType::Pkcs11,
                #[cfg(feature = "factor-fido2")]
                EnrollFactor::Fido2 { .. } => SlotType::Fido2Hmac,
            },
        }
    }
}

/// The protector that enrolls a slot. A recovery slot keeps its concrete type
/// so the sentence it generates can be read after the enroll.
enum Enroller {
    Boxed(Box<dyn SlotProtector>),
    Recovery(RecoveryProtector),
}

impl Enroller {
    fn as_dyn_mut(&mut self) -> &mut dyn SlotProtector {
        match self {
            Enroller::Boxed(b) => b.as_mut(),
            Enroller::Recovery(r) => r,
        }
    }

    #[cfg(feature = "test-util")]
    fn as_dyn(&self) -> &dyn SlotProtector {
        match self {
            Enroller::Boxed(b) => b.as_ref(),
            Enroller::Recovery(r) => r,
        }
    }

    /// The generated sentence, once a recovery slot has been enrolled.
    fn sentence(&self) -> Option<Zeroizing<String>> {
        match self {
            Enroller::Recovery(r) => r.enrolled_sentence().map(|s| Zeroizing::new(s.to_string())),
            Enroller::Boxed(_) => None,
        }
    }
}

/// A slot being enrolled, ready to wrap a payload, and how to prove it after.
struct Prepared {
    enroll: Enroller,
    label: String,
    proof: ProofInput,
}

/// The input an unlock needs to open the new slot (a recovery sentence only
/// exists after the enroll).
enum ProofInput {
    Passphrase(Zeroizing<Vec<u8>>),
    Recovery,
    Tpm2,
    Tang(String, Option<String>),
    #[cfg(feature = "factor-pkcs11")]
    Pkcs11(crate::unlock::Pkcs11Inputs),
    #[cfg(feature = "factor-fido2")]
    Fido2,
    /// A software test protector opens its own slot.
    #[cfg(feature = "test-util")]
    SelfProof,
}

fn prepare(factor: NewFactor, label: &str) -> Result<Prepared> {
    let label = label.to_string();
    let boxed = |p: Box<dyn SlotProtector>, proof: ProofInput| Prepared {
        enroll: Enroller::Boxed(p),
        label: label.clone(),
        proof,
    };
    Ok(match factor {
        NewFactor::Passphrase(pw) => boxed(
            Box::new(PassphraseProtector::new(
                pw.to_vec(),
                Argon2Cost::for_new_slots(),
            )),
            ProofInput::Passphrase(pw),
        ),
        NewFactor::Recovery => Prepared {
            enroll: Enroller::Recovery(RecoveryProtector::for_enroll()),
            label,
            proof: ProofInput::Recovery,
        },
        NewFactor::Device(f) => match f {
            #[cfg(feature = "test-util")]
            EnrollFactor::Test(p) => boxed(p, ProofInput::SelfProof),
            EnrollFactor::Passphrase { password, label } => {
                if password.len() < MIN_PASSPHRASE_LEN {
                    return Err(MfaError::Factor(format!(
                        "a password must be at least {MIN_PASSPHRASE_LEN} bytes"
                    )));
                }
                return prepare(NewFactor::Passphrase(password), &label);
            }
            EnrollFactor::Tpm2 { pcrs } => {
                boxed(Box::new(Tpm2SealProtector::new(pcrs)), ProofInput::Tpm2)
            }
            EnrollFactor::Tang { url, thumbprint } => boxed(
                Box::new(TangProtector::new(url.clone(), thumbprint.clone())),
                ProofInput::Tang(url, thumbprint),
            ),
            #[cfg(feature = "factor-pkcs11")]
            EnrollFactor::Pkcs11(i) => boxed(
                Box::new(Pkcs11Protector::new(
                    &i.module,
                    i.token_label.clone(),
                    i.key_id.clone(),
                    i.pin.as_str(),
                )),
                ProofInput::Pkcs11(i),
            ),
            #[cfg(feature = "factor-fido2")]
            EnrollFactor::Fido2 { generation } => boxed(
                Box::new(Fido2HmacProtector::new().with_generation_options(generation)?),
                ProofInput::Fido2,
            ),
        },
    })
}

/// The protectors an unlock would build to open `prepared`'s slot, exactly as a
/// mount builds them from the operator's inputs (not the enrolling instance), so
/// a proof exercises the real unlock path. A software test protector is its own
/// proof and is returned separately.
fn proof_protectors(
    prepared: &Prepared,
    volume_label: &str,
) -> Result<Vec<Box<dyn SlotProtector>>> {
    let mut inputs = UnlockInputs::default();
    let password: Zeroizing<Vec<u8>>;
    let sentence = prepared.enroll.sentence();
    match &prepared.proof {
        ProofInput::Passphrase(pw) => {
            password = pw.clone();
            inputs.password = Some(password.as_slice());
        }
        ProofInput::Recovery => {
            inputs.recovery_sentence = Some(
                sentence
                    .as_ref()
                    .map(|s| s.as_str())
                    .ok_or_else(|| MfaError::Factor("recovery enroll gave no sentence".into()))?,
            );
        }
        ProofInput::Tpm2 => inputs.tpm2 = true,
        ProofInput::Tang(url, thumb) => inputs.tang = Some((url.clone(), thumb.clone())),
        #[cfg(feature = "factor-pkcs11")]
        ProofInput::Pkcs11(i) => inputs.pkcs11 = Some(i.clone()),
        #[cfg(feature = "factor-fido2")]
        ProofInput::Fido2 => inputs.fido2 = true,
        #[cfg(feature = "test-util")]
        ProofInput::SelfProof => return Ok(Vec::new()),
    }
    Ok(build_protectors(&inputs, volume_label)?.0)
}

/// Prove slot `slot_id` opens with the factor `prepared` describes, by itself.
fn prove_prepared(
    vault: &SlotVault,
    slot_id: SlotId,
    prepared: &Prepared,
    volume_label: &str,
) -> Result<()> {
    let built = proof_protectors(prepared, volume_label)?;
    #[cfg_attr(not(feature = "test-util"), allow(unused_mut))]
    let mut refs: Vec<&dyn SlotProtector> = built.iter().map(AsRef::as_ref).collect();
    #[cfg(feature = "test-util")]
    if matches!(prepared.proof, ProofInput::SelfProof) {
        refs.push(prepared.enroll.as_dyn());
    }
    vault.prove_slot(slot_id, &refs)
}

/// What [`set_group_policy`] was asked to build.
pub struct GroupRequest {
    /// The factors that make up the group, with the label each slot carries.
    /// Every one is enrolled fresh (the group cannot reuse existing slots: a
    /// member wraps a share, not the master key).
    pub members: Vec<(String, NewFactor)>,
    /// How many members must be presented together. `members.len()` means all
    /// of them ("require A and B"); fewer means N-of-M.
    pub threshold: u32,
    /// Standalone slots to keep as additional openers, besides recovery slots
    /// (which are always kept: they are the break-glass path).
    pub keep: Vec<SlotId>,
}

/// What [`set_group_policy`] did.
pub struct PolicyOutcome {
    /// The new group's slots.
    pub group: Vec<SlotInfo>,
    /// Slots removed because each of them opened the volume without the group.
    pub removed: Vec<SlotInfo>,
    /// Standalone slots that still open the volume without the group.
    pub kept: Vec<SlotInfo>,
    /// The sentence of each recovery slot made as a group member. Show once.
    pub new_recovery_sentences: Vec<(SlotId, Zeroizing<String>)>,
    /// The volume opened with the master key after the change. The slot that
    /// authorised the change may be gone, so publication of the new header uses
    /// this instead of unlocking again.
    pub opened: Option<manager::OpenVolumeResult>,
}

/// Run `change` on the vault inside the owner-administration transaction.
fn with_vault_change<T>(
    volume_id: &str,
    opener: &UnlockInputs<'_>,
    exclude: Option<SlotId>,
    volumes_dir: &Path,
    admin: &manager::OwnerAdminLock,
    change: impl FnOnce(&mut SlotVault, &crate::kslot::MasterKey, &str) -> Result<T>,
) -> Result<(T, manager::OpenVolumeResult)> {
    admin
        .require_config(&volumes_dir.join(volume_id).join("volume.json"))
        .map_err(|e| MfaError::Core(e.to_string()))?;
    let base_dir = volumes_dir.join(volume_id);
    let config_path = base_dir.join("volume.json");
    if !config_path.exists() {
        return Err(MfaError::Core(format!("volume not found: {volume_id}")));
    }
    if SharedOrigin::exists(&base_dir) {
        return Err(MfaError::Core(
            "this is a shared volume; its config anchors the owner's vault and must not be \
             re-signed here"
                .into(),
        ));
    }
    let _volume_lock = manager::VolumeLock::acquire_exclusive(&base_dir)
        .map_err(|e| MfaError::Core(e.to_string()))?;
    let mut config = load_config(&config_path)?;
    if config.key_protection.is_none() {
        return Err(MfaError::Core(
            "this volume is not key-protected (password-rooted): it has no slots".into(),
        ));
    }
    let vault_path = base_dir.join(SLOT_VAULT_FILENAME);
    let mut vault = SlotVault::load(&vault_path)?;
    let mk = unlock_vault_master_key_excluding(&vault, opener, exclude, &config.display_name)?;
    verify_before_slot_change(volume_id, &mk, &vault, volumes_dir)?;
    slot_header_base(&config, &mk, &config_path)?;

    let out = change(&mut vault, &mk, &config.display_name)?;

    reserve_pending_header_revision(&mut config, &mk, &vault, &config_path, admin)?;
    vault.save(&vault_path)?;
    reseal_after_slot_change_in_transaction(volume_id, &mk, &vault, volumes_dir, admin)?;
    let opened = manager::open_volume_with_master_key(
        volume_id,
        mk.as_bytes(),
        vault.generation(),
        &vault.state_digest(),
        volumes_dir,
    )
    .map_err(|e| MfaError::Core(format!("the changed volume does not reopen: {e}")))?;
    Ok((out, opened))
}

/// Make unlocking require `request.threshold` of `request.members` together.
///
/// In one transaction: enroll the members as a k-of-n group, prove every
/// member and the group opens with the factors just supplied, then remove each
/// standalone slot (and any older group) that would open the volume without the
/// new group. Recovery slots and `request.keep` stay.
///
/// Refused before anything is enrolled or written:
/// * fewer than two members, or a threshold outside `1..=n`;
/// * a result no durable factor can open (see [`group_has_durable_quorum`]):
///   the volume must stay openable after any device is lost, by a standalone
///   durable slot that is kept or by a group with `k` durable members.
pub fn set_group_policy(
    volume_id: &str,
    opener: &UnlockInputs<'_>,
    request: GroupRequest,
    volumes_dir: &Path,
) -> Result<PolicyOutcome> {
    let admin = manager::OwnerAdminLock::acquire(&volumes_dir.join(volume_id))
        .map_err(|e| MfaError::Core(e.to_string()))?;
    set_group_policy_in_transaction(volume_id, opener, request, volumes_dir, &admin)
}

/// [`set_group_policy`] inside the caller's owner-administration transaction.
pub fn set_group_policy_in_transaction(
    volume_id: &str,
    opener: &UnlockInputs<'_>,
    request: GroupRequest,
    volumes_dir: &Path,
    admin: &manager::OwnerAdminLock,
) -> Result<PolicyOutcome> {
    let n = request.members.len();
    if n < 2 {
        return Err(MfaError::Factor(
            "a policy needs at least two factors; add a single factor with `keyslot enroll`".into(),
        ));
    }
    if request.threshold == 0 || request.threshold as usize > n {
        return Err(MfaError::Factor(format!(
            "threshold {} is outside 1..={n} (the number of required factors)",
            request.threshold
        )));
    }
    let k = request.threshold;
    let member_types: Vec<SlotType> = request.members.iter().map(|(_, f)| f.slot_type()).collect();
    let keep = request.keep.clone();
    let members = request.members;

    with_vault_change(
        volume_id,
        opener,
        None,
        volumes_dir,
        admin,
        move |vault, mk, volume_label| {
            // What stays standalone: recovery slots and anything asked for.
            let infos = vault.slots();
            let info_of = |id: SlotId| infos.iter().find(|s| s.slot_id == id).cloned();
            for id in &keep {
                let info = info_of(*id).ok_or_else(|| {
                    MfaError::Factor(format!("--keep names slot {id}, which does not exist"))
                })?;
                if info.in_group {
                    return Err(MfaError::Factor(format!(
                        "--keep names slot {id}, a member of a group; only standalone slots \
                         can be kept"
                    )));
                }
            }
            let mut kept_entries: Vec<PolicyEntry> = Vec::new();
            let mut doomed: Vec<SlotId> = Vec::new();
            for entry in vault.policy().entries.clone() {
                match &entry {
                    PolicyEntry::Slot { slot_id } => {
                        let is_recovery =
                            info_of(*slot_id).is_some_and(|s| s.slot_type == SlotType::Recovery);
                        if is_recovery || keep.contains(slot_id) {
                            kept_entries.push(entry.clone());
                        } else {
                            doomed.push(*slot_id);
                        }
                    }
                    PolicyEntry::Group {
                        member_slot_ids, ..
                    } => {
                        // An older group is replaced; removing any member removes
                        // the group.
                        if let Some(first) = member_slot_ids.first() {
                            doomed.push(*first);
                        }
                    }
                }
            }

            // DURABLE-OPENER GUARD, before any hardware is touched: something
            // durable alone must still open the volume afterwards.
            let durable_after = group_has_durable_quorum(k, &member_types)
                || vault.entries_have_durable_opener(&kept_entries);
            if !durable_after {
                return Err(MfaError::Factor(
                    "refusing: after this policy only device-bound factors (FIDO2 / TPM2 / \
                     PKCS#11 / Tang) could open the volume, so losing one device would destroy \
                     it permanently. Keep a recovery slot, or make at least the threshold's \
                     worth of the required factors durable (passphrase, recovery sentence, \
                     keypair)."
                        .into(),
                ));
            }

            // Enroll the members as one group.
            let mut prepared: Vec<Prepared> = Vec::with_capacity(n);
            for (label, factor) in members {
                prepared.push(prepare(factor, &label)?);
            }
            let ids = {
                let mut slots: Vec<(&mut dyn SlotProtector, String)> = prepared
                    .iter_mut()
                    .map(|p| (p.enroll.as_dyn_mut(), p.label.clone()))
                    .collect();
                vault.add_threshold_group(mk, k, &mut slots)?
            };

            // Prove every member opens its own slot, then that the group as a
            // whole reconstructs the master key from the factors just supplied.
            for (i, p) in prepared.iter().enumerate() {
                prove_prepared(vault, ids[i], p, volume_label)?;
            }
            let mut built: Vec<Box<dyn SlotProtector>> = Vec::new();
            for p in &prepared {
                built.extend(proof_protectors(p, volume_label)?);
            }
            #[cfg_attr(not(feature = "test-util"), allow(unused_mut))]
            let mut refs: Vec<&dyn SlotProtector> = built.iter().map(AsRef::as_ref).collect();
            #[cfg(feature = "test-util")]
            for p in &prepared {
                if matches!(p.proof, ProofInput::SelfProof) {
                    refs.push(p.enroll.as_dyn());
                }
            }
            vault.prove_group(&ids, &refs)?;
            let sentences: Vec<(SlotId, Zeroizing<String>)> = prepared
                .iter()
                .enumerate()
                .filter_map(|(i, p)| p.enroll.sentence().map(|s| (ids[i], s)))
                .collect();

            // Remove what the group would otherwise be bypassed by.
            let mut removed: Vec<SlotInfo> = Vec::new();
            for id in doomed {
                // A group removal drops every member at once; record each slot
                // that was present before the call.
                let before: Vec<SlotInfo> = vault.slots();
                if before.iter().all(|s| s.slot_id != id) {
                    continue; // already gone with its group
                }
                vault.remove_slot(mk, id)?;
                let after: Vec<SlotId> = vault.slots().iter().map(|s| s.slot_id).collect();
                removed.extend(before.into_iter().filter(|s| !after.contains(&s.slot_id)));
            }
            let now = vault.slots();
            let group: Vec<SlotInfo> = now
                .iter()
                .filter(|s| ids.contains(&s.slot_id))
                .cloned()
                .collect();
            let kept: Vec<SlotInfo> = vault
                .entry_infos()
                .into_iter()
                .filter(|e| !e.is_group)
                .flat_map(|e| e.members)
                .collect();
            Ok(PolicyOutcome {
                group,
                removed,
                kept,
                new_recovery_sentences: sentences,
                opened: None,
            })
        },
    )
    .map(|(mut out, opened)| {
        out.opened = Some(opened);
        out
    })
}

/// Replace slot `slot_id` with a freshly enrolled `new` factor of the same kind.
///
/// In one transaction: the vault is opened through a slot OTHER than the one
/// being replaced; the new slot is enrolled and PROVEN to open with the new
/// secret or credential; only then is the old slot removed (the durable-opener
/// invariant still runs on that removal). A failed proof leaves the vault on
/// disk exactly as it was.
///
/// Refused:
/// * a member of a threshold group (rotating one member means re-splitting the
///   group; run `keyslot policy` again to make a new group);
/// * passphrase and recovery slots: the wire seal's password opener P and
///   recovery opener S are derived from the volume's creation password and
///   recovery sentence, so replacing either here would leave a computer that
///   attaches with the new credential unable to open earlier sealed headers.
///   `key rotate` replaces the password and recovery sentence together with
///   the seal (see docs/design/TDD-wire-seal.md, "Root rotation").
/// * a replacement of a different kind than the slot.
pub fn rotate_slot(
    volume_id: &str,
    opener: &UnlockInputs<'_>,
    slot_id: SlotId,
    new: NewFactor,
    volumes_dir: &Path,
) -> Result<RotateOutcome> {
    let admin = manager::OwnerAdminLock::acquire(&volumes_dir.join(volume_id))
        .map_err(|e| MfaError::Core(e.to_string()))?;
    rotate_slot_in_transaction(volume_id, opener, slot_id, new, volumes_dir, &admin)
}

/// What [`rotate_slot`] did.
pub struct RotateOutcome {
    /// The slot that was removed.
    pub old: SlotInfo,
    /// The slot that replaced it.
    pub new_slot_id: SlotId,
    /// The volume opened with the master key after the change (see
    /// [`PolicyOutcome::opened`]).
    pub opened: Option<manager::OpenVolumeResult>,
}

/// [`rotate_slot`] inside the caller's owner-administration transaction.
pub fn rotate_slot_in_transaction(
    volume_id: &str,
    opener: &UnlockInputs<'_>,
    slot_id: SlotId,
    new: NewFactor,
    volumes_dir: &Path,
    admin: &manager::OwnerAdminLock,
) -> Result<RotateOutcome> {
    // The refusals do not depend on who authorises, so they come first and read
    // the vault without unlocking it.
    let vault = SlotVault::load(volumes_dir.join(volume_id).join(SLOT_VAULT_FILENAME))?;
    rotation_refusal(&vault, slot_id, new.slot_type())?;
    with_vault_change(
        volume_id,
        opener,
        Some(slot_id),
        volumes_dir,
        admin,
        move |vault, mk, volume_label| {
            let old = rotation_refusal(vault, slot_id, new.slot_type())?;
            let mut prepared = prepare(new, &old.label)?;
            let new_id =
                vault.add_independent_slot(mk, prepared.enroll.as_dyn_mut(), &old.label)?;
            // Prove the NEW slot opens, by itself, before the old one goes.
            prove_prepared(vault, new_id, &prepared, volume_label)?;
            vault.remove_slot(mk, slot_id)?;
            Ok(RotateOutcome {
                old,
                new_slot_id: new_id,
                opened: None,
            })
        },
    )
    .map(|(mut out, opened)| {
        out.opened = Some(opened);
        out
    })
}

/// The reasons a slot cannot be rotated; returns the slot's description when it can.
fn rotation_refusal(vault: &SlotVault, slot_id: SlotId, new_type: SlotType) -> Result<SlotInfo> {
    let old = vault
        .slots()
        .into_iter()
        .find(|s| s.slot_id == slot_id)
        .ok_or_else(|| {
            MfaError::Factor(format!(
                "no slot {slot_id} in this volume's vault (see `keyslot status`)"
            ))
        })?;
    if old.in_group {
        return Err(MfaError::Factor(format!(
            "slot {slot_id} is a member of a threshold group; rotating one member means \
             re-splitting the group. Build a new group with `keyslot policy`"
        )));
    }
    if matches!(old.slot_type, SlotType::Passphrase | SlotType::Recovery) {
        return Err(MfaError::Factor(
            "passphrase and recovery slots are not rotated here: the wire seal's password and \
             recovery openers derive from the volume's creation password and recovery \
             sentence, so a replaced credential could not open earlier sealed headers on a \
             fresh computer. `key rotate` replaces the password and recovery sentence \
             together with the seal"
                .into(),
        ));
    }
    if new_type != old.slot_type {
        return Err(MfaError::Factor(format!(
            "slot {slot_id} is a {:?} slot; its replacement must be the same kind (enroll a \
             different kind with `keyslot enroll`)",
            old.slot_type
        )));
    }
    Ok(old)
}

/// Open exactly slot `slot_id` with the supplied factor inputs and check its
/// payload, without changing anything. Read-only.
pub fn prove_slot(
    volume_id: &str,
    slot_id: SlotId,
    inputs: &UnlockInputs<'_>,
    volumes_dir: &Path,
) -> Result<()> {
    let base_dir = volumes_dir.join(volume_id);
    let config = load_config(&base_dir.join("volume.json"))?;
    let vault = SlotVault::load(base_dir.join(SLOT_VAULT_FILENAME))?;
    let (protectors, _) = build_protectors(inputs, &config.display_name)?;
    let refs: Vec<&dyn SlotProtector> = protectors.iter().map(AsRef::as_ref).collect();
    vault.prove_slot(slot_id, &refs)
}

/// [`prove_slot`] with protectors the caller built (for factors whose inputs
/// are not an [`UnlockInputs`] field). Read-only.
pub fn prove_slot_with(
    volume_id: &str,
    slot_id: SlotId,
    protectors: &[&dyn SlotProtector],
    volumes_dir: &Path,
) -> Result<()> {
    let vault = SlotVault::load(volumes_dir.join(volume_id).join(SLOT_VAULT_FILENAME))?;
    vault.prove_slot(slot_id, protectors)
}
