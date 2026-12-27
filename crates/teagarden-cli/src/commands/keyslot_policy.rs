//! `keyslot policy`, `keyslot setup` and `keyslot rotate`.
//!
//! These are the commands that go beyond "add a way in" (`keyslot enroll`) and
//! "remove a way in" (`keyslot remove-slot`):
//!
//! * `policy` makes unlocking REQUIRE several factors together (a k-of-n
//!   threshold group), and says plainly which slot still opens the volume on its
//!   own;
//! * `setup` enrolls the factors you choose through the real enroll path and then
//!   proves each one by unlocking exactly that slot with it;
//! * `rotate` replaces one slot's credential after proving the new one opens.
//!
//! The library side, with the guards, is `teagarden_mfa::slot_ops`; the design is
//! `docs/design/TDD-keyslot-policy.md`.

use anyhow::{Context, Result};
use teagarden_core::volume::manager;
use teagarden_mfa::kslot::protectors::Fido2Mode;
use teagarden_mfa::kslot::{SlotInfo, SlotType, SlotVault};
use teagarden_mfa::slot_ops::{self, GroupRequest, NewFactor};
use teagarden_mfa::unlock::{self, EnrollFactor, UnlockInputs};
use zeroize::Zeroizing;

use super::mfa::{self, FactorSelect};
use super::utils;

#[cfg(test)]
thread_local! {
    /// Software factors a test hands to the commands, in the order they ask.
    pub(crate) static TEST_FACTORS: std::cell::RefCell<std::collections::VecDeque<EnrollFactor>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

/// A factor `keyslot policy --require` can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, clap::ValueEnum)]
pub enum RequiredFactor {
    /// A passphrase (a new one, asked for or read from `--new-password-file`).
    Passphrase,
    /// The TPM2 (`--pcrs` optionally binds it to PCR values).
    Tpm2,
    /// A Tang server (needs `--tang URL`).
    Tang,
    /// A PKCS#11 / HSM token (needs `--pkcs11-module PATH`).
    Pkcs11,
    /// A FIDO2 security key (`--fido2-mode` chooses what it checks).
    Fido2,
}

impl RequiredFactor {
    fn label(self) -> &'static str {
        match self {
            RequiredFactor::Passphrase => "passphrase",
            RequiredFactor::Tpm2 => "TPM2",
            RequiredFactor::Tang => "Tang",
            RequiredFactor::Pkcs11 => "PKCS#11",
            RequiredFactor::Fido2 => "FIDO2",
        }
    }
}

/// What `keyslot policy` was asked.
#[derive(Default)]
pub struct PolicyArgs {
    /// The factors to require together (empty: show the policy).
    pub require: Vec<RequiredFactor>,
    /// How many of them must be presented. Default: all of them.
    pub threshold: Option<u32>,
    /// Standalone slots to keep as additional openers (recovery slots always stay).
    pub keep: Vec<u32>,
    /// Parameters of the device factors named in `require`.
    pub sel: FactorSelect,
    /// Where the new passphrase for a `passphrase` member is read from.
    pub new_password_file: Option<String>,
    /// Authorise with the passphrase read from this file.
    pub password_file: Option<String>,
    /// Authorise with the recovery sentence read from this file.
    pub recovery_file: Option<String>,
    /// Skip the confirmation question.
    pub yes: bool,
}

/// `keyslot policy`.
pub async fn policy(volume: &str, args: PolicyArgs) -> Result<()> {
    policy_in(&manager::default_volumes_dir(), volume, args).await
}

pub(crate) async fn policy_in(
    volumes_dir: &std::path::Path,
    volume: &str,
    args: PolicyArgs,
) -> Result<()> {
    let volume_id = resolve(volume, volumes_dir)?;
    let vault = SlotVault::load(
        volumes_dir
            .join(&volume_id)
            .join(unlock::SLOT_VAULT_FILENAME),
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "{e} (is this volume key-protected? `keyslot status {}` says)",
            mfa::quote(volume)
        )
    })?;
    if args.require.is_empty() {
        if args.threshold.is_some() || !args.keep.is_empty() {
            anyhow::bail!("--threshold and --keep go with --require; name the factors to require");
        }
        for line in policy_lines(&vault, volume) {
            println!("{line}");
        }
        return Ok(());
    }

    let n = args.require.len();
    if n < 2 {
        anyhow::bail!(
            "a policy needs at least two --require factors (one factor is a plain slot: add it \
             with `keyslot enroll`)"
        );
    }
    let mut seen = std::collections::HashSet::new();
    if let Some(dup) = args.require.iter().find(|f| !seen.insert(**f)) {
        anyhow::bail!(
            "--require {} is named twice; each factor takes one place in the group",
            dup.label()
        );
    }
    let threshold = args.threshold.unwrap_or(n as u32);
    if threshold == 0 || threshold as usize > n {
        anyhow::bail!(
            "--threshold {threshold} is outside 1..={n} (the number of --require factors)"
        );
    }
    let mut sel = args.sel.clone();
    check_parameters(&args.require, &mut sel)?;
    let fido2_mode = if args.require.contains(&RequiredFactor::Fido2) {
        mfa::resolve_fido2_mode(&sel)?
    } else {
        None
    };

    // Say what is about to change before asking for any secret.
    let names: Vec<&str> = args.require.iter().map(|f| f.label()).collect();
    println!(
        "Policy for '{volume}': opening will need {} of: {}.",
        if threshold as usize == n {
            format!("ALL {n}")
        } else {
            format!("{threshold}")
        },
        names.join(", ")
    );
    println!(
        "  Every one of these is enrolled as a NEW slot, and each is then proved by unlocking"
    );
    println!("  with it. Slots that would open the volume without the group are removed; a");
    println!("  recovery slot always stays, as the break-glass way in.");
    if !args.yes {
        let confirm = utils::prompt("Type 'yes' to continue: ")?;
        if confirm.trim() != "yes" {
            println!("Aborted.");
            return Ok(());
        }
    }

    let (password, recovery) =
        mfa::read_existing_factor(args.password_file.as_deref(), args.recovery_file.as_deref())?;
    let opener = UnlockInputs {
        password: password.as_deref().map(String::as_bytes),
        recovery_sentence: recovery.as_ref().map(|s| s.as_str()),
        ..Default::default()
    };

    let mut members: Vec<(String, NewFactor)> = Vec::with_capacity(n);
    for factor in &args.require {
        let new = match factor {
            RequiredFactor::Passphrase => {
                let pw = read_new_passphrase(args.new_password_file.as_deref())?;
                NewFactor::Passphrase(Zeroizing::new(pw.as_bytes().to_vec()))
            }
            other => NewFactor::Device(new_device_factor(*other, &sel, fido2_mode)?),
        };
        members.push((factor.label().to_lowercase(), new));
    }

    let admin = manager::OwnerAdminLock::acquire(&volumes_dir.join(&volume_id))?;
    mfa::prepare_changed_slot_header(&volume_id, &opener, volumes_dir, &admin).await?;
    let outcome = slot_ops::set_group_policy_in_transaction(
        &volume_id,
        &opener,
        GroupRequest {
            members,
            threshold,
            keep: args.keep.clone(),
        },
        volumes_dir,
        &admin,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    println!("Policy set for volume {volume_id}.");
    let group: Vec<String> = outcome
        .group
        .iter()
        .map(|s| format!("{} (slot {})", mfa::slot_type_name(s.slot_type), s.slot_id))
        .collect();
    let rule = if threshold as usize == n {
        format!("ALL of: {}", group.join(" + "))
    } else {
        format!("any {threshold} of: {}", group.join(", "))
    };
    println!("  Opening now needs {rule}.");
    for s in &outcome.removed {
        println!(
            "  Removed slot {} ({}): it opened the volume without the group.",
            s.slot_id,
            mfa::slot_type_name(s.slot_type)
        );
    }
    for line in standalone_warning(&outcome.kept) {
        println!("{line}");
    }
    println!(
        "  Check what opens the volume at any time:  teagarden keyslot policy {}",
        mfa::quote(volume)
    );
    let opened = outcome
        .opened
        .as_ref()
        .context("the changed volume was not reopened")?;
    mfa::publish_opened_slot_header(opened, &admin).await?;
    Ok(())
}

/// The standalone slots that still open the volume alone, as printed after a
/// policy change. Empty when nothing opens it without the group.
fn standalone_warning(kept: &[SlotInfo]) -> Vec<String> {
    if kept.is_empty() {
        return vec!["  No slot opens the volume without the group.".to_string()];
    }
    let mut lines =
        vec!["  These slots still open the volume ON THEIR OWN, outside the policy:".into()];
    for s in kept {
        lines.push(format!(
            "    slot {}  {}  ({})",
            s.slot_id,
            s.label,
            mfa::slot_type_name(s.slot_type)
        ));
    }
    lines.push(
        "  A recovery sentence is deliberately one of them: it is the way in that survives a lost \
         key or a dead machine, so a volume is never locked out. Keep it offline and safe."
            .into(),
    );
    lines
}

/// The device flags must go with `--require`, and each required device needs its
/// parameters. Sets the implicit flags (`--require tpm2` is `--tpm2`).
fn check_parameters(require: &[RequiredFactor], sel: &mut FactorSelect) -> Result<()> {
    let has = |f: RequiredFactor| require.contains(&f);
    if has(RequiredFactor::Tpm2) {
        sel.tpm2 = true;
    } else if sel.tpm2 || sel.pcrs.is_some() {
        anyhow::bail!("--tpm2/--pcrs given without --require tpm2");
    }
    if has(RequiredFactor::Fido2) {
        sel.fido2 = true;
    } else if sel.fido2 || sel.fido2_mode.is_some() || sel.fido2_post_quantum {
        anyhow::bail!("--fido2 options given without --require fido2");
    }
    if has(RequiredFactor::Tang) {
        if sel.tang.is_none() {
            anyhow::bail!("--require tang needs the server: --tang URL");
        }
    } else if sel.tang.is_some() {
        anyhow::bail!("--tang given without --require tang");
    }
    if has(RequiredFactor::Pkcs11) {
        if sel.pkcs11_module.is_none() {
            anyhow::bail!("--require pkcs11 needs the provider: --pkcs11-module PATH");
        }
    } else if sel.pkcs11_module.is_some() {
        anyhow::bail!("--pkcs11-module given without --require pkcs11");
    }
    Ok(())
}

/// The `EnrollFactor` for one device factor named by `--require`.
fn new_device_factor(
    which: RequiredFactor,
    sel: &FactorSelect,
    fido2_mode: Option<Fido2Mode>,
) -> Result<EnrollFactor> {
    #[cfg(test)]
    if let Some(f) = TEST_FACTORS.with(|q| q.borrow_mut().pop_front()) {
        return Ok(f);
    }
    // One factor at a time, so `build_enroll_factor` sees an unambiguous selection.
    let one = match which {
        RequiredFactor::Tpm2 => FactorSelect {
            tpm2: true,
            pcrs: sel.pcrs.clone(),
            ..Default::default()
        },
        RequiredFactor::Tang => FactorSelect {
            tang: sel.tang.clone(),
            tang_thumbprint: sel.tang_thumbprint.clone(),
            ..Default::default()
        },
        RequiredFactor::Pkcs11 => FactorSelect {
            pkcs11_module: sel.pkcs11_module.clone(),
            pkcs11_token_label: sel.pkcs11_token_label.clone(),
            pkcs11_key_id: sel.pkcs11_key_id.clone(),
            ..Default::default()
        },
        RequiredFactor::Fido2 => FactorSelect {
            fido2: true,
            fido2_mode: sel.fido2_mode,
            fido2_post_quantum: sel.fido2_post_quantum,
            ..Default::default()
        },
        RequiredFactor::Passphrase => anyhow::bail!("a passphrase is not a device factor"),
    };
    mfa::build_enroll_factor(&one, fido2_mode)
}

/// A new passphrase for a policy member: from the file, or asked for twice.
fn read_new_passphrase(file: Option<&str>) -> Result<utils::SecretString> {
    if let Some(path) = file {
        return utils::read_password_input(Some(path));
    }
    let first = utils::prompt_hidden("New passphrase for the policy's passphrase factor: ")?;
    let again = utils::prompt_hidden("Repeat it: ")?;
    if *first != *again {
        anyhow::bail!("the two passphrases differ; nothing was changed");
    }
    if first.is_empty() {
        anyhow::bail!("an empty passphrase is refused");
    }
    Ok(first)
}

/// The policy in words, for `keyslot policy` and `keyslot status`.
pub(crate) fn policy_lines(vault: &SlotVault, volume: &str) -> Vec<String> {
    let entries = vault.entry_infos();
    let describe =
        |m: &SlotInfo| format!("{} (slot {})", mfa::slot_type_name(m.slot_type), m.slot_id);
    let mut lines = vec![format!(
        "The volume '{volume}' opens when ANY ONE of these is satisfied:"
    )];
    for e in &entries {
        let members: Vec<String> = e.members.iter().map(describe).collect();
        if e.is_group {
            if e.needed as usize == e.members.len() {
                lines.push(format!("  - ALL of: {}", members.join(" + ")));
            } else {
                lines.push(format!(
                    "  - any {} of {}: {}",
                    e.needed,
                    e.members.len(),
                    members.join(", ")
                ));
            }
        } else {
            lines.push(format!("  - {} alone", members.join("")));
        }
    }
    let standalone: Vec<&SlotInfo> = entries
        .iter()
        .filter(|e| !e.is_group)
        .flat_map(|e| e.members.iter())
        .collect();
    let has_group = entries.iter().any(|e| e.is_group);
    if has_group {
        let alone: Vec<String> = standalone.iter().map(|m| describe(m)).collect();
        if alone.is_empty() {
            lines.push("No single slot opens it: the group is required.".into());
        } else {
            lines.push(format!(
                "Opens without the group: {}. Those are outside the requirement (a recovery \
                 sentence is the break-glass way in).",
                alone.join(", ")
            ));
        }
    } else {
        lines.push(
            "No requirement is set: each slot opens the volume by itself. Make factors required \
             together with `keyslot policy --require ...`."
                .into(),
        );
    }
    lines
}

// ── setup ───────────────────────────────────────────────────────────────────

/// What `keyslot setup` was asked.
#[derive(Default)]
pub struct SetupArgs {
    /// The factors to enroll (empty: ask on the terminal).
    pub sel: FactorSelect,
    /// Authorise with the passphrase read from this file.
    pub password_file: Option<String>,
    /// Authorise with the recovery sentence read from this file.
    pub recovery_file: Option<String>,
    /// Flags of the removed vault: TOTP, "hardware" key, Secure Enclave.
    pub legacy: Vec<&'static str>,
}

/// The legacy `mfa setup` factors that never protected anything. They stay off.
fn refuse_legacy_factors(legacy: &[&'static str]) -> Result<()> {
    if legacy.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "{} cannot be set up: those factors belonged to the removed `mfa setup` vault, which \
         volume open never consulted, so they protected nothing. (A TOTP code changes every 30 \
         seconds and cannot be a stored key; there is no Secure Enclave key slot.) The real \
         factors are --tpm2, --tang URL, --pkcs11-module PATH and --fido2.",
        legacy.join(", ")
    )
}

/// One factor the wizard enrolls.
fn split_factors(sel: &FactorSelect) -> Vec<FactorSelect> {
    let mut out = Vec::new();
    if sel.tpm2 {
        out.push(FactorSelect {
            tpm2: true,
            pcrs: sel.pcrs.clone(),
            ..Default::default()
        });
    }
    if sel.tang.is_some() {
        out.push(FactorSelect {
            tang: sel.tang.clone(),
            tang_thumbprint: sel.tang_thumbprint.clone(),
            ..Default::default()
        });
    }
    if sel.pkcs11_module.is_some() {
        out.push(FactorSelect {
            pkcs11_module: sel.pkcs11_module.clone(),
            pkcs11_token_label: sel.pkcs11_token_label.clone(),
            pkcs11_key_id: sel.pkcs11_key_id.clone(),
            ..Default::default()
        });
    }
    if sel.fido2 {
        out.push(FactorSelect {
            fido2: true,
            fido2_mode: sel.fido2_mode,
            fido2_post_quantum: sel.fido2_post_quantum,
            ..Default::default()
        });
    }
    out
}

/// Ask which factors to set up, on the terminal.
fn ask_factors() -> Result<FactorSelect> {
    use std::io::IsTerminal as _;
    if !std::io::stdin().is_terminal() {
        anyhow::bail!(
            "no factor chosen and no terminal to ask on: pass --tpm2, --tang URL, \
             --pkcs11-module PATH and/or --fido2"
        );
    }
    println!("Key slot setup. Each factor you choose is enrolled as an additional way in,");
    println!("then proved by unlocking with it. Answer y to set one up.");
    let yes = |q: &str| -> Result<bool> {
        Ok(utils::prompt(&format!("{q} [y/N]"))?
            .trim()
            .to_lowercase()
            .starts_with('y'))
    };
    let mut sel = FactorSelect {
        tpm2: yes("TPM2 (this machine's TPM)?")?,
        ..Default::default()
    };
    if yes("Tang server (network-bound)?")? {
        let url = utils::prompt("Tang server URL:")?;
        if url.is_empty() {
            anyhow::bail!("no Tang URL given");
        }
        sel.tang = Some(url);
    }
    if yes("PKCS#11 / HSM token?")? {
        let module = utils::prompt("PKCS#11 provider module path:")?;
        if module.is_empty() {
            anyhow::bail!("no module path given");
        }
        sel.pkcs11_module = Some(module);
    }
    sel.fido2 = yes("FIDO2 security key?")?;
    if sel.chosen() == 0 {
        anyhow::bail!("nothing chosen; nothing was changed");
    }
    Ok(sel)
}

/// `keyslot setup`.
pub async fn setup(volume: &str, args: SetupArgs) -> Result<()> {
    setup_in(&manager::default_volumes_dir(), volume, args).await
}

pub(crate) async fn setup_in(
    volumes_dir: &std::path::Path,
    volume: &str,
    args: SetupArgs,
) -> Result<()> {
    refuse_legacy_factors(&args.legacy)?;
    let sel = if args.sel.chosen() == 0 {
        #[cfg(test)]
        if TEST_FACTORS.with(|q| !q.borrow().is_empty()) {
            // A test hands in software factors; the selection only names them.
            FactorSelect {
                tang: Some("test://software".into()),
                ..Default::default()
            }
        } else {
            ask_factors()?
        }
        #[cfg(not(test))]
        ask_factors()?
    } else {
        args.sel.clone()
    };
    let volume_id = resolve(volume, volumes_dir)?;
    let (password, recovery) =
        mfa::read_existing_factor(args.password_file.as_deref(), args.recovery_file.as_deref())?;
    let opener = UnlockInputs {
        password: password.as_deref().map(String::as_bytes),
        recovery_sentence: recovery.as_ref().map(|s| s.as_str()),
        ..Default::default()
    };

    let mut results: Vec<(String, std::result::Result<u32, String>)> = Vec::new();
    for one in split_factors(&sel) {
        let label = mfa::factor_label(&one);
        println!("\n== {label} ==");
        match setup_one(volumes_dir, &volume_id, &opener, &one).await {
            Ok(slot) => {
                println!("  slot {slot}: enrolled, and unlocking with {label} alone opened it.");
                results.push((label.to_string(), Ok(slot)));
            }
            Err(e) => {
                println!("  FAILED: {e:#}");
                results.push((label.to_string(), Err(format!("{e:#}"))));
            }
        }
    }
    println!("\nSetup of '{volume}':");
    let mut failed = 0;
    for (label, r) in &results {
        match r {
            Ok(slot) => println!("  {label}: OK (slot {slot}, proved by unlocking)"),
            Err(why) => {
                failed += 1;
                println!("  {label}: NOT SET UP ({why})");
            }
        }
    }
    if failed > 0 {
        anyhow::bail!("{failed} of {} factors were not set up", results.len());
    }
    println!(
        "These are additional ways in (any one opens the volume). To make some of them \
         required together:  teagarden keyslot policy {} --require ...",
        mfa::quote(volume)
    );
    Ok(())
}

/// Enroll one factor, prove its slot opens, and take it back out again if it
/// does not (a slot that cannot open is no use and must not look like one).
async fn setup_one(
    volumes_dir: &std::path::Path,
    volume_id: &str,
    opener: &UnlockInputs<'_>,
    one: &FactorSelect,
) -> Result<u32> {
    let fido2_mode = mfa::resolve_fido2_mode(one)?;
    let factor = new_device_factor_for(one, fido2_mode)?;
    let admin = manager::OwnerAdminLock::acquire(&volumes_dir.join(volume_id))?;
    mfa::prepare_changed_slot_header(volume_id, opener, volumes_dir, &admin).await?;
    let slot_id =
        unlock::enroll_factor_in_transaction(volume_id, opener, factor, volumes_dir, &admin)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    mfa::publish_changed_slot_header(volume_id, opener, volumes_dir, &admin).await?;
    drop(admin);

    // Prove it: open exactly this slot with exactly this factor.
    if let Err(why) = prove_enrolled(volumes_dir, volume_id, slot_id, one) {
        let removal = remove_unproven(volumes_dir, volume_id, opener, slot_id).await;
        let tail = match removal {
            Ok(()) => format!("slot {slot_id} was removed again"),
            Err(e) => format!(
                "slot {slot_id} could NOT be removed again ({e:#}); remove it with `keyslot \
                 remove-slot`"
            ),
        };
        anyhow::bail!("the new slot did not open with its factor ({why}); {tail}");
    }
    Ok(slot_id)
}

fn new_device_factor_for(
    one: &FactorSelect,
    fido2_mode: Option<Fido2Mode>,
) -> Result<EnrollFactor> {
    #[cfg(test)]
    if let Some(f) = TEST_FACTORS.with(|q| q.borrow_mut().pop_front()) {
        return Ok(f);
    }
    mfa::build_enroll_factor(one, fido2_mode)
}

/// Open exactly `slot_id` with exactly the factor in `one`.
fn prove_enrolled(
    volumes_dir: &std::path::Path,
    volume_id: &str,
    slot_id: u32,
    one: &FactorSelect,
) -> Result<()> {
    #[cfg(test)]
    if let Some(p) = TEST_PROOF.with(|p| p.borrow_mut().take()) {
        return slot_ops::prove_slot_with(volume_id, slot_id, &[p.as_ref()], volumes_dir)
            .map_err(|e| anyhow::anyhow!("{e}"));
    }
    let proof = mfa::build_unlock_inputs(one)?;
    slot_ops::prove_slot(volume_id, slot_id, &proof, volumes_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
thread_local! {
    /// The software protector a test proves its enrolled factor with.
    pub(crate) static TEST_PROOF: std::cell::RefCell<Option<Box<dyn teagarden_mfa::kslot::SlotProtector>>> =
        const { std::cell::RefCell::new(None) };
}

async fn remove_unproven(
    volumes_dir: &std::path::Path,
    volume_id: &str,
    opener: &UnlockInputs<'_>,
    slot_id: u32,
) -> Result<()> {
    let admin = manager::OwnerAdminLock::acquire(&volumes_dir.join(volume_id))?;
    mfa::prepare_changed_slot_header(volume_id, opener, volumes_dir, &admin).await?;
    unlock::remove_factor_slot_in_transaction(volume_id, opener, slot_id, volumes_dir, &admin)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    mfa::publish_changed_slot_header(volume_id, opener, volumes_dir, &admin).await
}

// ── rotate ──────────────────────────────────────────────────────────────────

/// What `keyslot rotate` was asked.
#[derive(Default)]
pub struct RotateArgs {
    /// The slot to replace.
    pub slot: u32,
    /// Parameters of the replacement (same kind as the slot): `--tang URL`,
    /// `--pkcs11-module PATH`, `--pcrs`, `--fido2-mode`.
    pub sel: FactorSelect,
    /// Authorise with the passphrase read from this file.
    pub password_file: Option<String>,
    /// Authorise with the recovery sentence read from this file.
    pub recovery_file: Option<String>,
}

/// `keyslot rotate`.
pub async fn rotate(volume: &str, args: RotateArgs) -> Result<()> {
    rotate_in(&manager::default_volumes_dir(), volume, args).await
}

pub(crate) async fn rotate_in(
    volumes_dir: &std::path::Path,
    volume: &str,
    args: RotateArgs,
) -> Result<()> {
    let volume_id = resolve(volume, volumes_dir)?;
    let vault = SlotVault::load(
        volumes_dir
            .join(&volume_id)
            .join(unlock::SLOT_VAULT_FILENAME),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let old = vault
        .slots()
        .into_iter()
        .find(|s| s.slot_id == args.slot)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no slot {} in this volume's vault — see `teagarden keyslot status {}`",
                args.slot,
                mfa::quote(volume)
            )
        })?;
    let (sel, fido2_mode) = replacement_selection(&old, &args.sel)?;
    let (password, recovery) =
        mfa::read_existing_factor(args.password_file.as_deref(), args.recovery_file.as_deref())?;
    let opener = UnlockInputs {
        password: password.as_deref().map(String::as_bytes),
        recovery_sentence: recovery.as_ref().map(|s| s.as_str()),
        ..Default::default()
    };
    let new = new_device_factor_for(&sel, fido2_mode)?;

    let admin = manager::OwnerAdminLock::acquire(&volumes_dir.join(&volume_id))?;
    mfa::prepare_changed_slot_header(&volume_id, &opener, volumes_dir, &admin).await?;
    let out = slot_ops::rotate_slot_in_transaction(
        &volume_id,
        &opener,
        args.slot,
        NewFactor::Device(new),
        volumes_dir,
        &admin,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!(
        "Replaced slot {} ({}) with slot {} in volume {volume_id}.",
        out.old.slot_id,
        mfa::slot_type_name(out.old.slot_type),
        out.new_slot_id
    );
    println!("  The new slot was opened with its new credential before the old slot was removed;");
    println!("  the old credential no longer opens the volume.");
    let opened = out
        .opened
        .as_ref()
        .context("the changed volume was not reopened")?;
    mfa::publish_opened_slot_header(opened, &admin)
        .await
        .context("slot change is local; publication is pending")?;
    Ok(())
}

/// Which factor replaces `old`: the same kind, with parameters from the flags.
/// A flag for a different kind is refused rather than ignored.
fn replacement_selection(
    old: &SlotInfo,
    given: &FactorSelect,
) -> Result<(FactorSelect, Option<Fido2Mode>)> {
    let mut sel = given.clone();
    let wrong = |what: &str| {
        anyhow::anyhow!(
            "slot {} is a {} slot; {what} names a different kind. Rotation keeps the kind \
             (enroll a different kind with `keyslot enroll`)",
            old.slot_id,
            mfa::slot_type_name(old.slot_type)
        )
    };
    match old.slot_type {
        SlotType::Tpm2 => {
            if sel.tang.is_some() || sel.pkcs11_module.is_some() || sel.fido2 {
                return Err(wrong("a flag"));
            }
            sel.tpm2 = true;
        }
        SlotType::Tang => {
            if sel.tpm2 || sel.pkcs11_module.is_some() || sel.fido2 {
                return Err(wrong("a flag"));
            }
            if sel.tang.is_none() {
                #[cfg(test)]
                if TEST_FACTORS.with(|q| !q.borrow().is_empty()) {
                    sel.tang = Some("test://software".into());
                }
                if sel.tang.is_none() {
                    anyhow::bail!("rotating a Tang slot needs the server: --tang URL");
                }
            }
        }
        SlotType::Pkcs11 => {
            if sel.tpm2 || sel.tang.is_some() || sel.fido2 {
                return Err(wrong("a flag"));
            }
            if sel.pkcs11_module.is_none() {
                anyhow::bail!("rotating a PKCS#11 slot needs the provider: --pkcs11-module PATH");
            }
        }
        SlotType::Fido2Hmac => {
            if sel.tpm2 || sel.tang.is_some() || sel.pkcs11_module.is_some() {
                return Err(wrong("a flag"));
            }
            sel.fido2 = true;
        }
        SlotType::Passphrase | SlotType::Recovery | SlotType::Keypair => {
            // The library states the reason (the wire seal ties these to the
            // creation password and sentence); name it before asking for anything.
            anyhow::bail!(
                "slot {} is a {} slot. Passphrase and recovery slots are not rotated here: the \
                 wire seal's password and recovery openers derive from the volume's creation \
                 password and recovery sentence, so a replaced credential could not open earlier \
                 sealed headers on a fresh computer. `key rotate` replaces the password and \
                 recovery sentence together with the seal. Keypair slots have no enroll command \
                 yet, so there is nothing to rotate them with.",
                old.slot_id,
                mfa::slot_type_name(old.slot_type)
            );
        }
    }
    let mode = mfa::resolve_fido2_mode(&sel)?;
    Ok((sel, mode))
}

fn resolve(volume: &str, volumes_dir: &std::path::Path) -> Result<String> {
    mfa::resolve_volume_id(volume, volumes_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use teagarden_mfa::kslot::{Enrollment, Kek, KekTransport, SlotProtector};
    use teagarden_telegram::mock::MockTransport;

    const PW: &str = "original-password";
    const NEW_PW: &str = "the-group-passphrase";

    /// A software stand-in for a device factor, reporting a device-bound slot
    /// type. No TPM, FIDO2 key or HSM is involved: these tests prove the command
    /// flow (flags, transaction, publication, output), not any device driver.
    #[derive(Clone)]
    struct SoftDevice(u8, SlotType, bool);

    impl SoftDevice {
        fn kek(&self) -> Kek {
            Kek::from_bytes(blake3::derive_key("cli-policy-test", &[self.0; 32]))
        }
    }
    impl SlotProtector for SoftDevice {
        fn slot_type(&self) -> SlotType {
            self.1
        }
        fn enroll(&mut self) -> teagarden_mfa::error::Result<Enrollment> {
            Ok(Enrollment {
                params: serde_json::json!({"soft": true}),
                transport: KekTransport::Derived,
                kek: self.kek(),
            })
        }
        fn recover_kek(
            &self,
            _p: &serde_json::Value,
            _t: &KekTransport,
        ) -> teagarden_mfa::error::Result<Kek> {
            // `.2` set: a token that enrolled but cannot unlock.
            Ok(if self.2 {
                Kek::from_bytes([0xEE; 32])
            } else {
                self.kek()
            })
        }
    }

    fn soft(seed: u8, ty: SlotType) -> EnrollFactor {
        EnrollFactor::Test(Box::new(SoftDevice(seed, ty, false)))
    }

    struct Fixture {
        volumes: tempfile::TempDir,
        cfg: tempfile::TempDir,
        mock: Arc<MockTransport>,
        id: String,
    }

    impl Fixture {
        async fn new() -> Self {
            let volumes = tempfile::tempdir().unwrap();
            let cfg = tempfile::tempdir().unwrap();
            let mock = Arc::new(MockTransport::new_unbound());
            let (id, _) = super::super::volume::create_command(
                mock.as_ref(),
                &cfg.path().join("group.json"),
                volumes.path(),
                "policy-cli",
                PW,
                None,
                true,
                super::super::group::GroupOptions::named(None),
            )
            .await
            .unwrap();
            std::fs::write(cfg.path().join("pw"), PW).unwrap();
            std::fs::write(cfg.path().join("new-pw"), NEW_PW).unwrap();
            Self {
                volumes,
                cfg,
                mock,
                id,
            }
        }
        fn file(&self, name: &str) -> String {
            self.cfg.path().join(name).to_string_lossy().into_owned()
        }
        fn vault(&self) -> SlotVault {
            SlotVault::load(
                self.volumes
                    .path()
                    .join(&self.id)
                    .join(unlock::SLOT_VAULT_FILENAME),
            )
            .unwrap()
        }
        fn bytes(&self) -> (Vec<u8>, Vec<u8>) {
            let base = self.volumes.path().join(&self.id);
            (
                std::fs::read(base.join("volume.json")).unwrap(),
                std::fs::read(base.join(unlock::SLOT_VAULT_FILENAME)).unwrap(),
            )
        }
        fn opens_with(&self, inputs: &UnlockInputs<'_>) -> bool {
            unlock::open_volume(&self.id, inputs, self.volumes.path()).is_ok()
        }
        fn pending(&self) -> bool {
            unlock::open_volume(
                &self.id,
                &UnlockInputs {
                    password: Some(PW.as_bytes()),
                    ..Default::default()
                },
                self.volumes.path(),
            )
            .map(|o| o.config.sdo_header_pending)
            .unwrap_or_else(|_| {
                // The old passphrase is gone after a policy: read the config.
                let raw =
                    std::fs::read(self.volumes.path().join(&self.id).join("volume.json")).unwrap();
                let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                v["sdo_header_pending"].as_bool().unwrap_or(false)
            })
        }
        async fn run<F: std::future::Future<Output = Result<()>>>(&self, f: F) -> Result<()> {
            super::super::key::TEST_PORTABLE_TRANSPORT
                .scope(self.mock.clone(), f)
                .await
        }
        fn policy_args(&self, require: Vec<RequiredFactor>) -> PolicyArgs {
            PolicyArgs {
                require,
                new_password_file: Some(self.file("new-pw")),
                password_file: Some(self.file("pw")),
                yes: true,
                ..Default::default()
            }
        }
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Runtime::new().unwrap()
    }

    #[test]
    fn policy_requires_passphrase_and_device_together_and_publishes() {
        rt().block_on(async {
            let f = Fixture::new().await;
            TEST_FACTORS.with(|q| q.borrow_mut().push_back(soft(7, SlotType::Tpm2)));
            f.run(policy_in(
                f.volumes.path(),
                &f.id,
                f.policy_args(vec![RequiredFactor::Passphrase, RequiredFactor::Tpm2]),
            ))
            .await
            .expect("policy");

            let vault = f.vault();
            let infos = vault.entry_infos();
            let group = infos.iter().find(|e| e.is_group).expect("a group entry");
            assert_eq!(group.needed, 2);
            assert_eq!(group.members.len(), 2);
            // The original passphrase alone no longer opens the volume; the
            // recovery slot is the only standalone opener left.
            assert!(!f.opens_with(&UnlockInputs {
                password: Some(PW.as_bytes()),
                ..Default::default()
            }));
            let standalone: Vec<SlotType> = infos
                .iter()
                .filter(|e| !e.is_group)
                .flat_map(|e| e.members.iter().map(|m| m.slot_type))
                .collect();
            assert_eq!(standalone, vec![SlotType::Recovery]);
            // The changed header reached the (mock) topic and nothing is pending.
            assert!(!f.pending(), "the slot header must be published");
            // The words say what is required and what still opens it alone.
            let text = policy_lines(&vault, "policy-cli").join("\n");
            assert!(text.contains("ALL of: passphrase"), "{text}");
            assert!(text.contains("Opens without the group: recovery"), "{text}");
        });
    }

    #[test]
    fn policy_refusals_change_nothing() {
        rt().block_on(async {
            let f = Fixture::new().await;
            let before = f.bytes();
            let cases: Vec<(PolicyArgs, &str)> = vec![
                (f.policy_args(vec![RequiredFactor::Tpm2]), "at least two"),
                (
                    f.policy_args(vec![RequiredFactor::Tpm2, RequiredFactor::Tpm2]),
                    "named twice",
                ),
                (
                    PolicyArgs {
                        threshold: Some(3),
                        ..f.policy_args(vec![RequiredFactor::Passphrase, RequiredFactor::Tpm2])
                    },
                    "outside 1..=2",
                ),
                (
                    f.policy_args(vec![RequiredFactor::Passphrase, RequiredFactor::Tang]),
                    "--tang URL",
                ),
                (
                    PolicyArgs {
                        sel: FactorSelect {
                            pkcs11_module: Some("/x.so".into()),
                            ..Default::default()
                        },
                        ..f.policy_args(vec![RequiredFactor::Passphrase, RequiredFactor::Tpm2])
                    },
                    "without --require pkcs11",
                ),
                (
                    PolicyArgs {
                        threshold: Some(1),
                        ..f.policy_args(vec![])
                    },
                    "go with --require",
                ),
            ];
            for (args, expect) in cases {
                let err = f
                    .run(policy_in(f.volumes.path(), &f.id, args))
                    .await
                    .expect_err(expect);
                assert!(format!("{err:#}").contains(expect), "{expect}: {err:#}");
                assert_eq!(f.bytes(), before, "{expect}: a refusal must write nothing");
            }
        });
    }

    #[test]
    fn setup_enrolls_and_proves_a_factor_and_removes_one_that_cannot_unlock() {
        rt().block_on(async {
            let f = Fixture::new().await;
            // A working factor: enrolled, proved by unlocking, kept.
            TEST_FACTORS.with(|q| q.borrow_mut().push_back(soft(3, SlotType::Tpm2)));
            TEST_PROOF.with(|p| {
                *p.borrow_mut() = Some(Box::new(SoftDevice(3, SlotType::Tpm2, false)));
            });
            let args = || SetupArgs {
                sel: FactorSelect {
                    tpm2: true,
                    ..Default::default()
                },
                password_file: Some(f.file("pw")),
                ..Default::default()
            };
            f.run(setup_in(f.volumes.path(), &f.id, args()))
                .await
                .expect("setup of a working factor");
            assert!(f
                .vault()
                .slots()
                .iter()
                .any(|s| s.slot_type == SlotType::Tpm2));
            let kept = f.vault().slots().len();

            // A factor that enrolls but cannot unlock: reported, and taken out again.
            TEST_FACTORS.with(|q| q.borrow_mut().push_back(soft(4, SlotType::Fido2Hmac)));
            TEST_PROOF.with(|p| {
                *p.borrow_mut() = Some(Box::new(SoftDevice(4, SlotType::Fido2Hmac, true)));
            });
            let args2 = SetupArgs {
                sel: FactorSelect {
                    fido2: true,
                    fido2_mode: Some(mfa::Fido2ModeChoice::Up),
                    ..Default::default()
                },
                password_file: Some(f.file("pw")),
                ..Default::default()
            };
            let err = f
                .run(setup_in(f.volumes.path(), &f.id, args2))
                .await
                .expect_err("a factor that cannot unlock must fail setup");
            assert!(format!("{err:#}").contains("were not set up"), "{err:#}");
            assert_eq!(
                f.vault().slots().len(),
                kept,
                "the slot that could not be opened must be removed again"
            );
            assert!(!f
                .vault()
                .slots()
                .iter()
                .any(|s| s.slot_type == SlotType::Fido2Hmac));
            assert!(!f.pending());
        });
    }

    #[test]
    fn setup_refuses_the_factors_of_the_removed_vault_by_name() {
        rt().block_on(async {
            let f = Fixture::new().await;
            let before = f.bytes();
            let err = f
                .run(setup_in(
                    f.volumes.path(),
                    &f.id,
                    SetupArgs {
                        legacy: vec!["--totp", "--sep"],
                        ..Default::default()
                    },
                ))
                .await
                .expect_err("legacy factors stay refused");
            let text = format!("{err:#}");
            assert!(text.contains("--totp, --sep"), "{text}");
            assert!(text.contains("protected nothing"), "{text}");
            assert_eq!(f.bytes(), before);
        });
    }

    #[test]
    fn rotate_replaces_a_device_slot_and_refuses_what_it_cannot_rotate() {
        rt().block_on(async {
            let f = Fixture::new().await;
            // Enroll a software TPM2 slot to rotate.
            TEST_FACTORS.with(|q| q.borrow_mut().push_back(soft(5, SlotType::Tpm2)));
            TEST_PROOF.with(|p| {
                *p.borrow_mut() = Some(Box::new(SoftDevice(5, SlotType::Tpm2, false)));
            });
            f.run(setup_in(
                f.volumes.path(),
                &f.id,
                SetupArgs {
                    sel: FactorSelect {
                        tpm2: true,
                        ..Default::default()
                    },
                    password_file: Some(f.file("pw")),
                    ..Default::default()
                },
            ))
            .await
            .unwrap();
            let old = f
                .vault()
                .slots()
                .into_iter()
                .find(|s| s.slot_type == SlotType::Tpm2)
                .unwrap()
                .slot_id;

            // Passphrase and recovery slots are refused with the reason.
            for ty in [SlotType::Passphrase, SlotType::Recovery] {
                let slot = f
                    .vault()
                    .slots()
                    .into_iter()
                    .find(|s| s.slot_type == ty)
                    .unwrap()
                    .slot_id;
                let before = f.bytes();
                let err = f
                    .run(rotate_in(
                        f.volumes.path(),
                        &f.id,
                        RotateArgs {
                            slot,
                            password_file: Some(f.file("pw")),
                            ..Default::default()
                        },
                    ))
                    .await
                    .expect_err("sealed credentials are not rotated here");
                assert!(format!("{err:#}").contains("wire seal"), "{err:#}");
                assert_eq!(f.bytes(), before);
            }
            // A flag naming another kind is refused, not ignored.
            let err = f
                .run(rotate_in(
                    f.volumes.path(),
                    &f.id,
                    RotateArgs {
                        slot: old,
                        sel: FactorSelect {
                            tang: Some("http://tang.example".into()),
                            ..Default::default()
                        },
                        password_file: Some(f.file("pw")),
                        ..Default::default()
                    },
                ))
                .await
                .expect_err("kind change");
            assert!(format!("{err:#}").contains("different kind"), "{err:#}");

            // The real rotation: new credential proved, old slot gone.
            TEST_FACTORS.with(|q| q.borrow_mut().push_back(soft(6, SlotType::Tpm2)));
            f.run(rotate_in(
                f.volumes.path(),
                &f.id,
                RotateArgs {
                    slot: old,
                    password_file: Some(f.file("pw")),
                    ..Default::default()
                },
            ))
            .await
            .expect("rotate");
            let slots = f.vault().slots();
            assert!(!slots.iter().any(|s| s.slot_id == old), "old slot removed");
            assert_eq!(
                slots
                    .iter()
                    .filter(|s| s.slot_type == SlotType::Tpm2)
                    .count(),
                1
            );
            assert!(!f.pending());
        });
    }

    #[test]
    fn status_words_never_call_a_bypassable_factor_required() {
        rt().block_on(async {
            let f = Fixture::new().await;
            let plain = policy_lines(&f.vault(), "v").join("\n");
            assert!(plain.contains("No requirement is set"), "{plain}");
            assert!(!plain.contains("the group is required"), "{plain}");
        });
    }
}
