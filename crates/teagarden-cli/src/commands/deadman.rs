use anyhow::Result;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::Ordering;

use teagarden_deadman::audit::AuditLog;
use teagarden_deadman::config::DeadmanConfig;
use teagarden_deadman::daemon::DeadmanDaemon;
use teagarden_deadman::state::PersistentState;
use teagarden_deadman::watch::Watch;

use super::utils;

pub async fn arm(volume_selectors: &[String], all: bool) -> Result<()> {
    use teagarden_core::volume::manager;
    use teagarden_deadman::daemon::DestructionTarget;

    let mut config = load_config()?;
    let data_dir = teagarden_deadman::data_dir();
    let withheld_telegram = withhold_telegram_phase(&mut config);

    // Resolve the volumes this switch will DESTROY. A deadman that wipes nothing
    // is the exact fake this guard exists to prevent (CDX-DEADMAN-001), so refuse
    // to arm without a real target.
    let volumes_dir = manager::default_volumes_dir();
    let all_volumes = manager::list_volumes(&volumes_dir).map_err(utils::core_err)?;
    let selected: Vec<_> = if all {
        all_volumes.clone()
    } else {
        all_volumes
            .iter()
            .filter(|v| {
                volume_selectors
                    .iter()
                    .any(|s| v.volume_id.to_string() == *s || &v.display_name == s)
            })
            .cloned()
            .collect()
    };

    if selected.is_empty() {
        anyhow::bail!(
            "Refusing to arm: no target volume selected, so firing would destroy nothing.\n  \
             Name the volume(s) to destroy on fire:  teagarden deadman arm --volume <name>\n  \
             or arm against every local volume:      teagarden deadman arm --all\n  \
             (a switch that reports success while shredding nothing is exactly the fake this \
             refuses to be.)"
        );
    }

    let targets: Vec<DestructionTarget> = selected
        .iter()
        .map(|v| DestructionTarget::for_volume_dir(volumes_dir.join(v.volume_id.to_string())))
        .collect();

    println!("This deadman switch will DESTROY the following volume(s) when it fires:");
    for v in &selected {
        println!("  - {} ({})", v.display_name, v.volume_id);
    }
    println!(
        "  Destruction shreds each volume's key material, metadata and cache. For a key-protected"
    );
    println!("  volume this is unrecoverable — the master key's only local wrapping is gone.");
    if withheld_telegram {
        println!("  NOT performed: {TELEGRAM_PHASE_NOTE}");
    }
    println!();

    let mac_key = teagarden_deadman::audit::load_or_generate_audit_key(&data_dir)
        .map_err(|e| anyhow::anyhow!("failed to load audit key: {e}"))?;
    let mut daemon = DeadmanDaemon::new(config)
        .with_mac_key(*mac_key)
        .with_destruction_targets(targets);
    daemon.arm().map_err(utils::deadman_err)?;

    println!("Deadman switch ARMED.");
    println!("Triggers will be evaluated on the configured interval.");
    println!();
    println!("Starting daemon loop...");
    println!("Press Ctrl+C to disarm and stop.");

    // Set up Ctrl+C handler
    let shutdown = daemon.shutdown_handle();
    let shutdown_clone = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        println!();
        println!("Caught interrupt, disarming...");
        shutdown_clone.store(true, Ordering::SeqCst);
    });

    let outcome = daemon.run().await;
    match outcome {
        teagarden_deadman::daemon::DaemonOutcome::Shutdown => {
            println!("Deadman daemon stopped.");
        }
        teagarden_deadman::daemon::DaemonOutcome::Destroyed { reason } => {
            println!("DESTRUCTION EXECUTED: {reason}");
        }
        teagarden_deadman::daemon::DaemonOutcome::DestructionFailed { reason, errors } => {
            // Honest: the switch fired but destruction did not fully complete.
            eprintln!(
                "DESTRUCTION INCOMPLETE ({reason}) — {} error(s):",
                errors.len()
            );
            for e in &errors {
                eprintln!("  - {e}");
            }
            anyhow::bail!("deadman destruction did not complete cleanly; see errors above");
        }
        teagarden_deadman::daemon::DaemonOutcome::OperationalFailure { error } => {
            anyhow::bail!("deadman stopped because required state/audit evidence failed: {error}");
        }
        teagarden_deadman::daemon::DaemonOutcome::DestroyedWithPostconditionFailures {
            reason,
            errors,
        } => {
            eprintln!(
                "DESTRUCTION EXECUTED ({reason}), but {} required postcondition(s) failed:",
                errors.len()
            );
            for error in &errors {
                eprintln!("  - {error}");
            }
            anyhow::bail!(
                "destruction occurred but state/audit/fanout postconditions are incomplete"
            );
        }
        teagarden_deadman::daemon::DaemonOutcome::Disarmed => {
            println!("Deadman switch DISARMED during grace period.");
        }
    }

    Ok(())
}

/// What `arm` cannot do about Telegram, said wherever the phase is mentioned.
const TELEGRAM_PHASE_NOTE: &str = "deleting the encrypted blocks from Telegram. `deadman arm` \
    supplies no Telegram transport and no inventory of message ids, so the phase could only fail \
    after the keys were already gone. The blocks stay in Telegram; without the key material they \
    cannot be decrypted.";

/// Remove the `DeleteTelegramMessages` phase from the config `arm` runs, so a fired
/// switch reports what it actually did instead of failing a phase it cannot run.
/// Returns whether the phase was present (and is therefore being withheld).
fn withhold_telegram_phase(config: &mut DeadmanConfig) -> bool {
    use teagarden_deadman::config::DestructionPhase;
    let before = config.destruction.phases.len();
    config
        .destruction
        .phases
        .retain(|p| !matches!(p, DestructionPhase::DeleteTelegramMessages));
    let present =
        config.destruction.phases.len() != before || config.destruction.delete_telegram_messages;
    config.destruction.delete_telegram_messages = false;
    present
}

/// The regular files directly in a volume directory: what a fired switch shreds
/// besides the metadata database and cache (the volume lock excepted).
fn volume_key_files(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_type()
                .map(|t| t.is_file() || t.is_symlink())
                .unwrap_or(false)
        })
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != "volume.lock")
        .collect();
    names.sort();
    names
}

pub async fn disarm() -> Result<()> {
    // This previously printed "Deadman switch DISARMED." and returned Ok(())
    // WITHOUT touching persisted state — canned output standing in for a result, on
    // the most destructive feature in the product. A user who ran `arm` then
    // `disarm` was told they were safe while `armed` remained true on disk and any
    // running daemon kept counting down toward destruction.
    //
    // `DeadmanDaemon::disarm()` is the real implementation: it clears the
    // controller, sets the shutdown flag, persists `armed = false`, clears any
    // in-progress grace period, and appends an `AuditEvent::Disarmed` record.
    let config = load_config()?;
    let data_dir = teagarden_deadman::data_dir();
    let mac_key = teagarden_deadman::audit::load_or_generate_audit_key(&data_dir)
        .map_err(|e| anyhow::anyhow!("failed to load audit key: {e}"))?;
    let mut daemon = DeadmanDaemon::new(config).with_mac_key(*mac_key);
    daemon.disarm().map_err(utils::deadman_err)?;

    println!("Deadman switch DISARMED.");
    println!("Persisted state updated (armed = false) and the disarm was audit-logged.");
    println!("Note: If a daemon is running in another process, send SIGINT to stop it.");
    Ok(())
}

pub async fn configure(config_path: &str) -> Result<()> {
    let content = std::fs::read_to_string(config_path)?;
    let config: DeadmanConfig = serde_json::from_str(&content)?;

    println!("Deadman configuration loaded:");
    println!("  Enabled: {}", config.enabled);
    println!("  Check interval: {}s", config.check_interval_secs);
    println!("  Grace period: {}s", config.grace_period_secs);
    println!("  Triggers: {}", config.triggers.len());
    for t in &config.triggers {
        println!(
            "    - {} ({:?}) [{}]",
            t.name,
            t.trigger_type,
            if t.active { "active" } else { "inactive" }
        );
    }
    println!("  Destruction phases: {}", config.destruction.phases.len());

    // Save to config directory
    let config_dir = utils::config_dir()?;
    teagarden_core::fsutil::ensure_private_dir(&config_dir)?;
    let dest = config_dir.join("deadman.json");
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&dest)?;
        file.write_all(content.as_bytes())?;
    }

    println!();
    println!("Configuration saved to: {}", dest.display());
    Ok(())
}

pub async fn status() -> Result<()> {
    let config = load_config()?;

    println!("Deadman Status:");
    println!("  Enabled: {}", config.enabled);
    println!("  Check interval: {}s", config.check_interval_secs);
    println!("  Grace period: {}s", config.grace_period_secs);
    println!("  Triggers: {}", config.triggers.len());
    for t in &config.triggers {
        println!(
            "    - {} ({:?}) [{}]",
            t.name,
            t.trigger_type,
            if t.active { "active" } else { "inactive" }
        );
    }
    println!("  Destruction phases: {}", config.destruction.phases.len());
    for p in &config.destruction.phases {
        println!("    - {:?}", p);
    }

    // Show persistent state if available
    let state_path = PersistentState::state_path();
    if state_path.exists() {
        let data_dir = teagarden_deadman::data_dir();
        let mac_key = teagarden_deadman::audit::load_or_generate_audit_key(&data_dir)
            .map_err(|e| anyhow::anyhow!("failed to load audit key: {e}"))?;
        match PersistentState::load_or_create_with_key(&state_path, Some(&*mac_key)) {
            Ok(state) => {
                println!();
                println!("Persistent State:");
                if state.armed {
                    let watch = Watch::of(
                        &state_path,
                        &state,
                        config.check_interval_secs,
                        config.grace_period_secs,
                    );
                    println!("  Armed: true, {}", watch.describe());
                } else {
                    println!("  Armed: false");
                }
                println!("  Device ID: {}", state.device_id);
                if state.armed_at > 0 {
                    println!("  Armed at: {} (unix)", state.armed_at);
                }
                if let Some(ts) = state.grace_period_started_at {
                    println!("  Grace period started: {} (unix)", ts);
                    if let Some(ref reason) = state.grace_period_reason {
                        println!("  Grace period reason: {reason}");
                    }
                }
                if state.last_trigger_check > 0 {
                    println!("  Last check: {} (unix)", state.last_trigger_check);
                }
                if state.missed_checks > 0 {
                    println!("  Missed checks: {}", state.missed_checks);
                }
            }
            Err(e) => {
                println!();
                println!("  (could not load persistent state: {e})");
            }
        }
    }

    Ok(())
}

/// Record a heartbeat check-in to reset the heartbeat timer.
pub async fn checkin() -> Result<()> {
    let data_dir = teagarden_deadman::data_dir();
    let mac_key = teagarden_deadman::audit::load_or_generate_audit_key(&data_dir)
        .map_err(|e| anyhow::anyhow!("failed to load audit key: {e}"))?;

    let state_path = PersistentState::state_path();
    let mut state = PersistentState::load_or_create_with_key(&state_path, Some(&*mac_key))?;
    let device_id = state.device_id.clone();
    state.checkin();
    state.save_with_key(&state_path, Some(&*mac_key))?;

    let mut audit = AuditLog::new(AuditLog::log_path()).with_chain_key(*mac_key);
    audit
        .append(&device_id, teagarden_deadman::audit::AuditEvent::Checkin)
        .map_err(|e| anyhow::anyhow!("heartbeat state was saved but audit append failed: {e}"))?;

    println!("Heartbeat check-in recorded.");
    println!("  Device ID:     {device_id}");
    println!("  Last check-in: {} (unix seconds)", state.last_checkin);
    Ok(())
}

/// Verify and display the tamper-evident audit log.
pub async fn audit() -> Result<()> {
    let log_path = AuditLog::log_path();

    if !log_path.exists() {
        println!("No audit log found at: {}", log_path.display());
        return Ok(());
    }

    let data_dir = teagarden_deadman::data_dir();
    let mac_key = teagarden_deadman::audit::load_or_generate_audit_key(&data_dir)
        .map_err(|e| anyhow::anyhow!("failed to load audit key: {e}"))?;
    let log = AuditLog::new(log_path.clone()).with_chain_key(*mac_key);

    let entries = log.verify().map_err(|e| anyhow::anyhow!("{e}"))?;

    if entries.is_empty() {
        println!("Audit log is empty (chain valid).");
        return Ok(());
    }

    println!(
        "{:<12} {:<38} {:<24} PREV_HASH[0..8]",
        "TIMESTAMP", "DEVICE_ID", "EVENT"
    );
    println!("{}", "-".repeat(100));

    for entry in &entries {
        let event_label = event_label(&entry.event);
        let prev_prefix = &entry.prev_hash[..entry.prev_hash.len().min(8)];
        println!(
            "{:<12} {:<38} {:<24} {}",
            entry.timestamp, entry.device_id, event_label, prev_prefix
        );
    }

    println!();
    println!(
        "Chain verified: {} entries, no tampering detected.",
        entries.len()
    );
    Ok(())
}

/// Preflight the destruction sequence: validate the config and report exactly what
/// WOULD happen, per phase, without destroying anything.
///
/// This previously cloned the config, set `phases = vec![]`, executed the EMPTY
/// list, and printed "Phases completed: 0" as a success — so it validated nothing
/// while reading as a successful rehearsal. `destroy.rs` has no dry-run mode to
/// delegate to, so rather than fake one, this now does the real, useful thing it
/// can actually do: resolve each configured phase against the live system and
/// report what it would act on, flagging problems that would make the real
/// sequence fail or silently no-op.
pub async fn test_fire() -> Result<()> {
    use teagarden_deadman::config::DestructionPhase;

    let config = load_config()?;
    let phases = &config.destruction.phases;

    println!("PREFLIGHT — nothing is destroyed by this command.");
    println!();

    if phases.is_empty() {
        println!("No destruction phases are configured.");
        println!(
            "  If the switch fires right now it would destroy NOTHING. That is very \
             probably not what you intended."
        );
        return Ok(());
    }

    println!("Configured phases: {}", phases.len());
    println!();

    let volumes_dir = teagarden_core::volume::manager::default_volumes_dir();
    let volumes = teagarden_core::volume::manager::list_volumes(&volumes_dir).unwrap_or_default();
    let mut problems: Vec<String> = Vec::new();

    for (i, phase) in phases.iter().enumerate() {
        let n = i + 1;
        match phase {
            DestructionPhase::WipeKeys => {
                println!("  Phase {n}: WipeKeys");
                if volumes.is_empty() {
                    println!(
                        "    no volumes found under {} — nothing to shred",
                        volumes_dir.display()
                    );
                    problems.push(format!("phase {n} (WipeKeys) has no volumes to act on"));
                }
                for v in &volumes {
                    let dir = volumes_dir.join(v.volume_id.to_string());
                    println!(
                        "    would shred every file in {}: {}",
                        dir.display(),
                        volume_key_files(&dir).join(", ")
                    );
                }
            }
            DestructionPhase::ShredDatabase => {
                println!("  Phase {n}: ShredDatabase");
                if volumes.is_empty() {
                    println!(
                        "    no volumes found under {} — nothing to shred",
                        volumes_dir.display()
                    );
                    problems.push(format!(
                        "phase {n} (ShredDatabase) has no volumes to act on"
                    ));
                }
                for v in &volumes {
                    let db = volumes_dir
                        .join(v.volume_id.to_string())
                        .join("metadata.db");
                    let exists = db.exists();
                    println!(
                        "    would overwrite + delete {}{}",
                        db.display(),
                        if exists { "" } else { "   [MISSING]" }
                    );
                    if !exists {
                        problems.push(format!("phase {n}: {} does not exist", db.display()));
                    }
                }
            }
            DestructionPhase::WipeCache => {
                println!("  Phase {n}: WipeCache");
                for v in &volumes {
                    let c = volumes_dir.join(v.volume_id.to_string()).join("cache");
                    println!(
                        "    would delete {}{}",
                        c.display(),
                        if c.exists() { "" } else { "   [MISSING]" }
                    );
                }
            }
            DestructionPhase::DeleteTelegramMessages => {
                println!("  Phase {n}: DeleteTelegramMessages");
                println!("    withheld by `deadman arm`: {TELEGRAM_PHASE_NOTE}");
            }
            DestructionPhase::CustomCommand { command } => {
                println!("  Phase {n}: CustomCommand");
                println!("    would run: {command}");
                let prog = command.split_whitespace().next().unwrap_or("");
                let found = executable_exists(prog);
                if !found {
                    println!("    '{prog}' not found on PATH — this phase would FAIL");
                    problems.push(format!("phase {n} (CustomCommand): '{prog}' not on PATH"));
                }
            }
        }
    }

    println!();
    if problems.is_empty() {
        println!("Preflight OK — every configured phase resolves to something actionable.");
    } else {
        println!("Preflight found {} problem(s):", problems.len());
        for p in &problems {
            println!("  - {p}");
        }
        println!();
        println!(
            "These would NOT stop the switch from firing; they mean parts of the \
             destruction would fail or do nothing."
        );
        anyhow::bail!("deadman preflight found {} problem(s)", problems.len());
    }
    println!();
    println!("NOTE: this is a static preflight. It resolves targets and checks");
    println!("preconditions — it does NOT execute the destruction sequence, and it");
    println!("cannot prove the real run succeeds.");
    Ok(())
}

fn executable_exists(program: &str) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    if program.is_empty() {
        return false;
    }
    let candidates: Vec<std::path::PathBuf> = if program.contains('/') {
        vec![std::path::PathBuf::from(program)]
    } else {
        std::env::var_os("PATH")
            .map(|path| {
                std::env::split_paths(&path)
                    .map(|directory| directory.join(program))
                    .collect()
            })
            .unwrap_or_default()
    };
    candidates.into_iter().any(|candidate| {
        std::fs::metadata(candidate)
            .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

/// Load deadman config from the config directory, or return defaults.
pub fn load_config() -> Result<DeadmanConfig> {
    let config_path = utils::config_dir()?.join("deadman.json");

    if config_path.exists() {
        let content = std::fs::read_to_string(&config_path)?;
        let config: DeadmanConfig = serde_json::from_str(&content)?;
        Ok(config)
    } else {
        Ok(DeadmanConfig::default())
    }
}

fn event_label(event: &teagarden_deadman::audit::AuditEvent) -> String {
    use teagarden_deadman::audit::AuditEvent;
    match event {
        AuditEvent::Armed => "Armed".to_string(),
        AuditEvent::Disarmed { .. } => "Disarmed".to_string(),
        AuditEvent::TriggerCheck { ok, .. } => {
            if *ok {
                "TriggerCheck(ok)".to_string()
            } else {
                "TriggerCheck(fail)".to_string()
            }
        }
        AuditEvent::TriggerFired { .. } => "TriggerFired".to_string(),
        AuditEvent::GracePeriodStarted { .. } => "GraceStarted".to_string(),
        AuditEvent::GracePeriodDisarmed => "GraceDisarmed".to_string(),
        AuditEvent::DestructionStarted => "DestructionStart".to_string(),
        AuditEvent::DestructionPhase { phase, .. } => format!("Phase:{phase}"),
        AuditEvent::DestructionComplete { .. } => "DestroyComplete".to_string(),
        AuditEvent::Checkin => "Checkin".to_string(),
        AuditEvent::FanoutSignalWritten { .. } => "FanoutSignal".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{executable_exists, volume_key_files, withhold_telegram_phase};
    use teagarden_deadman::config::{DeadmanConfig, DestructionPhase};

    #[test]
    fn the_telegram_phase_is_withheld_and_the_local_phases_kept() {
        let mut config = DeadmanConfig::default();
        assert!(config
            .destruction
            .phases
            .contains(&DestructionPhase::DeleteTelegramMessages));
        assert!(withhold_telegram_phase(&mut config));
        assert!(!config.destruction.delete_telegram_messages);
        assert_eq!(
            config.destruction.phases,
            vec![
                DestructionPhase::WipeKeys,
                DestructionPhase::ShredDatabase,
                DestructionPhase::WipeCache
            ]
        );
        // Nothing left to withhold the second time.
        assert!(!withhold_telegram_phase(&mut config));
    }

    #[test]
    fn preflight_lists_every_file_in_the_volume_directory_but_the_lock() {
        let dir = tempfile::TempDir::new().unwrap();
        for n in [
            "volume.json",
            "mfa_vault.json",
            "volume.lock",
            "metadata.db",
        ] {
            std::fs::write(dir.path().join(n), b"x").unwrap();
        }
        std::fs::create_dir(dir.path().join("cache")).unwrap();
        assert_eq!(
            volume_key_files(dir.path()),
            ["metadata.db", "mfa_vault.json", "volume.json"]
        );
    }

    #[test]
    fn executable_preflight_never_interprets_shell_syntax() {
        assert!(executable_exists("/bin/sh"));
        assert!(!executable_exists("sh;"));
        assert!(!executable_exists("/bin/sh;touch"));
    }
}
