use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use teagarden_core::volume::manager::VolumeLock;
use teagarden_telegram::client::BlockTransport;

use crate::audit::{AuditEvent, AuditLog};
use crate::config::DeadmanConfig;
use crate::destroy::{DestructionExecutor, DestructionOptions};
use crate::error::{DeadmanError, Result};
use crate::hooks::TriggerResult;
use crate::state::{now_secs, PersistentState};
use crate::trigger::{DeadmanController, DeadmanState};
use crate::watch::Running;

/// Background daemon that monitors deadman triggers.
pub struct DeadmanDaemon {
    controller: DeadmanController,
    check_interval: Duration,
    grace_period: Duration,
    shutdown: Arc<AtomicBool>,
    /// Path to the persistent state file.
    state_path: PathBuf,
    /// Append-only audit log.
    audit: AuditLog,
    /// Optional Telegram transport for the DeleteTelegramMessages destruction phase.
    destruction_transport: Option<Arc<dyn BlockTransport>>,
    /// Message IDs to delete when destruction fires (arm-time snapshot).
    destruction_message_ids: Vec<i64>,
    /// Optional callback to refresh the Telegram message ID list just before destruction.
    /// Called once, immediately before executing destruction, so blocks uploaded after
    /// arming are included.
    refresh_message_ids_fn: Option<Box<dyn Fn() -> Vec<i64> + Send + Sync>>,
    /// The local volume(s) whose key material + metadata + cache this switch
    /// shreds when it fires. Empty = nothing to destroy (the CLI refuses to arm).
    destruction_targets: Vec<DestructionTarget>,
    /// Optional HMAC-SHA256 key used to MAC-protect the persistent state file
    /// and key the audit log hash chain.  When `None`, state is saved/loaded
    /// without integrity protection (backward-compatible behaviour).
    mac_key: Option<[u8; 32]>,
}

/// A local volume the deadman switch destroys when it fires.
///
/// Destruction shreds the **key material** (the config and the slot vault — for a
/// key-protected volume the slot vault is the ONLY wrapping of the random master
/// key, so shredding it makes the Telegram-stored ciphertext cryptographically
/// unrecoverable), then the metadata database and the cache.
#[derive(Debug, Clone)]
pub struct DestructionTarget {
    /// The volume's base directory (holds `volume.json`, `slot_vault.json`, …).
    pub base_dir: PathBuf,
    /// The metadata database to shred.
    pub db_path: PathBuf,
    /// The cache directory to wipe.
    pub cache_dir: PathBuf,
}

impl DestructionTarget {
    /// Build a target from a volume's base directory using the standard layout.
    pub fn for_volume_dir(base_dir: impl Into<PathBuf>) -> Self {
        let base_dir = base_dir.into();
        Self {
            db_path: base_dir.join("metadata.db"),
            cache_dir: base_dir.join("cache"),
            base_dir,
        }
    }

    /// The files whose destruction locks the volume: the config and every
    /// wrapping of the key, wherever this build keeps one.
    ///
    /// Shredding `slot_vault.json` alone renders a password-protected volume
    /// unrecoverable, but a volume with MFA key slots also holds the master key
    /// wrapped in `mfa_vault.json`, and other builds' files (the device key
    /// pair, the owner signing key, the wire-seal keys, rotation and
    /// transition records) sit beside them. A fixed list goes stale as the
    /// volume directory grows, so this is the fixed set (`KEY_FILES`) plus every
    /// regular file directly in the volume directory at the time the switch
    /// fires, except the volume lock the daemon itself holds. The metadata
    /// database and its `-wal`/`-shm` sidecars are included here as well as in
    /// the `ShredDatabase` phase. The cache directory is wiped by its own phase.
    fn key_material_files(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = KEY_FILES.iter().map(|f| self.base_dir.join(f)).collect();
        if let Ok(entries) = std::fs::read_dir(&self.base_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy() == "volume.lock" {
                    continue;
                }
                // Symlinks are listed too: `shred_file_sync` refuses them, so
                // a planted link makes the phase fail instead of being followed.
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_file() || kind.is_symlink() {
                    let path = entry.path();
                    if !files.contains(&path) {
                        files.push(path);
                    }
                }
            }
        }
        files
    }
}

/// The key-bearing files every volume layout has had, shredded even when the
/// directory scan cannot list them.
const KEY_FILES: [&str; 12] = [
    "slot_vault.json",
    "mfa_vault.json",
    "volume.json",
    "shared_origin.json",
    "auth_lockout.json",
    "journal_head.json",
    "device-keypair.json",
    "owner-signing.key",
    "wire-seal.bin",
    "device-transition.json",
    "owner-revoke.json",
    "rotation_pending.json",
];

/// Overwrite a small file with `passes` of random bytes, fsync, then remove it.
/// Synchronous because it runs inside the `WipeKeys` `FnOnce` callback.
fn shred_file_sync(path: &Path, passes: u32) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};

    let len = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(DeadmanError::Destruction(format!(
                "refusing to shred symlink {}",
                path.display()
            )))
        }
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(crate::error::DeadmanError::Destruction(format!(
                "stat {}: {error}",
                path.display()
            )))
        }
    };
    let len = usize::try_from(len).map_err(|_| {
        crate::error::DeadmanError::Destruction(format!(
            "file {} is too large to shred",
            path.display()
        ))
    })?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| {
            crate::error::DeadmanError::Destruction(format!("open {}: {error}", path.display()))
        })?;
    use rand::RngCore as _;
    for pass in 0..passes.max(1) {
        let mut buf = vec![0u8; len];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        file.seek(SeekFrom::Start(0)).map_err(|error| {
            crate::error::DeadmanError::Destruction(format!(
                "seek before overwrite pass {pass}: {error}"
            ))
        })?;
        file.write_all(&buf).map_err(|error| {
            crate::error::DeadmanError::Destruction(format!("overwrite pass {pass}: {error}"))
        })?;
        file.flush().map_err(|error| {
            crate::error::DeadmanError::Destruction(format!("flush pass {pass}: {error}"))
        })?;
        file.sync_all().map_err(|error| {
            crate::error::DeadmanError::Destruction(format!("sync pass {pass}: {error}"))
        })?;
    }
    drop(file);
    std::fs::remove_file(path).map_err(|error| {
        crate::error::DeadmanError::Destruction(format!("delete {}: {error}", path.display()))
    })?;
    let parent = path.parent().ok_or_else(|| {
        crate::error::DeadmanError::Destruction(format!(
            "cannot determine parent directory of {}",
            path.display()
        ))
    })?;
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            crate::error::DeadmanError::Destruction(format!(
                "sync parent directory {}: {error}",
                parent.display()
            ))
        })?;
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(crate::error::DeadmanError::Destruction(format!(
            "postcondition failed: {} still exists",
            path.display()
        ))),
        Err(error) => Err(crate::error::DeadmanError::Destruction(format!(
            "postcondition check for {} failed: {error}",
            path.display()
        ))),
    }
}

/// Result of a daemon run (for testing/reporting).
#[derive(Debug, Clone, PartialEq)]
pub enum DaemonOutcome {
    /// Shutdown was signaled.
    Shutdown,
    /// A trigger fired and grace period expired — destruction executed.
    Destroyed {
        /// Human-readable reason the trigger fired that led to destruction.
        reason: String,
    },
    /// A trigger fired, but one or more selected destruction phases were absent
    /// or failed. No success/fanout marker is emitted.
    DestructionFailed {
        /// Human-readable reason the trigger fired.
        reason: String,
        /// Concrete phase failures.
        errors: Vec<String>,
    },
    /// The switch stopped because required state or audit evidence could not be
    /// persisted. No successful safety/destruction outcome may be inferred.
    OperationalFailure {
        /// Concrete failure that requires operator intervention.
        error: String,
    },
    /// Destructive phases completed, but one or more required postconditions
    /// (state clear, audit, or fanout marker) failed.
    DestroyedWithPostconditionFailures {
        /// Human-readable reason the trigger fired.
        reason: String,
        /// Concrete postcondition failures.
        errors: Vec<String>,
    },
    /// A trigger fired but was disarmed during grace period.
    Disarmed,
}

/// Update the persisted missed-check count and decide whether the configured
/// threshold has been reached. Only a known trigger violation (`Fired`) counts
/// toward the threshold. An evaluator `Error` is unknown state and therefore
/// resets the consecutive violation run rather than causing destruction.
fn update_missed_checks(
    previous: u32,
    result: &TriggerResult,
    max_missed_checks: u32,
) -> (u32, bool) {
    match result {
        TriggerResult::Ok | TriggerResult::Error { .. } => (0, false),
        TriggerResult::Fired { .. } => {
            let current = previous.saturating_add(1);
            (current, current >= max_missed_checks)
        }
    }
}

impl DeadmanDaemon {
    /// Create a new daemon using the default canonical state/audit paths.
    pub fn new(config: DeadmanConfig) -> Self {
        Self::with_paths(config, PersistentState::state_path(), AuditLog::log_path())
    }

    /// Create a daemon with explicit state and audit log paths (useful for testing).
    pub fn with_paths(config: DeadmanConfig, state_path: PathBuf, audit_path: PathBuf) -> Self {
        let check_interval = Duration::from_secs(config.check_interval_secs);
        let grace_period = Duration::from_secs(config.grace_period_secs);
        let shutdown = Arc::new(AtomicBool::new(false));

        Self {
            controller: DeadmanController::new(config),
            check_interval,
            grace_period,
            shutdown,
            state_path,
            audit: AuditLog::new(audit_path),
            destruction_transport: None,
            destruction_message_ids: Vec::new(),
            refresh_message_ids_fn: None,
            destruction_targets: Vec::new(),
            mac_key: None,
        }
    }

    /// Get a handle to signal shutdown.
    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        self.shutdown.clone()
    }

    /// Attach a Telegram transport for the `DeleteTelegramMessages` destruction phase.
    ///
    /// `message_ids` should be pre-populated from the volume's block store. Any blocks
    /// created after arm time will not be deleted unless a refresh callback is registered
    /// via [`with_message_id_refresh`](Self::with_message_id_refresh).
    pub fn with_destruction_transport(
        mut self,
        transport: Arc<dyn BlockTransport>,
        message_ids: Vec<i64>,
    ) -> Self {
        self.destruction_transport = Some(transport);
        self.destruction_message_ids = message_ids;
        self
    }

    /// Register a callback that returns the current list of Telegram message IDs
    /// to delete. Called at destruction time rather than arm time, so blocks
    /// uploaded after arming are included.
    pub fn with_message_id_refresh<F>(mut self, f: F) -> Self
    where
        F: Fn() -> Vec<i64> + Send + Sync + 'static,
    {
        self.refresh_message_ids_fn = Some(Box::new(f));
        self
    }

    /// Attach the local volume(s) whose key material this switch destroys when it
    /// fires. Without at least one target, firing would shred nothing — the CLI
    /// refuses to arm in that case rather than run a switch that reports
    /// "DESTRUCTION EXECUTED" while doing nothing.
    pub fn with_destruction_targets(mut self, targets: Vec<DestructionTarget>) -> Self {
        self.destruction_targets = targets;
        self
    }

    /// Whether this daemon has at least one real destruction target.
    pub fn has_destruction_targets(&self) -> bool {
        !self.destruction_targets.is_empty()
    }

    /// Attach an encrypted Telegram side-channel to the audit log.
    ///
    /// Must be called before [`arm`](Self::arm). Each audit entry will be
    /// XChaCha20Poly1305-encrypted with `key` and uploaded to `transport`
    /// asynchronously. Upload failures are non-fatal.
    ///
    /// Use [`crate::audit::load_or_generate_audit_key`] to provision `key`.
    pub fn with_telegram(mut self, transport: Arc<dyn BlockTransport>, key: [u8; 32]) -> Self {
        self.audit = self.audit.with_telegram(transport, key);
        self
    }

    /// Enable MAC protection for the persistent state file and key the audit log
    /// hash chain with `key`.
    ///
    /// When set, every call to `load_state` / `save_state` will verify / write an
    /// HMAC-SHA256 sidecar at `<state_path>.mac`, and the audit log entries will be
    /// bound into a keyed hash chain (H2/H6 security controls).
    ///
    /// When not called, behaviour falls back to the unkeyed path — MAC and chain
    /// protection are disabled but all other functionality is unaffected.
    pub fn with_mac_key(mut self, key: [u8; 32]) -> Self {
        self.mac_key = Some(key);
        self.audit = self.audit.with_chain_key(key);
        self
    }

    /// Load persistent state, verifying the MAC sidecar when a key is configured.
    fn load_state(&self) -> Result<PersistentState> {
        PersistentState::load_or_create_with_key(&self.state_path, self.mac_key.as_ref())
    }

    /// Whether the persisted state says the switch is disarmed.
    ///
    /// This is the cross-process disarm channel: a `disarm` in another process
    /// can only reach a running daemon by persisting `armed=false`. On a load or
    /// MAC-verification error we return `false` (do NOT treat an unreadable state
    /// as a disarm) — a corrupted or tampered state must not silently defuse an
    /// armed switch; that failure is surfaced loudly elsewhere in the loop.
    fn persisted_disarmed(&self) -> bool {
        matches!(self.load_state(), Ok(s) if !s.armed)
    }

    /// Change the persisted state under the state file's lock, on the latest
    /// copy. Every read-modify-write of the file goes through here (see
    /// [`PersistentState::update`]): the daemon's tick and an operator's
    /// `disarm` are different processes, and an unlocked tick that loaded the
    /// state before a disarm and saved it after would put `armed = true` back.
    fn update_state<T>(&self, change: impl FnOnce(&mut PersistentState) -> T) -> Result<T> {
        PersistentState::update(&self.state_path, self.mac_key.as_ref(), change)
    }

    /// Save persistent state atomically, writing a MAC sidecar when a key is configured.
    fn save_state(&self, ps: &PersistentState) -> Result<()> {
        ps.save_with_key(&self.state_path, self.mac_key.as_ref())
    }

    /// Acquire every target volume lock before any destruction phase starts.
    /// Keeping the guards alive through the whole operation closes the race in
    /// which one target is wiped while another target is mounted or opened.
    fn acquire_target_locks(&self) -> Result<Vec<VolumeLock>> {
        self.destruction_targets
            .iter()
            .map(|target| {
                VolumeLock::acquire_exclusive(&target.base_dir).map_err(|error| {
                    DeadmanError::Destruction(format!(
                        "target volume {} is mounted or lock-held: {error}",
                        target.base_dir.display()
                    ))
                })
            })
            .collect()
    }

    /// Arm the daemon, persist state, and log the event.
    pub fn arm(&mut self) -> Result<()> {
        if !self.destruction_targets.is_empty() {
            let _preflight_locks = self.acquire_target_locks()?;
        }
        self.controller.arm()?;

        let device_id = self.update_state(|state| {
            state.armed = true;
            state.armed_at = now_secs();
            state.grace_period_started_at = None;
            state.grace_period_reason = None;
            state.device_id.clone()
        })?;
        if let Err(audit_error) = self.audit.append(&device_id, AuditEvent::Armed) {
            // Refuse to leave a newly armed switch running without its required
            // local audit record. Roll back both controller and persisted state;
            // if either rollback fails, report the state as uncertain.
            let controller_rollback = self.controller.disarm();
            let state_rollback = self.update_state(|state| {
                state.armed = false;
                state.armed_at = 0;
            });
            return match (controller_rollback, state_rollback) {
                (Ok(()), Ok(())) => Err(DeadmanError::Config(format!(
                    "refused to arm because the audit event could not be recorded: {audit_error}"
                ))),
                (controller, persisted) => Err(DeadmanError::Config(format!(
                    "audit append failed while arming ({audit_error}); rollback is uncertain \
                     (controller={controller:?}, persisted={persisted:?})"
                ))),
            };
        }

        Ok(())
    }

    /// Disarm the daemon, persist state, and log the event.
    pub fn disarm(&mut self) -> Result<()> {
        // The persisted flag is what a running daemon in another process
        // watches, so it decides whether there is anything to disarm. This
        // process's controller may never have been armed (a separate
        // `disarm` invocation builds a fresh daemon): that is not an error
        // while the persisted state says armed.
        let was_armed = self.load_state()?.armed;
        match self.controller.disarm() {
            Ok(()) => {}
            Err(DeadmanError::NotArmed) if was_armed => {}
            Err(error) => return Err(error),
        }
        self.shutdown.store(true, Ordering::SeqCst);

        let device_id = self.update_state(|state| {
            state.armed = false;
            state.grace_period_started_at = None;
            state.grace_period_reason = None;
            state.device_id.clone()
        })?;

        self.audit
            .append(
                &device_id,
                AuditEvent::Disarmed {
                    reason: "manual disarm".to_string(),
                },
            )
            .map_err(|error| {
                DeadmanError::Config(format!(
                    "switch was disarmed and persisted, but its audit event could not be \
                     recorded: {error}"
                ))
            })?;

        Ok(())
    }

    /// Get the controller state.
    pub fn state(&self) -> DeadmanState {
        self.controller.state()
    }

    /// Get the config.
    pub fn config(&self) -> &DeadmanConfig {
        self.controller.config()
    }

    /// Run the daemon loop. Blocks until shutdown or destruction.
    ///
    /// On startup, checks persistent state for an in-progress grace period that
    /// may have survived a reboot — if so, immediately executes destruction.
    pub async fn run(&mut self) -> DaemonOutcome {
        tracing::info!("deadman daemon started");

        // For `status` only, which must be able to tell an armed switch that
        // somebody watches from one that nobody does. A daemon that cannot take
        // the lock watches all the same.
        let armed_at = self.load_state().map_or(0, |state| state.armed_at);
        let _running = Running::mark(&self.state_path, armed_at)
            .map_err(|error| {
                tracing::warn!(%error, "cannot mark the daemon as running; status will not see it");
            })
            .ok();

        // Load persistent state and check for reboot-survival scenario.
        let reboot_reason = self.check_reboot_survival().await;
        if let Some(reason) = reboot_reason {
            return reason;
        }

        let mut consecutive_errors: u32 = 0;

        loop {
            // Check for shutdown
            if self.shutdown.load(Ordering::SeqCst) {
                tracing::info!("deadman daemon: shutdown signaled");
                return DaemonOutcome::Shutdown;
            }

            // Honor a cross-process disarm. `disarm` runs in a SEPARATE process
            // (the operator's `teagarden deadman disarm`), which cannot reach this
            // daemon's in-memory shutdown flag — it can only persist `armed=false`
            // to the state file. So the persisted flag is the disarm channel, and
            // it MUST be re-read every tick: without this, `disarm` prints
            // "DISARMED" while this loop keeps counting to destruction.
            if self.persisted_disarmed() {
                tracing::info!(
                    "deadman daemon: persisted state shows disarmed (out-of-process disarm); \
                     stopping"
                );
                return DaemonOutcome::Shutdown;
            }

            // Skip check if not armed
            if !self.controller.is_armed() {
                tokio::time::sleep(self.check_interval).await;
                continue;
            }

            // Run trigger evaluation
            let result = self.controller.check(self.mac_key.as_ref()).await;

            // Update last_trigger_check in persistent state
            let max_missed = self.controller.config().max_missed_checks;
            let tick = self.update_state(|ps| {
                ps.last_trigger_check = now_secs();
                let (missed_checks, _threshold_reached) =
                    update_missed_checks(ps.missed_checks, &result, max_missed);
                ps.missed_checks = missed_checks;
                ps.device_id.clone()
            });
            match tick {
                Ok(device_id) => {
                    let check_ok = matches!(result, TriggerResult::Ok);
                    let details = match &result {
                        TriggerResult::Ok => "all triggers OK".to_string(),
                        TriggerResult::Fired { reason } => format!("FIRED: {reason}"),
                        TriggerResult::Error { message } => format!("ERROR: {message}"),
                    };
                    if let Err(error) = self.audit.append(
                        &device_id,
                        AuditEvent::TriggerCheck {
                            ok: check_ok,
                            details,
                        },
                    ) {
                        return DaemonOutcome::OperationalFailure {
                            error: format!(
                                "cannot record trigger-check audit event; destruction is \
                                 blocked: {error}"
                            ),
                        };
                    }
                }
                Err(e) => {
                    // A switch that cannot read its own state cannot evaluate a
                    // heartbeat. Staying quiet here is how an armed switch dies
                    // unnoticed, so say so every cycle rather than once.
                    return DaemonOutcome::OperationalFailure {
                        error: format!(
                            "deadman state cannot be read or written; the switch cannot \
                             evaluate its heartbeat and will not fire: {e}"
                        ),
                    };
                }
            }

            match result {
                TriggerResult::Ok => {
                    consecutive_errors = 0;
                    tracing::debug!("deadman check: all triggers OK");
                }
                TriggerResult::Fired { reason } => {
                    let threshold_reached = match self.load_state() {
                        Ok(state) => {
                            state.missed_checks >= self.controller.config().max_missed_checks
                        }
                        Err(error) => {
                            return DaemonOutcome::OperationalFailure {
                                error: format!(
                                    "cannot reload trigger state before grace period: {error}"
                                ),
                            };
                        }
                    };
                    if !threshold_reached {
                        tracing::warn!(
                            reason = %reason,
                            "trigger violation recorded but max_missed_checks threshold has not \
                             been reached"
                        );
                        tokio::time::sleep(self.check_interval).await;
                        continue;
                    }
                    tracing::warn!(reason = %reason, "deadman trigger fired, entering grace period");

                    // Persist grace period start
                    let device_id = match self.update_state(|ps| {
                        ps.grace_period_started_at = Some(now_secs());
                        ps.grace_period_reason = Some(reason.clone());
                        ps.device_id.clone()
                    }) {
                        Ok(id) => id,
                        Err(error) => {
                            return DaemonOutcome::OperationalFailure {
                                error: format!(
                                    "cannot persist grace-period start; destruction is \
                                     blocked: {error}"
                                ),
                            };
                        }
                    };
                    if let Err(error) = self.audit.append(
                        &device_id,
                        AuditEvent::TriggerFired {
                            reason: reason.clone(),
                        },
                    ) {
                        return DaemonOutcome::OperationalFailure {
                            error: format!(
                                "cannot audit fired trigger; destruction is blocked: {error}"
                            ),
                        };
                    }
                    if let Err(error) = self.audit.append(
                        &device_id,
                        AuditEvent::GracePeriodStarted {
                            remaining_secs: self.grace_period.as_secs(),
                        },
                    ) {
                        return DaemonOutcome::OperationalFailure {
                            error: format!(
                                "cannot audit grace-period start; destruction is blocked: {error}"
                            ),
                        };
                    }

                    // Enter grace period
                    let grace_start = tokio::time::Instant::now();

                    while grace_start.elapsed() < self.grace_period {
                        // Check if disarmed during grace period — including an
                        // out-of-process disarm, which only reaches us via the
                        // persisted flag. The grace window is the LAST chance to
                        // stop irreversible destruction, so the persisted check
                        // matters most precisely here.
                        if !self.controller.is_armed()
                            || self.shutdown.load(Ordering::SeqCst)
                            || self.persisted_disarmed()
                        {
                            tracing::info!("deadman disarmed during grace period");
                            // Clear grace period from state
                            let mut ps = match self.load_state() {
                                Ok(state) => state,
                                Err(error) => {
                                    return DaemonOutcome::OperationalFailure {
                                        error: format!(
                                            "disarm was requested during grace, but state could \
                                             not be loaded: {error}"
                                        ),
                                    };
                                }
                            };
                            ps.grace_period_started_at = None;
                            ps.grace_period_reason = None;
                            ps.armed = false;
                            if let Err(error) = self.save_state(&ps) {
                                return DaemonOutcome::OperationalFailure {
                                    error: format!(
                                        "disarm was requested during grace, but could not be \
                                         persisted: {error}"
                                    ),
                                };
                            }
                            if let Err(error) = self
                                .audit
                                .append(&ps.device_id, AuditEvent::GracePeriodDisarmed)
                            {
                                return DaemonOutcome::OperationalFailure {
                                    error: format!(
                                        "grace-period disarm was persisted, but its audit event \
                                         failed: {error}"
                                    ),
                                };
                            }
                            return DaemonOutcome::Disarmed;
                        }

                        let remaining = self.grace_period - grace_start.elapsed();
                        tracing::warn!(
                            remaining_secs = remaining.as_secs(),
                            "grace period countdown"
                        );

                        // Sleep for a short interval during grace period
                        tokio::time::sleep(Duration::from_secs(1).min(remaining)).await;
                    }

                    // Grace period expired — execute destruction
                    tracing::error!("grace period expired, executing destruction");
                    let outcome = self.execute_destruction(reason.clone(), device_id).await;
                    return outcome;
                }
                TriggerResult::Error { message } => {
                    // Deliberately does NOT fire: an evaluation error means the
                    // condition is unknown, and destroying keys on "unknown"
                    // would make a transient fault indistinguishable from the
                    // event the switch exists for. It is escalated instead, so
                    // an operator can see the switch is not functioning.
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    tracing::error!(
                        error = %message,
                        consecutive_errors,
                        "trigger evaluation error — the switch is armed but cannot determine its \
                         trigger state, and will not fire while this persists"
                    );
                }
            }

            // Wait for next check
            tokio::time::sleep(self.check_interval).await;
        }
    }

    /// Check whether a grace period survived a reboot and immediately destroy if so.
    async fn check_reboot_survival(&mut self) -> Option<DaemonOutcome> {
        let ps = match self.load_state() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "cannot load persistent state at startup");
                return None;
            }
        };

        if ps.grace_period_started_at.is_some()
            && ps.is_grace_period_expired(self.grace_period.as_secs())
        {
            let reason = ps
                .grace_period_reason
                .clone()
                .unwrap_or_else(|| "grace period expired across reboot".to_string());
            tracing::error!(
                reason = %reason,
                "grace period was already in progress at startup and has expired — executing destruction"
            );
            let device_id = ps.device_id.clone();
            let outcome = self.execute_destruction(reason, device_id).await;
            return Some(outcome);
        }

        None
    }

    /// Execute the destruction sequence, write fanout signal, and update state.
    async fn execute_destruction(&mut self, reason: String, device_id: String) -> DaemonOutcome {
        let mut postcondition_errors = Vec::new();
        if let Err(error) = self
            .audit
            .append(&device_id, AuditEvent::DestructionStarted)
        {
            postcondition_errors.push(format!("could not audit destruction start: {error}"));
        }

        // Re-check at fire time and keep every lock held until all selected
        // phases finish. A mount can start after arm-time preflight, and a
        // partial lock acquisition must never allow another target to be wiped
        // before a live target is noticed.
        let _volume_locks = match self.acquire_target_locks() {
            Ok(locks) => locks,
            Err(error) => {
                let mut errors = vec![error.to_string()];
                if let Err(audit_error) = self.audit.append(
                    &device_id,
                    AuditEvent::DestructionComplete {
                        phases: 0,
                        errors: errors.len(),
                    },
                ) {
                    errors.push(format!(
                        "could not audit blocked destruction: {audit_error}"
                    ));
                }
                return DaemonOutcome::DestructionFailed { reason, errors };
            }
        };

        // Refresh message IDs if a callback was registered; fall back to arm-time snapshot.
        let message_ids = if let Some(ref f) = self.refresh_message_ids_fn {
            let fresh = f();
            if fresh.len() != self.destruction_message_ids.len() {
                tracing::info!(
                    arm_time = self.destruction_message_ids.len(),
                    current = fresh.len(),
                    "refreshed Telegram message ID list for destruction"
                );
            }
            fresh
        } else {
            self.destruction_message_ids.clone()
        };

        let config = self.controller.config();

        // Real destruction: shred each target volume's key material (WipeKeys),
        // metadata database (ShredDatabase) and cache (WipeCache). The Telegram
        // deletion phase runs once with the shared transport + message ids.
        //
        // If there are NO targets, this loop does nothing and we say so loudly —
        // but the CLI refuses to arm without a target, so a fired switch that
        // reports success while wiping nothing is unrepresentable through the
        // shipped path.
        let mut completed_phases = 0usize;
        let mut total_phases = 0usize;
        let mut errors: Vec<String> = Vec::new();

        if self.destruction_targets.is_empty() {
            tracing::error!(
                "destruction fired but NO targets are configured — nothing was destroyed. \
                 This switch was armed without a target (should be impossible via the CLI)."
            );
        }

        for (i, target) in self.destruction_targets.iter().enumerate() {
            let key_files = target.key_material_files();
            let passes = config.destruction.shred_passes;
            let key_wipe_fn: Box<dyn FnOnce() -> Result<()> + Send> = Box::new(move || {
                for p in &key_files {
                    shred_file_sync(p, passes)?;
                }
                Ok(())
            });
            // Telegram deletion only on the last target (shared transport/ids).
            let last = i + 1 == self.destruction_targets.len();
            let mut options = DestructionOptions {
                allow_custom_commands: false,
                transport: if last {
                    self.destruction_transport.clone()
                } else {
                    None
                },
                message_ids: if last {
                    message_ids.clone()
                } else {
                    Vec::new()
                },
                key_wipe_fn: Some(key_wipe_fn),
            };
            let progress = DestructionExecutor::execute_with_options(
                &config.destruction,
                Some(&target.db_path),
                Some(&target.cache_dir),
                &mut options,
            )
            .await;
            completed_phases += progress.completed_phases;
            total_phases += progress.total_phases;
            for e in &progress.errors {
                errors.push(format!("{}: {e}", target.base_dir.display()));
            }
            tracing::error!(
                volume = %target.base_dir.display(),
                phases = progress.completed_phases,
                errors = progress.errors.len(),
                "destroyed volume key material, metadata and cache"
            );
        }

        // Honest outcome (review CDX-DEADMAN — DestructionFailed): if there were no
        // targets/phases, or any phase errored, this did NOT fully destroy and must
        // not report success.
        if total_phases == 0 {
            errors.push("no destruction phases were configured".into());
        }

        tracing::error!(
            phases = completed_phases,
            total = total_phases,
            errors = errors.len(),
            "destruction sequence complete"
        );

        if !errors.is_empty() {
            if let Err(error) = self.audit.append(
                &device_id,
                AuditEvent::DestructionComplete {
                    phases: completed_phases,
                    errors: errors.len(),
                },
            ) {
                errors.push(format!("could not audit incomplete destruction: {error}"));
            }
            return DaemonOutcome::DestructionFailed { reason, errors };
        }

        // Required postconditions after every destructive phase completed. Any
        // failure is reported separately from a phase failure: the data is gone,
        // but the operation is not allowed to present a fully successful result.
        match self.load_state() {
            Ok(mut ps) => {
                ps.armed = false;
                ps.grace_period_started_at = None;
                ps.grace_period_reason = None;
                if let Err(error) = self.save_state(&ps) {
                    postcondition_errors.push(format!(
                        "destruction completed but armed state could not be cleared: {error}"
                    ));
                }
            }
            Err(error) => postcondition_errors.push(format!(
                "destruction completed but state could not be loaded for clearing: {error}"
            )),
        }
        if let Err(error) = self.write_fanout_signal(&device_id, &reason) {
            postcondition_errors.push(format!("could not publish local fanout marker: {error}"));
        }
        if let Err(error) = self.audit.append(
            &device_id,
            AuditEvent::DestructionComplete {
                phases: completed_phases,
                errors: postcondition_errors.len(),
            },
        ) {
            postcondition_errors.push(format!("could not audit destruction completion: {error}"));
        }

        if !postcondition_errors.is_empty() {
            return DaemonOutcome::DestroyedWithPostconditionFailures {
                reason,
                errors: postcondition_errors,
            };
        }

        DaemonOutcome::Destroyed { reason }
    }

    /// Write a fanout marker file that a future sync daemon can pick up.
    ///
    /// Path: `~/.local/share/teagarden/deadman-fanout-{device_id}-{timestamp}.signal`
    ///
    /// The file is created with mode 0o600 (owner read/write only).  When a MAC
    /// key is configured via [`with_mac_key`](Self::with_mac_key), an HMAC-SHA256
    /// of the payload JSON is included in the `"hmac"` field so readers can
    /// authenticate the signal before acting on it.
    fn write_fanout_signal(&mut self, device_id: &str, reason: &str) -> Result<()> {
        let timestamp = now_secs();
        let fanout_dir = crate::data_dir();

        std::fs::create_dir_all(&fanout_dir).map_err(DeadmanError::Io)?;

        let filename = format!("deadman-fanout-{device_id}-{timestamp}.signal");
        let signal_path = fanout_dir.join(&filename);

        // Build the unsigned payload first; then optionally add an HMAC.
        let unsigned = serde_json::json!({
            "device_id": device_id,
            "timestamp": timestamp,
            "reason": reason,
        });

        let unsigned_json = serde_json::to_string(&unsigned)
            .map_err(|error| DeadmanError::Config(format!("serialize fanout signal: {error}")))?;

        // If a MAC key is available, compute HMAC-SHA256 over the unsigned JSON
        // and embed it in the final payload.
        let final_json = if let Some(key) = &self.mac_key {
            use hmac::{Hmac, Mac};
            use sha2::Sha256;
            type HmacSha256 = Hmac<Sha256>;
            let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(unsigned_json.as_bytes());
            let hmac_hex = hex::encode(mac.finalize().into_bytes());

            let authenticated = serde_json::json!({
                "device_id": device_id,
                "timestamp": timestamp,
                "reason": reason,
                "hmac": hmac_hex,
            });
            serde_json::to_string(&authenticated).map_err(|error| {
                DeadmanError::Config(format!("serialize authenticated fanout signal: {error}"))
            })?
        } else {
            unsigned_json
        };

        // Write with mode 0o600 so only the owner can read the signal file.
        let mut signal_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&signal_path)
            .map_err(DeadmanError::Io)?;
        signal_file
            .write_all(final_json.as_bytes())
            .map_err(DeadmanError::Io)?;
        signal_file.sync_all().map_err(DeadmanError::Io)?;

        let path_str = signal_path.to_string_lossy().to_string();
        self.audit
            .append(
                device_id,
                AuditEvent::FanoutSignalWritten { path: path_str },
            )
            .map_err(|error| {
                DeadmanError::Config(format!("audit fanout signal creation: {error}"))
            })?;
        tracing::info!(path = %signal_path.display(), "fanout signal written");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TriggerConfig, TriggerParams, TriggerType};
    use tempfile::TempDir;

    #[tokio::test]
    async fn firing_destroys_the_target_volumes_key_material() {
        // The real destruction path: a fired switch must actually shred the local
        // key material (config + slot vault), metadata db and cache — not print
        // "DESTRUCTION EXECUTED" over a no-op (CDX-DEADMAN-001).
        let dir = TempDir::new().unwrap();

        // A stand-in volume directory with the files a real volume has.
        let vol = dir.path().join("vol-1");
        std::fs::create_dir_all(vol.join("cache")).unwrap();
        let vault = vol.join("slot_vault.json");
        let config = vol.join("volume.json");
        let db = vol.join("metadata.db");
        std::fs::write(&vault, b"the only wrapping of the master key").unwrap();
        std::fs::write(&config, b"volume config").unwrap();
        std::fs::write(&db, b"metadata database contents").unwrap();
        std::fs::write(vol.join("cache").join("block-0"), b"cached ciphertext").unwrap();

        // Fire immediately ("false" => Fired), no grace, target the volume.
        let mut cfg = fast_config("false");
        cfg.grace_period_secs = 0;
        // Local-shredding scope: this test exercises WipeKeys/ShredDatabase/
        // WipeCache. The default config also selects DeleteTelegramMessages, which
        // (correctly, per review CDX-DEADMAN) fails closed without a transport; the
        // Telegram-deletion path is covered by destroy.rs's own tests.
        cfg.destruction = crate::config::DestructionConfig {
            phases: vec![
                crate::config::DestructionPhase::WipeKeys,
                crate::config::DestructionPhase::ShredDatabase,
                crate::config::DestructionPhase::WipeCache,
            ],
            delete_telegram_messages: false,
            shred_metadata_db: true,
            shred_passes: 1,
            wipe_key_hierarchy: true,
            wipe_cache: true,
        };
        let mut daemon = tmp_daemon(cfg, &dir)
            .with_destruction_targets(vec![DestructionTarget::for_volume_dir(&vol)]);
        daemon.arm().unwrap();
        assert!(daemon.has_destruction_targets());

        let outcome = tokio::time::timeout(Duration::from_secs(10), daemon.run())
            .await
            .expect("destruction must complete promptly");
        assert!(matches!(outcome, DaemonOutcome::Destroyed { .. }));

        // The key material is genuinely gone — the volume can no longer be opened.
        assert!(
            !vault.exists(),
            "slot vault (the MK wrapping) must be shredded"
        );
        assert!(!config.exists(), "volume config must be shredded");
        assert!(!db.exists(), "metadata db must be shredded");
        assert!(
            !vol.join("cache").join("block-0").exists(),
            "cache must be wiped"
        );
    }

    /// Restore-time regression: a 1.0 volume keeps the master key wrapped in
    /// more places than `slot_vault.json` (the MFA vault, per-device and wire-seal
    /// keys), and SQLite leaves `-wal`/`-shm` sidecars. A fired switch that
    /// shredded only the original list would report success and leave a
    /// recoverable wrapping behind.
    #[tokio::test]
    async fn destruction_shreds_every_key_file_a_current_volume_holds() {
        let dir = TempDir::new().unwrap();
        let vol = dir.path().join("vol-current");
        std::fs::create_dir_all(vol.join("cache")).unwrap();
        let names = [
            "slot_vault.json",
            "mfa_vault.json",
            "volume.json",
            "device-keypair.json",
            "owner-signing.key",
            "wire-seal.bin",
            "wire-seal.notes.bin",
            "metadata.db",
            "metadata.db-wal",
            "metadata.db-shm",
            "a-file-a-later-build-adds.bin",
        ];
        for n in names {
            std::fs::write(vol.join(n), format!("secret {n}")).unwrap();
        }

        let mut cfg = fast_config("false");
        cfg.grace_period_secs = 0;
        cfg.destruction = crate::config::DestructionConfig {
            phases: vec![
                crate::config::DestructionPhase::WipeKeys,
                crate::config::DestructionPhase::ShredDatabase,
                crate::config::DestructionPhase::WipeCache,
            ],
            delete_telegram_messages: false,
            shred_metadata_db: true,
            shred_passes: 1,
            wipe_key_hierarchy: true,
            wipe_cache: true,
        };
        let mut daemon = tmp_daemon(cfg, &dir)
            .with_destruction_targets(vec![DestructionTarget::for_volume_dir(&vol)]);
        daemon.arm().unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(10), daemon.run())
            .await
            .expect("destruction must complete promptly");
        assert!(matches!(outcome, DaemonOutcome::Destroyed { .. }));
        for n in names {
            assert!(!vol.join(n).exists(), "{n} must be shredded");
        }
        assert!(!vol.join("cache").exists());
    }

    #[tokio::test]
    async fn destruction_refuses_a_live_volume_lock() {
        let dir = TempDir::new().unwrap();
        let vol = dir.path().join("vol-locked");
        std::fs::create_dir_all(vol.join("cache")).unwrap();
        let vault = vol.join("slot_vault.json");
        let config = vol.join("volume.json");
        std::fs::write(&vault, b"master-key wrapping").unwrap();
        std::fs::write(&config, b"volume config").unwrap();

        let mut cfg = fast_config("false");
        cfg.grace_period_secs = 0;
        cfg.destruction = crate::config::DestructionConfig {
            phases: vec![crate::config::DestructionPhase::WipeKeys],
            delete_telegram_messages: false,
            shred_metadata_db: false,
            shred_passes: 1,
            wipe_key_hierarchy: true,
            wipe_cache: false,
        };
        let mut daemon = tmp_daemon(cfg, &dir)
            .with_destruction_targets(vec![DestructionTarget::for_volume_dir(&vol)]);
        daemon.arm().unwrap();

        // Simulate a mount which starts after arm-time preflight. The same
        // VolumeLock is held for the operation, so fire-time destruction must
        // fail before touching any key file.
        let _live_mount_lock = VolumeLock::acquire_exclusive(&vol).unwrap();
        let outcome = daemon.run().await;
        assert!(matches!(outcome, DaemonOutcome::DestructionFailed { .. }));
        assert!(vault.exists(), "a live target must not have its key wiped");
        assert!(
            config.exists(),
            "a live target must not have its config wiped"
        );
    }

    #[test]
    fn max_missed_checks_requires_exact_consecutive_threshold() {
        let fired = TriggerResult::Fired {
            reason: "missed heartbeat".into(),
        };
        assert_eq!(update_missed_checks(0, &fired, 3), (1, false));
        assert_eq!(update_missed_checks(1, &fired, 3), (2, false));
        assert_eq!(update_missed_checks(2, &fired, 3), (3, true));
        assert_eq!(update_missed_checks(3, &TriggerResult::Ok, 3), (0, false));
        assert_eq!(
            update_missed_checks(
                2,
                &TriggerResult::Error {
                    message: "unknown".into()
                },
                3
            ),
            (0, false)
        );
    }

    fn fast_config(trigger_command: &str) -> DeadmanConfig {
        DeadmanConfig {
            enabled: true,
            check_interval_secs: 0, // No delay for tests
            grace_period_secs: 1,
            max_missed_checks: 1,
            triggers: vec![TriggerConfig {
                id: "test".into(),
                name: "test trigger".into(),
                trigger_type: TriggerType::Incoming,
                active: true,
                params: TriggerParams::Custom {
                    command: trigger_command.to_string(),
                    timeout_secs: 5,
                },
            }],
            destruction: Default::default(),
        }
    }

    fn tmp_daemon(config: DeadmanConfig, dir: &TempDir) -> DeadmanDaemon {
        DeadmanDaemon::with_paths(
            config,
            dir.path().join("deadman.state.json"),
            dir.path().join("audit.jsonl"),
        )
    }

    /// `teagarden deadman disarm` runs in a different process from the one
    /// that armed the switch, so it builds a fresh daemon whose in-memory
    /// controller was never armed. It must still clear the persisted flag the
    /// running daemon watches (see `persisted_disarmed`).
    #[tokio::test]
    async fn disarm_from_a_fresh_process_clears_the_persisted_flag() {
        let dir = TempDir::new().unwrap();
        let mut armed = tmp_daemon(fast_config("true"), &dir);
        armed.arm().unwrap();
        assert!(
            PersistentState::load_or_create(&dir.path().join("deadman.state.json"))
                .unwrap()
                .armed
        );

        // A second process: same files, a controller that was never armed.
        let mut other = tmp_daemon(fast_config("true"), &dir);
        other.disarm().expect("disarm from another process");
        assert!(
            !PersistentState::load_or_create(&dir.path().join("deadman.state.json"))
                .unwrap()
                .armed
        );
    }

    #[tokio::test]
    async fn daemon_shutdown() {
        let dir = TempDir::new().unwrap();
        let mut daemon = tmp_daemon(fast_config("true"), &dir);
        daemon.arm().unwrap();

        let shutdown = daemon.shutdown_handle();

        // Signal shutdown after a short delay
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            shutdown.store(true, Ordering::SeqCst);
        });

        let outcome = daemon.run().await;
        assert_eq!(outcome, DaemonOutcome::Shutdown);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn daemon_with_no_destruction_phases_fails_closed() {
        let dir = TempDir::new().unwrap();
        let mut config = fast_config("false"); // trigger fires immediately
        config.grace_period_secs = 0; // no grace period for fast test
        config.destruction.phases = vec![]; // no actual destruction

        let mut daemon = tmp_daemon(config, &dir);
        daemon.arm().unwrap();

        let outcome = daemon.run().await;
        assert!(matches!(outcome, DaemonOutcome::DestructionFailed { .. }));
    }

    #[tokio::test]
    async fn daemon_disarm_during_grace_period() {
        let dir = TempDir::new().unwrap();
        let mut config = fast_config("false"); // trigger fires
        config.grace_period_secs = 5; // long grace period
        config.destruction.phases = vec![];

        let mut daemon = tmp_daemon(config, &dir);
        daemon.arm().unwrap();

        let shutdown = daemon.shutdown_handle();

        // Disarm after trigger fires but during grace period
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            shutdown.store(true, Ordering::SeqCst);
        });

        let outcome = daemon.run().await;
        assert_eq!(outcome, DaemonOutcome::Disarmed);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn daemon_ok_trigger_loops() {
        let dir = TempDir::new().unwrap();
        let mut daemon = tmp_daemon(fast_config("true"), &dir); // trigger OK
        daemon.arm().unwrap();

        let shutdown = daemon.shutdown_handle();

        // Let it loop a few times, then shutdown
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            shutdown.store(true, Ordering::SeqCst);
        });

        let outcome = daemon.run().await;
        assert_eq!(outcome, DaemonOutcome::Shutdown);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn state_persisted_after_arm() {
        let dir = TempDir::new().unwrap();
        let state_path = dir.path().join("deadman.state.json");
        let mut daemon = tmp_daemon(fast_config("true"), &dir);
        daemon.arm().unwrap();

        let state = PersistentState::load_or_create(&state_path).unwrap();
        assert!(state.armed);
        assert!(state.armed_at > 0);
    }

    #[tokio::test]
    async fn out_of_process_disarm_stops_the_grace_countdown() {
        // CDX-DEADMAN-002: `teagarden deadman disarm` runs in a DIFFERENT process
        // and can only reach a running daemon by persisting armed=false. This is
        // the grace-period case — the last chance to stop irreversible
        // destruction. The daemon must abort destruction, not print DISARMED
        // while continuing to fire.
        let dir = TempDir::new().unwrap();
        let state_path = dir.path().join("deadman.state.json");
        // "false" fires immediately; a 10s grace gives the "other process" time
        // to disarm well before destruction would run.
        let mut config = fast_config("false");
        config.grace_period_secs = 10;
        let mut daemon = tmp_daemon(config, &dir);
        daemon.arm().unwrap();

        let handle = tokio::spawn(async move { daemon.run().await });

        // Let the trigger fire and the grace countdown begin, then disarm from
        // "another process" by persisting armed=false (exactly what the CLI does).
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut st = PersistentState::load_or_create(&state_path).unwrap();
        assert!(st.grace_period_started_at.is_some(), "should be mid-grace");
        st.armed = false;
        st.save(&state_path).unwrap();

        let outcome = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("daemon must stop promptly after an out-of-process disarm — not destroy")
            .unwrap();
        assert!(
            matches!(outcome, DaemonOutcome::Disarmed),
            "an out-of-process disarm during grace must abort destruction, got {outcome:?}"
        );
    }

    #[tokio::test]
    async fn audit_log_written_after_arm() {
        let dir = TempDir::new().unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let mut daemon = tmp_daemon(fast_config("true"), &dir);
        daemon.arm().unwrap();

        let log = AuditLog::new(audit_path);
        let entries = log.verify().unwrap();
        assert!(!entries.is_empty());
        assert!(matches!(entries[0].event, AuditEvent::Armed));
    }

    #[tokio::test]
    async fn refresh_callback_called_at_destruction() {
        use std::sync::atomic::AtomicBool;

        let dir = TempDir::new().unwrap();
        let mut config = fast_config("false"); // trigger fires immediately
        config.grace_period_secs = 0;
        config.destruction.phases = vec![];

        let called = Arc::new(AtomicBool::new(false));
        let called_clone = Arc::clone(&called);

        let mut daemon = tmp_daemon(config, &dir).with_message_id_refresh(move || {
            called_clone.store(true, Ordering::SeqCst);
            vec![1001, 1002, 1003]
        });
        daemon.arm().unwrap();
        let outcome = daemon.run().await;
        assert!(matches!(outcome, DaemonOutcome::DestructionFailed { .. }));
        assert!(
            called.load(Ordering::SeqCst),
            "refresh callback must have been called"
        );
    }

    #[tokio::test]
    async fn reboot_survival_with_no_targets_fails_closed() {
        let dir = TempDir::new().unwrap();
        let state_path = dir.path().join("deadman.state.json");

        let mut config = fast_config("true");
        config.grace_period_secs = 1; // 1 second grace period — already expired
        config.destruction.phases = vec![]; // no actual destruction

        let mut daemon = tmp_daemon(config, &dir);
        // Arm to initialise the state file, then overwrite it to inject
        // an expired grace period — simulating a crash that happened mid-grace.
        // arm() clears grace_period_started_at, so we restore it afterwards.
        daemon.arm().unwrap();

        let mut ps = PersistentState::load_or_create(&state_path).unwrap();
        ps.grace_period_started_at = Some(0); // far in the past — already expired
        ps.grace_period_reason = Some("test reboot".into());
        ps.save(&state_path).unwrap();

        let outcome = daemon.run().await;
        assert!(
            matches!(outcome, DaemonOutcome::DestructionFailed { .. }),
            "expected DestructionFailed, got {outcome:?}"
        );
    }
}
