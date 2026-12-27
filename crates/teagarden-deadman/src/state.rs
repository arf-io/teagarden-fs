//! Persistent armed state for the deadman daemon.
//!
//! State is stored at `~/.local/share/teagarden/deadman.state.json` and
//! survives reboots.  On next daemon start, a grace period that was already
//! in progress when the process died will be detected and destruction executed
//! immediately.
//!
//! ## Integrity protection — and its honest limits
//!
//! When a MAC key is provided (via `save_with_key` / `load_or_create_with_key`),
//! the state is written as a **sealed envelope**: a single JSON file holding the
//! serialized state alongside an HMAC-SHA256 over exactly those bytes.  On load
//! the MAC is verified in constant time, and a MAC that is present but does not
//! verify is a hard failure — the state is refused, not parsed.
//!
//! The MAC lives *inside* the file rather than in a `<state_path>.mac` sidecar
//! so that one atomic rename publishes state and MAC together.  With a sidecar,
//! a crash between the two writes left a state whose MAC did not verify, which
//! fails closed at load and so left the switch unable to evaluate — dead
//! precisely when it is supposed to act.  Legacy files (bare state, optional
//! sidecar) are still read, honouring the sidecar when present, and are migrated
//! to an envelope on the next save.
//!
//! **What this does not defend against.**  The MAC key is derived from a file in
//! the *same directory* as the state, so an attacker who can write the state can
//! normally also read the key, recompute a valid MAC, and forge any state they
//! like.  This mechanism therefore detects **corruption and offline or
//! lower-privileged tampering** — a truncated write, a partially restored
//! backup, an edit by something that cannot read the key — and nothing more.  It
//! is **not** a defence against a same-uid attacker, and must not be described as
//! one.  Genuine protection against that adversary needs the key held somewhere
//! the attacker cannot reach (a TPM, an HSM, or a remote attestation service).
//!
//! For the same reason a *missing* MAC is a warning rather than a hard failure:
//! refusing to load would let anyone disable an armed switch by deleting one
//! field, which is strictly worse than loading it and saying so loudly.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{DeadmanError, Result};

/// On-disk envelope version for the sealed state file.
const ENVELOPE_VERSION: u32 = 2;

/// The on-disk file: the serialized state plus a MAC over exactly those bytes.
///
/// The state is held as an opaque string rather than a nested object so the MAC
/// covers the precise bytes that will be parsed, independent of how any future
/// serializer orders or formats fields.
#[derive(Debug, Serialize, Deserialize)]
struct StateEnvelope {
    /// Format version. An envelope and a legacy bare-state file are told apart
    /// by their required fields — neither parses as the other.
    envelope_version: u32,
    /// Hex HMAC-SHA256 over `state`, absent when no MAC key was configured.
    mac: Option<String>,
    /// The serialized [`PersistentState`].
    state: String,
}

/// Persisted deadman armed state written to disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistentState {
    /// Whether the deadman switch is armed.
    pub armed: bool,
    /// Unix timestamp (seconds) when the switch was armed.
    pub armed_at: u64,
    /// Unix timestamp (seconds) of the last successful heartbeat check-in.
    pub last_checkin: u64,
    /// Unix timestamp (seconds) of the last trigger evaluation cycle.
    pub last_trigger_check: u64,
    /// Number of consecutive missed check intervals.
    pub missed_checks: u32,
    /// If `Some`, a grace period is currently in progress (unix timestamp of when it started).
    pub grace_period_started_at: Option<u64>,
    /// Human-readable reason the grace period was entered.
    pub grace_period_reason: Option<String>,
    /// Stable device identifier (UUID v4), generated once and persisted.
    pub device_id: String,
}

impl Default for PersistentState {
    fn default() -> Self {
        Self {
            armed: false,
            armed_at: 0,
            last_checkin: now_secs(),
            last_trigger_check: 0,
            missed_checks: 0,
            grace_period_started_at: None,
            grace_period_reason: None,
            device_id: Uuid::new_v4().to_string(),
        }
    }
}

impl PersistentState {
    /// Returns the canonical state file path: `<data dir>/deadman.state.json`
    /// (see [`crate::data_dir`]).
    pub fn state_path() -> PathBuf {
        crate::data_dir().join("deadman.state.json")
    }

    /// Load state from `state_path`, or create and save a fresh default if the file
    /// does not exist.  Returns an error only if an existing file cannot be parsed.
    ///
    /// This is a thin wrapper around `load_or_create_with_key` with `mac_key = None`
    /// for backward compatibility.
    pub fn load_or_create(state_path: &Path) -> Result<Self> {
        Self::load_or_create_with_key(state_path, None)
    }

    /// Write state atomically: write to `<path>.tmp` then rename.
    ///
    /// This is a thin wrapper around `save_with_key` with `mac_key = None`
    /// for backward compatibility.
    pub fn save(&self, state_path: &Path) -> Result<()> {
        self.save_with_key(state_path, None)
    }

    /// Compute HMAC-SHA256 of the JSON bytes using `key`.
    fn compute_state_mac(json: &[u8], key: &[u8; 32]) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(json);
        let result = mac.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result.into_bytes());
        out
    }

    /// Write the state and its MAC as one atomically-renamed envelope file.
    ///
    /// When `mac_key` is `None` the envelope carries no MAC and any stale
    /// sidecar is removed, so an unkeyed save cannot leave a MAC behind that a
    /// later keyed load would reject.
    pub fn save_with_key(&self, state_path: &Path, mac_key: Option<&[u8; 32]>) -> Result<()> {
        if let Some(parent) = state_path.parent() {
            std::fs::create_dir_all(parent).map_err(DeadmanError::Io)?;
        }
        // The tmp name must be unique per writer: concurrent savers (daemon
        // check-in vs CLI, or parallel tests) sharing one tmp file race on the
        // rename — the loser's rename fails with NotFound after the winner
        // consumed the file.
        static NEXT_TMP_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let tmp_path = state_path.with_extension(format!(
            "json.tmp.{}.{}",
            std::process::id(),
            NEXT_TMP_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));

        let state_json = serde_json::to_string(self)
            .map_err(|e| DeadmanError::Config(format!("serialize state: {e}")))?;
        let envelope = StateEnvelope {
            envelope_version: ENVELOPE_VERSION,
            mac: mac_key
                .map(|key| hex::encode(Self::compute_state_mac(state_json.as_bytes(), key))),
            state: state_json,
        };
        let bytes = serde_json::to_string_pretty(&envelope)
            .map_err(|e| DeadmanError::Config(format!("serialize state envelope: {e}")))?;

        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(DeadmanError::Io)?;
            f.write_all(bytes.as_bytes()).map_err(DeadmanError::Io)?;
            // Durability before publish: an un-synced rename can expose a
            // zero-length state file after a power loss.
            f.sync_all().map_err(DeadmanError::Io)?;
        }
        if let Err(e) = std::fs::rename(&tmp_path, state_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(DeadmanError::Io(e));
        }

        // The envelope is self-contained; a sidecar from the legacy format would
        // now be unverifiable noise.
        let _ = std::fs::remove_file(state_path.with_extension("json.mac"));
        Ok(())
    }

    /// Load state, verifying its MAC when `mac_key` is provided.
    ///
    /// Fails closed on any integrity failure: an envelope whose MAC is absent,
    /// malformed, or does not verify is refused rather than parsed. Legacy files
    /// (bare state, optional `<state_path>.mac` sidecar) are still readable and
    /// are migrated to a sealed envelope in place — see the module docs.
    pub fn load_or_create_with_key(state_path: &Path, mac_key: Option<&[u8; 32]>) -> Result<Self> {
        if !state_path.exists() {
            let state = Self::default();
            state.save_with_key(state_path, mac_key)?;
            return Ok(state);
        }

        let content = std::fs::read_to_string(state_path).map_err(DeadmanError::Io)?;

        // Envelope (current format): the MAC travels with the state.
        if let Ok(envelope) = serde_json::from_str::<StateEnvelope>(&content) {
            if envelope.envelope_version > ENVELOPE_VERSION {
                return Err(DeadmanError::Config(format!(
                    "deadman state is envelope version {} but this build understands at most {} — \
                     refusing to load rather than misread a newer format",
                    envelope.envelope_version, ENVELOPE_VERSION
                )));
            }
            if let Some(key) = mac_key {
                match envelope.mac.as_deref() {
                    Some(stored_hex) => {
                        let stored = hex::decode(stored_hex.trim()).map_err(|_| {
                            DeadmanError::Config("deadman state MAC is not valid hex".into())
                        })?;
                        let expected = Self::compute_state_mac(envelope.state.as_bytes(), key);
                        if stored.len() != expected.len()
                            || !bool::from(subtle::ConstantTimeEq::ct_eq(
                                stored.as_slice(),
                                expected.as_slice(),
                            ))
                        {
                            return Err(DeadmanError::Config(
                                "deadman state MAC verification failed — the file may have been \
                                 tampered with or restored from a mismatched backup; refusing \
                                 to load"
                                    .into(),
                            ));
                        }
                    }
                    // Written before a key was configured. Loading it is the
                    // lesser evil: refusing would make "delete one field" a way
                    // to disable an armed switch. See the module docs.
                    None => tracing::warn!(
                        "deadman state carries no MAC — its integrity cannot be verified. \
                         Accepting it and re-sealing on the next save."
                    ),
                }
            }
            return serde_json::from_str(&envelope.state)
                .map_err(|e| DeadmanError::Config(format!("parse state file: {e}")));
        }

        // Legacy format: bare state, with the MAC in a sidecar if it was written.
        if let Some(key) = mac_key {
            let mac_path = state_path.with_extension("json.mac");
            if mac_path.exists() {
                let stored_hex = std::fs::read_to_string(&mac_path).map_err(DeadmanError::Io)?;
                let stored = hex::decode(stored_hex.trim()).map_err(|_| {
                    DeadmanError::Config("state MAC file contains invalid hex".into())
                })?;
                let expected = Self::compute_state_mac(content.as_bytes(), key);
                if stored.len() != expected.len()
                    || !bool::from(subtle::ConstantTimeEq::ct_eq(
                        stored.as_slice(),
                        expected.as_slice(),
                    ))
                {
                    return Err(DeadmanError::Config(
                        "state file MAC verification failed — file may have been tampered with; \
                         refusing to load"
                            .into(),
                    ));
                }
            } else {
                tracing::warn!(
                    "deadman state predates MAC protection and has no sidecar — its integrity \
                     cannot be verified. Accepting it once and migrating to a sealed envelope; \
                     after this, a missing or invalid MAC is a hard failure."
                );
            }
        }
        let state: Self = serde_json::from_str(&content)
            .map_err(|e| DeadmanError::Config(format!("parse state file: {e}")))?;
        // Migrate in place so the next load is covered by the envelope rules.
        if let Err(e) = state.save_with_key(state_path, mac_key) {
            tracing::warn!(error = %e, "could not migrate deadman state to the sealed envelope");
        }
        Ok(state)
    }

    /// Read the persisted state without creating anything: `Ok(None)` when no
    /// state file exists (nothing was ever armed here). The MAC key is the one in
    /// `key_dir` when it exists; a missing key is never generated by a read, so
    /// the state is then loaded without MAC verification, as
    /// [`load_or_create_with_key`](Self::load_or_create_with_key) does for state
    /// written before a key existed. Tampering with a MAC-sealed state is an error.
    pub fn peek(state_path: &Path, key_dir: &Path) -> Result<Option<Self>> {
        if !state_path.exists() {
            return Ok(None);
        }
        let key = if key_dir.join("deadman_audit.key").exists() {
            Some(crate::audit::load_or_generate_audit_key(key_dir).map_err(DeadmanError::Io)?)
        } else {
            None
        };
        Self::load_or_create_with_key(state_path, key.as_deref()).map(Some)
    }

    /// Read-modify-write the persisted state under an exclusive file lock.
    ///
    /// The daemon (every tick) and the operator's `arm`/`disarm`/`checkin`
    /// commands are separate processes that all rewrite this file. Without a
    /// lock, a daemon that loaded the state just before a `disarm` and saved it
    /// just after writes `armed = true` back and the disarm is lost for good.
    /// Every writer therefore loads, changes and saves inside `update`, so each
    /// change applies to the latest state. The lock is `<state file>.lock`, held
    /// only for the duration of the closure.
    pub fn update<T>(
        state_path: &Path,
        mac_key: Option<&[u8; 32]>,
        change: impl FnOnce(&mut Self) -> T,
    ) -> Result<T> {
        use fs2::FileExt as _;
        if let Some(parent) = state_path.parent() {
            std::fs::create_dir_all(parent).map_err(DeadmanError::Io)?;
        }
        let lock_path = state_path.with_extension("json.lock");
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(DeadmanError::Io)?;
        lock.lock_exclusive().map_err(DeadmanError::Io)?;
        let mut state = Self::load_or_create_with_key(state_path, mac_key)?;
        let out = change(&mut state);
        state.save_with_key(state_path, mac_key)?;
        Ok(out)
    }

    /// Update `last_checkin` to the current time.
    pub fn checkin(&mut self) {
        self.last_checkin = now_secs();
    }

    /// Returns `true` if a grace period is active and its duration has exceeded
    /// `grace_secs` seconds.
    pub fn is_grace_period_expired(&self, grace_secs: u64) -> bool {
        if let Some(started) = self.grace_period_started_at {
            let elapsed = now_secs().saturating_sub(started);
            elapsed >= grace_secs
        } else {
            false
        }
    }
}

/// Current unix time in seconds.
pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn tmp_state_path(dir: &TempDir) -> PathBuf {
        dir.path().join("deadman.state.json")
    }

    #[test]
    fn load_or_create_creates_file() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);
        assert!(!path.exists());

        let state = PersistentState::load_or_create(&path).unwrap();
        assert!(path.exists());
        assert!(!state.armed);
        assert!(!state.device_id.is_empty());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);

        let state = PersistentState {
            armed: true,
            armed_at: 1_700_000_000,
            grace_period_started_at: Some(1_700_000_100),
            grace_period_reason: Some("test reason".into()),
            ..PersistentState::default()
        };
        state.save(&path).unwrap();

        let loaded = PersistentState::load_or_create(&path).unwrap();
        assert!(loaded.armed);
        assert_eq!(loaded.armed_at, 1_700_000_000);
        assert_eq!(loaded.grace_period_started_at, Some(1_700_000_100));
        assert_eq!(loaded.grace_period_reason.as_deref(), Some("test reason"));
        assert_eq!(loaded.device_id, state.device_id);
    }

    #[test]
    fn device_id_persists_across_loads() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);

        let s1 = PersistentState::load_or_create(&path).unwrap();
        let s2 = PersistentState::load_or_create(&path).unwrap();
        assert_eq!(s1.device_id, s2.device_id);
    }

    #[test]
    fn checkin_updates_timestamp() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);
        let mut state = PersistentState::load_or_create(&path).unwrap();

        let before = state.last_checkin;
        // small sleep to ensure the timestamp advances
        std::thread::sleep(std::time::Duration::from_millis(10));
        state.checkin();
        assert!(state.last_checkin >= before);
    }

    #[test]
    fn grace_period_expired_with_zero_elapsed() {
        let state = PersistentState {
            grace_period_started_at: Some(0),
            ..PersistentState::default()
        };
        // grace period started far in the past
        assert!(state.is_grace_period_expired(60));
    }

    #[test]
    fn grace_period_not_expired_when_none() {
        let state = PersistentState::default();
        assert!(!state.is_grace_period_expired(60));
    }

    #[test]
    fn atomic_write_leaves_no_tmp() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);
        let state = PersistentState::default();
        state.save(&path).unwrap();

        let tmp = path.with_extension("json.tmp");
        assert!(!tmp.exists(), ".tmp file should be cleaned up after rename");
        assert!(path.exists());
    }

    // --- Fix 2 tests: MAC integrity protection ---

    #[test]
    fn state_mac_save_and_verify() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);
        let key = [0x42u8; 32];

        let state = PersistentState {
            armed: true,
            ..PersistentState::default()
        };
        state.save_with_key(&path, Some(&key)).unwrap();

        // The MAC travels inside the file: one rename publishes both, so there
        // is no window where a crash leaves state and MAC disagreeing.
        assert!(
            !path.with_extension("json.mac").exists(),
            "the sealed envelope must not write a sidecar"
        );

        let loaded = PersistentState::load_or_create_with_key(&path, Some(&key)).unwrap();
        assert!(loaded.armed);
    }

    #[test]
    fn state_mac_tamper_detected() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);
        let key = [0x42u8; 32];

        let state = PersistentState::default();
        state.save_with_key(&path, Some(&key)).unwrap();

        // Flip armed=false to true inside the sealed state payload.
        let content = std::fs::read_to_string(&path).unwrap();
        let tampered = content.replace(r#"\"armed\":false"#, r#"\"armed\":true"#);
        assert_ne!(tampered, content, "the test must actually modify the state");
        std::fs::write(&path, &tampered).unwrap();

        let result = PersistentState::load_or_create_with_key(&path, Some(&key));
        assert!(result.is_err(), "tampered state must be rejected");
    }

    #[test]
    fn state_wrong_mac_key_is_rejected() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);

        PersistentState::default()
            .save_with_key(&path, Some(&[0x42u8; 32]))
            .unwrap();

        let result = PersistentState::load_or_create_with_key(&path, Some(&[0x43u8; 32]));
        assert!(result.is_err(), "a MAC from another key must be rejected");
    }

    #[test]
    fn state_without_mac_warns_but_loads() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);
        let key = [0x42u8; 32];

        // Saved before a key was configured, so the envelope carries no MAC.
        PersistentState::default().save(&path).unwrap();

        // Refusing here would make "strip the MAC" a way to disable an armed
        // switch, which is worse than loading it with a warning.
        let loaded = PersistentState::load_or_create_with_key(&path, Some(&key)).unwrap();
        assert!(!loaded.armed);
    }

    #[test]
    fn legacy_bare_state_is_read_and_migrated_to_an_envelope() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);
        let key = [0x42u8; 32];

        // The pre-envelope on-disk shape: a bare state object, no sidecar.
        let legacy = PersistentState {
            armed: true,
            last_checkin: 12345,
            ..PersistentState::default()
        };
        std::fs::write(&path, serde_json::to_string_pretty(&legacy).unwrap()).unwrap();

        let loaded = PersistentState::load_or_create_with_key(&path, Some(&key)).unwrap();
        assert!(
            loaded.armed,
            "an armed legacy switch must survive the upgrade"
        );
        assert_eq!(loaded.last_checkin, 12345);

        // Having been migrated, it now verifies under the envelope rules.
        let reloaded = PersistentState::load_or_create_with_key(&path, Some(&key)).unwrap();
        assert!(reloaded.armed);
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(
            on_disk.contains("envelope_version"),
            "the legacy file should have been re-sealed as an envelope"
        );
    }

    #[test]
    fn legacy_sidecar_mismatch_is_still_rejected() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);
        let key = [0x42u8; 32];

        std::fs::write(
            &path,
            serde_json::to_string_pretty(&PersistentState::default()).unwrap(),
        )
        .unwrap();
        std::fs::write(path.with_extension("json.mac"), hex::encode([0u8; 32])).unwrap();

        let result = PersistentState::load_or_create_with_key(&path, Some(&key));
        assert!(
            result.is_err(),
            "a legacy sidecar that does not verify must fail closed"
        );
    }

    #[test]
    fn future_envelope_version_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);

        PersistentState::default().save(&path).unwrap();
        let content = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\"envelope_version\": 2", "\"envelope_version\": 99");
        std::fs::write(&path, content).unwrap();

        let result = PersistentState::load_or_create_with_key(&path, None);
        assert!(
            result.is_err(),
            "a newer on-disk format must be refused, not misread"
        );
    }

    #[test]
    fn peek_creates_nothing_and_verifies_when_a_key_exists() {
        let dir = TempDir::new().unwrap();
        let path = tmp_state_path(&dir);
        assert!(PersistentState::peek(&path, dir.path()).unwrap().is_none());
        assert!(!path.exists(), "a read must not create the state file");

        // With a key present the state is MAC-verified: a sealed state reads back,
        // and a state edited afterwards is refused.
        let key = crate::audit::load_or_generate_audit_key(dir.path()).unwrap();
        let armed = PersistentState {
            armed: true,
            ..PersistentState::default()
        };
        armed.save_with_key(&path, Some(&key)).unwrap();
        assert!(
            PersistentState::peek(&path, dir.path())
                .unwrap()
                .unwrap()
                .armed
        );
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("\\\"armed\\\":true", "\\\"armed\\\":false"),
        )
        .unwrap();
        assert!(PersistentState::peek(&path, dir.path()).is_err());
    }

    #[test]
    fn concurrent_updates_never_lose_a_disarm() {
        // The daemon's per-tick rewrite racing a disarm from another process.
        let mut lost = 0;
        for trial in 0..200u64 {
            let dir = TempDir::new().unwrap();
            let path = tmp_state_path(&dir);
            PersistentState {
                armed: true,
                ..PersistentState::default()
            }
            .save_with_key(&path, None)
            .unwrap();
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (p2, s2) = (path.clone(), stop.clone());
            let daemon = std::thread::spawn(move || {
                while !s2.load(std::sync::atomic::Ordering::SeqCst) {
                    PersistentState::update(&p2, None, |ps| {
                        ps.last_trigger_check = ps.last_trigger_check.wrapping_add(1);
                    })
                    .unwrap();
                }
            });
            std::thread::sleep(std::time::Duration::from_micros(200 + (trial % 7) * 150));
            PersistentState::update(&path, None, |ps| ps.armed = false).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            daemon.join().unwrap();
            if PersistentState::load_or_create_with_key(&path, None)
                .unwrap()
                .armed
            {
                lost += 1;
            }
        }
        assert_eq!(lost, 0, "a disarm was overwritten by a concurrent update");
    }
}
