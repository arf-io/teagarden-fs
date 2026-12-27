//! Tamper-evident BLAKE3 hash-chained audit log with encrypted Telegram side-channel.
//!
//! Log entries are appended as single JSON objects (one per line) to
//! `~/.local/share/teagarden/deadman-audit.jsonl`.
//!
//! Each entry contains a `prev_hash` field (hex of the previous entry's
//! `entry_hash`) and an `entry_hash` field computed as:
//!
//! ```text
//! BLAKE3("teagarden-deadman-audit-v1" || u64be(timestamp) ||
//!        u64be(device_id_len) || device_id_bytes ||
//!        u64be(event_json_len) || event_json_bytes || prev_hash_hex_bytes)
//! ```
//!
//! When a `chain_key` is set (see `AuditLog::with_chain_key`), the keyed
//! variant `blake3::keyed_hash` is used instead, making the chain unforgeable
//! without knowledge of the key.
//!
//! The first entry uses `prev_hash = "00…00"` (64 zero hex chars = 32 zero bytes).
//!
//! ## Telegram side-channel
//!
//! When configured via `AuditLog::with_telegram`, each entry is additionally
//! encrypted with XChaCha20Poly1305 and uploaded to a private Telegram channel
//! as a best-effort remote backup. The upload is fire-and-forget: a failure
//! only emits a warning and never blocks or fails the local write.
//!
//! Wire format of the uploaded blob: `nonce (24 bytes) || ciphertext`.

use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use teagarden_telegram::client::BlockTransport;

use crate::error::{DeadmanError, Result};

/// A single event recorded in the audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuditEvent {
    /// Deadman switch was armed.
    Armed,
    /// Deadman switch was disarmed.
    Disarmed {
        /// Human-readable reason the switch was disarmed.
        reason: String,
    },
    /// A trigger evaluation cycle completed.
    TriggerCheck {
        /// Whether all triggers passed their check this cycle.
        ok: bool,
        /// Human-readable summary of the check outcome.
        details: String,
    },
    /// A trigger condition fired (entering grace period).
    TriggerFired {
        /// Human-readable reason the trigger fired.
        reason: String,
    },
    /// Grace period countdown started.
    GracePeriodStarted {
        /// Seconds remaining before destruction begins.
        remaining_secs: u64,
    },
    /// Grace period was cleared (disarmed before destruction).
    GracePeriodDisarmed,
    /// Destruction sequence initiated.
    DestructionStarted,
    /// A single phase of the destruction sequence completed or failed.
    DestructionPhase {
        /// Name of the destruction phase (e.g. `WipeKeys`).
        phase: String,
        /// Whether the phase completed successfully.
        success: bool,
        /// Error message if the phase failed, otherwise `None`.
        error: Option<String>,
    },
    /// Destruction sequence finished.
    DestructionComplete {
        /// Total number of phases executed.
        phases: usize,
        /// Number of phases that reported an error.
        errors: usize,
    },
    /// Heartbeat check-in recorded.
    Checkin,
    /// Post-destruction fanout signal file written.
    FanoutSignalWritten {
        /// Filesystem path of the signal file that was written.
        path: String,
    },
}

/// One entry in the append-only audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Hash-chain format. Version 1 binds every mutable entry field.
    #[serde(default)]
    pub chain_version: u8,
    /// Unix timestamp (seconds) when the entry was created.
    pub timestamp: u64,
    /// Device identifier from [`crate::state::PersistentState::device_id`].
    pub device_id: String,
    /// The audited event.
    pub event: AuditEvent,
    /// Hex of the previous entry's `entry_hash` (all zeros for the first entry).
    pub prev_hash: String,
    /// Versioned, domain-separated BLAKE3 hash over timestamp, device, event,
    /// and previous-hash fields.
    pub entry_hash: String,
}

/// Encrypted Telegram side-channel attached to an [`AuditLog`].
struct AuditTelegramSideChannel {
    transport: Arc<dyn BlockTransport>,
    key: [u8; 32],
}

/// Append-only hash-chained JSONL audit log.
pub struct AuditLog {
    log_path: PathBuf,
    /// Optional encrypted Telegram backup; `None` disables remote upload.
    telegram: Option<AuditTelegramSideChannel>,
    /// Key for BLAKE3-keyed hash chaining. When present, compute_hash uses
    /// blake3::keyed_hash; when absent, falls back to unkeyed (legacy).
    chain_key: Option<[u8; 32]>,
}

/// The `prev_hash` used for the very first log entry.
const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const CHAIN_VERSION: u8 = 1;

impl AuditLog {
    /// Create an `AuditLog` that writes to `log_path`.
    pub fn new(log_path: PathBuf) -> Self {
        Self {
            log_path,
            telegram: None,
            chain_key: None,
        }
    }

    /// Attach an encrypted Telegram side-channel.
    ///
    /// After each local append, the entry JSON is XChaCha20Poly1305-encrypted
    /// with `key` and uploaded to `transport` asynchronously (best-effort).
    /// Use [`load_or_generate_audit_key`] to provision `key`.
    pub fn with_telegram(mut self, transport: Arc<dyn BlockTransport>, key: [u8; 32]) -> Self {
        self.telegram = Some(AuditTelegramSideChannel { transport, key });
        self
    }

    /// Use a keyed BLAKE3 hash for chain integrity.
    /// Load the key with `load_or_generate_audit_key`. Without this, the
    /// chain is structurally verified but not tamper-proof against an adversary
    /// who can rewrite the file.
    pub fn with_chain_key(mut self, key: [u8; 32]) -> Self {
        self.chain_key = Some(key);
        self
    }

    /// Returns the canonical log file path:
    /// `<data dir>/deadman-audit.jsonl` (see [`crate::data_dir`]).
    pub fn log_path() -> PathBuf {
        crate::data_dir().join("deadman-audit.jsonl")
    }

    /// Append a new entry to the log.
    ///
    /// Reads the last line to extract `prev_hash`, computes `entry_hash`, then
    /// appends the entry as a single JSON line.
    ///
    /// If a Telegram side-channel is configured, the entry is also encrypted and
    /// uploaded asynchronously. Upload failures are logged as warnings and never
    /// propagate to the caller.
    pub fn append(&mut self, device_id: &str, event: AuditEvent) -> Result<()> {
        if let Some(parent) = self.log_path.parent() {
            std::fs::create_dir_all(parent).map_err(DeadmanError::Io)?;
        }

        // Serialize every writer across processes. `deadman checkin` can run while
        // the daemon is appending trigger events; without this lock both writers
        // can observe the same previous hash and fork/corrupt the chain.
        let lock = self.open_lock_file()?;
        fs2::FileExt::lock_exclusive(&lock).map_err(DeadmanError::Io)?;
        let existing = self.verify_unlocked()?;
        let prev_hash = existing
            .last()
            .map(|entry| entry.entry_hash.clone())
            .unwrap_or_else(|| ZERO_HASH.to_string());
        let timestamp = crate::state::now_secs();

        let event_json = serde_json::to_string(&event)
            .map_err(|e| DeadmanError::Config(format!("serialize audit event: {e}")))?;

        let entry_hash = compute_hash(
            self.chain_key.as_ref(),
            timestamp,
            device_id,
            &event_json,
            &prev_hash,
        );

        let entry = AuditEntry {
            chain_version: CHAIN_VERSION,
            timestamp,
            device_id: device_id.to_string(),
            event,
            prev_hash,
            entry_hash,
        };

        let line = serde_json::to_string(&entry)
            .map_err(|e| DeadmanError::Config(format!("serialize audit entry: {e}")))?;

        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&self.log_path).map_err(DeadmanError::Io)?;

        writeln!(file, "{line}").map_err(DeadmanError::Io)?;
        file.flush().map_err(DeadmanError::Io)?;
        file.sync_data().map_err(DeadmanError::Io)?;

        // Telegram side-channel: encrypt and upload (best-effort, fire-and-forget).
        if let Some(ref tg) = self.telegram {
            match encrypt_entry(&line, &tg.key) {
                Ok(ciphertext) => {
                    let transport = Arc::clone(&tg.transport);
                    let filename = format!("da-{timestamp:016x}.enc");
                    if let Ok(rt) = tokio::runtime::Handle::try_current() {
                        rt.spawn(async move {
                            if let Err(e) = transport.upload_block(&ciphertext, &filename).await {
                                tracing::warn!(
                                    error = %e,
                                    "deadman audit: telegram upload failed (non-fatal)"
                                );
                            }
                        });
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "deadman audit: encryption for telegram failed (non-fatal)"
                    );
                }
            }
        }

        Ok(())
    }

    /// Read all entries, verify the hash chain, and return the entries.
    ///
    /// Returns an error if the file cannot be read or if the chain is broken.
    pub fn verify(&self) -> Result<Vec<AuditEntry>> {
        if let Some(parent) = self.log_path.parent() {
            std::fs::create_dir_all(parent).map_err(DeadmanError::Io)?;
        }
        let lock = self.open_lock_file()?;
        fs2::FileExt::lock_shared(&lock).map_err(DeadmanError::Io)?;
        self.verify_unlocked()
    }

    fn verify_unlocked(&self) -> Result<Vec<AuditEntry>> {
        if !self.log_path.exists() {
            return Ok(Vec::new());
        }

        let file = std::fs::File::open(&self.log_path).map_err(DeadmanError::Io)?;
        let reader = std::io::BufReader::new(file);

        let mut entries: Vec<AuditEntry> = Vec::new();
        let mut prev_hash = ZERO_HASH.to_string();

        for (line_no, line) in reader.lines().enumerate() {
            let line = line.map_err(DeadmanError::Io)?;
            if line.trim().is_empty() {
                continue;
            }

            let entry: AuditEntry = serde_json::from_str(&line).map_err(|e| {
                DeadmanError::Config(format!("parse audit entry at line {}: {e}", line_no + 1))
            })?;
            if entry.chain_version != CHAIN_VERSION {
                return Err(DeadmanError::Config(format!(
                    "audit entry at line {} uses legacy/unknown chain version {}; version {} is \
                     required because older chains did not authenticate device_id",
                    line_no + 1,
                    entry.chain_version,
                    CHAIN_VERSION
                )));
            }

            // Verify prev_hash
            if entry.prev_hash != prev_hash {
                return Err(DeadmanError::Config(format!(
                    "audit chain broken at line {}: expected prev_hash={prev_hash}, got={}",
                    line_no + 1,
                    entry.prev_hash
                )));
            }

            // Recompute and verify entry_hash
            let event_json = serde_json::to_string(&entry.event)
                .map_err(|e| DeadmanError::Config(format!("re-serialize event: {e}")))?;
            let expected_hash = compute_hash(
                self.chain_key.as_ref(),
                entry.timestamp,
                &entry.device_id,
                &event_json,
                &entry.prev_hash,
            );

            if entry.entry_hash != expected_hash {
                return Err(DeadmanError::Config(format!(
                    "audit entry hash mismatch at line {}: expected={expected_hash}, got={}",
                    line_no + 1,
                    entry.entry_hash
                )));
            }

            prev_hash = entry.entry_hash.clone();
            entries.push(entry);
        }

        Ok(entries)
    }

    fn open_lock_file(&self) -> Result<std::fs::File> {
        let lock_path = self.log_path.with_extension("jsonl.lock");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        options.open(lock_path).map_err(DeadmanError::Io)
    }
}

/// Load or generate a 32-byte encryption key for the deadman audit side-channel.
///
/// The key is stored at `{data_dir}/deadman_audit.key` with mode 0o600.
/// On first call the key is generated via `OsRng`; subsequent calls load it.
/// An existing key that is not a regular, owner-only, exactly 32-byte file is
/// rejected. It is never silently replaced: doing so would make every existing
/// keyed audit entry and persistent-state MAC unverifiable.
///
/// The returned key is wrapped in [`zeroize::Zeroizing`] so it is zeroed in
/// memory when dropped.
///
/// The file is created atomically with `create_new` + `mode(0o600)` so that no
/// window exists during which the key is world-readable (TOCTOU fix).
pub fn load_or_generate_audit_key(
    data_dir: &Path,
) -> std::io::Result<zeroize::Zeroizing<[u8; 32]>> {
    use rand::RngCore as _;

    let key_path = data_dir.join("deadman_audit.key");

    // --- Load existing key ---
    match load_existing_audit_key(&key_path) {
        Ok(key) => return Ok(key),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // File does not exist — generate below (fall through)
        }
        Err(e) => return Err(e),
    }

    // --- Generate and atomically write a new key ---
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(key.as_mut());

    std::fs::create_dir_all(data_dir)?;

    // Use create_new + mode(0o600) so the file is never world-readable, even
    // for a brief moment (eliminates the write-then-chmod TOCTOU window).
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)
        {
            Ok(mut f) => {
                use std::io::Write as _;
                f.write_all(key.as_ref())?;
                f.sync_all()?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Another process raced us and wrote the file. Load and validate
                // that exact winner rather than returning an unrelated memory-only
                // key that no future invocation could reproduce.
                return load_existing_audit_key(&key_path);
            }
            Err(e) => return Err(e),
        }
    }

    #[cfg(not(unix))]
    {
        // Non-Unix: best-effort write without atomic permission setting.
        std::fs::write(&key_path, key.as_ref())?;
    }

    Ok(key)
}

fn load_existing_audit_key(key_path: &Path) -> std::io::Result<zeroize::Zeroizing<[u8; 32]>> {
    use std::io::Read as _;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(key_path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("audit key is not a regular file: {}", key_path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "audit key permissions are {:04o}, expected no group/other access: {}",
                    mode & 0o777,
                    key_path.display()
                ),
            ));
        }
    }

    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    file.read_exact(key.as_mut())?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("audit key must be exactly 32 bytes: {}", key_path.display()),
        ));
    }
    Ok(key)
}

/// Encrypt `json` with XChaCha20Poly1305 using `key`.
///
/// Output format: `nonce (24 bytes) || ciphertext`.
fn encrypt_entry(json: &str, key: &[u8; 32]) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, AeadCore, KeyInit as _};
    use chacha20poly1305::XChaCha20Poly1305;

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| DeadmanError::Config(format!("audit cipher init: {e}")))?;
    let nonce = XChaCha20Poly1305::generate_nonce(&mut rand::rngs::OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, json.as_bytes())
        .map_err(|e| DeadmanError::Config(format!("audit encrypt: {e}")))?;

    let mut out = Vec::with_capacity(nonce.len() + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Compute a domain-separated, unambiguous hash over every mutable entry field.
///
/// When `key` is `Some`, uses `blake3::keyed_hash` to prevent forgery by an
/// adversary who can rewrite the log file but does not know the key.
fn compute_hash(
    key: Option<&[u8; 32]>,
    timestamp: u64,
    device_id: &str,
    event_json: &str,
    prev_hash: &str,
) -> String {
    const DOMAIN: &[u8] = b"teagarden-deadman-audit-v1";
    let mut data = Vec::with_capacity(
        DOMAIN.len() + 8 + 8 + device_id.len() + 8 + event_json.len() + prev_hash.len(),
    );
    data.extend_from_slice(DOMAIN);
    data.extend_from_slice(&timestamp.to_be_bytes());
    data.extend_from_slice(&(device_id.len() as u64).to_be_bytes());
    data.extend_from_slice(device_id.as_bytes());
    data.extend_from_slice(&(event_json.len() as u64).to_be_bytes());
    data.extend_from_slice(event_json.as_bytes());
    data.extend_from_slice(prev_hash.as_bytes());
    match key {
        Some(k) => hex::encode(blake3::keyed_hash(k, &data).as_bytes()),
        None => hex::encode(blake3::hash(&data).as_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use teagarden_telegram::mock::MockTransport;
    use tempfile::TempDir;

    use super::*;

    fn tmp_log(dir: &TempDir) -> AuditLog {
        AuditLog::new(dir.path().join("audit.jsonl"))
    }

    #[test]
    fn append_and_verify_single_entry() {
        let dir = TempDir::new().unwrap();
        let mut log = tmp_log(&dir);

        log.append("device-1", AuditEvent::Armed).unwrap();

        let entries = log.verify().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].prev_hash, ZERO_HASH);
        assert!(matches!(entries[0].event, AuditEvent::Armed));
    }

    #[test]
    fn append_chain_verified() {
        let dir = TempDir::new().unwrap();
        let mut log = tmp_log(&dir);

        log.append("dev", AuditEvent::Armed).unwrap();
        log.append(
            "dev",
            AuditEvent::Disarmed {
                reason: "test".into(),
            },
        )
        .unwrap();
        log.append("dev", AuditEvent::Checkin).unwrap();

        let entries = log.verify().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].prev_hash, entries[0].entry_hash);
        assert_eq!(entries[2].prev_hash, entries[1].entry_hash);
    }

    #[test]
    fn verify_empty_log() {
        let dir = TempDir::new().unwrap();
        let log = tmp_log(&dir);
        let entries = log.verify().unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn tampered_entry_detected() {
        let dir = TempDir::new().unwrap();
        let mut log = tmp_log(&dir);

        log.append("dev", AuditEvent::Armed).unwrap();
        log.append("dev", AuditEvent::Checkin).unwrap();

        // Corrupt the entry_hash of the first line to break the chain
        let path = log.log_path.clone();
        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        let mut first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        first["entry_hash"] = serde_json::json!("deadbeef".repeat(8));
        let second = lines[1];
        let new_content = format!("{}\n{}\n", first, second);
        std::fs::write(&path, new_content).unwrap();

        let result = log.verify();
        assert!(result.is_err(), "should detect tamper: {result:?}");
    }

    #[test]
    fn all_event_variants_serialize() {
        let events = vec![
            AuditEvent::Armed,
            AuditEvent::Disarmed { reason: "x".into() },
            AuditEvent::TriggerCheck {
                ok: true,
                details: "all good".into(),
            },
            AuditEvent::TriggerFired {
                reason: "timeout".into(),
            },
            AuditEvent::GracePeriodStarted { remaining_secs: 30 },
            AuditEvent::GracePeriodDisarmed,
            AuditEvent::DestructionStarted,
            AuditEvent::DestructionPhase {
                phase: "WipeKeys".into(),
                success: true,
                error: None,
            },
            AuditEvent::DestructionComplete {
                phases: 4,
                errors: 0,
            },
            AuditEvent::Checkin,
            AuditEvent::FanoutSignalWritten {
                path: "/tmp/sig".into(),
            },
        ];

        let dir = TempDir::new().unwrap();
        let mut log = tmp_log(&dir);

        for event in events {
            log.append("dev", event).unwrap();
        }

        let entries = log.verify().unwrap();
        assert_eq!(entries.len(), 11);
    }

    #[test]
    fn load_or_generate_audit_key_is_idempotent() {
        let dir = TempDir::new().unwrap();
        let key1 = load_or_generate_audit_key(dir.path()).unwrap();
        let key2 = load_or_generate_audit_key(dir.path()).unwrap();
        assert_eq!(key1, key2);
        assert_ne!(*key1, [0u8; 32]);
    }

    #[test]
    fn malformed_existing_audit_key_is_rejected_without_replacement() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("deadman_audit.key");
        std::fs::write(&path, b"too short").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let result = load_or_generate_audit_key(dir.path());
        assert!(result.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"too short");
    }

    #[cfg(unix)]
    #[test]
    fn broadly_readable_existing_audit_key_is_rejected() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("deadman_audit.key");
        std::fs::write(&path, [0x42u8; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let error = load_or_generate_audit_key(dir.path()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn encrypt_entry_produces_ciphertext() {
        let key = [0x42u8; 32];
        let json = r#"{"timestamp":1,"event":"Armed"}"#;
        let ct = encrypt_entry(json, &key).unwrap();

        // Must be at least nonce (24) + ciphertext overhead (16)
        assert!(ct.len() >= 24 + 16 + json.len());

        // Must not contain plaintext
        let ct_str = String::from_utf8_lossy(&ct);
        assert!(!ct_str.contains("Armed"));
    }

    #[tokio::test]
    async fn telegram_sidecar_uploads_encrypted_entry() {
        let dir = TempDir::new().unwrap();
        let transport = Arc::new(MockTransport::new());
        let key = [0x42u8; 32];

        let mut log = AuditLog::new(dir.path().join("audit.jsonl"))
            .with_telegram(Arc::clone(&transport) as Arc<dyn BlockTransport>, key);

        log.append("device-1", AuditEvent::Armed).unwrap();

        // Let the spawned task complete
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        assert_eq!(transport.message_count(), 1, "one upload expected");

        // The uploaded blob must not contain the plaintext event name
        let raw = transport.get_raw(1).unwrap();
        assert!(
            !raw.windows(5).any(|w| w == b"Armed"),
            "ciphertext must not contain plaintext"
        );
        // Wire format: 24-byte nonce + AEAD ciphertext (plaintext + 16-byte tag)
        assert!(raw.len() >= 24 + 16);
    }

    #[tokio::test]
    async fn telegram_upload_failure_does_not_fail_append() {
        let dir = TempDir::new().unwrap();
        let transport = Arc::new(MockTransport::new());
        *transport.fail_uploads.lock().unwrap() = Some("network error".into());

        let key = [0x42u8; 32];
        let mut log = AuditLog::new(dir.path().join("audit.jsonl"))
            .with_telegram(Arc::clone(&transport) as Arc<dyn BlockTransport>, key);

        // append() must succeed even though the Telegram upload will fail
        log.append("device-1", AuditEvent::Armed).unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Local log is intact
        let entries = log.verify().unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[tokio::test]
    async fn telegram_sidecar_uploads_multiple_entries_independently() {
        let dir = TempDir::new().unwrap();
        let transport = Arc::new(MockTransport::new());
        let key = [0xABu8; 32];

        let mut log = AuditLog::new(dir.path().join("audit.jsonl"))
            .with_telegram(Arc::clone(&transport) as Arc<dyn BlockTransport>, key);

        log.append("dev", AuditEvent::Armed).unwrap();
        log.append("dev", AuditEvent::Checkin).unwrap();
        log.append(
            "dev",
            AuditEvent::Disarmed {
                reason: "test".into(),
            },
        )
        .unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Each append spawns a separate upload
        assert_eq!(transport.message_count(), 3);
    }

    // --- Fix 1 tests: keyed hash chain ---

    #[test]
    fn keyed_chain_cannot_be_forged_without_key() {
        let dir = TempDir::new().unwrap();
        let key = [0x42u8; 32];
        let mut log = AuditLog::new(dir.path().join("audit.jsonl")).with_chain_key(key);
        log.append("dev", AuditEvent::Armed).unwrap();
        log.append("dev", AuditEvent::Checkin).unwrap();

        // Verify passes with correct key
        let entries = log.verify().unwrap();
        assert_eq!(entries.len(), 2);

        // Forge: create a log with NO key; try to re-verify with the original keyed log
        let unkeyed_log = AuditLog::new(dir.path().join("audit.jsonl"));
        // Unkeyed verify will fail because stored entry_hash values were computed with the key
        let result = unkeyed_log.verify();
        assert!(
            result.is_err() || {
                // If unkeyed happens to produce same hashes (shouldn't), that would be a real collision
                // In practice, keyed != unkeyed for the same inputs, so this should error
                false
            }
        );
    }

    #[test]
    fn keyed_chain_detects_forged_entry() {
        let dir = TempDir::new().unwrap();
        let key = [0x99u8; 32];
        let mut log = AuditLog::new(dir.path().join("audit.jsonl")).with_chain_key(key);
        log.append("dev", AuditEvent::Armed).unwrap();
        log.append("dev", AuditEvent::Checkin).unwrap();

        // Corrupt the first entry
        let path = dir.path().join("audit.jsonl");
        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        let mut entry: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        // Change timestamp to forge an entry
        entry["timestamp"] = serde_json::json!(1u64);
        let new_content = format!("{}\n{}\n", entry, lines[1]);
        std::fs::write(&path, new_content).unwrap();

        // Verify should fail — forged hash doesn't match
        let result = log.verify();
        assert!(result.is_err(), "tampered keyed chain must be rejected");
    }

    #[test]
    fn append_refuses_to_extend_a_tampered_chain() {
        let dir = TempDir::new().unwrap();
        let key = [0x31u8; 32];
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::new(path.clone()).with_chain_key(key);
        log.append("dev", AuditEvent::Armed).unwrap();

        let original = std::fs::read_to_string(&path).unwrap();
        let mut entry: serde_json::Value = serde_json::from_str(original.trim()).unwrap();
        entry["device_id"] = serde_json::json!("forged");
        let forged = format!("{}\n", serde_json::to_string(&entry).unwrap());
        std::fs::write(&path, &forged).unwrap();

        assert!(log.append("dev", AuditEvent::Checkin).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), forged);
    }

    #[test]
    fn concurrent_writers_preserve_one_linear_chain() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = [0x73u8; 32];
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut threads = Vec::new();

        for index in 0..8 {
            let path = path.clone();
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                let mut log = AuditLog::new(path).with_chain_key(key);
                barrier.wait();
                log.append(&format!("device-{index}"), AuditEvent::Checkin)
            }));
        }
        for thread in threads {
            thread.join().unwrap().unwrap();
        }

        let entries = AuditLog::new(path).with_chain_key(key).verify().unwrap();
        assert_eq!(entries.len(), 8);
    }

    #[test]
    fn larger_log_remains_verifiable() {
        let dir = TempDir::new().unwrap();
        let mut log = tmp_log(&dir);

        for i in 0..50 {
            log.append(
                "dev",
                AuditEvent::TriggerCheck {
                    ok: true,
                    details: format!("check {i}"),
                },
            )
            .unwrap();
        }
        log.append("dev", AuditEvent::Checkin).unwrap();

        // Verify still works after many entries
        let entries = log.verify().unwrap();
        assert_eq!(entries.len(), 51);
        assert!(matches!(entries.last().unwrap().event, AuditEvent::Checkin));
    }
}
