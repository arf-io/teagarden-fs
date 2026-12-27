use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use teagarden_sharing::access::AccessLevel;

/// Registry entry for a known volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeEntry {
    /// Stable unique identifier assigned when the volume is registered.
    pub volume_id: Uuid,
    /// Human-readable name the volume is registered and looked up under.
    pub name: String,
    /// Filesystem path to the volume's backing SQLite database.
    pub db_path: PathBuf,
    /// Whether the volume is currently marked as mounted.
    pub mounted: bool,
    /// Mount point path while mounted; `None` when unmounted.
    pub mount_point: Option<PathBuf>,
    /// Unix timestamp (seconds) when the volume was registered.
    pub created_at: i64,
}

/// A recorded audit event (mirrors teagarden-deadman but read back for MCP).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unix timestamp (seconds) when the event occurred.
    pub timestamp: i64,
    /// Event name, e.g. `"volume.created"` or `"share.revoked"`.
    pub event: String,
    /// Identifier of the volume the event relates to.
    pub volume_id: String,
    /// Identifier of the user who triggered the event, if known.
    pub user_id: Option<String>,
}

/// Shared, thread-safe server state holding the volume registry, per-volume
/// share lists, and the agent memory store.
pub struct AppState {
    /// Registered volumes indexed by name.
    pub volumes: Mutex<HashMap<String, VolumeEntry>>,
    /// Per-volume share lists (invite records, keyed by volume name).
    pub shares: Mutex<HashMap<String, Vec<ShareSummary>>>,
    /// In-process KV store for AI assistant memory (not persisted across restarts).
    pub memory: Arc<AgentMemoryStore>,
}

/// A brief share record suitable for listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareSummary {
    /// Unique invite identifier / token recipients present to accept the share.
    pub invite_id: String,
    /// Identifier of the volume this invite grants access to.
    pub volume_id: String,
    /// Identifier of the user who created the invite.
    pub created_by: String,
    /// Granted access level: `"read-only"`, `"read-write"`, or `"admin"`.
    pub access_level: String,
    /// Unix timestamp (seconds) when the invite was created.
    pub created_at: i64,
    /// Unix timestamp (seconds) when the invite expires; `0` means never.
    pub expires_at: i64,
    /// Maximum number of times the invite may be accepted; `0` means unlimited.
    pub max_uses: u32,
    /// Number of times the invite has been accepted so far.
    pub use_count: u32,
    /// Whether the invite has been revoked and can no longer be accepted.
    pub revoked: bool,
}

/// Return the lowercase string label for an `AccessLevel`.
pub fn access_level_str(a: AccessLevel) -> &'static str {
    match a {
        AccessLevel::ReadOnly => "read-only",
        AccessLevel::ReadWrite => "read-write",
        AccessLevel::Admin => "admin",
    }
}

/// In-process KV store for agent memory. Each value is a JSON-serializable
/// `serde_json::Value`.
///
/// **Persistence note**: this implementation is intentionally in-process only
/// (no disk backing). Memory is lost on restart. A future implementation
/// should wrap `teagarden-store` (SQLite + AEAD) and call
/// `Store::put_agent_memory` / `Store::get_agent_memory` so that the
/// key-value pairs survive across process restarts and are stored encrypted
/// at rest inside the volume. The interface is stable; only this struct needs
/// replacing.
#[derive(Default)]
pub struct AgentMemoryStore {
    inner: Mutex<HashMap<String, serde_json::Value>>,
}

impl AgentMemoryStore {
    /// Create an empty memory store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or overwrite the value stored under `key`.
    pub fn set(&self, key: &str, value: serde_json::Value) {
        self.inner.lock().insert(key.to_owned(), value);
    }

    /// Return a clone of the value stored under `key`, or `None` if absent.
    pub fn get(&self, key: &str) -> Option<serde_json::Value> {
        self.inner.lock().get(key).cloned()
    }

    /// Remove `key`, returning `true` if it was present.
    pub fn delete(&self, key: &str) -> bool {
        self.inner.lock().remove(key).is_some()
    }

    /// Return all keys currently held in the store (unordered).
    pub fn keys(&self) -> Vec<String> {
        self.inner.lock().keys().cloned().collect()
    }
}

impl AppState {
    /// Construct a fresh, empty `AppState` wrapped in an `Arc` for sharing
    /// across the server's tool handlers.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            volumes: Mutex::new(HashMap::new()),
            shares: Mutex::new(HashMap::new()),
            memory: Arc::new(AgentMemoryStore::new()),
        })
    }
}
