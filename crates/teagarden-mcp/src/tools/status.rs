use std::time::{SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::Deserialize;

use crate::state::AppState;

// ── Input types ─────────────────────────────────────────────────────────────

/// Input for the `volume_status` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct VolumeStatusInput {
    /// Volume name to inspect.
    pub volume: String,
}

/// Input for the `audit_log_read` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuditLogInput {
    /// Volume name.  Pass `""` to read across all volumes.
    #[serde(default)]
    pub volume: String,
    /// Maximum number of entries to return (default 50, max 1000).
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Return entries with timestamp >= this value (0 = all).
    #[serde(default)]
    pub since: i64,
}

fn default_limit() -> usize {
    50
}

// ── Handlers ────────────────────────────────────────────────────────────────

/// Return status and metrics for a single volume.
pub fn volume_status(state: &AppState, input: VolumeStatusInput) -> serde_json::Value {
    let guard = state.volumes.lock();
    match guard.get(&input.volume) {
        None => serde_json::json!({ "error": format!("volume '{}' not found", input.volume) }),
        Some(entry) => {
            let share_count = state
                .shares
                .lock()
                .get(&input.volume)
                .map(|v| v.len())
                .unwrap_or(0);

            let db_size = if entry.db_path.exists() {
                entry.db_path.metadata().ok().map(|m| m.len())
            } else {
                None
            };

            serde_json::json!({
                "volume_id": entry.volume_id.to_string(),
                "name": entry.name,
                "db_path": entry.db_path.display().to_string(),
                "db_size_bytes": db_size,
                "mounted": entry.mounted,
                "mount_point": entry.mount_point.as_ref().map(|p| p.display().to_string()),
                "created_at": entry.created_at,
                "share_count": share_count,
            })
        }
    }
}

/// Return recent audit log entries.
///
/// **Current implementation**: returns synthetic entries derived from the
/// in-process MCP state — volume registrations, current mount status, and
/// share events tracked in memory.  These entries are not persisted across
/// restarts and do not reflect events that occurred in other processes.
///
/// **Future implementation**: a production deployment should replace this
/// function body with a reader for the encrypted Telegram audit side-channel
/// maintained by `teagarden-deadman`, which records every open/close/share
/// event in a tamper-evident append-only log.  Wire that in once a Telegram
/// session is available.
pub fn audit_log_read(state: &AppState, input: AuditLogInput) -> serde_json::Value {
    let limit = input.limit.min(1000);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let guard = state.volumes.lock();
    let shares_guard = state.shares.lock();

    let mut entries: Vec<serde_json::Value> = Vec::new();

    for (vol_name, entry) in guard.iter() {
        if !input.volume.is_empty() && vol_name != &input.volume {
            continue;
        }

        let ts = entry.created_at;
        if ts >= input.since {
            entries.push(serde_json::json!({
                "timestamp": ts,
                "event": "volume.created",
                "volume": vol_name,
                "volume_id": entry.volume_id.to_string(),
            }));
        }

        if entry.mounted {
            entries.push(serde_json::json!({
                "timestamp": now,
                "event": "volume.mounted",
                "volume": vol_name,
                "mount_point": entry.mount_point.as_ref().map(|p| p.display().to_string()),
            }));
        }

        if let Some(share_list) = shares_guard.get(vol_name) {
            for share in share_list {
                if share.created_at >= input.since {
                    entries.push(serde_json::json!({
                        "timestamp": share.created_at,
                        "event": if share.revoked { "share.revoked" } else { "share.created" },
                        "volume": vol_name,
                        "invite_id": share.invite_id,
                        "created_by": share.created_by,
                        "access_level": share.access_level,
                    }));
                }
            }
        }
    }

    entries.sort_by(|a, b| {
        b["timestamp"]
            .as_i64()
            .unwrap_or(0)
            .cmp(&a["timestamp"].as_i64().unwrap_or(0))
    });
    entries.truncate(limit);

    serde_json::json!({ "entries": entries, "count": entries.len() })
}

/// Aggregate server-wide metrics.
pub fn metrics_get(state: &AppState) -> serde_json::Value {
    let vol_guard = state.volumes.lock();
    let total_volumes = vol_guard.len();
    let mounted_volumes = vol_guard.values().filter(|e| e.mounted).count();

    let total_shares: usize = state.shares.lock().values().map(|v| v.len()).sum();
    let memory_keys = state.memory.keys().len();

    serde_json::json!({
        "volumes": { "total": total_volumes, "mounted": mounted_volumes },
        "shares": { "total": total_shares },
        "agent_memory": { "keys": memory_keys },
    })
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{AppState, VolumeEntry};

    /// Seed a volume directly into the in-memory registry. Volume creation is no
    /// longer performed over MCP (it fails closed), so these read-side tools are
    /// exercised against a manually-seeded registry rather than via a create call.
    fn seed(s: &AppState, name: &str) {
        s.volumes.lock().insert(
            name.to_string(),
            VolumeEntry {
                volume_id: uuid::Uuid::new_v4(),
                name: name.to_string(),
                db_path: std::path::PathBuf::from(format!("/tmp/{name}.db")),
                mounted: false,
                mount_point: None,
                created_at: 1,
            },
        );
    }

    #[test]
    fn status_unknown_volume() {
        let s = AppState::new();
        let r = volume_status(
            &s,
            VolumeStatusInput {
                volume: "nope".into(),
            },
        );
        assert!(r["error"].as_str().is_some());
    }

    #[test]
    fn status_known_volume() {
        let s = AppState::new();
        seed(&s, "x");
        let r = volume_status(&s, VolumeStatusInput { volume: "x".into() });
        assert_eq!(r["mounted"], false);
        assert_eq!(r["name"], "x");
    }

    #[test]
    fn metrics_reflects_state() {
        let s = AppState::new();
        let m1 = metrics_get(&s);
        assert_eq!(m1["volumes"]["total"], 0);

        seed(&s, "v");
        let m2 = metrics_get(&s);
        assert_eq!(m2["volumes"]["total"], 1);
        assert_eq!(m2["volumes"]["mounted"], 0);
    }

    #[test]
    fn audit_log_contains_volume_events() {
        let s = AppState::new();
        seed(&s, "q");
        let log = audit_log_read(
            &s,
            AuditLogInput {
                volume: "q".into(),
                limit: 10,
                since: 0,
            },
        );
        assert!(log["count"].as_u64().unwrap() >= 1);
    }
}
