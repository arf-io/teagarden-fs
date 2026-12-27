use schemars::JsonSchema;
use serde::Deserialize;

use crate::state::AppState;

// ── Input types ─────────────────────────────────────────────────────────────

/// Input for the `volume_create` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct VolumeCreateInput {
    /// Human-readable name for the volume.
    pub name: String,
    /// Filesystem path to the SQLite database file.
    pub db_path: String,
}

/// Input for tools that act on a volume identified by name (e.g. `volume_unmount`).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct VolumeNameInput {
    /// Volume name as registered with volume_register or volume_create.
    pub name: String,
}

/// Input for the `volume_mount` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct VolumeMountInput {
    /// Volume name.
    pub name: String,
    /// Directory path to use as mount point.
    pub mount_point: String,
}

// ── Handlers ────────────────────────────────────────────────────────────────
//
// Volume creation, mounting, and unmounting are NOT performed over MCP. Each of
// them needs something the stdio MCP server cannot honestly do request/response:
//
//   * create  — requires the volume passphrase and an authenticated Telegram
//               session, and provisions real remote (forum) storage;
//   * mount    — is a long-lived FUSE process that blocks for the lifetime of the
//               mount and must own the upload-drain lifecycle;
//   * unmount  — must coordinate the same drain (uploads happen on async FUSE
//               `release`); a naive `fusermount -u` from here would lose
//               not-yet-uploaded blocks.
//
// Rather than flip an in-memory flag and report a success that did nothing
// (the fake this replaces), these tools FAIL CLOSED: they change no state and
// return an error that names the exact CLI command to run.

/// Fail closed: volume creation is not performed over MCP.
pub fn volume_create(_state: &AppState, input: VolumeCreateInput) -> serde_json::Value {
    serde_json::json!({
        "error": format!(
            "creating volume '{}' is not performed over MCP: it needs the volume passphrase and \
             an authenticated Telegram session and provisions real encrypted storage. \
             Run `teagarden volume create --name {}` in a terminal. No state was changed.",
            input.name, input.name
        )
    })
}

/// List all volumes registered in this server's in-memory registry.
///
/// Because registration/creation is not performed over MCP (see `volume_create`),
/// this registry is normally empty; use `teagarden volume list` on the host to see
/// the real on-disk volumes and their live mount points.
pub fn volume_list(state: &AppState) -> serde_json::Value {
    let guard = state.volumes.lock();
    let volumes: Vec<serde_json::Value> = guard
        .values()
        .map(|e| {
            serde_json::json!({
                "volume_id": e.volume_id.to_string(),
                "name": e.name,
                "db_path": e.db_path.display().to_string(),
                "mounted": e.mounted,
                "mount_point": e.mount_point.as_ref().map(|p| p.display().to_string()),
                "created_at": e.created_at,
            })
        })
        .collect();

    serde_json::json!({ "volumes": volumes, "count": volumes.len() })
}

/// Fail closed: mounting is not performed over MCP.
pub fn volume_mount(_state: &AppState, input: VolumeMountInput) -> serde_json::Value {
    serde_json::json!({
        "error": format!(
            "mounting volume '{}' is not performed over MCP: a FUSE mount is a long-lived \
             process that must own the upload-drain lifecycle, which a request/response tool \
             cannot host. Run `teagarden volume mount {} {}` in a terminal, then address the \
             live mount with file_read/file_write. No state was changed.",
            input.name, input.name, input.mount_point
        )
    })
}

/// Fail closed: unmounting is not performed over MCP.
pub fn volume_unmount(_state: &AppState, input: VolumeNameInput) -> serde_json::Value {
    serde_json::json!({
        "error": format!(
            "unmounting volume '{}' is not performed over MCP: a clean unmount must drain queued \
             block uploads (which happen on async FUSE release), so a bare unmount from here \
             would risk losing not-yet-uploaded data. Run `teagarden volume unmount {}` in a \
             terminal (or Ctrl+C the mount). No state was changed.",
            input.name, input.name
        )
    })
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;

    fn state() -> std::sync::Arc<AppState> {
        AppState::new()
    }

    #[test]
    fn create_is_fail_closed_and_registers_nothing() {
        let s = state();
        let result = volume_create(
            &s,
            VolumeCreateInput {
                name: "alpha".into(),
                db_path: "/tmp/alpha.db".into(),
            },
        );
        // No success status of any kind.
        assert!(
            result.get("status").is_none(),
            "must not claim a status: {result}"
        );
        let err = result["error"].as_str().expect("must return an error");
        assert!(
            err.contains("teagarden volume create"),
            "must name the CLI: {err}"
        );

        // And it must have registered NOTHING (not just "returned an error").
        let list = volume_list(&s);
        assert_eq!(
            list["count"], 0,
            "volume_create must not mutate the registry"
        );
    }

    #[test]
    fn mount_is_fail_closed_and_changes_no_state() {
        let s = state();
        let r = volume_mount(
            &s,
            VolumeMountInput {
                name: "beta".into(),
                mount_point: "/home/whoever/mnt".into(),
            },
        );
        assert!(r.get("status").is_none(), "must not claim 'mounted': {r}");
        let err = r["error"].as_str().expect("must return an error");
        assert!(
            err.contains("teagarden volume mount"),
            "must name the CLI: {err}"
        );

        let list = volume_list(&s);
        assert_eq!(list["count"], 0);
    }

    #[test]
    fn unmount_is_fail_closed() {
        let s = state();
        let r = volume_unmount(
            &s,
            VolumeNameInput {
                name: "beta".into(),
            },
        );
        assert!(r.get("status").is_none(), "must not claim 'unmounted': {r}");
        let err = r["error"].as_str().expect("must return an error");
        assert!(
            err.contains("teagarden volume unmount"),
            "must name the CLI: {err}"
        );
    }
}
