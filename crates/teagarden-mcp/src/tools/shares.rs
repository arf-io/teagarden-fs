use schemars::JsonSchema;
use serde::Deserialize;

use crate::state::{AppState, ShareSummary};

// ── Input types ─────────────────────────────────────────────────────────────

/// Input for the `share_create` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShareCreateInput {
    /// Volume to create the invite for.
    pub volume: String,
    /// Identifier of the user who is creating the invite.
    pub created_by: String,
    /// `"read-only"`, `"read-write"`, or `"admin"`.
    #[serde(default = "default_access")]
    pub access_level: String,
    /// Unix timestamp when the invite expires.  `0` means never.
    #[serde(default)]
    pub expires_at: i64,
    /// Maximum number of uses.  `0` means unlimited.
    #[serde(default)]
    pub max_uses: u32,
}

fn default_access() -> String {
    "read-only".into()
}

/// Input for the `share_accept` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShareAcceptInput {
    /// The invite token / invite_id to accept.
    pub invite_id: String,
    /// Identifier of the accepting user.
    pub recipient_user_id: String,
    /// ML-KEM public key of the recipient (hex-encoded).
    pub recipient_ek: String,
}

/// Input for the `share_list` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShareListInput {
    /// Volume name.  Omit or pass `""` to list shares across all volumes.
    #[serde(default)]
    pub volume: String,
}

/// Input for the `share_revoke` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShareRevokeInput {
    /// The invite_id to revoke.
    pub invite_id: String,
    /// Volume name the invite belongs to.
    pub volume: String,
}

// ── Handlers ────────────────────────────────────────────────────────────────
//
// Granting and importing access are NOT performed over MCP. Both need real
// cryptographic material the stdio server does not hold: `share grant` must open
// the volume and wrap its hierarchy root to the recipient's ML-KEM public key;
// `share import` must decapsulate with the recipient's ML-KEM secret key. The
// previous in-memory versions ignored the
// supplied key entirely and merely bumped a counter — a reported success for an
// operation that performed no key exchange. These now FAIL CLOSED: they change no
// state and name the exact CLI command.

/// Fail closed: share creation is not performed over MCP.
pub fn share_create(_state: &AppState, input: ShareCreateInput) -> serde_json::Value {
    serde_json::json!({
        "error": format!(
            "granting access to volume '{}' is not performed over MCP: it must open the volume \
             and wrap its hierarchy root to the recipient's ML-KEM key — the MCP server holds \
             neither. Run `teagarden share grant --volume {} --recipient-key <key> --out \
             grant.tgci` in a terminal. No state was changed.",
            input.volume, input.volume
        )
    })
}

/// Fail closed: accepting a share is not performed over MCP.
pub fn share_accept(_state: &AppState, input: ShareAcceptInput) -> serde_json::Value {
    serde_json::json!({
        "error": format!(
            "importing grant '{}' is not performed over MCP: real import must decapsulate the \
             wrapped hierarchy root with the recipient's ML-KEM secret key — the MCP server \
             cannot do that exchange and must not report success without it. Run \
             `teagarden share import --grant grant.tgci` in a terminal. No state was changed.",
            input.invite_id
        )
    })
}

/// List share invites, optionally filtered to a single volume.
///
/// Because shares are not created over MCP (see `share_create`), this in-memory
/// list is normally empty; the authoritative shares live in the volume's
/// encrypted sharing store — see `teagarden share list --volume <name>`.
pub fn share_list(state: &AppState, input: ShareListInput) -> serde_json::Value {
    let guard = state.shares.lock();
    let shares: Vec<&ShareSummary> = if input.volume.is_empty() {
        guard.values().flatten().collect()
    } else {
        guard
            .get(&input.volume)
            .map(|v| v.iter().collect())
            .unwrap_or_default()
    };

    let items: Vec<serde_json::Value> = shares.into_iter().map(|s| serde_json::json!(s)).collect();

    serde_json::json!({ "shares": items, "count": items.len() })
}

/// Revoke a share invite so it can no longer be accepted.
pub fn share_revoke(state: &AppState, input: ShareRevokeInput) -> serde_json::Value {
    let mut guard = state.shares.lock();
    match guard.get_mut(&input.volume) {
        None => serde_json::json!({ "error": format!("volume '{}' not found", input.volume) }),
        Some(entries) => match entries.iter_mut().find(|i| i.invite_id == input.invite_id) {
            None => {
                serde_json::json!({ "error": format!("invite '{}' not found", input.invite_id) })
            }
            Some(inv) => {
                inv.revoked = true;
                serde_json::json!({ "invite_id": input.invite_id, "status": "revoked" })
            }
        },
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;

    #[test]
    fn create_is_fail_closed_and_stores_nothing() {
        let s = AppState::new();
        let r = share_create(
            &s,
            ShareCreateInput {
                volume: "vault".into(),
                created_by: "alice".into(),
                access_level: "read-only".into(),
                expires_at: 0,
                max_uses: 1,
            },
        );
        assert!(r.get("status").is_none(), "must not claim 'created': {r}");
        let err = r["error"].as_str().expect("must return an error");
        assert!(
            err.contains("teagarden share grant"),
            "must name the CLI: {err}"
        );

        // Nothing was stored.
        let list = share_list(&s, ShareListInput { volume: "".into() });
        assert_eq!(list["count"], 0, "share_create must not mutate the store");
    }

    #[test]
    fn accept_is_fail_closed_and_ignores_no_key_silently() {
        let s = AppState::new();
        let r = share_accept(
            &s,
            ShareAcceptInput {
                invite_id: "some-invite".into(),
                recipient_user_id: "bob".into(),
                recipient_ek: "deadbeef".into(),
            },
        );
        assert!(r.get("status").is_none(), "must not claim 'accepted': {r}");
        let err = r["error"].as_str().expect("must return an error");
        assert!(
            err.contains("teagarden share import"),
            "must name the CLI: {err}"
        );
        // The old fake bumped a use_count; there is nothing to bump and nothing to list.
        let list = share_list(&s, ShareListInput { volume: "".into() });
        assert_eq!(list["count"], 0);
    }
}
