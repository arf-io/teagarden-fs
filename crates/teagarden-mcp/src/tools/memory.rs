/// Agent Memory Storage
///
/// Provides an in-process key-value store for AI assistant state within a
/// single server run.  Values are arbitrary JSON.  State is NOT persisted
/// across restarts and is NOT encrypted at rest — this is an in-memory
/// HashMap only.
use schemars::JsonSchema;
use serde::Deserialize;

use crate::state::AppState;

// ── Input types ─────────────────────────────────────────────────────────────

/// Input for the `memory_set` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct MemorySetInput {
    /// Lookup key.  Use namespaced keys (e.g. `"agent.session.plan"`) to avoid
    /// collisions between different agents sharing the same server.
    pub key: String,
    /// Value to store.  Any valid JSON: string, number, object, array, etc.
    pub value: serde_json::Value,
}

/// Input for the `memory_get` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct MemoryGetInput {
    /// Key to look up.
    pub key: String,
}

/// Input for the `memory_delete` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct MemoryDeleteInput {
    /// Key to remove.
    pub key: String,
}

/// Input for the `memory_list` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct MemoryListInput {
    /// Optional prefix filter.  Only keys starting with this prefix are
    /// returned.  Pass `""` or omit to list all keys.
    #[serde(default)]
    pub prefix: String,
}

// ── Handlers ────────────────────────────────────────────────────────────────

/// Store a JSON value under the given key.  Overwrites any existing value.
pub fn memory_set(state: &AppState, input: MemorySetInput) -> serde_json::Value {
    state.memory.set(&input.key, input.value);
    serde_json::json!({ "key": input.key, "status": "stored" })
}

/// Retrieve the value stored under the given key.
pub fn memory_get(state: &AppState, input: MemoryGetInput) -> serde_json::Value {
    match state.memory.get(&input.key) {
        Some(v) => serde_json::json!({ "key": input.key, "value": v, "found": true }),
        None => serde_json::json!({ "key": input.key, "found": false }),
    }
}

/// Delete a key from the memory store.
pub fn memory_delete(state: &AppState, input: MemoryDeleteInput) -> serde_json::Value {
    let deleted = state.memory.delete(&input.key);
    serde_json::json!({ "key": input.key, "deleted": deleted })
}

/// List all keys in the memory store, optionally filtered by prefix.
pub fn memory_list(state: &AppState, input: MemoryListInput) -> serde_json::Value {
    let mut keys = state.memory.keys();
    if !input.prefix.is_empty() {
        keys.retain(|k| k.starts_with(&input.prefix));
    }
    keys.sort();
    serde_json::json!({ "keys": keys, "count": keys.len() })
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;

    #[test]
    fn set_get_delete() {
        let s = AppState::new();

        memory_set(
            &s,
            MemorySetInput {
                key: "x".into(),
                value: serde_json::json!({"hello": "world"}),
            },
        );

        let r = memory_get(&s, MemoryGetInput { key: "x".into() });
        assert_eq!(r["found"], true);
        assert_eq!(r["value"]["hello"], "world");

        let d = memory_delete(&s, MemoryDeleteInput { key: "x".into() });
        assert_eq!(d["deleted"], true);

        let r2 = memory_get(&s, MemoryGetInput { key: "x".into() });
        assert_eq!(r2["found"], false);
    }

    #[test]
    fn list_with_prefix() {
        let s = AppState::new();
        memory_set(
            &s,
            MemorySetInput {
                key: "agent.a".into(),
                value: serde_json::json!(1),
            },
        );
        memory_set(
            &s,
            MemorySetInput {
                key: "agent.b".into(),
                value: serde_json::json!(2),
            },
        );
        memory_set(
            &s,
            MemorySetInput {
                key: "other.c".into(),
                value: serde_json::json!(3),
            },
        );

        let all = memory_list(&s, MemoryListInput { prefix: "".into() });
        assert_eq!(all["count"], 3);

        let filtered = memory_list(
            &s,
            MemoryListInput {
                prefix: "agent.".into(),
            },
        );
        assert_eq!(filtered["count"], 2);
    }

    #[test]
    fn delete_nonexistent_returns_false() {
        let s = AppState::new();
        let r = memory_delete(
            &s,
            MemoryDeleteInput {
                key: "ghost".into(),
            },
        );
        assert_eq!(r["deleted"], false);
    }

    #[test]
    fn overwrite_value() {
        let s = AppState::new();
        memory_set(
            &s,
            MemorySetInput {
                key: "k".into(),
                value: serde_json::json!("old"),
            },
        );
        memory_set(
            &s,
            MemorySetInput {
                key: "k".into(),
                value: serde_json::json!("new"),
            },
        );
        let r = memory_get(&s, MemoryGetInput { key: "k".into() });
        assert_eq!(r["value"], "new");
    }
}
