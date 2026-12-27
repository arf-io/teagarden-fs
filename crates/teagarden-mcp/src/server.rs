use std::sync::Arc;

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router, ServerHandler,
};

use crate::state::AppState;
use crate::tools::{files, memory, shares, status, volumes};

/// MCP server that exposes teagarden operations to AI assistants.
#[derive(Clone)]
pub struct TeagardenMcpServer {
    state: Arc<AppState>,
}

impl TeagardenMcpServer {
    /// Create a server backed by the given shared application state.
    pub fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }
}

// ── Tool implementations ────────────────────────────────────────────────────
// Tools return String (implements IntoContents → IntoCallToolResult).
// All responses are JSON-encoded strings.

#[tool_router]
impl TeagardenMcpServer {
    // ── Volumes ──────────────────────────────────────────────────────────────

    #[tool(
        description = "NOT performed over MCP: returns an error naming the CLI command. Creating a volume needs the passphrase and an authenticated Telegram session and provisions real encrypted storage — run `teagarden volume create` in a terminal."
    )]
    async fn volume_create(
        &self,
        Parameters(input): Parameters<volumes::VolumeCreateInput>,
    ) -> String {
        volumes::volume_create(&self.state, input).to_string()
    }

    #[tool(
        description = "List volumes in this server's in-memory registry. Volumes are not created/registered over MCP, so this is normally empty — use `teagarden volume list` on the host for the real on-disk volumes and their live mount points."
    )]
    async fn volume_list(&self) -> String {
        volumes::volume_list(&self.state).to_string()
    }

    #[tool(
        description = "NOT performed over MCP: returns an error naming the CLI command. A FUSE mount is a long-lived process that owns the upload-drain lifecycle — run `teagarden volume mount <volume> <dir>` in a terminal, then use file_read/file_write on the live mount."
    )]
    async fn volume_mount(
        &self,
        Parameters(input): Parameters<volumes::VolumeMountInput>,
    ) -> String {
        volumes::volume_mount(&self.state, input).to_string()
    }

    #[tool(
        description = "NOT performed over MCP: returns an error naming the CLI command. A clean unmount must drain queued uploads — run `teagarden volume unmount <volume>` in a terminal."
    )]
    async fn volume_unmount(
        &self,
        Parameters(input): Parameters<volumes::VolumeNameInput>,
    ) -> String {
        volumes::volume_unmount(&self.state, input).to_string()
    }

    #[tool(description = "Return status and metrics for a single volume.")]
    async fn volume_status(
        &self,
        Parameters(input): Parameters<status::VolumeStatusInput>,
    ) -> String {
        status::volume_status(&self.state, input).to_string()
    }

    // ── Files ─────────────────────────────────────────────────────────────────

    #[tool(
        description = "Read a file from a live teagarden FUSE mount. The mount_point is verified live against /proc/mounts (device teagarden:<uuid>, fstype fuse/fuse.*) and confirmed to sit on its own filesystem before any read; a path that is not a live teagarden mount is refused. Get the mount_point from `teagarden volume list`."
    )]
    async fn file_read(&self, Parameters(input): Parameters<files::FileReadInput>) -> String {
        files::file_read(input).to_string()
    }

    #[tool(
        description = "Write content to a file inside a live teagarden FUSE mount (creates directories as needed). The mount_point is verified live against /proc/mounts before any write, so plaintext is never written to an unmounted host path — a path that is not a live teagarden mount is refused. Get the mount_point from `teagarden volume list`."
    )]
    async fn file_write(&self, Parameters(input): Parameters<files::FileWriteInput>) -> String {
        files::file_write(input).to_string()
    }

    // ── Sharing ───────────────────────────────────────────────────────────────

    #[tool(
        description = "NOT performed over MCP: returns an error naming the CLI command. A real grant must open the volume and wrap its hierarchy root to the recipient's ML-KEM key — run `teagarden share grant --volume <name> --recipient-key <key> --out grant.tgci` in a terminal."
    )]
    async fn share_create(
        &self,
        Parameters(input): Parameters<shares::ShareCreateInput>,
    ) -> String {
        shares::share_create(&self.state, input).to_string()
    }

    #[tool(
        description = "NOT performed over MCP: returns an error naming the CLI command. Real import must decapsulate a grant with the recipient's ML-KEM identity key — run `teagarden share import --grant grant.tgci` in a terminal."
    )]
    async fn share_accept(
        &self,
        Parameters(input): Parameters<shares::ShareAcceptInput>,
    ) -> String {
        shares::share_accept(&self.state, input).to_string()
    }

    #[tool(
        description = "List share invites in this server's in-memory registry, optionally filtered to a single volume. Shares are not created over MCP, so this is normally empty — the authoritative shares live in the volume's encrypted sharing store (`teagarden share list`)."
    )]
    async fn share_list(&self, Parameters(input): Parameters<shares::ShareListInput>) -> String {
        shares::share_list(&self.state, input).to_string()
    }

    #[tool(description = "Revoke a share invite so it can no longer be accepted.")]
    async fn share_revoke(
        &self,
        Parameters(input): Parameters<shares::ShareRevokeInput>,
    ) -> String {
        shares::share_revoke(&self.state, input).to_string()
    }

    // ── Agent Memory ─────────────────────────────────────────────────────────

    #[tool(
        description = "Store a JSON value under a key in the agent memory store. NOTE: this store is in-memory only — not persisted across restarts and not encrypted at rest."
    )]
    async fn memory_set(&self, Parameters(input): Parameters<memory::MemorySetInput>) -> String {
        memory::memory_set(&self.state, input).to_string()
    }

    #[tool(description = "Retrieve a value from the agent memory store by key.")]
    async fn memory_get(&self, Parameters(input): Parameters<memory::MemoryGetInput>) -> String {
        memory::memory_get(&self.state, input).to_string()
    }

    #[tool(description = "List all keys in the agent memory store, with optional prefix filter.")]
    async fn memory_list(&self, Parameters(input): Parameters<memory::MemoryListInput>) -> String {
        memory::memory_list(&self.state, input).to_string()
    }

    #[tool(description = "Delete a key from the agent memory store.")]
    async fn memory_delete(
        &self,
        Parameters(input): Parameters<memory::MemoryDeleteInput>,
    ) -> String {
        memory::memory_delete(&self.state, input).to_string()
    }

    // ── Observability ─────────────────────────────────────────────────────────

    #[tool(
        description = "Return recent activity records tracked in this server's in-memory state for the current session, optionally filtered by volume and time window. This is not the hash-chained on-disk deadman audit log."
    )]
    async fn audit_log_read(&self, Parameters(input): Parameters<status::AuditLogInput>) -> String {
        status::audit_log_read(&self.state, input).to_string()
    }

    #[tool(
        description = "Return aggregate server-wide metrics: volume counts, share counts, memory key count."
    )]
    async fn metrics_get(&self) -> String {
        status::metrics_get(&self.state).to_string()
    }
}

// ── ServerHandler ────────────────────────────────────────────────────────────

#[tool_handler]
impl ServerHandler for TeagardenMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("teagarden", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "teagarden MCP server. Mutating volume/share lifecycle operations \
                 (volume_create/volume_mount/volume_unmount, share_create/share_accept) are NOT \
                 performed over MCP — they need a passphrase, an authenticated Telegram session, \
                 real ML-KEM key exchange, and/or a long-lived FUSE process — so they fail closed \
                 with an error naming the CLI command to run in a terminal. \
                 file_read/file_write operate on an ALREADY-mounted teagarden volume: pass its \
                 mount_point (from `teagarden volume list`); it is verified live against \
                 /proc/mounts before any I/O and a path that is not a live teagarden FUSE mount is \
                 refused, so plaintext is never written to an unencrypted host path. \
                 The agent memory store (memory_*) is in-memory only — not persisted, not encrypted. \
                 SECURITY: stdio is the only transport and performs no authentication; do not \
                 bridge its stdin/stdout to a socket or an untrusted client.",
            )
    }
}
