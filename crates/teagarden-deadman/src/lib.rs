//! Dead man's switch for teagarden.
//!
//! Primitives for polling configurable trigger conditions (heartbeat, network,
//! RPC, OS state, and custom commands) and driving a grace/destruction state
//! machine. Destruction acts on concrete targets injected by the caller
//! ([`daemon::DestructionTarget`]: a volume directory whose key material,
//! metadata database and cache are shredded under the volume lock); a phase
//! without its target fails and the outcome says so. Actions are recorded in a
//! tamper-evident, hash-chained audit log. `teagarden deadman arm` wires the
//! local volume targets; Telegram message deletion needs a transport and a
//! message inventory, which the CLI does not supply, so that phase is not run
//! from the CLI.

#![deny(missing_docs)]

/// Environment variable naming the directory that holds the switch's persisted
/// state, audit log, audit key and fan-out signal, instead of the default
/// `<platform data dir>/teagarden`. Tests and multi-account hosts use it to keep
/// one switch's files apart from another's.
pub const DATA_DIR_ENV: &str = "TEAGARDEN_DEADMAN_DIR";

/// The directory the switch keeps its own files in: `$TEAGARDEN_DEADMAN_DIR`
/// when set and non-empty, else `<platform local data dir>/teagarden`.
pub fn data_dir() -> std::path::PathBuf {
    if let Some(dir) = std::env::var_os(DATA_DIR_ENV).filter(|d| !d.is_empty()) {
        return std::path::PathBuf::from(dir);
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| {
            dirs::home_dir()
                .unwrap_or_else(|| std::path::PathBuf::from("."))
                .join(".local/share")
        })
        .join("teagarden")
}

/// Tamper-evident, hash-chained audit log with an optional encrypted Telegram side-channel.
pub mod audit;
/// Configuration types for triggers and the destruction sequence.
pub mod config;
/// Background daemon that polls triggers and drives the deadman lifecycle.
pub mod daemon;
/// Execution of the destruction sequence and its individual phases.
pub mod destroy;
/// Error type and result alias for the deadman subsystem.
pub mod error;
/// Trigger evaluation logic (the configured monitoring hooks).
pub mod hooks;
/// Persistent armed state, MAC-protected and surviving reboots.
pub mod state;
/// Deadman state machine and the controller that arms/disarms it.
pub mod trigger;
/// Whether a daemon is alive to evaluate the triggers of an armed switch.
pub mod watch;
