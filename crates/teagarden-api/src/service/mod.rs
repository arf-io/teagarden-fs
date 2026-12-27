/// Telegram authentication service.
pub mod auth;
/// Aggregated cache statistics across open sessions.
#[cfg(feature = "server")]
pub mod cache;
/// Deadman switch status read from its persisted state.
#[cfg(feature = "deadman")]
pub mod deadman;
/// Open volume sessions with live keys and database connections.
pub mod session;
/// Volume sharing and invite operations.
pub mod sharing;
/// System-wide status and version tracking.
pub mod system;
/// Volume creation, listing, and mount management.
pub mod volume;
