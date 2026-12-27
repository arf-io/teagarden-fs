//! Model Context Protocol (MCP) server for teagarden.
//!
//! Exposes teagarden volume, file, sharing, agent-memory, and observability
//! operations as MCP tools so that AI assistants can drive encrypted storage
//! over stdio, the only transport. The server performs no authentication.

#![deny(missing_docs)]

/// MCP server type and its tool/`ServerHandler` implementations.
pub mod server;
/// Shared in-memory server state: the volume registry, share lists, and agent
/// memory store.
pub mod state;
/// The MCP tool implementations exposed to AI assistants (volumes, files,
/// sharing, and agent memory).
pub mod tools;

pub use server::TeagardenMcpServer;
pub use state::AppState;
