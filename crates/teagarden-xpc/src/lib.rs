//! Length-prefixed Unix-socket daemon that bridges the macOS File Provider
//! (and other XPC clients) to a teagarden S3-backed volume.
//!
//! The daemon accepts framed [`proto::Request`] messages over a Unix domain
//! socket, dispatches them against a `VolumeHandle` via [`handler::XpcHandler`],
//! and replies with framed [`proto::Response`] messages. See [`server`] for the
//! listen/accept loop and [`config`] for runtime configuration.

#![deny(missing_docs)]

/// Runtime configuration for the XPC daemon (socket path, volume id, mount path, log level).
pub mod config;
/// Error type returned by the XPC transport and codec layers.
pub mod error;
/// Request dispatcher that maps protocol requests onto volume operations.
pub mod handler;
/// Wire protocol: request/response types and their bincode codec.
pub mod proto;
/// Unix-socket server: accept loop, per-connection framing, and dispatch.
pub mod server;

pub use error::XpcError;
