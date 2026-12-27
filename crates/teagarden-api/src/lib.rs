//! Service layer for TeaGarden.
//!
//! This crate holds the in-process services the `teagarden` CLI drives: volume
//! lifecycle (create, list, delete), open volume sessions with live keys,
//! Telegram authentication state, sharing, and system status. It wires the
//! lower-level `teagarden-*` crates (core, store, telegram, sharing) together
//! behind a structured error type with user-facing suggestions.
//!
//! With the `server` cargo feature the crate also carries the axum REST server
//! (`server`): bearer-token auth, a rate limiter in front of the volume-open
//! KDF, the HTTP status mapping for [`error::ApiError`], and listeners for TCP
//! and for a Unix domain socket. It was removed from the 1.0 scope in 8f9c080
//! and restored behind the feature; the CLI's `serve` command drives it.

#![deny(missing_docs)]

/// Structured service errors, their stable codes and suggestions, and the crate `Result` alias.
pub mod error;
/// The axum REST server (feature `server`).
#[cfg(feature = "server")]
pub mod server;
/// Long-lived services the CLI delegates to (auth, volumes, sessions, sharing, system).
pub mod service;
/// Serializable request/response types shared across the services.
pub mod types;
