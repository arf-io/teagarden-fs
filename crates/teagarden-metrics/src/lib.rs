//! Observability crate for teagarden.
//!
//! Provides:
//!
//! - A Prometheus-compatible `/metrics` HTTP scrape endpoint (OpenMetrics text
//!   format) via [`server::metrics_router`].
//! - A `/stats` JSON endpoint exposing [`stats::StorageStats`].
//! - [`MetricsRegistry`] — a `Clone + Send + Sync` handle with typed
//!   `inc_*` / `observe_*` helpers for all tracked metrics.
//! - [`stats::RingBuffer`] — an in-process 24-hour, 1-minute-resolution
//!   time-series store backed by [`parking_lot::RwLock`].
//!
//! # Current state (read before relying on the numbers)
//!
//! The endpoints and types here are functional, but the rest of the codebase
//! does not yet feed them. The `teagarden metrics` server constructs a fresh
//! [`MetricsRegistry`] and [`stats::RingBuffer`] and never wires them into the
//! upload/download, FUSE, or store hot paths, so in normal operation most
//! counters read zero, `/stats` reports zeros, and the ring buffer is never
//! sampled. There is **no built-in graphing or dashboard UI** — scrape
//! `/metrics` with Prometheus and graph it externally (e.g. Grafana). Treat the
//! wiring of counters into hot paths as outstanding work.
//!
//! # Quick start
//!
//! ```no_run
//! use std::sync::Arc;
//! use teagarden_metrics::{MetricsRegistry, stats::RingBuffer, server::metrics_router};
//!
//! #[tokio::main]
//! async fn main() {
//!     let registry = MetricsRegistry::new();
//!     let ring    = Arc::new(RingBuffer::new());
//!
//!     // Record some activity
//!     registry.inc_upload_bytes(1024);
//!     registry.observe_request_duration("/api/upload", 0.042);
//!
//!     // Serve /metrics and /stats
//!     let app = metrics_router(registry, ring);
//!     let listener = tokio::net::TcpListener::bind("0.0.0.0:9090").await.unwrap();
//!     axum::serve(listener, app).await.unwrap();
//! }
//! ```

#![deny(missing_docs)]

pub mod registry;
pub mod server;
pub mod stats;

pub use registry::MetricsRegistry;
