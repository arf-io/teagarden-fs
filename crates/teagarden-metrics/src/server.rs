//! Axum HTTP router exposing observability endpoints.
//!
//! Mount the router returned by [`metrics_router`] inside any axum application
//! to gain:
//!
//! - `GET /metrics` — Prometheus/OpenMetrics text-format scrape endpoint.
//! - `GET /stats`   — JSON dump of the latest `StorageStats` snapshot.
//! - `GET /health`  — liveness probe.
//!
//! There is no graphing or dashboard route; this crate only exposes raw metrics
//! for an external scraper. Note also that the values are only as populated as
//! the caller makes them — the standalone `teagarden metrics` server does not
//! yet feed the registry or ring buffer from the storage/transport hot paths,
//! so its `/metrics` and `/stats` output is largely zeros today.
//!
//! # Example
//!
//! ```no_run
//! use std::sync::Arc;
//! use teagarden_metrics::{MetricsRegistry, stats::RingBuffer, server::metrics_router};
//!
//! #[tokio::main]
//! async fn main() {
//!     let registry = MetricsRegistry::new();
//!     let ring = Arc::new(RingBuffer::new());
//!
//!     let app = metrics_router(registry, ring);
//!     let listener = tokio::net::TcpListener::bind("0.0.0.0:9090").await.unwrap();
//!     axum::serve(listener, app).await.unwrap();
//! }
//! ```

use std::sync::Arc;

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use tracing::debug;

use crate::{registry::MetricsRegistry, stats::RingBuffer};

/// Shared state threaded through axum handler functions.
#[derive(Clone)]
struct AppState {
    registry: MetricsRegistry,
    ring: Arc<RingBuffer>,
}

/// Build an axum [`Router`] that serves Prometheus and JSON stat endpoints.
///
/// The router exposes three routes:
///
/// | Path | Method | Response |
/// |---|---|---|
/// | `/metrics` | GET | OpenMetrics text format (Prometheus scrape) |
/// | `/stats` | GET | JSON-encoded latest [`crate::stats::StorageStats`] |
/// | `/health` | GET | liveness probe |
///
/// # Arguments
///
/// - `registry` — the shared [`MetricsRegistry`]. The caller is responsible for
///   populating it; the values served reflect only what has been recorded into
///   this handle, which today is little to nothing outside of tests.
/// - `ring` — the 24-hour [`RingBuffer`] backing the `/stats` snapshot. It is
///   only meaningful once samples are pushed into it.
pub fn metrics_router(registry: MetricsRegistry, ring: Arc<RingBuffer>) -> Router {
    let state = AppState { registry, ring };
    Router::new()
        .route("/metrics", get(handle_metrics))
        .route("/stats", get(handle_stats))
        .route("/health", get(handle_health))
        .with_state(state)
}

async fn handle_health() -> Response {
    (StatusCode::OK, "ok").into_response()
}

/// `GET /metrics` — serve OpenMetrics text exposition.
///
/// Returns `Content-Type: application/openmetrics-text; version=1.0.0` as
/// required by the OpenMetrics specification so Prometheus can auto-detect
/// the format.
async fn handle_metrics(State(state): State<AppState>) -> Response {
    let mut buf = String::new();
    match state.registry.encode_text(&mut buf) {
        Ok(()) => {
            debug!(bytes = buf.len(), "served /metrics");
            (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    "application/openmetrics-text; version=1.0.0; charset=utf-8",
                )],
                buf,
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to encode metrics");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("metric encoding error: {e}"),
            )
                .into_response()
        }
    }
}

/// `GET /stats` — return latest storage statistics as JSON.
///
/// Draws the most recent sample from the ring buffer.  If no sample has been
/// pushed yet, returns a zeroed-out [`crate::stats::StorageStats`] with HTTP
/// 200 so clients do not have to special-case an empty state.
async fn handle_stats(State(state): State<AppState>) -> Response {
    let stats = state.ring.latest().map(|s| s.stats).unwrap_or_default();

    match serde_json::to_string(&stats) {
        Ok(json) => {
            debug!("served /stats");
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                json,
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to serialise StorageStats");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("serialisation error: {e}"),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::util::ServiceExt; // for `oneshot`

    fn make_app() -> Router {
        let registry = MetricsRegistry::new();
        let ring = Arc::new(RingBuffer::new());
        metrics_router(registry, ring)
    }

    #[tokio::test]
    async fn metrics_endpoint_returns_200() {
        let app = make_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn metrics_content_type_is_openmetrics() {
        let app = make_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let ct = response
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            ct.contains("openmetrics-text"),
            "unexpected content-type: {ct}"
        );
    }

    #[tokio::test]
    async fn metrics_body_contains_eof() {
        let app = make_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("# EOF"), "missing EOF marker in: {text}");
    }

    #[tokio::test]
    async fn stats_endpoint_returns_200() {
        let app = make_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn stats_body_is_valid_json() {
        let app = make_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let _: serde_json::Value = serde_json::from_slice(&body).expect("response must be JSON");
    }

    #[tokio::test]
    async fn stats_body_reflects_ring_buffer() {
        use crate::stats::StorageStats;

        let registry = MetricsRegistry::new();
        let ring = Arc::new(RingBuffer::new());

        let mut s = StorageStats::new();
        s.total_file_count = 42;
        ring.push(s);

        let app = metrics_router(registry, ring);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(val["total_file_count"], 42);
    }

    #[tokio::test]
    async fn metrics_body_tracks_counter_increments() {
        let registry = MetricsRegistry::new();
        let ring = Arc::new(RingBuffer::new());

        registry.inc_upload_bytes(9999);

        let app = metrics_router(registry, ring);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("9999"), "counter value 9999 not in: {text}");
    }
}
