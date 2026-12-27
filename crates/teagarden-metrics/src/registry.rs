//! Prometheus-client metric registry and `MetricsRegistry` wrapper.
//!
//! [`MetricsRegistry`] is the single shared handle used throughout teagarden to
//! record counters and histograms.  It wraps a [`prometheus_client::registry::Registry`]
//! and exposes ergonomic `inc_*` / `observe_*` methods for every tracked metric.
//!
//! # Metrics exposed
//!
//! | Metric name | Type | Description |
//! |---|---|---|
//! | `upload_bytes_total` | Counter | Bytes uploaded to backing store |
//! | `download_bytes_total` | Counter | Bytes downloaded from backing store |
//! | `request_duration_seconds` | Histogram (by endpoint) | Per-endpoint latency |
//! | `file_count_total` | Counter | Cumulative file-create events |
//! | `block_count_total` | Counter | Cumulative block-write events |
//! | `active_connections` | Gauge | Current open client connections |
//! | `error_count_total` | Counter (by kind) | Error events by category |

use std::sync::Arc;

use parking_lot::RwLock;
use prometheus_client::{
    encoding::EncodeLabelSet,
    metrics::{
        counter::Counter,
        family::Family,
        gauge::Gauge,
        histogram::{exponential_buckets, Histogram},
    },
    registry::Registry,
};

/// Label set used to distinguish per-endpoint request-duration histograms.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EndpointLabel {
    /// HTTP path or logical operation name, e.g. `"/api/upload"`.
    pub endpoint: String,
}

/// Label set used to distinguish error counters by category.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ErrorKindLabel {
    /// Short error category name, e.g. `"io"`, `"auth"`, `"telegram"`.
    pub kind: String,
}

/// Inner state shared via `Arc` across all clones of [`MetricsRegistry`].
struct Inner {
    /// The underlying Prometheus registry (text-format serialisable).
    pub registry: RwLock<Registry>,

    // ── counters ────────────────────────────────────────────────────────────
    pub upload_bytes: Counter,
    pub download_bytes: Counter,
    pub file_count: Counter,
    pub block_count: Counter,
    pub error_count: Family<ErrorKindLabel, Counter>,

    // ── gauge ───────────────────────────────────────────────────────────────
    pub active_connections: Gauge,

    // ── histograms ──────────────────────────────────────────────────────────
    pub request_duration: Family<EndpointLabel, Histogram>,
}

/// Shared, clone-able handle to the application's Prometheus metric registry.
///
/// All clones share the same underlying atomic metrics via [`Arc`].  The struct
/// is `Send + Sync` and cheap to clone — pass it freely across tasks.
///
/// # Example
///
/// ```rust,no_run
/// use teagarden_metrics::MetricsRegistry;
///
/// let reg = MetricsRegistry::new();
/// reg.inc_upload_bytes(1024);
/// reg.observe_request_duration("/api/upload", 0.042);
///
/// let mut buf = String::new();
/// reg.encode_text(&mut buf).unwrap();
/// assert!(buf.contains("upload_bytes"));
/// ```
#[derive(Clone)]
pub struct MetricsRegistry {
    inner: Arc<Inner>,
}

/// Latency buckets for request-duration histograms (exponential, 1 ms → ~32 s).
fn duration_buckets() -> impl Iterator<Item = f64> {
    exponential_buckets(0.001, 2.0, 16)
}

impl MetricsRegistry {
    /// Create a new registry with all metrics pre-registered.
    pub fn new() -> Self {
        let upload_bytes: Counter = Counter::default();
        let download_bytes: Counter = Counter::default();
        let file_count: Counter = Counter::default();
        let block_count: Counter = Counter::default();
        let error_count: Family<ErrorKindLabel, Counter> = Family::default();
        let active_connections: Gauge = Gauge::default();
        let request_duration: Family<EndpointLabel, Histogram> =
            Family::new_with_constructor(|| Histogram::new(duration_buckets()));

        let mut registry = Registry::default();
        registry.register(
            "upload_bytes",
            "Total bytes uploaded to the backing store",
            upload_bytes.clone(),
        );
        registry.register(
            "download_bytes",
            "Total bytes downloaded from the backing store",
            download_bytes.clone(),
        );
        registry.register(
            "file_count",
            "Cumulative number of files created",
            file_count.clone(),
        );
        registry.register(
            "block_count",
            "Cumulative number of blocks written",
            block_count.clone(),
        );
        registry.register(
            "error_count",
            "Total errors by category",
            error_count.clone(),
        );
        registry.register(
            "active_connections",
            "Current number of open client connections",
            active_connections.clone(),
        );
        registry.register(
            "request_duration_seconds",
            "Request latency in seconds by endpoint",
            request_duration.clone(),
        );

        Self {
            inner: Arc::new(Inner {
                registry: RwLock::new(registry),
                upload_bytes,
                download_bytes,
                file_count,
                block_count,
                error_count,
                active_connections,
                request_duration,
            }),
        }
    }

    // ── increment helpers ────────────────────────────────────────────────────

    /// Add `bytes` to the `upload_bytes_total` counter.
    pub fn inc_upload_bytes(&self, bytes: u64) {
        self.inner.upload_bytes.inc_by(bytes);
    }

    /// Add `bytes` to the `download_bytes_total` counter.
    pub fn inc_download_bytes(&self, bytes: u64) {
        self.inner.download_bytes.inc_by(bytes);
    }

    /// Increment `file_count_total` by one.
    pub fn inc_file_count(&self) {
        self.inner.file_count.inc();
    }

    /// Increment `block_count_total` by one.
    pub fn inc_block_count(&self) {
        self.inner.block_count.inc();
    }

    /// Increment the error counter for the given `kind` label.
    pub fn inc_error_count(&self, kind: impl Into<String>) {
        self.inner
            .error_count
            .get_or_create(&ErrorKindLabel { kind: kind.into() })
            .inc();
    }

    /// Increment `active_connections` gauge by one.
    pub fn inc_active_connections(&self) {
        self.inner.active_connections.inc();
    }

    /// Decrement `active_connections` gauge by one.
    pub fn dec_active_connections(&self) {
        self.inner.active_connections.dec();
    }

    // ── observe helpers ──────────────────────────────────────────────────────

    /// Record a request latency observation for the given `endpoint` path.
    ///
    /// `duration_secs` is measured in fractional seconds (e.g. `0.042`).
    pub fn observe_request_duration(&self, endpoint: impl Into<String>, duration_secs: f64) {
        self.inner
            .request_duration
            .get_or_create(&EndpointLabel {
                endpoint: endpoint.into(),
            })
            .observe(duration_secs);
    }

    // ── read helpers ─────────────────────────────────────────────────────────

    /// Snapshot the current `upload_bytes_total` value.
    pub fn upload_bytes(&self) -> u64 {
        self.inner.upload_bytes.get()
    }

    /// Snapshot the current `download_bytes_total` value.
    pub fn download_bytes(&self) -> u64 {
        self.inner.download_bytes.get()
    }

    /// Snapshot the current `file_count_total` value.
    pub fn file_count(&self) -> u64 {
        self.inner.file_count.get()
    }

    /// Snapshot the current `block_count_total` value.
    pub fn block_count(&self) -> u64 {
        self.inner.block_count.get()
    }

    /// Snapshot the current `active_connections` gauge value.
    pub fn active_connections(&self) -> i64 {
        self.inner.active_connections.get()
    }

    // ── encoding ─────────────────────────────────────────────────────────────

    /// Encode all metrics into the OpenMetrics text format and append to `buf`.
    ///
    /// The output is suitable for serving at a Prometheus `/metrics` scrape
    /// endpoint.
    pub fn encode_text(&self, buf: &mut String) -> Result<(), std::fmt::Error> {
        use prometheus_client::encoding::text::encode;
        let registry = self.inner.registry.read();
        encode(buf, &registry)
    }
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MetricsRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsRegistry")
            .field("upload_bytes", &self.upload_bytes())
            .field("download_bytes", &self.download_bytes())
            .field("file_count", &self.file_count())
            .field("block_count", &self.block_count())
            .field("active_connections", &self.active_connections())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make() -> MetricsRegistry {
        MetricsRegistry::new()
    }

    #[test]
    fn upload_bytes_accumulate() {
        let r = make();
        r.inc_upload_bytes(100);
        r.inc_upload_bytes(200);
        assert_eq!(r.upload_bytes(), 300);
    }

    #[test]
    fn download_bytes_accumulate() {
        let r = make();
        r.inc_download_bytes(512);
        assert_eq!(r.download_bytes(), 512);
    }

    #[test]
    fn file_and_block_counts() {
        let r = make();
        r.inc_file_count();
        r.inc_file_count();
        r.inc_block_count();
        assert_eq!(r.file_count(), 2);
        assert_eq!(r.block_count(), 1);
    }

    #[test]
    fn active_connections_inc_dec() {
        let r = make();
        r.inc_active_connections();
        r.inc_active_connections();
        assert_eq!(r.active_connections(), 2);
        r.dec_active_connections();
        assert_eq!(r.active_connections(), 1);
    }

    #[test]
    fn error_count_by_kind() {
        let r = make();
        r.inc_error_count("io");
        r.inc_error_count("io");
        r.inc_error_count("auth");
        // No panic; label families work.
    }

    #[test]
    fn observe_request_duration_no_panic() {
        let r = make();
        r.observe_request_duration("/api/upload", 0.001);
        r.observe_request_duration("/api/upload", 0.5);
        r.observe_request_duration("/api/download", 0.01);
    }

    #[test]
    fn clone_shares_state() {
        let r1 = make();
        let r2 = r1.clone();
        r1.inc_upload_bytes(999);
        assert_eq!(r2.upload_bytes(), 999);
    }

    #[test]
    fn encode_text_produces_prometheus_output() {
        let r = make();
        r.inc_upload_bytes(42);
        r.observe_request_duration("/metrics", 0.005);

        let mut buf = String::new();
        r.encode_text(&mut buf).unwrap();

        assert!(buf.contains("upload_bytes_total"), "missing upload counter");
        assert!(
            buf.contains("request_duration_seconds"),
            "missing duration histogram"
        );
        assert!(buf.contains("# EOF"), "missing EOF marker");
    }
}
