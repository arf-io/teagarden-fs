//! Storage statistics and in-process 24-hour time-series ring buffer.
//!
//! [`StorageStats`] is a point-in-time snapshot of key storage metrics.
//! [`RingBuffer`] can hold one [`StorageStats`] sample per minute for the last
//! 24 hours (1 440 slots).
//!
//! Note: there are no built-in graph endpoints. The HTTP surface is `/metrics`,
//! `/stats`, and `/health` (see [`crate::server`]); `/stats` returns the latest
//! snapshot only. Nothing in the current binaries pushes samples into the ring
//! buffer, so it is effectively unused until the metrics are wired into the hot
//! paths. Graph the scraped `/metrics` data with an external tool.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

/// Number of minutes in 24 hours.
const RING_CAPACITY: usize = 24 * 60; // 1 440 slots

/// Point-in-time snapshot of storage layer statistics.
///
/// All fields are serialisable so the `/stats` endpoint can return them as
/// JSON.  Fields that are gauges (e.g. `active_file_count`) reflect the
/// current state; fields named `*_total` are monotonically increasing.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StorageStats {
    /// Total number of file records ever created (monotonic).
    pub total_file_count: u64,

    /// Number of files that are not deleted / tombstoned.
    pub active_file_count: u64,

    /// Total number of encrypted blocks stored across all files.
    pub total_block_count: u64,

    /// Aggregate size of all blocks in bytes (raw, before deduplication).
    pub total_size_bytes: u64,

    /// Mean number of historical versions retained per file.
    pub avg_versions_per_file: f64,

    /// Additional bytes consumed by the versioning history (overhead above the
    /// current live content).
    pub history_overhead_bytes: u64,

    /// Per-file download counts keyed by file identifier (path or UUID string).
    pub download_count_by_file: HashMap<String, u64>,
}

impl StorageStats {
    /// Create a zeroed-out [`StorageStats`] ready for population.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one download event for `file_id`.
    pub fn record_download(&mut self, file_id: impl Into<String>) {
        *self
            .download_count_by_file
            .entry(file_id.into())
            .or_insert(0) += 1;
    }
}

/// A single timestamped sample stored in the ring buffer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sample {
    /// Unix timestamp (seconds since epoch) when this sample was taken.
    pub timestamp_secs: u64,

    /// The snapshot values at that moment.
    pub stats: StorageStats,
}

/// In-process 24-hour ring buffer of [`StorageStats`] samples at 1-minute
/// resolution.
///
/// Internally backed by a fixed-capacity `Vec` used as a circular array.  All
/// operations are protected by a [`parking_lot::RwLock`] so the buffer is safe
/// to share across threads.
///
/// # Example
///
/// ```rust,no_run
/// use teagarden_metrics::stats::{RingBuffer, StorageStats};
///
/// let rb = RingBuffer::new();
/// let mut s = StorageStats::new();
/// s.total_file_count = 10;
/// rb.push(s);
///
/// let samples = rb.samples();
/// assert_eq!(samples.len(), 1);
/// ```
pub struct RingBuffer {
    inner: RwLock<RingBufferInner>,
}

struct RingBufferInner {
    /// Fixed-capacity circular storage.
    slots: Vec<Option<Sample>>,
    /// Index of the next slot to overwrite.
    head: usize,
    /// Number of valid samples currently stored.
    len: usize,
}

impl RingBuffer {
    /// Create a new, empty ring buffer with `RING_CAPACITY` (1 440) slots.
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(RING_CAPACITY);
        slots.resize_with(RING_CAPACITY, || None);
        Self {
            inner: RwLock::new(RingBufferInner {
                slots,
                head: 0,
                len: 0,
            }),
        }
    }

    /// Push a new [`StorageStats`] snapshot.  The current wall-clock time is
    /// used as the sample timestamp.  If the buffer is full, the oldest entry
    /// is overwritten.
    pub fn push(&self, stats: StorageStats) {
        let timestamp_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();

        let sample = Sample {
            timestamp_secs,
            stats,
        };

        let mut inner = self.inner.write();
        let head = inner.head;
        inner.slots[head] = Some(sample);
        inner.head = (head + 1) % RING_CAPACITY;
        if inner.len < RING_CAPACITY {
            inner.len += 1;
        }
    }

    /// Push a sample with an explicit Unix timestamp.  Useful for testing or
    /// backfilling.
    pub fn push_at(&self, stats: StorageStats, timestamp_secs: u64) {
        let sample = Sample {
            timestamp_secs,
            stats,
        };
        let mut inner = self.inner.write();
        let head = inner.head;
        inner.slots[head] = Some(sample);
        inner.head = (head + 1) % RING_CAPACITY;
        if inner.len < RING_CAPACITY {
            inner.len += 1;
        }
    }

    /// Return all valid samples in chronological order (oldest first).
    pub fn samples(&self) -> Vec<Sample> {
        let inner = self.inner.read();
        let len = inner.len;
        if len == 0 {
            return Vec::new();
        }

        let mut out = Vec::with_capacity(len);

        // Oldest slot is at head when the buffer is full; otherwise index 0
        // holds the oldest written entry.
        let start = if inner.len == RING_CAPACITY {
            inner.head
        } else {
            0
        };

        for i in 0..len {
            let idx = (start + i) % RING_CAPACITY;
            if let Some(sample) = &inner.slots[idx] {
                out.push(sample.clone());
            }
        }
        out
    }

    /// Return the most recent sample, or `None` if the buffer is empty.
    pub fn latest(&self) -> Option<Sample> {
        let inner = self.inner.read();
        if inner.len == 0 {
            return None;
        }
        // head points one past the last written slot.
        let last_idx = (inner.head + RING_CAPACITY - 1) % RING_CAPACITY;
        inner.slots[last_idx].clone()
    }

    /// Number of samples currently stored (0 … `RING_CAPACITY`).
    pub fn len(&self) -> usize {
        self.inner.read().len
    }

    /// Returns `true` when no samples have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Maximum capacity of this ring buffer (1 440 minutes = 24 hours).
    pub fn capacity(&self) -> usize {
        RING_CAPACITY
    }
}

impl Default for RingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for RingBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.read();
        f.debug_struct("RingBuffer")
            .field("len", &inner.len)
            .field("capacity", &RING_CAPACITY)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_stats(files: u64) -> StorageStats {
        StorageStats {
            total_file_count: files,
            ..Default::default()
        }
    }

    #[test]
    fn push_and_samples_order() {
        let rb = RingBuffer::new();
        rb.push_at(make_stats(1), 1000);
        rb.push_at(make_stats(2), 2000);
        rb.push_at(make_stats(3), 3000);

        let samples = rb.samples();
        assert_eq!(samples.len(), 3);
        assert_eq!(samples[0].stats.total_file_count, 1);
        assert_eq!(samples[1].stats.total_file_count, 2);
        assert_eq!(samples[2].stats.total_file_count, 3);
    }

    #[test]
    fn latest_returns_most_recent() {
        let rb = RingBuffer::new();
        rb.push_at(make_stats(10), 100);
        rb.push_at(make_stats(20), 200);
        let latest = rb.latest().unwrap();
        assert_eq!(latest.stats.total_file_count, 20);
        assert_eq!(latest.timestamp_secs, 200);
    }

    #[test]
    fn empty_buffer() {
        let rb = RingBuffer::new();
        assert!(rb.is_empty());
        assert!(rb.latest().is_none());
        assert_eq!(rb.samples().len(), 0);
    }

    #[test]
    fn ring_wraps_correctly() {
        // Fill exactly capacity + 1 to force a wrap.
        let rb = RingBuffer::new();
        for i in 0..=(RING_CAPACITY as u64) {
            rb.push_at(make_stats(i), i * 60);
        }
        assert_eq!(rb.len(), RING_CAPACITY);

        // The oldest sample should be index 1 (index 0 was overwritten).
        let samples = rb.samples();
        assert_eq!(samples[0].stats.total_file_count, 1);
        // The newest should be RING_CAPACITY.
        assert_eq!(
            samples.last().unwrap().stats.total_file_count,
            RING_CAPACITY as u64
        );
    }

    #[test]
    fn capacity_is_1440() {
        let rb = RingBuffer::new();
        assert_eq!(rb.capacity(), 1440);
    }

    #[test]
    fn record_download_increments() {
        let mut s = StorageStats::new();
        s.record_download("file-a");
        s.record_download("file-a");
        s.record_download("file-b");
        assert_eq!(s.download_count_by_file["file-a"], 2);
        assert_eq!(s.download_count_by_file["file-b"], 1);
    }

    #[test]
    fn storage_stats_serialise_roundtrip() {
        let mut s = StorageStats::new();
        s.total_file_count = 7;
        s.record_download("x");
        let json = serde_json::to_string(&s).unwrap();
        let s2: StorageStats = serde_json::from_str(&json).unwrap();
        assert_eq!(s2.total_file_count, 7);
        assert_eq!(s2.download_count_by_file["x"], 1);
    }
}
