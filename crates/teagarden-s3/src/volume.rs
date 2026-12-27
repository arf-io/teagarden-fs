/// Abstraction over a mounted teagarden volume, used by S3 handlers.
///
/// Keeps the S3 gateway decoupled from FUSE-specific types.  Any implementation
/// that satisfies this trait can be plugged in: a local FS path (for the common
/// case where the gateway talks to an already-mounted teagarden FUSE mount), an
/// in-memory store for tests, or a future direct-storage backend.
use chrono::{DateTime, Utc};
use tokio::io::{AsyncRead, AsyncWrite};

/// Metadata for a single object (file) inside the volume.
#[derive(Debug, Clone)]
pub struct ObjectMeta {
    /// Object key (relative path within the volume, using `/` as separator).
    pub key: String,
    /// Size in bytes.
    pub size: u64,
    /// Last-modified timestamp (UTC).
    pub last_modified: DateTime<Utc>,
    /// Hex-encoded SHA-256 of the content; used as the S3 ETag.
    pub etag: String,
}

/// What [`VolumeHandle::delete_bucket`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketDelete {
    /// The (empty) bucket was removed.
    Deleted,
    /// There is no such bucket.
    Missing,
    /// The bucket holds entries, so nothing was removed.
    NotEmpty,
}

/// Abstraction over a mounted teagarden volume, used by S3 handlers.
/// Keeps S3 gateway decoupled from the FUSE-specific types.
///
/// A bucket is a top-level directory of the volume. Every method either does what
/// its name says or returns an error; none of them answers success for work it did
/// not do.
#[async_trait::async_trait]
pub trait VolumeHandle: Send + Sync {
    /// The buckets of the volume with their creation time (the directory's
    /// modification time; a filesystem keeps no creation time).
    async fn list_buckets(&self) -> anyhow::Result<Vec<(String, DateTime<Utc>)>>;
    /// Whether `name` is an existing bucket (a top-level directory that is not
    /// hidden). Never true for `.`, `..` or a name that is not a single path
    /// component.
    async fn bucket_exists(&self, name: &str) -> anyhow::Result<bool>;
    /// Create the bucket directory. Succeeds if it already exists as a directory.
    async fn create_bucket(&self, name: &str) -> anyhow::Result<()>;
    /// Remove the bucket directory if, and only if, it is empty.
    async fn delete_bucket(&self, name: &str) -> anyhow::Result<BucketDelete>;
    /// Open `len` bytes of an object starting at `start` for streaming. `None` if
    /// the object does not exist. The caller has checked `start + len` against the
    /// size it got from [`get_object_reader`](Self::get_object_reader) or
    /// [`head_object`](Self::head_object).
    async fn get_object_range_reader(
        &self,
        key: &str,
        start: u64,
        len: u64,
    ) -> anyhow::Result<Option<Box<dyn AsyncRead + Send + Unpin>>>;

    /// List all objects (files) under a prefix. Returns `(key, size, last_modified_unix)`.
    async fn list_objects(&self, prefix: &str) -> anyhow::Result<Vec<ObjectMeta>>;
    /// Read the full content of an object. Returns `None` if not found.
    ///
    /// Prefer [`get_object_reader`](Self::get_object_reader) for HTTP responses —
    /// this buffers the WHOLE object in memory, which is O(file size) and unusable
    /// for the multi-GiB files Telegram allows.
    async fn get_object(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>>;
    /// Write an object. Creates parent directories as needed.
    ///
    /// Prefer [`put_object_writer`](Self::put_object_writer) for HTTP uploads — this
    /// takes the WHOLE body as one `Vec<u8>` (O(file size) memory).
    async fn put_object(&self, key: &str, data: Vec<u8>) -> anyhow::Result<()>;

    /// Open an object for **streaming** read — no whole-file buffering. `None` if not
    /// found. Returns the reader plus the object's size **taken from the same opened
    /// handle** (`fstat`, not a second path lookup), so a caller setting
    /// `Content-Length` cannot disagree with the bytes actually streamed even if the
    /// path is mutated concurrently. Wrap the reader (e.g. `ReaderStream`) for an HTTP
    /// body with O(chunk) memory. The default buffers via [`get_object`](Self::get_object)
    /// for back-compat; real (filesystem-backed) impls override it to truly stream.
    async fn get_object_reader(
        &self,
        key: &str,
    ) -> anyhow::Result<Option<(Box<dyn AsyncRead + Send + Unpin>, u64)>> {
        Ok(self.get_object(key).await?.map(|v| {
            let len = v.len() as u64;
            (
                Box::new(std::io::Cursor::new(v)) as Box<dyn AsyncRead + Send + Unpin>,
                len,
            )
        }))
    }

    /// Open an object for **streaming** write, creating parent directories. The caller
    /// writes the request body into the returned writer and MUST call `shutdown()` to
    /// flush/finalize. O(chunk) memory — no whole-body buffering and no artificial
    /// size cap (Telegram's per-file ceiling, not RAM, is the limit).
    ///
    /// Prefer the free [`stream_into_object`] helper for HTTP uploads: writing
    /// directly to `key` TRUNCATES any existing object up front, so a failed/cancelled
    /// upload would leave a partial file and destroy the prior good copy. The helper
    /// writes to a temp key and renames over `key` only on success.
    async fn put_object_writer(
        &self,
        key: &str,
    ) -> anyhow::Result<Box<dyn AsyncWrite + Send + Unpin>>;

    /// Stream `reader` into `key` and FORCE it durable before returning. On a
    /// teagarden FUSE mount the upload otherwise happens on the async `release`
    /// AFTER close, so `put_object_writer` + `shutdown()` returns before the bytes
    /// are on Telegram — an immediate read can miss them and a crash loses them.
    /// This path `fsync`s the file so the data is committed (uploaded) before the
    /// call returns: a gateway PUT that reports success is durable and immediately
    /// readable. The default is the non-durable writer path (for in-memory test
    /// impls); the FUSE-backed impl overrides it with an `fsync`/`sync_all`.
    async fn put_object_durable(
        &self,
        key: &str,
        reader: &mut (dyn AsyncRead + Unpin + Send),
    ) -> anyhow::Result<()> {
        use tokio::io::AsyncWriteExt;
        let mut w = self.put_object_writer(key).await?;
        tokio::io::copy(reader, &mut w).await?;
        w.shutdown().await?;
        Ok(())
    }

    /// Atomically move `from` onto `to` within the volume (same-filesystem rename).
    /// Used to publish a streamed upload from its temp key only once fully written.
    async fn rename_object(&self, from: &str, to: &str) -> anyhow::Result<()>;
    /// Delete an object. Returns `Ok(())` if already absent.
    async fn delete_object(&self, key: &str) -> anyhow::Result<()>;
    /// Object metadata (size, last_modified). Returns `None` if not found.
    async fn head_object(&self, key: &str) -> anyhow::Result<Option<ObjectMeta>>;
}

/// Stream an `AsyncRead` into `key` **atomically**: write to a unique temp key, then
/// rename over the destination only once the whole body is written. A direct
/// `put_object_writer(key)` truncates any existing object up front, so a failed or
/// cancelled upload (a routine client disconnect) would leave a partial file and
/// destroy the prior good copy; this helper preserves the old "failed upload = no-op"
/// guarantee. The temp object is removed on any error. O(chunk) memory throughout.
pub async fn stream_into_object(
    volume: &dyn VolumeHandle,
    key: &str,
    reader: &mut (dyn AsyncRead + Unpin + Send),
) -> anyhow::Result<()> {
    let tmp_key = format!("{key}.part.{}", uuid::Uuid::new_v4());
    // Durable write: the bytes are fsync'd (uploaded to Telegram) before this
    // returns, so the rename publishes an object that is immediately readable and
    // crash-durable — not one whose async upload is still in flight.
    match volume.put_object_durable(&tmp_key, reader).await {
        Ok(()) => {
            if let Err(e) = volume.rename_object(&tmp_key, key).await {
                let _ = volume.delete_object(&tmp_key).await;
                return Err(e);
            }
            Ok(())
        }
        Err(e) => {
            // Best-effort cleanup of the partial temp object.
            let _ = volume.delete_object(&tmp_key).await;
            Err(e)
        }
    }
}

#[cfg(target_os = "linux")]
pub use crate::local_volume::LocalFsVolumeHandle;
