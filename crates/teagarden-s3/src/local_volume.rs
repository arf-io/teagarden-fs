//! `LocalFsVolumeHandle`: a [`VolumeHandle`] over a directory (normally the mount
//! point of a teagarden FUSE volume), resolved race-free with `fs_safe`.
//! Linux only.

use std::num::NonZeroUsize;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use lru::LruCache;
use teagarden_core::fs_safe::{self, OpenMode};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::volume::{BucketDelete, ObjectMeta, VolumeHandle};
use chrono::{DateTime, Utc};

/// Upper bound on the ETag cache so a pathological bucket cannot exhaust memory.
/// The LRU evicts the least-recently-used entry past this, keeping the hot
/// working set cached. Buckets larger than this re-read cold objects' bodies to
/// recompute their ETag on listing (documented in docs/S3_COMPATIBILITY.md).
const ETAG_CACHE_CAP: usize = 100_000;

// ---------------------------------------------------------------------------
// LocalFsVolumeHandle — talks to the teagarden FUSE mount at a local path
// ---------------------------------------------------------------------------

/// `VolumeHandle` implementation that reads/writes from a local directory.
///
/// In production this is the teagarden FUSE mount point.  The gateway sends
/// normal filesystem calls; teagarden encrypts them transparently and stores
/// the blocks on Telegram.
pub struct LocalFsVolumeHandle {
    root: std::path::PathBuf,
    /// A pinned `O_PATH` fd to the volume root. Every op resolves its key beneath
    /// this with `openat2(RESOLVE_BENEATH)` and acts by fd, so a swapped/escaping
    /// symlink cannot redirect a read or write outside the volume (TOCTOU-closed).
    /// See `teagarden_core::fs_safe`.
    root_dir: std::sync::Arc<teagarden_core::fs_safe::RootDir>,
    /// Content-ETag cache keyed by absolute path → (mtime, size, etag).
    ///
    /// Computing an object's ETag (SHA-256 of its content) requires reading the
    /// whole body. Listing a bucket must not re-read every object on every page,
    /// so the ETag is cached and invalidated by (mtime, size): `put_object`
    /// populates it for free (it already holds the bytes), and `list_objects` /
    /// `head_object` read the body only on a cache miss (e.g. an object created
    /// out-of-band). This turns paginated listing from O(objects × pages) body
    /// reads into metadata-only lookups. A bounded LRU keeps memory capped and
    /// evicts stale entries (deleted objects) naturally.
    etag_cache: Mutex<LruCache<PathBuf, (SystemTime, u64, String)>>,
}

impl LocalFsVolumeHandle {
    /// Create a handle rooted at `mount_path` (typically the teagarden FUSE
    /// mount point), pinning an `O_PATH` fd for race-free resolution and
    /// initializing the bounded ETag cache. Panics if the root cannot be opened
    /// (fatal misconfiguration); use [`Self::try_new`] to handle that.
    pub fn new(mount_path: impl Into<std::path::PathBuf>) -> Self {
        Self::try_new(mount_path).expect("volume root must be an openable directory")
    }

    /// Fallible constructor: errors if the volume root cannot be opened.
    pub fn try_new(mount_path: impl Into<std::path::PathBuf>) -> anyhow::Result<Self> {
        let root = mount_path.into();
        let root_dir = std::sync::Arc::new(teagarden_core::fs_safe::RootDir::open(&root)?);
        let cap = NonZeroUsize::new(ETAG_CACHE_CAP).expect("ETAG_CACHE_CAP > 0");
        Ok(Self {
            root,
            root_dir,
            etag_cache: Mutex::new(LruCache::new(cap)),
        })
    }

    /// Return the cached ETag for `path` if it matches the current `(mtime, size)`.
    fn cached_etag(&self, path: &Path, mtime: SystemTime, size: u64) -> Option<String> {
        let mut cache = self.etag_cache.lock().unwrap();
        match cache.get(path) {
            Some((m, s, etag)) if *m == mtime && *s == size => Some(etag.clone()),
            _ => None,
        }
    }

    /// Store `etag` for `path` under its `(mtime, size)` validity tag, evicting
    /// the least-recently-used entry when the cache is full.
    fn store_etag(&self, path: &Path, mtime: SystemTime, size: u64, etag: &str) {
        let mut cache = self.etag_cache.lock().unwrap();
        cache.put(path.to_path_buf(), (mtime, size, etag.to_string()));
    }

    /// Drop a path's cached ETag (called when the object is deleted).
    fn forget_etag(&self, path: &Path) {
        self.etag_cache.lock().unwrap().pop(path);
    }

    /// Resolve the ETag for the object at `rel`, using the cache and reading the
    /// body (race-free, by fd) only on a miss. `mtime`/`size` come from an
    /// already-performed `meta_beneath()`.
    async fn etag_for(&self, rel: &Path, mtime: SystemTime, size: u64) -> anyhow::Result<String> {
        let cache_key = self.root.join(rel);
        if let Some(etag) = self.cached_etag(&cache_key, mtime, size) {
            return Ok(etag);
        }
        let data = self.read_all(rel)?;
        let etag = sha256_hex(&data);
        self.store_etag(&cache_key, mtime, size, &etag);
        Ok(etag)
    }

    /// Resolve an object key to a volume-RELATIVE path. Sanitises the key so it
    /// cannot escape via `..`/empty/absolute components; the resulting path is
    /// always resolved beneath the root fd with `RESOLVE_BENEATH` by the caller.
    fn resolve(&self, key: &str) -> std::path::PathBuf {
        let key = key.trim_start_matches('/');
        key.split('/')
            .filter(|seg| !seg.is_empty() && *seg != "..")
            .collect()
    }

    /// The absolute path for a relative key (used only as an ETag-cache identifier
    /// and to derive returned key strings — never opened by pathname).
    fn abs(&self, rel: &Path) -> PathBuf {
        self.root.join(rel)
    }

    /// Read an object's full body via a fd resolved beneath the root.
    fn read_all(&self, rel: &Path) -> std::io::Result<Vec<u8>> {
        use std::io::Read;
        let fd = self
            .root_dir
            .open_beneath(rel, teagarden_core::fs_safe::OpenMode::Read)?;
        let mut f = std::fs::File::from(fd);
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }

    /// Ensure the parent directories of a relative key exist, race-free
    /// (`mkdir_p` walks components and refuses any escaping-symlink component).
    fn ensure_parent(&self, rel: &Path) -> std::io::Result<()> {
        if let Some(parent) = rel.parent() {
            if !parent.as_os_str().is_empty() {
                self.root_dir.mkdir_p(parent)?;
            }
        }
        Ok(())
    }

    /// Recursively collect the relative paths of all regular files beneath
    /// `start_rel`, resolving every directory and entry beneath the root fd so
    /// no symlink can redirect the walk outside the volume.
    fn walk_files(&self, start_rel: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
        for name in self.root_dir.read_dir_names(start_rel)? {
            let child = start_rel.join(&name);
            // lstat (no follow): matches the old `entry.file_type()` walk, which
            // did not traverse symlinks — a symlink is neither dir nor file, so it
            // is skipped (not listed as an object, not recursed into). This keeps
            // a symlink from smuggling its target into the object namespace.
            let meta = match self.root_dir.lmeta_beneath(&child) {
                Ok(m) => m,
                Err(_) => continue, // escaping/vanished entry — skip
            };
            if meta.is_dir {
                self.walk_files(&child, out)?;
            } else if meta.is_file {
                out.push(child);
            }
        }
        Ok(())
    }
}

/// Compute hex-encoded SHA-256 of `data`.
fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(data);
    hex::encode(digest)
}

/// Classify an `io::Error` from a race-free `fs_safe` op: `None` when the object
/// is simply absent (ENOENT), `Some(err)` for a real failure — including a
/// RESOLVE_BENEATH escape refusal (EXDEV/ELOOP), which must fail loud.
fn absent_or_err(e: std::io::Error) -> Option<anyhow::Error> {
    if e.kind() == std::io::ErrorKind::NotFound {
        None
    } else {
        Some(e.into())
    }
}

/// A bucket name must be one real path component: not empty, not `.`/`..`, no
/// separator or NUL, and not hidden (a leading `.` is how the volume keeps its own
/// files, and S3 bucket names cannot start with one).
fn plain_bucket_component(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

impl LocalFsVolumeHandle {
    /// Remove, depth first, every directory below `rel` that holds no file, symlink
    /// or other entry, leaving `rel` itself. A directory with anything else in it
    /// (at any depth) is kept, and so is its path. Every step resolves beneath the
    /// root, so a symlink swapped in during the walk cannot redirect it.
    fn prune_empty_dirs(&self, rel: &Path) -> anyhow::Result<()> {
        for entry in self.root_dir.read_dir_names(rel)? {
            let child = rel.join(&entry);
            let meta = match self.root_dir.lmeta_beneath(&child) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !meta.is_dir {
                continue;
            }
            self.prune_empty_dirs(&child)?;
            let (parent, leaf) = self.root_dir.parent_and_name(&child)?;
            match fs_safe::unlinkat(parent.as_raw_fd(), leaf, true) {
                Ok(()) => {}
                // Not empty after all (it holds an object) or already gone.
                Err(e)
                    if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY) | Some(libc::EEXIST))
                        || e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl VolumeHandle for LocalFsVolumeHandle {
    async fn list_buckets(&self) -> anyhow::Result<Vec<(String, DateTime<Utc>)>> {
        let mut out = Vec::new();
        for name in self.root_dir.read_dir_names(Path::new(""))? {
            let Some(name) = name.to_str().map(str::to_owned) else {
                continue; // not UTF-8: cannot be named in an S3 request
            };
            if !plain_bucket_component(&name) {
                continue;
            }
            // lstat: a symlink at the root is not a bucket.
            match self.root_dir.lmeta_beneath(Path::new(&name)) {
                Ok(m) if m.is_dir => out.push((name, m.mtime.into())),
                _ => {}
            }
        }
        out.sort();
        Ok(out)
    }

    async fn bucket_exists(&self, name: &str) -> anyhow::Result<bool> {
        if !plain_bucket_component(name) {
            return Ok(false);
        }
        match self.root_dir.lmeta_beneath(Path::new(name)) {
            Ok(m) => Ok(m.is_dir),
            Err(e) => match absent_or_err(e) {
                None => Ok(false),
                Some(err) => Err(err),
            },
        }
    }

    async fn create_bucket(&self, name: &str) -> anyhow::Result<()> {
        anyhow::ensure!(plain_bucket_component(name), "not a bucket name: {name:?}");
        let (parent, leaf) = self.root_dir.parent_and_name(Path::new(name))?;
        match fs_safe::mkdirat(parent.as_raw_fd(), leaf, 0o755) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Fine only if what is there is a directory, not a file.
                anyhow::ensure!(
                    self.bucket_exists(name).await?,
                    "{name:?} exists and is not a bucket"
                );
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn delete_bucket(&self, name: &str) -> anyhow::Result<BucketDelete> {
        if !self.bucket_exists(name).await? {
            return Ok(BucketDelete::Missing);
        }
        // S3 has no directories: "a/b.txt" being deleted leaves no "a". Here the keys
        // are paths, so the directories an object lived in stay behind. A bucket
        // that holds no objects is empty whatever empty directories remain, so
        // remove those first; anything that is not a directory stops the removal.
        self.prune_empty_dirs(Path::new(name))?;
        let (parent, leaf) = self.root_dir.parent_and_name(Path::new(name))?;
        match fs_safe::unlinkat(parent.as_raw_fd(), leaf, true) {
            Ok(()) => Ok(BucketDelete::Deleted),
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY) | Some(libc::EEXIST)) => {
                Ok(BucketDelete::NotEmpty)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BucketDelete::Missing),
            Err(e) => Err(e.into()),
        }
    }

    async fn get_object_range_reader(
        &self,
        key: &str,
        start: u64,
        len: u64,
    ) -> anyhow::Result<Option<Box<dyn AsyncRead + Send + Unpin>>> {
        use std::io::Seek;
        use tokio::io::AsyncReadExt;
        let rel = self.resolve(key);
        match self.root_dir.open_beneath(&rel, OpenMode::Read) {
            Ok(fd) => {
                let mut f = std::fs::File::from(fd);
                f.seek(std::io::SeekFrom::Start(start))?;
                let f = tokio::fs::File::from_std(f);
                Ok(Some(Box::new(f.take(len))))
            }
            Err(e) => match absent_or_err(e) {
                None => Ok(None),
                Some(err) => Err(err),
            },
        }
    }

    async fn list_objects(&self, prefix: &str) -> anyhow::Result<Vec<ObjectMeta>> {
        // resolve() strips `..`/absolute so the start stays a volume-relative path.
        let start_rel = if prefix.is_empty() {
            PathBuf::new()
        } else {
            self.resolve(prefix.trim_end_matches('/'))
        };

        // Stat the start beneath the root. Absent (or an escape) → empty list.
        let meta_start = match self.root_dir.meta_beneath(&start_rel) {
            Ok(m) => m,
            Err(_) => return Ok(vec![]),
        };

        // A prefix that names a single file lists just that file.
        if meta_start.is_file {
            let key = start_rel.to_string_lossy().replace('\\', "/");
            let etag = self
                .etag_for(&start_rel, meta_start.mtime, meta_start.size)
                .await?;
            return Ok(vec![ObjectMeta {
                key,
                size: meta_start.size,
                last_modified: meta_start.mtime.into(),
                etag,
            }]);
        }

        let mut rel_paths = Vec::new();
        self.walk_files(&start_rel, &mut rel_paths)?;

        let prefix_filter = prefix.trim_start_matches('/');
        let mut out = Vec::with_capacity(rel_paths.len());
        for rel in rel_paths {
            let key = rel.to_string_lossy().replace('\\', "/");
            if !prefix_filter.is_empty() && !key.starts_with(prefix_filter) {
                continue;
            }
            let meta = match self.root_dir.meta_beneath(&rel) {
                Ok(m) => m,
                Err(_) => continue,
            };
            // Cache hit (the common case after a PUT) avoids reading the body.
            let etag = self.etag_for(&rel, meta.mtime, meta.size).await?;
            out.push(ObjectMeta {
                key,
                size: meta.size,
                last_modified: meta.mtime.into(),
                etag,
            });
        }
        Ok(out)
    }

    async fn get_object(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let rel = self.resolve(key);
        match self.read_all(&rel) {
            Ok(data) => Ok(Some(data)),
            Err(e) => match absent_or_err(e) {
                None => Ok(None),
                Some(err) => Err(err),
            },
        }
    }

    async fn put_object(&self, key: &str, data: Vec<u8>) -> anyhow::Result<()> {
        use std::io::Write;
        let rel = self.resolve(key);
        // Create intermediate dirs race-free (mkdir_p refuses escaping symlinks),
        // then open+truncate the target beneath the root. RESOLVE_BENEATH refuses
        // a final escaping symlink, so no write can land outside the volume — the
        // old canonicalize-then-write TOCTOU is gone.
        self.ensure_parent(&rel)?;
        let etag = sha256_hex(&data);
        let size = data.len() as u64;
        {
            let fd = self
                .root_dir
                .open_beneath(&rel, OpenMode::CreateWrite(0o644))?;
            let mut f = std::fs::File::from(fd);
            f.set_len(0)?; // overwrite semantics (CreateWrite does not truncate)
            f.write_all(&data)?;
        }
        // Populate the ETag cache for free (validity tagged by the file's mtime/size).
        if let Ok(meta) = self.root_dir.meta_beneath(&rel) {
            self.store_etag(&self.abs(&rel), meta.mtime, size, &etag);
        }
        Ok(())
    }

    async fn get_object_reader(
        &self,
        key: &str,
    ) -> anyhow::Result<Option<(Box<dyn AsyncRead + Send + Unpin>, u64)>> {
        let rel = self.resolve(key);
        // Stream straight off the (FUSE-mounted) file via a fd resolved beneath
        // the root. Size comes from the SAME handle (fstat) so Content-Length
        // matches the streamed bytes.
        match self.root_dir.open_beneath(&rel, OpenMode::Read) {
            Ok(fd) => {
                let size = fs_safe::fmeta(fd.as_raw_fd())?.size;
                let f = tokio::fs::File::from_std(std::fs::File::from(fd));
                Ok(Some((
                    Box::new(f) as Box<dyn AsyncRead + Send + Unpin>,
                    size,
                )))
            }
            Err(e) => match absent_or_err(e) {
                None => Ok(None),
                Some(err) => Err(err),
            },
        }
    }

    async fn put_object_writer(
        &self,
        key: &str,
    ) -> anyhow::Result<Box<dyn AsyncWrite + Send + Unpin>> {
        let rel = self.resolve(key);
        self.ensure_parent(&rel)?;
        // Streaming write: the caller pumps the body and shuts down to finalize.
        // The ETag cache is NOT populated here (we never see the whole body) — a
        // later LIST/HEAD recomputes it on demand, as for cold objects.
        self.forget_etag(&self.abs(&rel));
        let fd = self
            .root_dir
            .open_beneath(&rel, OpenMode::CreateWrite(0o644))?;
        let sf = std::fs::File::from(fd);
        sf.set_len(0)?; // File::create-equivalent truncate
        let f = tokio::fs::File::from_std(sf);
        Ok(Box::new(f) as Box<dyn AsyncWrite + Send + Unpin>)
    }

    async fn put_object_durable(
        &self,
        key: &str,
        reader: &mut (dyn AsyncRead + Unpin + Send),
    ) -> anyhow::Result<()> {
        let rel = self.resolve(key);
        self.ensure_parent(&rel)?;
        self.forget_etag(&self.abs(&rel));
        let fd = self
            .root_dir
            .open_beneath(&rel, OpenMode::CreateWrite(0o644))?;
        let sf = std::fs::File::from(fd);
        sf.set_len(0)?;
        let mut f = tokio::fs::File::from_std(sf);
        tokio::io::copy(reader, &mut f).await?;
        // fsync: on a teagarden FUSE mount this forces the block upload + manifest
        // to commit (the FUSE fsync handler blocks until the data lands on Telegram),
        // so the object is durable and immediately readable before we return.
        f.sync_all().await?;
        Ok(())
    }

    async fn rename_object(&self, from: &str, to: &str) -> anyhow::Result<()> {
        let from_rel = self.resolve(from);
        let to_rel = self.resolve(to);
        self.ensure_parent(&to_rel)?;
        self.forget_etag(&self.abs(&from_rel));
        self.forget_etag(&self.abs(&to_rel));
        // renameat between parent dir fds resolved beneath the root — neither
        // endpoint can be redirected outside the volume by a swapped symlink.
        let (fp, fleaf) = self.root_dir.parent_and_name(&from_rel)?;
        let (tp, tleaf) = self.root_dir.parent_and_name(&to_rel)?;
        fs_safe::renameat(fp.as_raw_fd(), fleaf, tp.as_raw_fd(), tleaf)?;
        Ok(())
    }

    async fn delete_object(&self, key: &str) -> anyhow::Result<()> {
        let rel = self.resolve(key);
        // Absent → idempotent success; an escape refusal surfaces as an error.
        match self.root_dir.meta_beneath(&rel) {
            Ok(_) => {}
            Err(e) => {
                return match absent_or_err(e) {
                    None => Ok(()),
                    Some(err) => Err(err),
                }
            }
        }
        self.forget_etag(&self.abs(&rel));
        let (parent_fd, leaf) = self.root_dir.parent_and_name(&rel)?;
        // S3 objects are files; unlink as a file. A concurrent delete (ENOENT)
        // stays idempotent.
        match fs_safe::unlinkat(parent_fd.as_raw_fd(), leaf, false) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn head_object(&self, key: &str) -> anyhow::Result<Option<ObjectMeta>> {
        let rel = self.resolve(key);
        let meta = match self.root_dir.meta_beneath(&rel) {
            Ok(m) => m,
            Err(e) => {
                return match absent_or_err(e) {
                    None => Ok(None),
                    Some(err) => Err(err),
                }
            }
        };
        if !meta.is_file {
            return Ok(None);
        }
        let etag = self.etag_for(&rel, meta.mtime, meta.size).await?;
        Ok(Some(ObjectMeta {
            key: key.to_string(),
            size: meta.size,
            last_modified: meta.mtime.into(),
            etag,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::stream_into_object;
    use tempfile::TempDir;

    /// Create a `LocalFsVolumeHandle` backed by a fresh temporary directory.
    fn make_vol() -> (TempDir, LocalFsVolumeHandle) {
        let dir = TempDir::new().expect("tempdir");
        let vol = LocalFsVolumeHandle::new(dir.path());
        (dir, vol)
    }

    #[tokio::test]
    async fn dot_and_dotdot_and_separators_are_never_buckets() {
        let (dir, vol) = make_vol();
        std::fs::create_dir(dir.path().join("real-bucket")).unwrap();
        for name in ["", ".", "..", "a/b", "../x", ".hidden", "real-bucket/sub"] {
            assert!(!vol.bucket_exists(name).await.unwrap(), "{name:?}");
            assert_eq!(
                vol.delete_bucket(name).await.unwrap(),
                BucketDelete::Missing,
                "{name:?}"
            );
            assert!(vol.create_bucket(name).await.is_err(), "{name:?}");
        }
        assert!(dir.path().is_dir());
        assert!(dir.path().join("real-bucket").is_dir());
        assert!(vol.bucket_exists("real-bucket").await.unwrap());
    }

    #[tokio::test]
    async fn a_symlink_or_a_file_at_the_root_is_not_a_bucket() {
        let (dir, vol) = make_vol();
        std::fs::write(dir.path().join("file"), b"x").unwrap();
        std::os::unix::fs::symlink("/", dir.path().join("link")).unwrap();
        assert!(!vol.bucket_exists("file").await.unwrap());
        assert!(!vol.bucket_exists("link").await.unwrap());
        assert!(vol.list_buckets().await.unwrap().is_empty());
        assert_eq!(
            vol.delete_bucket("link").await.unwrap(),
            BucketDelete::Missing
        );
        assert!(dir.path().join("link").exists());
    }

    #[tokio::test]
    async fn put_then_get_returns_same_bytes() {
        let (_dir, vol) = make_vol();
        let payload = b"hello teagarden-s3".to_vec();
        vol.put_object("foo/bar.bin", payload.clone())
            .await
            .unwrap();
        let got = vol.get_object("foo/bar.bin").await.unwrap();
        assert_eq!(got, Some(payload));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn put_object_through_in_root_symlink_cannot_create_dirs_outside_root() {
        // An attacker who can place an in-root symlink pointing outside the
        // volume (e.g. via another gateway) must not be able to make an S3 PUT
        // materialise directories or files outside the root.
        let outside = TempDir::new().unwrap();
        let (_dir, vol) = make_vol();
        // root/escape -> outside
        std::os::unix::fs::symlink(outside.path(), vol.root.join("escape")).unwrap();
        let res = vol
            .put_object("escape/deep/evil.txt", b"pwn".to_vec())
            .await;
        assert!(
            res.is_err(),
            "put through escaping symlink must be rejected"
        );
        // Nothing was written outside the root.
        assert!(!outside.path().join("deep/evil.txt").exists());
    }

    #[tokio::test]
    async fn delete_object_removes_file() {
        let (_dir, vol) = make_vol();
        vol.put_object("to-delete.txt", b"bye".to_vec())
            .await
            .unwrap();
        vol.delete_object("to-delete.txt").await.unwrap();
        let got = vol.get_object("to-delete.txt").await.unwrap();
        assert_eq!(got, None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_and_delete_through_escaping_symlink_cannot_touch_outside() {
        // An in-root symlink to a file OUTSIDE the volume must not let a GET read
        // it nor a DELETE remove it — RESOLVE_BENEATH refuses to follow it out.
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"top-secret").unwrap();

        let (_dir, vol) = make_vol();
        std::os::unix::fs::symlink(&secret, vol.root.join("leak")).unwrap();

        // GET must fail loud (escape), never returning the outside bytes.
        let got = vol.get_object("leak").await;
        assert!(
            got.is_err(),
            "get through an escaping symlink must be refused, got {got:?}"
        );
        // DELETE must fail loud and leave the outside file intact.
        let del = vol.delete_object("leak").await;
        assert!(del.is_err(), "delete through an escaping symlink must fail");
        assert_eq!(std::fs::read(&secret).unwrap(), b"top-secret");
    }

    #[tokio::test]
    async fn delete_object_idempotent_for_missing_key() {
        let (_dir, vol) = make_vol();
        // Deleting a non-existent key must not return an error.
        vol.delete_object("does-not-exist.txt").await.unwrap();
    }

    #[tokio::test]
    async fn head_object_returns_correct_size_and_etag() {
        let (_dir, vol) = make_vol();
        let data = b"size-and-etag".to_vec();
        vol.put_object("meta.bin", data.clone()).await.unwrap();
        let meta = vol
            .head_object("meta.bin")
            .await
            .unwrap()
            .expect("meta present");
        assert_eq!(meta.size, data.len() as u64);
        // Etag is hex SHA-256 — verify it is non-empty and 64 hex chars.
        assert_eq!(meta.etag.len(), 64);
        assert!(meta.etag.chars().all(|c| c.is_ascii_hexdigit()));
        // Etag is deterministic: two heads of identical content share an etag.
        vol.put_object("meta2.bin", data.clone()).await.unwrap();
        let meta2 = vol
            .head_object("meta2.bin")
            .await
            .unwrap()
            .expect("meta2 present");
        assert_eq!(meta.etag, meta2.etag);
    }

    #[tokio::test]
    async fn head_object_missing_key_returns_none() {
        let (_dir, vol) = make_vol();
        let meta = vol.head_object("ghost.bin").await.unwrap();
        assert!(meta.is_none());
    }

    #[tokio::test]
    async fn get_object_missing_key_returns_none() {
        let (_dir, vol) = make_vol();
        let got = vol.get_object("no-such-key").await.unwrap();
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn list_objects_returns_entries() {
        let (_dir, vol) = make_vol();
        vol.put_object("dir/a.txt", b"a".to_vec()).await.unwrap();
        vol.put_object("dir/b.txt", b"b".to_vec()).await.unwrap();
        let entries = vol.list_objects("dir").await.unwrap();
        assert_eq!(entries.len(), 2);
        let mut keys: Vec<_> = entries.iter().map(|e| e.key.as_str()).collect();
        keys.sort();
        assert_eq!(keys, ["dir/a.txt", "dir/b.txt"]);
    }

    #[tokio::test]
    async fn list_objects_empty_dir_returns_empty_vec() {
        let (dir, vol) = make_vol();
        // Create an empty subdirectory so the prefix resolves to a directory.
        tokio::fs::create_dir(dir.path().join("empty-bucket"))
            .await
            .unwrap();
        let entries = vol.list_objects("empty-bucket").await.unwrap();
        assert!(entries.is_empty());
    }

    #[tokio::test]
    async fn list_objects_missing_prefix_returns_empty_vec() {
        let (_dir, vol) = make_vol();
        let entries = vol.list_objects("nonexistent-prefix").await.unwrap();
        assert!(entries.is_empty());
    }

    #[tokio::test]
    async fn put_object_creates_nested_directories() {
        let (_dir, vol) = make_vol();
        vol.put_object("deep/nested/path/file.dat", b"nested".to_vec())
            .await
            .unwrap();
        let got = vol.get_object("deep/nested/path/file.dat").await.unwrap();
        assert_eq!(got, Some(b"nested".to_vec()));
    }

    #[tokio::test]
    async fn path_traversal_is_rejected() {
        let (_dir, vol) = make_vol();
        vol.put_object("safe.txt", b"safe".to_vec()).await.unwrap();
        // An attempted traversal must not escape the root — it will resolve to
        // a path inside the volume root rather than an arbitrary filesystem path.
        let got = vol.get_object("../safe.txt").await.unwrap();
        // Either None (file not found at sanitised path) or Some — but crucially
        // no error and no access to the real parent directory.
        let _ = got; // We just assert no panic and no error propagation.
    }

    #[tokio::test]
    async fn overwrite_object_replaces_content() {
        let (_dir, vol) = make_vol();
        vol.put_object("overwrite.txt", b"v1".to_vec())
            .await
            .unwrap();
        vol.put_object("overwrite.txt", b"v2".to_vec())
            .await
            .unwrap();
        let got = vol.get_object("overwrite.txt").await.unwrap();
        assert_eq!(got, Some(b"v2".to_vec()));
    }

    #[tokio::test]
    async fn stream_into_object_durable_round_trips_and_publishes_atomically() {
        // #39 regression: a streamed gateway upload must be committed + readable as
        // soon as it returns (put_object_durable fsyncs — on a real FUSE mount that
        // forces the Telegram upload before returning, closing the read-after-write
        // + durability gap), and the temp ".part." key must be renamed away, never
        // left behind on success.
        let (_dir, vol) = make_vol();
        let payload = b"gateway durable round-trip payload".to_vec();
        let mut reader: &[u8] = &payload;
        stream_into_object(&vol, "dir/obj.bin", &mut reader)
            .await
            .unwrap();
        assert_eq!(vol.get_object("dir/obj.bin").await.unwrap(), Some(payload));
        let leftover = vol
            .list_objects("")
            .await
            .unwrap()
            .into_iter()
            .filter(|o| o.key.contains(".part."))
            .count();
        assert_eq!(
            leftover, 0,
            "temp .part. key must be renamed away, not leaked"
        );
    }

    #[tokio::test]
    async fn list_objects_size_matches_content() {
        let (_dir, vol) = make_vol();
        let data = vec![0u8; 1024];
        vol.put_object("bucket/sized.bin", data.clone())
            .await
            .unwrap();
        let entries = vol.list_objects("bucket").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].size, 1024);
    }

    /// The streaming write/read primitives round-trip a multi-MiB object without ever
    /// materializing the whole thing as one `Vec<u8>` (the buffering the portal/S3/web
    /// upload+download paths used to do). Also creates nested parents like `put_object`.
    #[tokio::test]
    async fn streaming_put_then_get_round_trips_large_object() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (_dir, vol) = make_vol();
        // 5 MiB of a recognizable pattern, written in chunks through the streaming
        // writer (no whole-body buffer on the caller side).
        let chunk = vec![0xABu8; 64 * 1024];
        let total = 5 * 1024 * 1024;
        let mut w = vol.put_object_writer("deep/nested/big.bin").await.unwrap();
        let mut written = 0;
        while written < total {
            w.write_all(&chunk).await.unwrap();
            written += chunk.len();
        }
        w.shutdown().await.unwrap();

        // Read back through the streaming reader; the size comes from the open handle.
        let (mut r, size) = vol
            .get_object_reader("deep/nested/big.bin")
            .await
            .unwrap()
            .expect("object exists");
        assert_eq!(
            size as usize, written,
            "reader size matches the open handle"
        );
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), written);
        assert!(got.iter().all(|&b| b == 0xAB));

        // A missing key yields None, not an error.
        assert!(vol.get_object_reader("nope.bin").await.unwrap().is_none());
    }

    /// `stream_into_object` publishes atomically: a successful stream replaces the
    /// destination, and (critically) it writes via a temp key + rename, so the
    /// destination is only ever the complete object — never a truncated partial.
    #[tokio::test]
    async fn stream_into_object_publishes_atomically_and_preserves_on_failure() {
        use tokio::io::AsyncReadExt;
        let (_dir, vol) = make_vol();

        // Seed a good object.
        vol.put_object("doc.bin", b"ORIGINAL-GOOD-CONTENT".to_vec())
            .await
            .unwrap();

        // Successful streamed overwrite.
        let new = vec![0x5Au8; 256 * 1024];
        let mut src = std::io::Cursor::new(new.clone());
        stream_into_object(&vol, "doc.bin", &mut src).await.unwrap();
        let (mut r, _) = vol.get_object_reader("doc.bin").await.unwrap().unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, new, "successful stream publishes the new content");

        // A failing reader must NOT destroy the existing object (the whole point of
        // the temp+rename): write good content first, then fail mid-stream.
        vol.put_object("keep.bin", b"DO-NOT-LOSE-ME".to_vec())
            .await
            .unwrap();
        let mut failing = FailingReader { left: 1024 };
        let err = stream_into_object(&vol, "keep.bin", &mut failing).await;
        assert!(err.is_err(), "a mid-stream read error propagates");
        let kept = vol.get_object("keep.bin").await.unwrap();
        assert_eq!(
            kept,
            Some(b"DO-NOT-LOSE-ME".to_vec()),
            "a failed streamed upload must leave the prior good object intact"
        );
        // The temp object was cleaned up.
        let leftover = vol.list_objects("").await.unwrap();
        assert!(
            !leftover.iter().any(|m| m.key.contains(".part.")),
            "temp object cleaned up on failure"
        );
    }

    /// An `AsyncRead` that yields some bytes then errors — to simulate a client
    /// disconnect mid-upload.
    struct FailingReader {
        left: usize,
    }
    impl tokio::io::AsyncRead for FailingReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.left == 0 {
                return std::task::Poll::Ready(Err(std::io::Error::other("simulated disconnect")));
            }
            let n = self.left.min(buf.remaining()).min(512);
            buf.initialize_unfilled_to(n);
            buf.advance(n);
            self.left -= n;
            std::task::Poll::Ready(Ok(()))
        }
    }
}
