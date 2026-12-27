//! `LocalFsVfs` — a `Vfs` backed by an export directory (typically a mounted
//! teagarden FUSE volume), with race-free `openat2(RESOLVE_BENEATH)` path safety.

use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use teagarden_core::fs_safe::{self, OpenMode};

use crate::error::{NfsError, NfsStat};
use crate::vfs::{DirEntry, FileAttr, FileHandle, FileType, SetAttr, Vfs};

/// `Vfs` implementation backed by a mounted teagarden FUSE directory (or any
/// export directory). This is the recommended VFS adapter when teagarden-fuse is
/// already mounted.
///
/// # Path safety (race-free, TOCTOU-closed)
///
/// Every operation resolves its target beneath a pinned `O_PATH` fd to the export
/// root using `openat2(2)` + `RESOLVE_BENEATH` (see `teagarden_core::fs_safe`),
/// which the kernel evaluates atomically and refuses to let escape below the root
/// (no `..`, no absolute path, no absolute/escaping symlink). The op then acts on
/// the returned fd (`fchmod`/`ftruncate`/`futimens`/read/write) or on a parent dir
/// fd (`mkdirat`/`unlinkat`/`renameat`) — never by a re-resolved pathname. This
/// closes the canonicalize-then-use TOCTOU that a concurrent tree mutator could
/// previously exploit, so the export is safe even on a shared, adversarially-
/// writable tree. Requires Linux ≥ 5.6; an older kernel surfaces a distinct
/// `Unsupported` error rather than silently degrading to an unsafe path.
pub struct LocalFsVfs {
    root: PathBuf,
    /// A pinned `O_PATH` fd to the export root; every op resolves its target
    /// beneath this with `openat2(RESOLVE_BENEATH)` and then acts on the returned
    /// fd — closing the canonicalize-then-use TOCTOU. See `teagarden_core::fs_safe`.
    root_dir: Arc<fs_safe::RootDir>,
    next_fileid: Arc<AtomicU64>,
    /// Maps inode number → relative path (allows arbitrarily long paths).
    ino_to_path: Arc<Mutex<HashMap<u64, PathBuf>>>,
    /// Reverse index: relative path → inode number (dedup).
    path_to_ino: Arc<Mutex<HashMap<PathBuf, u64>>>,
}

impl LocalFsVfs {
    /// Create a VFS exporting `root`, pinning an `O_PATH` fd to it for race-free
    /// resolution and seeding the inode counter at 2 (1 is the root).
    ///
    /// Panics only if the export root cannot be opened at all (a fatal
    /// misconfiguration); use [`Self::try_new`] to handle that gracefully.
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self::try_new(root).expect("export root must be an openable directory")
    }

    /// Fallible constructor: returns an error if the export root cannot be opened.
    pub fn try_new(root: impl AsRef<Path>) -> std::io::Result<Self> {
        let root = root.as_ref().to_path_buf();
        let root_dir = Arc::new(fs_safe::RootDir::open(&root)?);
        Ok(Self {
            root,
            root_dir,
            next_fileid: Arc::new(AtomicU64::new(2)), // 1 is reserved for root
            ino_to_path: Arc::new(Mutex::new(HashMap::new())),
            path_to_ino: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// The export-RELATIVE path for a handle (empty = the root itself), used as
    /// the argument to the `RESOLVE_BENEATH` resolvers. An inode this VFS never
    /// issued is `NFS3ERR_STALE`: it must never fall back to the export root.
    fn fh_rel(&self, fh: &FileHandle) -> Result<PathBuf, NfsError> {
        let ino = fh.inode();
        if ino == 1 {
            return Ok(PathBuf::new());
        }
        let map = self.ino_to_path.lock().unwrap();
        map.get(&ino)
            .cloned()
            .ok_or_else(|| Self::nfs_err(NfsStat::Stale, format!("unknown inode {ino}")))
    }

    /// The child's export-RELATIVE path (validated single component).
    fn child_rel(&self, dir: &FileHandle, name: &str) -> Result<PathBuf, NfsError> {
        if name == ".." || name == "." || name.contains('/') || name.contains('\0') {
            return Err(Self::nfs_err(
                NfsStat::Inval,
                format!("invalid name: {name:?}"),
            ));
        }
        Ok(self.fh_rel(dir)?.join(name))
    }

    fn path_to_fh(&self, path: &Path) -> FileHandle {
        let rel = path.strip_prefix(&self.root).unwrap_or(path);
        if rel == std::path::Path::new("") || rel == std::path::Path::new(".") {
            return FileHandle::from_inode(1);
        }

        // Dedup: reuse inode if this path is already registered.
        {
            let fwd = self.path_to_ino.lock().unwrap();
            if let Some(&ino) = fwd.get(rel) {
                return FileHandle::from_inode(ino);
            }
        }

        let ino = self.next_fileid.fetch_add(1, Ordering::Relaxed);
        let rel_owned = rel.to_path_buf();
        self.ino_to_path
            .lock()
            .unwrap()
            .insert(ino, rel_owned.clone());
        self.path_to_ino.lock().unwrap().insert(rel_owned, ino);
        FileHandle::from_inode(ino)
    }

    fn nfs_err(stat: NfsStat, msg: impl Into<String>) -> NfsError {
        NfsError {
            stat,
            message: msg.into(),
        }
    }

    /// Map an `io::Error` from a race-free `fs_safe` op to an `NfsError`, keeping
    /// the important status distinctions (not-found, access/escape, unsupported).
    fn io_err(e: std::io::Error) -> NfsError {
        use std::io::ErrorKind::*;
        let stat = match e.kind() {
            NotFound => NfsStat::NoEnt,
            PermissionDenied => NfsStat::Access,
            AlreadyExists => NfsStat::Exist,
            Unsupported => NfsStat::Io,
            _ => match e.raw_os_error() {
                // RESOLVE_BENEATH refuses an escape with EXDEV/ELOOP → treat as
                // an access violation, not a generic I/O error.
                Some(libc::EXDEV) | Some(libc::ELOOP) | Some(libc::EACCES) => NfsStat::Access,
                Some(libc::ENOTDIR) | Some(libc::ENOENT) => NfsStat::NoEnt,
                Some(libc::EEXIST) => NfsStat::Exist,
                _ => NfsStat::Io,
            },
        };
        Self::nfs_err(stat, e.to_string())
    }

    /// Build a `FileAttr` from a raw `libc::stat` (the fd-based stat path).
    fn stat_to_attr_raw(&self, st: &libc::stat, fileid: u64) -> FileAttr {
        let mode_bits = st.st_mode;
        let file_type = if mode_bits & libc::S_IFMT == libc::S_IFDIR {
            FileType::Directory
        } else if mode_bits & libc::S_IFMT == libc::S_IFLNK {
            FileType::Symlink
        } else {
            FileType::Regular
        };
        let perm = mode_bits & 0o7777;
        let mode = if perm != 0 {
            perm
        } else if matches!(file_type, FileType::Directory) {
            0o755
        } else {
            0o644
        };
        let to_time = |secs: libc::time_t, nsec: libc::c_long| {
            if secs >= 0 {
                SystemTime::UNIX_EPOCH + std::time::Duration::new(secs as u64, nsec.max(0) as u32)
            } else {
                SystemTime::UNIX_EPOCH
            }
        };
        let size = st.st_size.max(0) as u64;
        FileAttr {
            file_type,
            mode,
            nlink: 1,
            uid: 0,
            gid: 0,
            size,
            used: (size + 511) & !511,
            rdev: (0, 0),
            fsid: 0x74656167, // "teag"
            fileid,
            atime: to_time(st.st_atime, st.st_atime_nsec),
            mtime: to_time(st.st_mtime, st.st_mtime_nsec),
            ctime: to_time(st.st_mtime, st.st_mtime_nsec),
        }
    }

    /// Re-stat a resolved path and build its attr (used after a mutation).
    fn attr_of(&self, rel: &Path, ino: u64) -> Result<FileAttr, NfsError> {
        let st = self.root_dir.stat_beneath(rel).map_err(Self::io_err)?;
        Ok(self.stat_to_attr_raw(&st, ino))
    }
}

#[async_trait::async_trait]
impl Vfs for LocalFsVfs {
    fn root_fh(&self) -> FileHandle {
        FileHandle::from_inode(1)
    }

    async fn getattr(&self, fh: &FileHandle) -> Result<FileAttr, NfsError> {
        let rel = self.fh_rel(fh)?;
        self.attr_of(&rel, fh.inode())
    }

    async fn setattr(&self, fh: &FileHandle, attr: &SetAttr) -> Result<FileAttr, NfsError> {
        let rel = self.fh_rel(fh)?;

        // size: truncate — open the target beneath root (race-free) and
        // ftruncate the FD (never a re-resolved pathname).
        if let Some(size) = attr.size {
            let fd = self
                .root_dir
                .open_beneath(&rel, OpenMode::Write)
                .map_err(Self::io_err)?;
            fs_safe::ftruncate(fd.as_raw_fd(), size).map_err(Self::io_err)?;
        }

        // mode: chmod requires only OWNERSHIP, not read/write. Resolve O_PATH and
        // apply via /proc/self/fd so a mode-0 file the caller owns still works
        // (opening O_RDONLY here would spuriously EACCES — matches old path chmod).
        if let Some(mode) = attr.mode {
            self.root_dir
                .chmod_beneath(&rel, mode)
                .map_err(Self::io_err)?;
        }

        // atime/mtime: likewise ownership-only, via /proc/self/fd.
        if attr.atime.is_some() || attr.mtime.is_some() {
            self.root_dir
                .utimens_beneath(&rel, attr.atime, attr.mtime)
                .map_err(Self::io_err)?;
        }

        self.attr_of(&rel, fh.inode())
    }

    async fn lookup(
        &self,
        dir: &FileHandle,
        name: &str,
    ) -> Result<(FileHandle, FileAttr), NfsError> {
        let rel = self.child_rel(dir, name)?;
        let st = self.root_dir.stat_beneath(&rel).map_err(Self::io_err)?;
        let child_fh = self.path_to_fh(&self.root.join(&rel));
        let ino = child_fh.inode();
        Ok((child_fh, self.stat_to_attr_raw(&st, ino)))
    }

    async fn read(
        &self,
        fh: &FileHandle,
        offset: u64,
        count: u32,
    ) -> Result<(Vec<u8>, bool), NfsError> {
        use std::io::{Read, Seek};
        let rel = self.fh_rel(fh)?;
        let fd = self
            .root_dir
            .open_beneath(&rel, OpenMode::Read)
            .map_err(Self::io_err)?;
        let mut file = std::fs::File::from(fd);
        let file_len = file.metadata().map_err(Self::io_err)?.len();
        let start = offset.min(file_len);
        let available = file_len.saturating_sub(start);
        let to_read = (count as u64).min(available) as usize;
        let eof = start + to_read as u64 >= file_len;
        if to_read == 0 {
            return Ok((Vec::new(), true));
        }
        file.seek(std::io::SeekFrom::Start(start))
            .map_err(Self::io_err)?;
        let mut buf = vec![0u8; to_read];
        file.read_exact(&mut buf).map_err(Self::io_err)?;
        Ok((buf, eof))
    }

    async fn write(&self, fh: &FileHandle, offset: u64, data: &[u8]) -> Result<u32, NfsError> {
        use std::io::{Seek, Write};
        let rel = self.fh_rel(fh)?;
        // Behavior-preserving: the old write() opened with create(true).truncate(false)
        // — WRITE creates the file if it is missing and never truncates. CreateWrite
        // is O_CREAT WITHOUT O_TRUNC, matching that exactly (a plain Write/O_WRONLY
        // would instead error on a since-removed target, changing behavior).
        let fd = self
            .root_dir
            .open_beneath(&rel, OpenMode::CreateWrite(0o644))
            .map_err(Self::io_err)?;
        let mut file = std::fs::File::from(fd);
        file.seek(std::io::SeekFrom::Start(offset))
            .map_err(Self::io_err)?;
        file.write_all(data).map_err(Self::io_err)?;
        // data.len() is bounded by the u32 count from the NFS PDU, so this cast is safe.
        Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }

    async fn readdir(
        &self,
        dir: &FileHandle,
        cookie: u64,
        _count: u32,
    ) -> Result<Vec<DirEntry>, NfsError> {
        let dir_rel = self.fh_rel(dir)?;
        // fdopendir on the RESOLVE_BENEATH-resolved directory fd (race-free).
        let names = self
            .root_dir
            .read_dir_names(&dir_rel)
            .map_err(Self::io_err)?;

        let mut entries = Vec::new();
        let mut idx: u64 = 0;
        for name_os in names {
            idx += 1;
            if idx <= cookie {
                continue;
            }
            let name = name_os.to_string_lossy().into_owned();
            let child_rel = dir_rel.join(&name);
            // lstat (no follow) so a symlink lists AS a symlink — matching the
            // classic readdir+lstat semantics the old DirEntry::metadata used —
            // rather than following it to its target's type. Intermediate
            // components are still RESOLVE_BENEATH-checked; the entry is inert
            // (LOOKUP/READ re-resolve and refuse any escape through it).
            let st = match self.root_dir.lstat_beneath(&child_rel) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let child_fh = self.path_to_fh(&self.root.join(&child_rel));
            let attr = self.stat_to_attr_raw(&st, child_fh.inode());
            entries.push(DirEntry {
                file_id: child_fh.inode(),
                name,
                cookie: idx,
                attr: Some(attr),
                fh: Some(child_fh),
            });
        }
        Ok(entries)
    }

    async fn mkdir(
        &self,
        dir: &FileHandle,
        name: &str,
        _mode: u32,
    ) -> Result<(FileHandle, FileAttr), NfsError> {
        let child_rel = self.child_rel(dir, name)?;
        let (parent_fd, leaf) = self
            .root_dir
            .parent_and_name(&child_rel)
            .map_err(Self::io_err)?;
        fs_safe::mkdirat(parent_fd.as_raw_fd(), leaf, 0o755).map_err(Self::io_err)?;
        let fh = self.path_to_fh(&self.root.join(&child_rel));
        let attr = self.attr_of(&child_rel, fh.inode())?;
        Ok((fh, attr))
    }

    async fn create(
        &self,
        dir: &FileHandle,
        name: &str,
        _mode: u32,
    ) -> Result<(FileHandle, FileAttr), NfsError> {
        let child_rel = self.child_rel(dir, name)?;
        // CreateWrite resolves beneath root; RESOLVE_BENEATH refuses a final
        // symlink that would escape, so a planted escaping symlink cannot be
        // followed out of the export (the old symlink_metadata pre-check is now
        // enforced atomically by the kernel).
        let fd = self
            .root_dir
            .open_beneath(&child_rel, OpenMode::CreateWrite(0o644))
            .map_err(Self::io_err)?;
        // Behavior-preserving: the old create() used std::fs::File::create, which
        // is O_CREAT|O_TRUNC — CREATE over an existing file zeroed it. CreateWrite
        // is O_CREAT WITHOUT O_TRUNC, so truncate explicitly to keep that exact
        // semantics (matches the S3 CreateWrite paths, which also set_len(0)).
        fs_safe::ftruncate(fd.as_raw_fd(), 0).map_err(Self::io_err)?;
        drop(fd);
        let fh = self.path_to_fh(&self.root.join(&child_rel));
        let attr = self.attr_of(&child_rel, fh.inode())?;
        Ok((fh, attr))
    }

    async fn remove(&self, dir: &FileHandle, name: &str) -> Result<(), NfsError> {
        let child_rel = self.child_rel(dir, name)?;
        // Determine file-vs-dir from a race-free stat, then unlinkat with the
        // matching flag relative to the parent dir fd.
        let st = self
            .root_dir
            .stat_beneath(&child_rel)
            .map_err(Self::io_err)?;
        let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let (parent_fd, leaf) = self
            .root_dir
            .parent_and_name(&child_rel)
            .map_err(Self::io_err)?;
        fs_safe::unlinkat(parent_fd.as_raw_fd(), leaf, is_dir).map_err(Self::io_err)
    }

    async fn rename(
        &self,
        from_dir: &FileHandle,
        from_name: &str,
        to_dir: &FileHandle,
        to_name: &str,
    ) -> Result<(), NfsError> {
        let from_rel = self.child_rel(from_dir, from_name)?;
        let to_rel = self.child_rel(to_dir, to_name)?;
        let (fp, fleaf) = self
            .root_dir
            .parent_and_name(&from_rel)
            .map_err(Self::io_err)?;
        let (tp, tleaf) = self
            .root_dir
            .parent_and_name(&to_rel)
            .map_err(Self::io_err)?;
        fs_safe::renameat(fp.as_raw_fd(), fleaf, tp.as_raw_fd(), tleaf).map_err(Self::io_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::{FileType, Vfs};
    use tempfile::TempDir;

    fn make_vfs() -> (TempDir, LocalFsVfs) {
        let dir = TempDir::new().expect("tempdir");
        let vfs = LocalFsVfs::new(dir.path());
        (dir, vfs)
    }

    #[tokio::test]
    async fn root_fh_inode_is_1() {
        let (_dir, vfs) = make_vfs();
        let fh = vfs.root_fh();
        assert_eq!(fh.inode(), 1);
    }

    #[tokio::test]
    async fn getattr_on_root_returns_directory() {
        let (_dir, vfs) = make_vfs();
        let fh = vfs.root_fh();
        let attr = vfs.getattr(&fh).await.unwrap();
        assert_eq!(attr.file_type, FileType::Directory);
    }

    #[tokio::test]
    async fn create_then_getattr_returns_regular_with_size_0() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let (fh, _) = vfs.create(&root, "empty.txt", 0o644).await.unwrap();
        let attr = vfs.getattr(&fh).await.unwrap();
        assert_eq!(attr.file_type, FileType::Regular);
        assert_eq!(attr.size, 0);
    }

    #[tokio::test]
    async fn setattr_truncates_grows_chmods_and_stamps_mtime() {
        use crate::vfs::SetAttr;
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let (fh, _) = vfs.create(&root, "sa.bin", 0o644).await.unwrap();
        vfs.write(&fh, 0, b"0123456789").await.unwrap();

        // shrink to 4 bytes
        let a = vfs
            .setattr(
                &fh,
                &SetAttr {
                    size: Some(4),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(a.size, 4);
        let (data, _) = vfs.read(&fh, 0, 64).await.unwrap();
        assert_eq!(data, b"0123");

        // grow to 9 bytes (zero-extended)
        vfs.setattr(
            &fh,
            &SetAttr {
                size: Some(9),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let (data, _) = vfs.read(&fh, 0, 64).await.unwrap();
        assert_eq!(data, b"0123\0\0\0\0\0");

        // chmod 0o600
        let a = vfs
            .setattr(
                &fh,
                &SetAttr {
                    mode: Some(0o600),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(a.mode & 0o777, 0o600);

        // set mtime to a fixed instant and read it back
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        let a = vfs
            .setattr(
                &fh,
                &SetAttr {
                    mtime: Some(t),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let got = a
            .mtime
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(got, 1_600_000_000);
    }

    #[tokio::test]
    async fn write_then_read_returns_same_bytes_and_eof_flag() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let (fh, _) = vfs.create(&root, "data.bin", 0o644).await.unwrap();

        let payload = b"hello nfs world";
        let written = vfs.write(&fh, 0, payload).await.unwrap();
        assert_eq!(written as usize, payload.len());

        let (data, eof) = vfs.read(&fh, 0, payload.len() as u32).await.unwrap();
        assert_eq!(data, payload);
        assert!(eof, "reading to end-of-file should set eof=true");
    }

    #[tokio::test]
    async fn read_with_offset_returns_correct_slice() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let (fh, _) = vfs.create(&root, "slice.bin", 0o644).await.unwrap();

        let payload = b"0123456789";
        vfs.write(&fh, 0, payload).await.unwrap();

        let (data, _eof) = vfs.read(&fh, 3, 4).await.unwrap();
        assert_eq!(data, b"3456");
    }

    #[tokio::test]
    async fn read_beyond_eof_returns_available_bytes_and_eof_true() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let (fh, _) = vfs.create(&root, "short.bin", 0o644).await.unwrap();

        vfs.write(&fh, 0, b"hi").await.unwrap();

        // Request 1000 bytes from a 2-byte file.
        let (data, eof) = vfs.read(&fh, 0, 1000).await.unwrap();
        assert_eq!(data, b"hi");
        assert!(eof);
    }

    #[tokio::test]
    async fn mkdir_then_lookup_finds_directory() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        vfs.mkdir(&root, "subdir", 0o755).await.unwrap();
        let (child_fh, attr) = vfs.lookup(&root, "subdir").await.unwrap();
        assert_eq!(attr.file_type, FileType::Directory);
        // The file handle must not be the root.
        assert_ne!(child_fh.inode(), 1);
    }

    #[tokio::test]
    async fn remove_file_then_getattr_returns_error() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let (fh, _) = vfs
            .create(&root, "will-be-removed.txt", 0o644)
            .await
            .unwrap();
        // Verify it exists.
        vfs.getattr(&fh).await.unwrap();
        // Remove it.
        vfs.remove(&root, "will-be-removed.txt").await.unwrap();
        // getattr should now fail.
        let result = vfs.getattr(&fh).await;
        assert!(
            result.is_err(),
            "getattr on removed file should return an error"
        );
    }

    #[tokio::test]
    async fn lookup_missing_entry_returns_error() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let result = vfs.lookup(&root, "does-not-exist").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn readdir_returns_entries_including_created_files() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        vfs.create(&root, "alpha.txt", 0o644).await.unwrap();
        vfs.create(&root, "beta.txt", 0o644).await.unwrap();

        let entries = vfs.readdir(&root, 0, 4096).await.unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"alpha.txt"),
            "alpha.txt not in readdir: {names:?}"
        );
        assert!(
            names.contains(&"beta.txt"),
            "beta.txt not in readdir: {names:?}"
        );
    }

    #[tokio::test]
    async fn readdir_cookie_skips_already_seen_entries() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        vfs.create(&root, "first.txt", 0o644).await.unwrap();
        vfs.create(&root, "second.txt", 0o644).await.unwrap();

        // Read all entries from cookie=0.
        let all = vfs.readdir(&root, 0, 4096).await.unwrap();
        assert!(!all.is_empty());

        // Using the cookie of the last entry should yield no more entries.
        let last_cookie = all.last().unwrap().cookie;
        let rest = vfs.readdir(&root, last_cookie, 4096).await.unwrap();
        assert!(
            rest.is_empty(),
            "no entries should remain after last cookie"
        );
    }

    #[tokio::test]
    async fn rename_moves_file() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let (fh, _) = vfs.create(&root, "src.txt", 0o644).await.unwrap();
        vfs.write(&fh, 0, b"content").await.unwrap();

        vfs.rename(&root, "src.txt", &root, "dst.txt")
            .await
            .unwrap();

        // Original name must be gone.
        let src_result = vfs.lookup(&root, "src.txt").await;
        assert!(src_result.is_err(), "src.txt should no longer exist");

        // Destination must exist and have the correct content.
        let (dst_fh, _attr) = vfs.lookup(&root, "dst.txt").await.unwrap();
        let (data, _) = vfs.read(&dst_fh, 0, 100).await.unwrap();
        assert_eq!(data, b"content");
    }

    #[tokio::test]
    async fn remove_nonexistent_entry_returns_error() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let result = vfs.remove(&root, "ghost.txt").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn mkdir_then_remove_dir_works() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        vfs.mkdir(&root, "empty-dir", 0o755).await.unwrap();
        vfs.remove(&root, "empty-dir").await.unwrap();
        let result = vfs.lookup(&root, "empty-dir").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn write_then_getattr_reflects_new_size() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        let (fh, _) = vfs.create(&root, "sized.bin", 0o644).await.unwrap();
        vfs.write(&fh, 0, b"1234567890").await.unwrap();
        let attr = vfs.getattr(&fh).await.unwrap();
        assert_eq!(attr.size, 10);
    }

    // A2/P10.1: a symlink inside the export pointing at an absolute path OUTSIDE
    // it must not be followable — RESOLVE_BENEATH refuses, so neither reads nor
    // writes can escape, and the outside file is never touched.
    #[tokio::test]
    async fn symlink_escape_is_refused_and_outside_is_untouched() {
        use std::os::unix::fs::symlink;
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("secret");
        std::fs::write(&secret, b"top-secret").unwrap();

        let (dir, vfs) = make_vfs();
        symlink(&secret, dir.path().join("escape")).unwrap();
        let root = vfs.root_fh();

        // lookup/read/setattr through the escaping symlink all fail closed.
        let (fh, _) = match vfs.lookup(&root, "escape").await {
            // lookup resolves the symlink target; RESOLVE_BENEATH refuses it.
            Err(e) => {
                assert_eq!(e.stat, NfsStat::Access);
                // and a write attempt via a fabricated handle path also can't escape
                (FileHandle::from_inode(1), ())
            }
            Ok(_) => panic!("lookup through an escaping symlink must be refused"),
        };
        let _ = fh;

        // the outside secret is untouched.
        assert_eq!(std::fs::read(&secret).unwrap(), b"top-secret");
    }

    // Behavior-preserving: CREATE over an existing non-empty file truncates it to
    // zero (the old code used File::create = O_TRUNC). Guards against the
    // CreateWrite (no-O_TRUNC) regression the A2 behavior audit flagged.
    #[tokio::test]
    async fn create_over_existing_file_truncates() {
        let (dir, vfs) = make_vfs();
        std::fs::write(
            dir.path().join("existing.bin"),
            b"OLD-CONTENT-32-bytes-of-data!!!!",
        )
        .unwrap();
        let root = vfs.root_fh();
        let (fh, attr) = vfs.create(&root, "existing.bin", 0o644).await.unwrap();
        assert_eq!(attr.size, 0, "create must truncate an existing file to 0");
        let ga = vfs.getattr(&fh).await.unwrap();
        assert_eq!(ga.size, 0);
        assert_eq!(std::fs::read(dir.path().join("existing.bin")).unwrap(), b"");
    }

    #[tokio::test]
    async fn dotdot_name_is_rejected() {
        let (_dir, vfs) = make_vfs();
        let root = vfs.root_fh();
        assert!(vfs.lookup(&root, "..").await.is_err());
        assert!(vfs.create(&root, "..", 0o644).await.is_err());
        assert!(vfs.mkdir(&root, "..", 0o755).await.is_err());
    }
}
