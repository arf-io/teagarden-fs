//! Race-free path resolution under an export root (Linux `openat2`).
//!
//! Gateway backends (NFS `LocalFsVfs`, S3 `LocalFsVolumeHandle`) historically
//! guarded against symlink escape with a *canonicalize-then-use* check: resolve
//! the path, confirm it stays under the export root, then re-open it by pathname.
//! A process able to mutate the tree concurrently could swap a component between
//! the check and the use (a TOCTOU). This module closes that by holding an
//! `O_PATH` file descriptor to the export root and resolving every relative path
//! with **`openat2(2)` + `RESOLVE_BENEATH`**, which the kernel evaluates
//! atomically and refuses to let escape below the root fd (no `..`, no absolute
//! paths, no symlink that would leave the root). All mutating operations then act
//! on the returned fd (`ftruncate`, read/write), on a parent dir fd (`openat`,
//! `mkdirat`, `unlinkat`, `renameat`), or — for ownership-only ops that must work
//! without read/write permission (`chmod`, `utimensat`) — on the `O_PATH` fd via
//! `/proc/self/fd/<n>`; never by a re-resolved pathname.
//!
//! ## `RESOLVE_BENEATH` vs `RESOLVE_IN_ROOT` (documented, tested choice)
//!
//! We use `RESOLVE_BENEATH`: it rejects `..`, absolute paths, and *absolute*
//! symlinks, while permitting **relative** symlinks that stay beneath the root.
//! This is the closest race-free analogue of the previous canonicalize behavior
//! (internal relative symlinks kept working; escapes were rejected) and is a
//! slight, safe tightening (an absolute symlink pointing back inside the root is
//! now refused rather than followed). `RESOLVE_IN_ROOT` (chroot-like: the root fd
//! becomes `/`, so absolute symlinks resolve *relative to the root*) is more
//! permissive and would silently change how existing exports interpret absolute
//! symlinks — a behavior change we deliberately avoid. Neither leaks outside root.
//!
//! Linux only (`openat2` needs kernel ≥ 5.6). `ENOSYS` (older kernel) is surfaced
//! as a distinct, non-silent error so callers never degrade to the unsafe path
//! without noticing.

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// An `O_PATH` handle to an export root, under which paths are resolved race-free.
pub struct RootDir {
    fd: OwnedFd,
}

/// How to open a resolved path (mirrors the subset of `open(2)` flags we need).
#[derive(Clone, Copy, Debug)]
pub enum OpenMode {
    /// `O_RDONLY` — read an existing file.
    Read,
    /// `O_WRONLY` — write an existing file (no create, no truncate).
    Write,
    /// `O_WRONLY|O_CREAT` with the given mode; fails if it would follow a final
    /// symlink out of root (RESOLVE_BENEATH handles that).
    CreateWrite(u32),
    /// `O_PATH` — a handle for metadata / `fchmod` / `futimens` without opening
    /// the file for I/O (works on directories and special files too).
    PathOnly,
}

impl RootDir {
    /// Open `root` as an `O_PATH|O_DIRECTORY` fd. `root` itself is resolved with
    /// the normal (trusted) path — it is the administrator-chosen export root.
    pub fn open(root: &Path) -> io::Result<Self> {
        let c = cstr(root)?;
        // SAFETY: c is a valid NUL-terminated path; flags are constants.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh, owned, valid descriptor.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    /// Resolve `rel` beneath the root with `openat2(RESOLVE_BENEATH)` and open it
    /// per `mode`. `rel` must be relative (a leading `/` is stripped so callers
    /// can pass export-relative paths); any component that would escape the root
    /// causes `EXDEV`/`ELOOP`-class refusal from the kernel.
    pub fn open_beneath(&self, rel: &Path, mode: OpenMode) -> io::Result<OwnedFd> {
        let rel = strip_leading_slash(rel);
        // An empty relative path means the export root itself; resolve it as ".".
        let rel = if rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            rel
        };
        let c = cstr(rel)?;
        let (flags, cmode) = match mode {
            OpenMode::Read => (libc::O_RDONLY | libc::O_CLOEXEC, 0),
            OpenMode::Write => (libc::O_WRONLY | libc::O_CLOEXEC, 0),
            OpenMode::CreateWrite(m) => (
                libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC,
                m as libc::mode_t,
            ),
            OpenMode::PathOnly => (libc::O_PATH | libc::O_CLOEXEC, 0),
        };
        // open_how is #[non_exhaustive]: zero-init then set fields.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = flags as u64;
        how.mode = cmode as u64;
        how.resolve = libc::RESOLVE_BENEATH;
        // SAFETY: dirfd is valid; c outlives the call; how is fully initialized.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                self.fd.as_raw_fd(),
                c.as_ptr(),
                &how as *const libc::open_how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOSYS) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "openat2 not available (kernel < 5.6); refusing the unsafe path",
                ));
            }
            return Err(e);
        }
        // SAFETY: fd is a fresh, owned, valid descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    /// `fstat` the resolved path (follows the RESOLVE_BENEATH-checked target).
    pub fn stat_beneath(&self, rel: &Path) -> io::Result<libc::stat> {
        let fd = self.open_beneath(rel, OpenMode::PathOnly)?;
        fstat(fd.as_raw_fd())
    }

    /// `lstat` the resolved path: like [`stat_beneath`](Self::stat_beneath) but
    /// does NOT follow a final symlink (`O_PATH|O_NOFOLLOW`), so the returned
    /// `stat` describes the link itself. Used by directory listing to report a
    /// symlink entry as a symlink — matching the classic `readdir`+`lstat`
    /// semantics — rather than following it to its target's type. Intermediate
    /// components are still `RESOLVE_BENEATH`-checked; the inert link fd cannot be
    /// used to read through the link.
    pub fn lstat_beneath(&self, rel: &Path) -> io::Result<libc::stat> {
        let rel = strip_leading_slash(rel);
        let rel = if rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            rel
        };
        let c = cstr(rel)?;
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_BENEATH;
        // SAFETY: dirfd valid; c NUL-terminated and outlives the call; how init.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                self.fd.as_raw_fd(),
                c.as_ptr(),
                &how as *const libc::open_how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOSYS) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "openat2 not available (kernel < 5.6); refusing the unsafe path",
                ));
            }
            return Err(e);
        }
        // SAFETY: fresh owned descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        fstat(owned.as_raw_fd())
    }

    /// [`Meta`] for a path via `lstat` (does not follow a final symlink).
    pub fn lmeta_beneath(&self, rel: &Path) -> io::Result<Meta> {
        Ok(Meta::from_stat(&self.lstat_beneath(rel)?))
    }

    /// `chmod` a path resolved beneath the root, requiring only OWNERSHIP (not
    /// read/write permission). It opens the target `O_PATH` (which needs no
    /// access mode — `fchmod`/`fchmodat`-by-fd would require a readable/writable
    /// fd and so would spuriously `EACCES` on a mode-0 file the caller owns) and
    /// applies the change via `/proc/self/fd/<n>`, which the kernel binds to the
    /// exact resolved inode. Follows an in-root final symlink (refuses an escaping
    /// one) — matching path-based `chmod` semantics. Requires `/proc`.
    pub fn chmod_beneath(&self, rel: &Path, mode: u32) -> io::Result<()> {
        let fd = self.open_beneath(rel, OpenMode::PathOnly)?;
        let cpath = proc_fd_path(fd.as_raw_fd());
        // SAFETY: cpath is a valid NUL-terminated string outliving the call.
        let rc = unsafe {
            libc::fchmodat(
                libc::AT_FDCWD,
                cpath.as_ptr(),
                (mode & 0o7777) as libc::mode_t,
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Set atime/mtime on a path resolved beneath the root, requiring only
    /// OWNERSHIP (opens `O_PATH`, applies via `/proc/self/fd/<n>`). A `None` field
    /// is left unchanged. Follows an in-root final symlink (refuses an escaping
    /// one). Requires `/proc`.
    pub fn utimens_beneath(
        &self,
        rel: &Path,
        atime: Option<std::time::SystemTime>,
        mtime: Option<std::time::SystemTime>,
    ) -> io::Result<()> {
        const UTIME_OMIT: libc::c_long = (1 << 30) - 2;
        fn ts(t: Option<std::time::SystemTime>) -> libc::timespec {
            match t {
                Some(t) => {
                    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                    libc::timespec {
                        tv_sec: d.as_secs().min(libc::time_t::MAX as u64) as libc::time_t,
                        tv_nsec: d.subsec_nanos() as libc::c_long,
                    }
                }
                None => libc::timespec {
                    tv_sec: 0,
                    tv_nsec: UTIME_OMIT,
                },
            }
        }
        let fd = self.open_beneath(rel, OpenMode::PathOnly)?;
        let cpath = proc_fd_path(fd.as_raw_fd());
        let times = [ts(atime), ts(mtime)];
        // SAFETY: cpath NUL-terminated + outlives the call; times is initialized.
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Open the PARENT of `rel` beneath the root and return `(parent_fd, final)`
    /// where `final` is the last, single component (validated: no `/`, no `.`,
    /// `..`, or NUL). Used for create/mkdir/unlink/rename, which act relative to
    /// the parent dir fd via `*at` syscalls.
    pub fn parent_and_name<'a>(&self, rel: &'a Path) -> io::Result<(OwnedFd, &'a std::ffi::OsStr)> {
        let rel = strip_leading_slash(rel);
        let name = rel
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no final name"))?;
        validate_component(name)?;
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        // The parent must itself be a directory beneath root.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
        how.mode = 0;
        how.resolve = libc::RESOLVE_BENEATH;
        let c = cstr(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        })?;
        // SAFETY: as above.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                self.fd.as_raw_fd(),
                c.as_ptr(),
                &how as *const libc::open_how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOSYS) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "openat2 not available (kernel < 5.6); refusing the unsafe path",
                ));
            }
            return Err(e);
        }
        // SAFETY: fresh owned fd.
        Ok((unsafe { OwnedFd::from_raw_fd(fd as RawFd) }, name))
    }
}

/// Race-free directory listing: resolve `rel` beneath the root as a directory
/// and read its entry names via `fdopendir(3)` on the resolved fd (so the listing
/// is bound to the RESOLVE_BENEATH-checked directory, not a re-resolved pathname).
/// Excludes `.` and `..`.
impl RootDir {
    /// List the entry names of a directory resolved beneath the root.
    pub fn read_dir_names(&self, rel: &Path) -> io::Result<Vec<std::ffi::OsString>> {
        let fd = self.open_beneath(rel, OpenMode::PathOnly)?;
        // fdopendir consumes the fd; re-open as O_RDONLY|O_DIRECTORY (O_PATH is
        // not usable with fdopendir). Resolve beneath again — same atomic check.
        let dfd = self.open_beneath(rel, OpenMode::Read)?;
        drop(fd);
        // SAFETY: dfd is a valid, owned directory fd; fdopendir takes ownership.
        let dirp = unsafe { libc::fdopendir(dfd.as_raw_fd()) };
        if dirp.is_null() {
            return Err(io::Error::last_os_error());
        }
        // fdopendir now owns the fd; prevent OwnedFd from closing it too.
        std::mem::forget(dfd);
        let mut names = Vec::new();
        loop {
            // Reset errno so we can distinguish end-of-dir from an error.
            unsafe { *libc::__errno_location() = 0 };
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                let e = io::Error::last_os_error();
                unsafe { libc::closedir(dirp) };
                if e.raw_os_error().unwrap_or(0) != 0 {
                    return Err(e);
                }
                break;
            }
            // SAFETY: ent points at a valid dirent for the duration of this loop body.
            let name_ptr = unsafe { (*ent).d_name.as_ptr() };
            let cstr = unsafe { std::ffi::CStr::from_ptr(name_ptr) };
            let bytes = cstr.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            names.push(std::ffi::OsStr::from_bytes(bytes).to_os_string());
        }
        Ok(names)
    }
}

impl RootDir {
    /// Create every component of `rel` as a directory beneath the root, like
    /// `mkdir -p` but race-free: it walks one component at a time, `mkdirat`-ing
    /// relative to the current dir fd (ignoring `EEXIST`) and then re-resolving
    /// that single component beneath the current fd with `RESOLVE_BENEATH`. An
    /// escaping symlink component is refused by the kernel, so — unlike
    /// `std::fs::create_dir_all`, which follows symlinks — this can never
    /// materialize a directory outside the export root. Idempotent.
    pub fn mkdir_p(&self, rel: &Path) -> io::Result<()> {
        use std::path::Component;
        let rel = strip_leading_slash(rel);
        // `cur` starts at the root fd; each iteration advances it one level down.
        // Keep the borrowed root fd separate from owned child fds via a raw fd.
        let mut cur_raw: RawFd = self.fd.as_raw_fd();
        let mut _held: Option<OwnedFd> = None; // keeps the current child fd alive
        for comp in rel.components() {
            let name = match comp {
                Component::Normal(n) => n,
                Component::CurDir => continue,
                // RootDir/Prefix can't occur after strip; ParentDir must be refused.
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "mkdir_p path component is not a plain name",
                    ))
                }
            };
            validate_component(name)?;
            // Create this level (ignore EEXIST — the dir may already be there).
            match mkdirat(cur_raw, name, 0o755) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => return Err(e),
            }
            // Descend into it, resolving beneath the CURRENT dir fd so a swapped
            // escaping symlink at this component is refused atomically.
            let child = open_dir_beneath(cur_raw, name)?;
            cur_raw = child.as_raw_fd();
            _held = Some(child);
        }
        Ok(())
    }
}

/// `openat2(dirfd, name, O_PATH|O_DIRECTORY, RESOLVE_BENEATH)` for a single
/// component — the stepping primitive for a race-free directory walk.
fn open_dir_beneath(dirfd: RawFd, name: &std::ffi::OsStr) -> io::Result<OwnedFd> {
    let c = cstr_os(name)?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH;
    // SAFETY: dirfd valid; c NUL-terminated and outlives the call; how initialized.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            c.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOSYS) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "openat2 not available (kernel < 5.6); refusing the unsafe path",
            ));
        }
        return Err(e);
    }
    // SAFETY: fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// A small, libc-free view of a resolved path's metadata (so callers need not
/// depend on `libc` to interpret a `stat`).
#[derive(Clone, Copy, Debug)]
pub struct Meta {
    /// True if the entry is a directory.
    pub is_dir: bool,
    /// True if the entry is a regular file.
    pub is_file: bool,
    /// True if the entry is a symlink (only observable via the `l*` variants,
    /// which do not follow the final link).
    pub is_symlink: bool,
    /// Size in bytes.
    pub size: u64,
    /// Permission bits (low 12 bits of the mode).
    pub perm: u32,
    /// Last-modified time.
    pub mtime: std::time::SystemTime,
}

impl Meta {
    fn from_stat(st: &libc::stat) -> Self {
        let fmt = st.st_mode & libc::S_IFMT;
        let secs = st.st_mtime.max(0) as u64;
        let nsec = st.st_mtime_nsec.max(0) as u32;
        Meta {
            is_dir: fmt == libc::S_IFDIR,
            is_file: fmt == libc::S_IFREG,
            is_symlink: fmt == libc::S_IFLNK,
            size: st.st_size.max(0) as u64,
            perm: st.st_mode & 0o7777,
            mtime: std::time::UNIX_EPOCH + std::time::Duration::new(secs, nsec),
        }
    }
}

impl RootDir {
    /// `stat` a path resolved beneath the root, as a libc-free [`Meta`].
    pub fn meta_beneath(&self, rel: &Path) -> io::Result<Meta> {
        Ok(Meta::from_stat(&self.stat_beneath(rel)?))
    }
}

/// [`Meta`] for an already-open fd (via `fstat`), so a caller can size the same
/// handle it will read from without a second path resolution.
pub fn fmeta(fd: RawFd) -> io::Result<Meta> {
    Ok(Meta::from_stat(&fstat(fd)?))
}

/// `fstat` by fd.
pub fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: fd is valid for the call; st points at owned, sized storage.
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat initialized st on success.
    Ok(unsafe { st.assume_init() })
}

/// `fchmod` the permission bits (low 12 bits) of an opened fd.
pub fn fchmod(fd: RawFd, mode: u32) -> io::Result<()> {
    // SAFETY: fd valid; mode is a plain integer.
    let rc = unsafe { libc::fchmod(fd, (mode & 0o7777) as libc::mode_t) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `ftruncate` an opened (writable) fd to `len` bytes.
pub fn ftruncate(fd: RawFd, len: u64) -> io::Result<()> {
    // SAFETY: fd valid; len cast to off_t.
    let rc = unsafe { libc::ftruncate(fd, len as libc::off_t) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `futimens` on an opened fd. `None` leaves a timestamp unchanged (`UTIME_OMIT`).
pub fn futimens(
    fd: RawFd,
    atime: Option<std::time::SystemTime>,
    mtime: Option<std::time::SystemTime>,
) -> io::Result<()> {
    const UTIME_OMIT: libc::c_long = (1 << 30) - 2;
    fn ts(t: Option<std::time::SystemTime>) -> libc::timespec {
        match t {
            Some(t) => {
                let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                libc::timespec {
                    tv_sec: d.as_secs().min(libc::time_t::MAX as u64) as libc::time_t,
                    tv_nsec: d.subsec_nanos() as libc::c_long,
                }
            }
            None => libc::timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
        }
    }
    let times = [ts(atime), ts(mtime)];
    // SAFETY: fd valid; times is a 2-element initialized array.
    let rc = unsafe { libc::futimens(fd, times.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `mkdirat(parent_fd, name, mode)`.
pub fn mkdirat(parent: RawFd, name: &std::ffi::OsStr, mode: u32) -> io::Result<()> {
    let c = cstr_os(name)?;
    // SAFETY: parent valid; c NUL-terminated.
    let rc = unsafe { libc::mkdirat(parent, c.as_ptr(), (mode & 0o7777) as libc::mode_t) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `unlinkat(parent_fd, name)`, with `AT_REMOVEDIR` if `is_dir`.
pub fn unlinkat(parent: RawFd, name: &std::ffi::OsStr, is_dir: bool) -> io::Result<()> {
    let c = cstr_os(name)?;
    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: parent valid; c NUL-terminated.
    let rc = unsafe { libc::unlinkat(parent, c.as_ptr(), flags) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `renameat(from_parent, from_name, to_parent, to_name)`.
pub fn renameat(
    from_parent: RawFd,
    from_name: &std::ffi::OsStr,
    to_parent: RawFd,
    to_name: &std::ffi::OsStr,
) -> io::Result<()> {
    let cf = cstr_os(from_name)?;
    let ct = cstr_os(to_name)?;
    // SAFETY: both parent fds valid; both names NUL-terminated.
    let rc = unsafe { libc::renameat(from_parent, cf.as_ptr(), to_parent, ct.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn strip_leading_slash(p: &Path) -> &Path {
    p.strip_prefix("/").unwrap_or(p)
}

fn validate_component(name: &std::ffi::OsStr) -> io::Result<()> {
    let b = name.as_bytes();
    if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') || b.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid final path component",
        ));
    }
    Ok(())
}

fn cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

/// `/proc/self/fd/<n>` as a C string — the kernel-provided path that binds to the
/// exact open descriptor, letting ownership-only ops (`chmod`/`utimensat`) act on
/// an `O_PATH` fd without needing a readable/writable handle.
fn proc_fd_path(fd: RawFd) -> CString {
    // The digits of an i32 fit well within any allocation; unwrap can't fail
    // because the formatted string never contains a NUL byte.
    CString::new(format!("/proc/self/fd/{fd}")).expect("proc fd path has no NUL")
}

fn cstr_os(s: &std::ffi::OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::IntoRawFd;
    use std::os::unix::fs::symlink;

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn opens_and_reads_a_file_beneath_root() {
        let d = tmp();
        std::fs::write(d.path().join("f.txt"), b"hello").unwrap();
        let root = RootDir::open(d.path()).unwrap();
        let fd = root
            .open_beneath(Path::new("f.txt"), OpenMode::Read)
            .unwrap();
        let st = fstat(fd.as_raw_fd()).unwrap();
        assert_eq!(st.st_size, 5);
    }

    #[test]
    fn chmod_and_utimens_beneath_work_on_mode_zero_owned_file() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp();
        let p = d.path().join("f");
        std::fs::write(&p, b"x").unwrap();
        // Drop all permission bits: a non-root owner then cannot open it O_RDONLY,
        // which is exactly the case fchmod-on-a-read-fd regressed. chmod_beneath
        // (O_PATH + /proc/self/fd) needs only ownership and must still work.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let root = RootDir::open(d.path()).unwrap();

        root.chmod_beneath(Path::new("f"), 0o640).unwrap();
        let m = std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m, 0o640, "chmod_beneath must apply even to a mode-0 file");

        // utimens on the same (now 0o640) file, and confirm it doesn't need r/w.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        root.utimens_beneath(Path::new("f"), Some(t), Some(t))
            .unwrap();
        let mt = std::fs::metadata(&p).unwrap().modified().unwrap();
        assert_eq!(mt, t, "utimens_beneath must set mtime on a mode-0 file");
    }

    #[test]
    fn lstat_beneath_does_not_follow_final_symlink() {
        let d = tmp();
        let outside = tmp();
        std::fs::write(outside.path().join("target"), b"secret-body").unwrap();
        // An in-root symlink to an absolute outside path.
        symlink(outside.path().join("target"), d.path().join("link")).unwrap();
        std::fs::write(d.path().join("real.txt"), b"hi").unwrap();
        let root = RootDir::open(d.path()).unwrap();

        // lstat sees the LINK itself (a symlink), never the outside target.
        let m = root.lmeta_beneath(Path::new("link")).unwrap();
        assert!(
            m.is_symlink,
            "lstat must report the symlink, not its target"
        );
        assert!(!m.is_file && !m.is_dir);

        // A following stat is refused for this escaping link (safety preserved).
        assert!(root.stat_beneath(Path::new("link")).is_err());

        // A real file still lstats as a plain file.
        let rm = root.lmeta_beneath(Path::new("real.txt")).unwrap();
        assert!(rm.is_file && !rm.is_symlink);
    }

    #[test]
    fn mkdir_p_creates_nested_and_is_idempotent() {
        let d = tmp();
        let root = RootDir::open(d.path()).unwrap();
        root.mkdir_p(Path::new("a/b/c")).unwrap();
        assert!(d.path().join("a/b/c").is_dir());
        // Idempotent: a second call over the same (partly existing) path is fine.
        root.mkdir_p(Path::new("a/b/c/d")).unwrap();
        assert!(d.path().join("a/b/c/d").is_dir());
    }

    #[test]
    fn mkdir_p_refuses_escaping_symlink_component() {
        let d = tmp();
        let outside = tmp();
        // root/esc -> outside (absolute); mkdir_p must refuse to descend through it.
        symlink(outside.path(), d.path().join("esc")).unwrap();
        let root = RootDir::open(d.path()).unwrap();
        let err = root.mkdir_p(Path::new("esc/deep"));
        assert!(
            err.is_err(),
            "mkdir_p through an escaping symlink must fail"
        );
        assert!(
            !outside.path().join("deep").exists(),
            "no directory may be created outside the root"
        );
    }

    #[test]
    fn refuses_dotdot_escape() {
        let d = tmp();
        let sub = d.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(d.path().join("secret"), b"x").unwrap();
        let root = RootDir::open(&sub).unwrap();
        // ../secret would escape the sub root
        let err = root.open_beneath(Path::new("../secret"), OpenMode::Read);
        assert!(err.is_err(), "..-escape must be refused by RESOLVE_BENEATH");
    }

    #[test]
    fn refuses_absolute_symlink_escape() {
        let d = tmp();
        let outside = tmp();
        std::fs::write(outside.path().join("target"), b"secret").unwrap();
        // a symlink inside root pointing at an absolute path outside root
        symlink(outside.path().join("target"), d.path().join("link")).unwrap();
        let root = RootDir::open(d.path()).unwrap();
        let err = root.open_beneath(Path::new("link"), OpenMode::Read);
        assert!(
            err.is_err(),
            "absolute-symlink escape must be refused by RESOLVE_BENEATH"
        );
    }

    #[test]
    fn permits_relative_symlink_that_stays_beneath() {
        let d = tmp();
        std::fs::write(d.path().join("real"), b"data!").unwrap();
        symlink("real", d.path().join("rel")).unwrap(); // relative, stays inside
        let root = RootDir::open(d.path()).unwrap();
        let fd = root.open_beneath(Path::new("rel"), OpenMode::Read).unwrap();
        assert_eq!(fstat(fd.as_raw_fd()).unwrap().st_size, 5);
    }

    #[test]
    fn fchmod_ftruncate_futimens_by_fd() {
        let d = tmp();
        std::fs::write(d.path().join("m"), b"0123456789").unwrap();
        let root = RootDir::open(d.path()).unwrap();
        let fd = root.open_beneath(Path::new("m"), OpenMode::Write).unwrap();
        fchmod(fd.as_raw_fd(), 0o600).unwrap();
        ftruncate(fd.as_raw_fd(), 4).unwrap();
        futimens(fd.as_raw_fd(), None, Some(std::time::UNIX_EPOCH)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(d.path().join("m")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.len(), 4);
    }

    #[test]
    fn create_mkdir_unlink_rename_beneath_root() {
        let d = tmp();
        let root = RootDir::open(d.path()).unwrap();
        // create a file
        {
            let fd = root
                .open_beneath(Path::new("new.txt"), OpenMode::CreateWrite(0o644))
                .unwrap();
            let mut f = unsafe { std::fs::File::from_raw_fd(fd.into_raw_fd()) };
            f.write_all(b"hi").unwrap();
        }
        assert!(d.path().join("new.txt").exists());
        // mkdir via parent fd
        let (p, name) = root.parent_and_name(Path::new("dir")).unwrap();
        mkdirat(p.as_raw_fd(), name, 0o755).unwrap();
        assert!(d.path().join("dir").is_dir());
        // rename new.txt -> dir/moved.txt
        let (fp, fname) = root.parent_and_name(Path::new("new.txt")).unwrap();
        let (tp, tname) = root.parent_and_name(Path::new("dir/moved.txt")).unwrap();
        renameat(fp.as_raw_fd(), fname, tp.as_raw_fd(), tname).unwrap();
        assert!(d.path().join("dir/moved.txt").exists());
        // unlink it
        let (up, uname) = root.parent_and_name(Path::new("dir/moved.txt")).unwrap();
        unlinkat(up.as_raw_fd(), uname, false).unwrap();
        assert!(!d.path().join("dir/moved.txt").exists());
    }

    #[test]
    fn parent_and_name_rejects_bad_final_components() {
        let d = tmp();
        let root = RootDir::open(d.path()).unwrap();
        // ".." as the final component (Path::file_name → None) is refused.
        assert!(root.parent_and_name(Path::new("a/..")).is_err());
        assert!(root.parent_and_name(Path::new("..")).is_err());
        // an embedded NUL is refused.
        assert!(root
            .parent_and_name(Path::new(std::ffi::OsStr::from_bytes(b"a\0b")))
            .is_err());
        // "a/." normalizes to the single component "a" (beneath root — allowed).
        assert!(root.parent_and_name(Path::new("a/.")).is_ok());
    }
}
