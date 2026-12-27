/// Virtual filesystem abstraction layer between the NFS protocol and CryptFs.
///
/// Translates NFSv3 file handle / cookie based addressing into the inode-based
/// addressing that CryptFs uses internally, and bridges async NFS I/O with the
/// synchronous FUSE interface.
use std::time::SystemTime;

/// NFSv3 file handle — opaque 64-byte identifier for a filesystem object.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileHandle(pub [u8; 64]);

impl FileHandle {
    /// Encode an inode number into a file handle.
    pub fn from_inode(inode: u64) -> Self {
        let mut fh = [0u8; 64];
        fh[..8].copy_from_slice(&inode.to_le_bytes());
        Self(fh)
    }

    /// Decode the inode number previously encoded into this file handle.
    pub fn inode(&self) -> u64 {
        u64::from_le_bytes(self.0[..8].try_into().unwrap())
    }
}

/// File attributes (fattr3).
#[derive(Debug, Clone)]
pub struct FileAttr {
    /// The kind of filesystem object (regular file, directory, symlink, etc.).
    pub file_type: FileType,
    /// POSIX permission and type bits (e.g. `0o644`).
    pub mode: u32,
    /// Number of hard links to the object.
    pub nlink: u32,
    /// Owning user ID.
    pub uid: u32,
    /// Owning group ID.
    pub gid: u32,
    /// Logical file size in bytes.
    pub size: u64,
    /// Bytes of physical storage actually consumed by the object.
    pub used: u64,
    /// Device identifier `(major, minor)` for device-special files.
    pub rdev: (u32, u32),
    /// Identifier of the filesystem containing the object.
    pub fsid: u64,
    /// Unique file identifier (inode number) within the filesystem.
    pub fileid: u64,
    /// Time of last access.
    pub atime: SystemTime,
    /// Time of last data modification.
    pub mtime: SystemTime,
    /// Time of last attribute (status) change.
    pub ctime: SystemTime,
}

/// The subset of `sattr3` (RFC 1813 §2.6) a client asks `SETATTR` to change.
///
/// Only the `Some` fields are applied; `None` means "leave unchanged"
/// (the wire `set_it = FALSE`, or a `time_how` of `DONT_CHANGE` /
/// `SET_TO_SERVER_TIME`). `uid`/`gid` are intentionally omitted — the gateway
/// serves a single local identity and does not honor client-driven chown.
#[derive(Debug, Clone, Default)]
pub struct SetAttr {
    /// New POSIX permission bits (chmod), if the client set `mode`.
    pub mode: Option<u32>,
    /// New logical size — truncate (shrink) or extend with zeros — if set.
    pub size: Option<u64>,
    /// New last-access time (only when set to a specific client value).
    pub atime: Option<SystemTime>,
    /// New last-modification time (only when set to a specific client value).
    pub mtime: Option<SystemTime>,
}

/// NFSv3 object type (`ftype3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// A regular file.
    Regular,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A block-special device.
    BlockDevice,
    /// A character-special device.
    CharDevice,
    /// A named socket.
    Socket,
    /// A named pipe (FIFO).
    Fifo,
}

/// Directory entry for READDIR / READDIRPLUS responses.
#[derive(Debug, Clone)]
pub struct DirEntry {
    /// Unique file identifier (inode number) of the entry.
    pub file_id: u64,
    /// Entry name within its parent directory.
    pub name: String,
    /// Opaque cookie marking this entry's position, used to resume a READDIR.
    pub cookie: u64,
    /// Cached attributes (populated for READDIRPLUS), if available.
    pub attr: Option<FileAttr>,
    /// File handle for the entry (populated for READDIRPLUS), if available.
    pub fh: Option<FileHandle>,
}

/// Trait for the VFS bridge — implemented by the CryptFs adapter.
#[async_trait::async_trait]
pub trait Vfs: Send + Sync {
    /// Resolve `name` within directory `dir`, returning its handle and attributes.
    async fn lookup(
        &self,
        dir: &FileHandle,
        name: &str,
    ) -> Result<(FileHandle, FileAttr), crate::error::NfsError>;
    /// Fetch the attributes of the object identified by `fh`.
    async fn getattr(&self, fh: &FileHandle) -> Result<FileAttr, crate::error::NfsError>;
    /// Apply the `Some` fields of `attr` to `fh` (mode → chmod, size →
    /// truncate/extend, atime/mtime → utimes) and return the resulting
    /// attributes. `uid`/`gid` are not honored. This is what makes the gateway
    /// read-write: the Linux kernel NFS client issues `SETATTR` during
    /// `open(O_CREAT)` (to commit mode/size) and file creation fails without it.
    async fn setattr(
        &self,
        fh: &FileHandle,
        attr: &SetAttr,
    ) -> Result<FileAttr, crate::error::NfsError>;
    /// Read up to `count` bytes from `fh` starting at `offset`, returning the
    /// data and whether end-of-file was reached.
    async fn read(
        &self,
        fh: &FileHandle,
        offset: u64,
        count: u32,
    ) -> Result<(Vec<u8>, bool), crate::error::NfsError>;
    /// Write `data` to `fh` starting at `offset`, returning the number of bytes written.
    async fn write(
        &self,
        fh: &FileHandle,
        offset: u64,
        data: &[u8],
    ) -> Result<u32, crate::error::NfsError>;
    /// List entries of directory `dir` starting after `cookie`, returning at
    /// most `count` bytes' worth.
    async fn readdir(
        &self,
        dir: &FileHandle,
        cookie: u64,
        count: u32,
    ) -> Result<Vec<DirEntry>, crate::error::NfsError>;
    /// Create directory `name` with permissions `mode` inside `dir`.
    async fn mkdir(
        &self,
        dir: &FileHandle,
        name: &str,
        mode: u32,
    ) -> Result<(FileHandle, FileAttr), crate::error::NfsError>;
    /// Create regular file `name` with permissions `mode` inside `dir`.
    async fn create(
        &self,
        dir: &FileHandle,
        name: &str,
        mode: u32,
    ) -> Result<(FileHandle, FileAttr), crate::error::NfsError>;
    /// Remove entry `name` (file or empty directory) from directory `dir`.
    async fn remove(&self, dir: &FileHandle, name: &str) -> Result<(), crate::error::NfsError>;
    /// Move entry `from_name` in `from_dir` to `to_name` in `to_dir`.
    async fn rename(
        &self,
        from_dir: &FileHandle,
        from_name: &str,
        to_dir: &FileHandle,
        to_name: &str,
    ) -> Result<(), crate::error::NfsError>;
    /// Return the file handle of the export root.
    fn root_fh(&self) -> FileHandle;
}
