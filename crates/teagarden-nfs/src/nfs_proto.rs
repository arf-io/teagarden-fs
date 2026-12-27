//! NFSv3 NFS protocol (RFC 1813, program 100003).
//!
//! Procedure dispatch for the 22 NFSv3 procedures. Each procedure receives
//! decoded XDR arguments and delegates to the `Vfs` trait.

/// ONC-RPC program number of the NFS protocol.
pub const NFS_PROGRAM: u32 = 100003;
/// NFS protocol version implemented (NFSv3).
pub const NFS_VERSION: u32 = 3;

/// NFSv3 procedure numbers.
#[repr(u32)]
pub enum NfsProc {
    /// `NFSPROC3_NULL` — no-op ping.
    Null = 0,
    /// `NFSPROC3_GETATTR` — fetch a file's attributes.
    GetAttr = 1,
    /// `NFSPROC3_SETATTR` — change a file's attributes.
    SetAttr = 2,
    /// `NFSPROC3_LOOKUP` — resolve a name within a directory to a file handle.
    Lookup = 3,
    /// `NFSPROC3_ACCESS` — check the caller's access rights to an object.
    Access = 4,
    /// `NFSPROC3_READLINK` — read the target of a symbolic link.
    ReadLink = 5,
    /// `NFSPROC3_READ` — read data from a file.
    Read = 6,
    /// `NFSPROC3_WRITE` — write data to a file.
    Write = 7,
    /// `NFSPROC3_CREATE` — create a regular file.
    Create = 8,
    /// `NFSPROC3_MKDIR` — create a directory.
    MkDir = 9,
    /// `NFSPROC3_SYMLINK` — create a symbolic link.
    SymLink = 10,
    /// `NFSPROC3_MKNOD` — create a special (device/socket/fifo) file.
    MkNod = 11,
    /// `NFSPROC3_REMOVE` — remove a non-directory entry.
    Remove = 12,
    /// `NFSPROC3_RMDIR` — remove a directory.
    RmDir = 13,
    /// `NFSPROC3_RENAME` — rename / move an entry.
    Rename = 14,
    /// `NFSPROC3_LINK` — create a hard link.
    Link = 15,
    /// `NFSPROC3_READDIR` — read directory entries (names and cookies).
    ReadDir = 16,
    /// `NFSPROC3_READDIRPLUS` — read directory entries with attributes and handles.
    ReadDirPlus = 17,
    /// `NFSPROC3_FSSTAT` — retrieve dynamic filesystem usage statistics.
    FsStat = 18,
    /// `NFSPROC3_FSINFO` — retrieve static filesystem information and limits.
    FsInfo = 19,
    /// `NFSPROC3_PATHCONF` — retrieve POSIX pathconf information.
    PathConf = 20,
    /// `NFSPROC3_COMMIT` — flush previously written unstable data to stable storage.
    Commit = 21,
}

/// ACCESS3 permission bits.
/// Permission to read data from or list the object.
pub const ACCESS3_READ: u32 = 0x0001;
/// Permission to look up a name within a directory.
pub const ACCESS3_LOOKUP: u32 = 0x0002;
/// Permission to modify (rewrite) existing file data or rename within a directory.
pub const ACCESS3_MODIFY: u32 = 0x0004;
/// Permission to extend a file or create a new entry in a directory.
pub const ACCESS3_EXTEND: u32 = 0x0008;
/// Permission to delete an entry from a directory.
pub const ACCESS3_DELETE: u32 = 0x0010;
/// Permission to execute a file or traverse (search) a directory.
pub const ACCESS3_EXECUTE: u32 = 0x0020;

/// WRITE3 stability levels.
#[repr(u32)]
pub enum StableHow {
    /// Data may be cached; the server need not commit it to stable storage.
    Unstable = 0,
    /// File data is committed to stable storage, but metadata may not be.
    DataSync = 1,
    /// Both data and metadata are committed to stable storage before replying.
    FileSync = 2,
}

/// FSINFO3 flags.
/// The filesystem supports hard links.
pub const FSF3_LINK: u32 = 0x0001;
/// The filesystem supports symbolic links.
pub const FSF3_SYMLINK: u32 = 0x0002;
/// All objects in the filesystem share the same `PATHCONF` parameters.
pub const FSF3_HOMOGENEOUS: u32 = 0x0008;
/// The server can set the times in a SETATTR request to the server's current time.
pub const FSF3_CANSETTIME: u32 = 0x0010;
