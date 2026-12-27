use std::fmt;

/// NFSv3 status codes (nfsstat3).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfsStat {
    /// `NFS3_OK` — the call completed successfully.
    Ok = 0,
    /// `NFS3ERR_PERM` — operation not permitted for the caller.
    Perm = 1,
    /// `NFS3ERR_NOENT` — no such file or directory.
    NoEnt = 2,
    /// `NFS3ERR_IO` — a hard I/O error occurred.
    Io = 5,
    /// `NFS3ERR_NXIO` — no such device or address.
    NxIo = 6,
    /// `NFS3ERR_ACCES` — permission denied (access check failed).
    Access = 13,
    /// `NFS3ERR_EXIST` — the target file already exists.
    Exist = 17,
    /// `NFS3ERR_XDEV` — attempt to cross a device / filesystem boundary.
    XDev = 18,
    /// `NFS3ERR_NODEV` — no such device.
    NoDev = 19,
    /// `NFS3ERR_NOTDIR` — a directory was expected but the object is not one.
    NotDir = 20,
    /// `NFS3ERR_ISDIR` — the object is a directory where a non-directory was expected.
    IsDir = 21,
    /// `NFS3ERR_INVAL` — an argument was invalid for the operation.
    Inval = 22,
    /// `NFS3ERR_FBIG` — the file is too large for the operation.
    FBig = 27,
    /// `NFS3ERR_NOSPC` — no space left on the device.
    NoSpc = 28,
    /// `NFS3ERR_ROFS` — the filesystem is read-only.
    RoFs = 30,
    /// `NFS3ERR_MLINK` — too many hard links.
    MLink = 31,
    /// `NFS3ERR_NAMETOOLONG` — the filename is longer than the server allows.
    NameTooLong = 63,
    /// `NFS3ERR_NOTEMPTY` — attempt to remove a directory that is not empty.
    NotEmpty = 66,
    /// `NFS3ERR_DQUOT` — the user's resource (disk) quota is exhausted.
    DQuot = 69,
    /// `NFS3ERR_STALE` — the file handle no longer refers to a valid object.
    Stale = 70,
    /// `NFS3ERR_REMOTE` — too many levels of remote in the path.
    Remote = 71,
    /// `NFS3ERR_BADHANDLE` — the file handle is illegally formed.
    BadHandle = 10001,
    /// `NFS3ERR_NOT_SYNC` — update synchronization mismatch on SETATTR.
    NotSync = 10002,
    /// `NFS3ERR_BAD_COOKIE` — the READDIR cookie is stale / no longer valid.
    BadCookie = 10003,
    /// `NFS3ERR_NOTSUPP` — the operation is not supported by this server.
    NotSupp = 10004,
    /// `NFS3ERR_TOOSMALL` — the caller's buffer was too small for the result.
    TooSmall = 10005,
    /// `NFS3ERR_SERVERFAULT` — an unmapped server-side error occurred.
    ServerFault = 10006,
    /// `NFS3ERR_BADTYPE` — the object type is not supported by the operation.
    BadType = 10007,
    /// `NFS3ERR_JUKEBOX` — the request is delayed (resource temporarily offline).
    JukEbox = 10008,
}

/// An NFS operation failure: an `nfsstat3` status code plus a human-readable
/// description used for logging and `Display`.
#[derive(Debug)]
pub struct NfsError {
    /// The NFSv3 status code returned to the client.
    pub stat: NfsStat,
    /// Diagnostic detail describing what went wrong (not sent over the wire).
    pub message: String,
}

impl fmt::Display for NfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NFS {:?}: {}", self.stat, self.message)
    }
}

impl std::error::Error for NfsError {}
