/// NFSv3 MOUNT protocol (RFC 1813, program 100005).
///
/// The mount protocol is used by clients to obtain the root file handle
/// for an exported filesystem before issuing NFS calls.
use crate::vfs::{FileHandle, Vfs};
use std::sync::Arc;

/// ONC-RPC program number of the MOUNT protocol.
pub const MOUNT_PROGRAM: u32 = 100005;
/// MOUNT protocol version implemented (MOUNTv3).
pub const MOUNT_VERSION: u32 = 3;

/// MOUNT procedure numbers.
#[repr(u32)]
pub enum MountProc {
    /// `MOUNTPROC3_NULL` — no-op ping used for liveness checks.
    Null = 0,
    /// `MOUNTPROC3_MNT` — mount an export and return its root file handle.
    Mnt = 1,
    /// `MOUNTPROC3_DUMP` — list the server's current mount entries.
    Dump = 2,
    /// `MOUNTPROC3_UMNT` — remove one mount entry for the calling client.
    UMnt = 3,
    /// `MOUNTPROC3_UMNTALL` — remove all mount entries for the calling client.
    UMntAll = 4,
    /// `MOUNTPROC3_EXPORT` — list the exports advertised by the server.
    Export = 5,
}

/// Result of a successful MNT call.
pub struct MountResult {
    /// Root file handle of the mounted export, used to seed subsequent NFS calls.
    pub fh: FileHandle,
    /// Authentication flavors the server accepts (e.g. `1` = `AUTH_SYS`).
    pub auth_flavors: Vec<u32>,
}

/// Handle a `MOUNTPROC3_MNT` request: verify `path` matches the configured
/// `export_path` and return the export root handle, or `MNT3ERR_ACCES` (13).
pub async fn proc_mnt(
    path: &str,
    export_path: &str,
    vfs: &Arc<dyn Vfs>,
) -> Result<MountResult, u32> {
    if path != export_path {
        return Err(13); // MNT3ERR_ACCES
    }
    Ok(MountResult {
        fh: vfs.root_fh(),
        auth_flavors: vec![1], // AUTH_SYS
    })
}
