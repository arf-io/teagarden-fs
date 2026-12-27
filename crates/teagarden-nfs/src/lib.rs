//! NFSv3 server adapter for teagarden.
//!
//! Exposes a teagarden volume as an NFSv3 mount point over TCP. Any NFS
//! client (Linux `mount -t nfs`, macOS Finder "Connect to Server", Windows
//! NFS client) can mount the volume without FUSE installed on the client.
//!
//! # Architecture
//!
//! ```text
//!  NFS client (any OS)
//!       │  TCP :2049
//!       ▼
//!  ┌─────────────────────┐
//!  │  teagarden-nfs      │  ← RPC dispatcher (ONC-RPC / XDR)
//!  │  NfsServer          │
//!  │  ├─ MountProtocol   │  ← MOUNT program (prog=100005)
//!  │  └─ NfsProtocol     │  ← NFS program   (prog=100003)
//!  └─────────────────────┘
//!       │
//!       ▼  file operations
//!  a mounted teagarden FUSE volume  ← same encrypted filesystem
//! ```
//!
//! # Limitations
//!
//! - NFSv3 only (no v4 / v4.1 / v4.2 yet)
//! - No Kerberos / RPCSEC_GSS; access control via IP allowlist only
//! - Stateful operations (locking / NLM) not implemented
//! - UDP transport not supported

#![deny(missing_docs)]

/// NFSv3 status codes (`nfsstat3`) and the `NfsError` type returned by VFS operations.
pub mod error;
/// Authenticated (HMAC-sealed) file handles.
pub mod handle;
/// `Vfs` adapter backed by a locally mounted teagarden FUSE directory
/// (Linux only: path safety is built on `openat2` + `RESOLVE_BENEATH`).
#[cfg(target_os = "linux")]
pub mod local_vfs;
/// NFSv3 MOUNT protocol (program 100005) — hands clients the export root handle.
pub mod mount_proto;
/// NFSv3 NFS protocol constants (program 100003) — procedure numbers and flag bits.
pub mod nfs_proto;
/// Which local user owns the client end of a connection (from the kernel's socket table).
pub mod peer;
/// The TCP NFS/MOUNT RPC server and its configuration.
pub mod server;
/// The `Vfs` trait and supporting types that bridge NFSv3 to the backing filesystem.
pub mod vfs;

#[cfg(target_os = "linux")]
pub use local_vfs::LocalFsVfs;
pub use server::{NfsServer, ServerConfig};
