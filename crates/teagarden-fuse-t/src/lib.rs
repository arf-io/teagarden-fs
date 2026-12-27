//! FUSE-T mount adapter for teagarden.
//!
//! Experimental, source-only thin wrapper over `fuser`. On Linux, `fuser`
//! selects kernel FUSE. On macOS, `fuser` links whichever `fuse` implementation
//! the build's pkg-config resolves; this crate does not itself select or prove a
//! FUSE-T installation. The public surface is
//! [`MountOptions`] (a builder for mount flags) and [`mount()`](fn@mount) (which mounts a
//! [`fuser::Filesystem`] and blocks until unmount). Errors are surfaced via the
//! [`error::FuseTError`] type.

#![deny(missing_docs)]

/// Error type for FUSE-T mount operations.
pub mod error;
/// Mount configuration and the cross-platform `mount` entry point.
pub mod mount;

pub use mount::{mount, MountOptions};
