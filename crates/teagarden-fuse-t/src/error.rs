use std::fmt;

/// Errors produced by the FUSE-T mount adapter.
#[derive(Debug)]
pub enum FuseTError {
    /// The FUSE-T backend is not available on this system (e.g. FUSE-T is not
    /// installed); the wrapped string explains why.
    NotAvailable(String),
    /// Mounting the filesystem failed; the wrapped string carries the reason.
    MountFailed(String),
    /// An underlying I/O error occurred while mounting or operating the mount.
    Io(std::io::Error),
}

impl fmt::Display for FuseTError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAvailable(msg) => write!(f, "FUSE-T not available: {msg}"),
            Self::MountFailed(msg) => write!(f, "FUSE-T mount failed: {msg}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for FuseTError {}
impl From<std::io::Error> for FuseTError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
