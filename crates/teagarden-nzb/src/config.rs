use std::path::PathBuf;

/// NNTP server connection settings and output location for an NZB download.
pub struct NzbConfig {
    /// Hostname of the NNTP (Usenet) server to connect to.
    pub server: String,
    /// TCP port of the NNTP server (typically 119 for plain, 563 for TLS).
    pub port: u16,
    /// Whether to wrap the connection in TLS.
    pub ssl: bool,
    /// Optional username for `AUTHINFO USER` authentication.
    pub username: Option<String>,
    /// Optional password for `AUTHINFO PASS` authentication.
    pub password: Option<String>,
    /// Requested NNTP connection count; must be at least 1. Currently only
    /// validated, not yet used: downloads run over a single sequential
    /// connection regardless of this value.
    pub connections: u8,
    /// Directory into which reassembled files are written.
    pub output_dir: PathBuf,
}

impl Default for NzbConfig {
    fn default() -> Self {
        Self {
            server: "news.example.com".into(),
            port: 563,
            ssl: true,
            username: None,
            password: None,
            connections: 4,
            output_dir: PathBuf::from("."),
        }
    }
}
