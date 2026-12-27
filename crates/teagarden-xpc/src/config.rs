use crate::server::XpcServer;

/// Runtime configuration for the XPC daemon.
pub struct XpcConfig {
    /// Filesystem path of the Unix domain socket the daemon listens on.
    pub socket_path: std::path::PathBuf,
    /// Identifier of the volume this daemon serves.
    pub volume_id: String,
    /// `tracing` env-filter directive used when no `RUST_LOG` override is present.
    pub log_level: String,
    /// Local directory backing the volume's object store.
    pub mount_path: std::path::PathBuf,
}

impl Default for XpcConfig {
    fn default() -> Self {
        Self {
            socket_path: XpcServer::default_socket_path(),
            volume_id: "default".to_string(),
            log_level: "warn".to_string(),
            mount_path: std::path::PathBuf::from("/tmp/teagarden-xpc-vol"),
        }
    }
}
