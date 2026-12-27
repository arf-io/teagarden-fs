//! teagarden Portal — flagship HTTP server crate for teagarden.
//!
//! Exposes an encrypted volume over HTTP and WebDAV with RBAC, multiple
//! authentication backends (password, email magic-link, Telegram linking),
//! an embedded file-browser SPA, and HMAC-SHA256-signed share links. The
//! public entry points are [`PortalConfig`] and [`PortalServer`].

#![deny(missing_docs)]

/// teagarden Portal — flagship HTTP server for teagarden.
///
/// Provides a fully-featured HTTP server with:
/// - Role-Based Access Control (RBAC)
/// - Username/password and email magic-link authentication
/// - Telegram user linking
/// - WebDAV Class 1+2 server
/// - Embedded dark-theme file browser SPA
/// - HMAC-SHA256 signed share links
///
/// # Quick start
///
/// ```no_run
/// use std::sync::Arc;
/// use teagarden_portal::{PortalConfig, PortalServer};
/// use teagarden_s3::LocalFsVolumeHandle;
///
/// #[tokio::main]
/// async fn main() -> anyhow::Result<()> {
///     let config = PortalConfig {
///         bind: "127.0.0.1:8080".parse().unwrap(),
///         data_dir: "/var/lib/teagarden".into(),
///         volume_handle: Arc::new(LocalFsVolumeHandle::new("/mnt/teagarden")),
///         hmac_secret: b"change-me-in-production".to_vec(),
///         base_url: "http://localhost:8080".into(),
///         smtp: None, // set to Some(SmtpConfig { .. }) for production email
///         tls: None,  // set to Some(TlsConfig::Files { .. }) for native HTTPS
///     };
///     PortalServer::new(config).serve().await
/// }
/// ```
pub mod auth;
/// File-browser HTTP handlers: the embedded SPA and its JSON file-listing API.
pub mod browser;
/// Portal configuration ([`PortalConfig`]) and server entry point ([`PortalServer`]).
pub mod config;
/// Role-Based Access Control: the user roles and their granted permissions.
pub mod rbac;
/// Axum router construction wiring every portal route to its handler.
pub mod router;
/// HMAC-SHA256-signed share links encoding a path, access scope, and expiry.
pub mod share;
/// Native HTTPS (rustls) support — cert/key files or a self-signed certificate.
pub mod tls;
/// WebDAV Class 1 & 2 server exposing the volume under `/dav/`.
pub mod webdav;

pub use auth::{EmailSender, LogEmailSender, SmtpConfig, SmtpEmailSender, SmtpTlsMode};
pub use config::{PortalConfig, PortalServer};
pub use tls::TlsConfig;
