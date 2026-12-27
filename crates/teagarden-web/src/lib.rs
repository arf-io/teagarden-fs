//! Web-based GUI for teagarden — browse, download, and share encrypted volumes.
//!
//! Provides a browser-accessible interface without requiring Telegram.
//! Share tokens allow granting read-only access to specific paths.
//!
//! # Quick start
//!
//! ```no_run
//! use std::sync::Arc;
//! use teagarden_web::{WebServer, WebConfig};
//! use teagarden_s3::LocalFsVolumeHandle;
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     let volume = Arc::new(LocalFsVolumeHandle::new("/mnt/teagarden"));
//!     let config = WebConfig {
//!         bind: "0.0.0.0:8080".parse().unwrap(),
//!         admin_password: "changeme".into(),
//!         site_title: "My Files".into(),
//!         public_read: false,
//!         ..Default::default()
//!     };
//!     WebServer::new(volume, config).serve().await
//! }
//! ```

#![deny(missing_docs)]

pub mod handlers;
pub mod server;
pub mod share_token;
/// Native HTTPS (rustls) support — cert/key files or a self-signed certificate.
pub mod tls;

pub use server::{WebConfig, WebServer};
pub use tls::TlsConfig;
