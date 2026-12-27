//! Native HTTPS support for the portal (and reusable by the web GUI).
//!
//! Provides a [`TlsConfig`] describing how to obtain a certificate + private key,
//! and a helper that turns it into an [`axum_server::tls_rustls::RustlsConfig`].
//! TLS is rustls-based (pure Rust, no OpenSSL), so it works in the same static
//! musl binaries as the rest of teagarden.

use std::path::PathBuf;

use anyhow::{Context, Result};
use axum_server::tls_rustls::RustlsConfig;

/// How the server should obtain its TLS certificate and key.
#[derive(Debug, Clone)]
pub enum TlsConfig {
    /// Load a PEM certificate chain and PEM private key from disk.
    Files {
        /// Path to the PEM certificate (chain) file.
        cert: PathBuf,
        /// Path to the PEM private-key file (PKCS#8 or RSA).
        key: PathBuf,
    },
    /// Generate a self-signed certificate at startup for the given DNS/IP SANs.
    /// Convenient for local/LAN use; browsers will warn unless the cert is trusted.
    SelfSigned {
        /// Subject Alternative Names (hostnames / IPs) to put in the cert.
        sans: Vec<String>,
    },
}

/// Install the process-wide rustls crypto provider exactly once. rustls 0.23 does
/// not auto-select a provider, so this must run before any TLS server starts.
fn ensure_crypto_provider() {
    use std::sync::Once;
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        // Ignore the error if another component already installed a provider.
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

impl TlsConfig {
    /// Build an [`RustlsConfig`] from this configuration, loading or generating the
    /// certificate as needed.
    pub async fn into_rustls_config(self) -> Result<RustlsConfig> {
        ensure_crypto_provider();
        match self {
            TlsConfig::Files { cert, key } => RustlsConfig::from_pem_file(&cert, &key)
                .await
                .with_context(|| {
                    format!(
                        "loading TLS cert {} / key {}",
                        cert.display(),
                        key.display()
                    )
                }),
            TlsConfig::SelfSigned { sans } => {
                let sans = if sans.is_empty() {
                    vec!["localhost".to_string()]
                } else {
                    sans
                };
                let cert = rcgen::generate_simple_self_signed(sans.clone())
                    .context("generating self-signed certificate")?;
                let cert_pem = cert.cert.pem();
                let key_pem = cert.key_pair.serialize_pem();
                tracing::warn!(
                    sans = ?sans,
                    "serving with a SELF-SIGNED TLS certificate — browsers will warn; use --tls-cert/--tls-key with a real cert in production"
                );
                RustlsConfig::from_pem(cert_pem.into_bytes(), key_pem.into_bytes())
                    .await
                    .context("installing self-signed certificate")
            }
        }
    }
}
