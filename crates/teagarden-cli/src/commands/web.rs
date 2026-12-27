// PARKED: not compiled yet (no `mod web;` in commands/mod.rs). It needs the teagarden-web crate,
// which needs teagarden-s3 from restore/gateways. See docs/design/WEB-PORTAL-RESTORE.md.
use anyhow::Result;
use std::sync::Arc;

use teagarden_s3::LocalFsVolumeHandle;
use teagarden_web::{TlsConfig, WebConfig, WebServer};

use crate::tgcfstab::expand_tilde;

#[allow(clippy::too_many_arguments)]
pub async fn serve(
    volume_name: &str,
    mountpoint: &str,
    bind: &str,
    admin_password: &str,
    title: &str,
    public_read: bool,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    tls_self_signed: Option<Option<String>>,
) -> Result<()> {
    super::volume::require_active_teagarden_mount(volume_name, mountpoint)?;
    let addr = bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address '{bind}': {e}"))?;

    let tls = match (tls_cert, tls_key, tls_self_signed) {
        (Some(cert), Some(key), _) => Some(TlsConfig::Files {
            cert: expand_tilde(&cert),
            key: expand_tilde(&key),
        }),
        (Some(_), None, _) | (None, Some(_), _) => {
            anyhow::bail!("--tls-cert and --tls-key must be provided together");
        }
        (None, None, Some(sans)) => {
            let sans = sans
                .map(|s| s.split(',').map(|x| x.trim().to_string()).collect())
                .unwrap_or_else(|| vec!["localhost".to_string()]);
            Some(TlsConfig::SelfSigned { sans })
        }
        (None, None, None) => None,
    };

    let scheme = if tls.is_some() { "https" } else { "http" };
    let volume = Arc::new(LocalFsVolumeHandle::new(mountpoint));
    let config = WebConfig {
        bind: addr,
        admin_password: admin_password.to_string(),
        share_secret: String::new(),
        site_title: title.to_string(),
        public_read,
        tls,
    };

    println!("Starting web GUI on {scheme}://{bind}");
    println!("  Mountpoint: {mountpoint}");
    if public_read {
        println!("  Access:     public (no authentication required)");
    } else {
        println!("  Access:     protected (admin password required)");
    }

    WebServer::new(volume, config).serve().await?;
    Ok(())
}
