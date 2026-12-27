// PARKED: not compiled yet (no `mod portal;` in commands/mod.rs). It needs the teagarden-portal crate,
// which needs teagarden-s3 from restore/gateways. See docs/design/WEB-PORTAL-RESTORE.md.
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;

use teagarden_portal::{PortalConfig, PortalServer, SmtpConfig, SmtpTlsMode, TlsConfig};
use teagarden_s3::LocalFsVolumeHandle;

use crate::tgcfstab::expand_tilde;

/// The placeholder secret shipped as the CLI default. Running with this value
/// would let anyone forge session and share-link tokens, so it is treated as
/// "unset" and replaced with a persisted, randomly-generated secret.
const PLACEHOLDER_SECRET: &str = "change-me-in-production";

#[allow(clippy::too_many_arguments)]
pub async fn serve(
    volume_name: &str,
    mountpoint: &str,
    bind: &str,
    data_dir: &str,
    base_url: &str,
    hmac_secret: &str,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    tls_self_signed: Option<Option<String>>,
) -> Result<()> {
    super::volume::require_active_teagarden_mount(volume_name, mountpoint)?;
    let addr = bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address '{bind}': {e}"))?;

    // Resolve the TLS mode from the flags. Cert+key files take precedence over
    // self-signed; the two file flags must be given together.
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

    let data_dir = expand_tilde(data_dir);
    tokio::fs::create_dir_all(&data_dir)
        .await
        .with_context(|| format!("creating portal data dir {}", data_dir.display()))?;
    // The data dir holds the user store and the generated HMAC signing key, so
    // keep it owner-only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))
            .await
            .with_context(|| format!("setting 0700 on {}", data_dir.display()))?;
    }

    // Resolve the HMAC secret. If the operator left the placeholder default,
    // generate a strong random secret and persist it under the data dir so
    // session/share tokens survive restarts — never run with a publicly-known
    // signing key. An explicit-but-too-short secret is rejected.
    let hmac_secret = resolve_hmac_secret(hmac_secret, &data_dir).await?;

    // Wire SMTP from environment when configured; otherwise fall back to
    // log-only delivery (a warning is emitted by the server in that case).
    let smtp = smtp_from_env();
    if smtp.is_none() {
        println!(
            "  Email:      log-only (set SMTP_HOST/SMTP_PORT/SMTP_USERNAME/SMTP_PASSWORD/SMTP_FROM for real delivery)"
        );
    } else {
        println!("  Email:      SMTP delivery enabled");
    }

    let scheme = if tls.is_some() { "https" } else { "http" };
    let volume = Arc::new(LocalFsVolumeHandle::new(mountpoint));
    let config = PortalConfig {
        bind: addr,
        data_dir: data_dir.clone(),
        volume_handle: volume,
        hmac_secret,
        base_url: base_url.to_string(),
        smtp,
        tls,
    };

    println!("Starting portal on {scheme}://{bind}");
    println!("  Mountpoint: {mountpoint}");
    println!("  Data dir:   {}", data_dir.display());
    println!("  Base URL:   {base_url}");

    PortalServer::new(config).serve().await?;
    Ok(())
}

/// Resolve the effective HMAC signing secret.
///
/// - An explicitly-provided secret must be at least 16 bytes; a shorter one is a
///   hard error (we never silently discard the operator's value and substitute a
///   per-node random key, which would break cross-node token validation).
/// - When the placeholder default is left in place ("unset"), a strong random
///   secret is loaded from — or generated and persisted to — `session_hmac.key`,
///   created with mode 0600 so the signing key is never world-readable.
async fn resolve_hmac_secret(supplied: &str, data_dir: &Path) -> Result<Vec<u8>> {
    if supplied != PLACEHOLDER_SECRET {
        if supplied.len() < 16 {
            anyhow::bail!(
                "--hmac-secret is too short ({} bytes); provide at least 16 bytes, \
                 or omit it to auto-generate a persisted random secret",
                supplied.len()
            );
        }
        return Ok(supplied.as_bytes().to_vec());
    }

    let key_path = data_dir.join("session_hmac.key");
    if let Ok(existing) = tokio::fs::read(&key_path).await {
        if existing.len() >= 16 {
            eprintln!(
                "warning: no --hmac-secret set; using the persisted random secret at {}",
                key_path.display()
            );
            return Ok(existing);
        }
    }

    use rand::RngCore;
    let mut secret = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret);
    write_secret_0600(&key_path, &secret)?;
    eprintln!(
        "warning: no --hmac-secret set; generated a new random secret and saved it to {} (mode 0600)",
        key_path.display()
    );
    Ok(secret)
}

/// Write `secret` to `path`, creating it with mode 0600 so the signing key is
/// never momentarily world-readable, and propagating (not swallowing) any error.
fn write_secret_0600(path: &Path, secret: &[u8]) -> Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        f.write_all(secret)
            .with_context(|| format!("writing {}", path.display()))?;
        // Enforce 0600 even if the file pre-existed with looser permissions.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut f =
            std::fs::File::create(path).with_context(|| format!("creating {}", path.display()))?;
        f.write_all(secret)
            .with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

/// Build an [`SmtpConfig`] from `SMTP_*` environment variables, or `None` when
/// the required variables are absent.
fn smtp_from_env() -> Option<SmtpConfig> {
    let host = std::env::var("SMTP_HOST").ok()?;
    let port = std::env::var("SMTP_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(587);
    let username = std::env::var("SMTP_USERNAME").unwrap_or_default();
    let password = std::env::var("SMTP_PASSWORD").unwrap_or_default();
    let from_address = std::env::var("SMTP_FROM").unwrap_or_else(|_| format!("teagarden@{host}"));
    // Implicit TLS (port 465) when SMTP_TLS=tls/implicit, otherwise STARTTLS.
    let tls_mode = match std::env::var("SMTP_TLS").as_deref() {
        Ok("tls") | Ok("implicit") | Ok("465") => SmtpTlsMode::Tls,
        _ => SmtpTlsMode::StartTls,
    };
    Some(SmtpConfig {
        host,
        port,
        username,
        password,
        from_address,
        tls_mode,
    })
}
