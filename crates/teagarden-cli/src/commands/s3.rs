use anyhow::Result;
use std::sync::Arc;

use teagarden_s3::{GatewayConfig, LocalFsVolumeHandle, S3Gateway};

/// What `s3 serve` tells the operator once it is listening.
///
/// It never contains the secret key, and does not repeat the access key either:
/// the operator supplied both, and a banner lands in terminals, scrollback and
/// service logs. (The restored gateway printed a ready-to-paste
/// `aws configure set aws_secret_access_key <secret>` line.)
pub(crate) fn serve_banner(config: &GatewayConfig, mountpoint: &str) -> Vec<String> {
    let bind = config.bind;
    vec![
        format!("Starting S3 gateway on {bind}"),
        format!("  Mountpoint: {mountpoint}"),
        format!("  Region:     {}", config.region),
        String::new(),
        "Point an S3 client at it with the access key and secret key you gave this command:"
            .to_string(),
        format!(
            "  aws --endpoint-url http://{bind} --region {} s3 ls",
            config.region
        ),
    ]
}

/// Resolve a gateway secret from, in priority order: a file (recommended), then an
/// env var / `--flag` value. A secret passed as a bare CLI flag value is accepted
/// but warned about — it is visible in `ps`/process listings and shell history.
/// `flag` is the bare flag name (e.g. `--secret-key`), used for the warning and the
/// missing-secret error hint (the file variant is assumed to be `<flag>-file`).
/// An empty secret is refused: SigV4 with an empty key authenticates nobody.
pub(crate) fn resolve_secret(
    file: Option<&str>,
    value: Option<String>,
    flag: &str,
    what: &str,
) -> Result<String> {
    let secret = if let Some(path) = file {
        let buf = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("failed to read {what} file '{path}': {e}"))?;
        buf.trim_end_matches(['\n', '\r']).to_string()
    } else {
        match value {
            Some(v) => {
                // Catch both `--flag value` (separate arg) and `--flag=value` (one arg);
                // the latter is the more common shell form. (When the value came from the
                // env var instead, neither matches and we stay quiet.)
                let flag_eq = format!("{flag}=");
                if std::env::args().any(|a| a == flag || a.starts_with(&flag_eq)) {
                    eprintln!(
                        "warning: {what} passed on the command line ({flag} <value>) is visible in \
                         `ps`/process listings and shell history — prefer {flag}-file <PATH> or the \
                         env var."
                    );
                }
                v
            }
            None => anyhow::bail!(
                "{what} required — provide {flag}-file <PATH>, the env var, or {flag} <value>"
            ),
        }
    };
    anyhow::ensure!(!secret.is_empty(), "{what} is empty");
    Ok(secret)
}

pub async fn serve(
    volume_name: &str,
    mountpoint: &str,
    bind: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
) -> Result<()> {
    super::volume::require_active_teagarden_mount(volume_name, mountpoint)?;
    let addr: std::net::SocketAddr = bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address '{bind}': {e}"))?;
    if !addr.ip().is_loopback() {
        eprintln!(
            "warning: {addr} is not a loopback address; the gateway speaks plain HTTP, so the \
             signed requests and every object travel unencrypted on that network."
        );
    }

    let volume = Arc::new(LocalFsVolumeHandle::try_new(mountpoint)?);
    let config = GatewayConfig {
        bind: addr,
        access_key: access_key.to_string(),
        secret_key: secret_key.to_string(),
        region: region.to_string(),
    };

    for line in serve_banner(&config, mountpoint) {
        println!("{line}");
    }

    S3Gateway::new(volume, config).serve().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> GatewayConfig {
        GatewayConfig {
            bind: "127.0.0.1:9000".parse().unwrap(),
            access_key: "AKIA-DISTINCT-ACCESS-KEY".into(),
            secret_key: "DISTINCT-SECRET-VALUE-4f2c".into(),
            region: "us-east-1".into(),
        }
    }

    #[test]
    fn the_banner_prints_neither_the_secret_nor_the_access_key() {
        let cfg = config();
        let text = serve_banner(&cfg, "/mnt/vol").join("\n");
        assert!(!text.contains(&cfg.secret_key), "{text}");
        assert!(!text.contains(&cfg.access_key), "{text}");
        assert!(!text.contains("aws_secret_access_key"), "{text}");
        assert!(text.contains("http://127.0.0.1:9000"), "{text}");
    }

    #[test]
    fn a_secret_is_read_from_its_file_without_the_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "from-a-file\n").unwrap();
        let got = resolve_secret(path.to_str(), None, "--secret-key", "S3 secret key").unwrap();
        assert_eq!(got, "from-a-file");
    }

    #[test]
    fn a_missing_or_empty_secret_is_refused() {
        let err = resolve_secret(None, None, "--secret-key", "S3 secret key")
            .unwrap_err()
            .to_string();
        assert!(err.contains("--secret-key-file"), "{err}");
        let err = resolve_secret(None, Some(String::new()), "--secret-key", "S3 secret key")
            .unwrap_err()
            .to_string();
        assert!(err.contains("empty"), "{err}");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty");
        std::fs::write(&path, "\n").unwrap();
        assert!(resolve_secret(path.to_str(), None, "--secret-key", "S3 secret key").is_err());
    }
}
