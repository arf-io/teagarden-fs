//! Serve a plain directory through the S3 gateway, for the real-client interop test
//! (`scripts/s3-interop-test.sh`, which drives it with boto3).
//!
//! This is a test harness for the library, not a way to run the product: it does
//! NOT check that the directory is a teagarden volume (`teagarden s3 serve` does),
//! so it would serve any directory in plaintext. It binds loopback only and takes
//! the secret from `TEAGARDEN_S3_SECRET`, never from the command line.
//!
//! Usage: `TEAGARDEN_S3_SECRET=... serve_dir DIR BIND ACCESS_KEY REGION`
//! Prints `LISTENING <addr>` once the port is bound.

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use std::sync::Arc;
    use teagarden_s3::{GatewayConfig, LocalFsVolumeHandle, S3Gateway};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, bind, access_key, region] = args.as_slice() else {
        anyhow::bail!(
            "usage: serve_dir DIR BIND ACCESS_KEY REGION (secret in TEAGARDEN_S3_SECRET)"
        );
    };
    let bind: std::net::SocketAddr = bind.parse()?;
    anyhow::ensure!(bind.ip().is_loopback(), "serve_dir binds loopback only");
    let secret_key = std::env::var("TEAGARDEN_S3_SECRET")
        .map_err(|_| anyhow::anyhow!("TEAGARDEN_S3_SECRET is not set"))?;

    let volume = Arc::new(LocalFsVolumeHandle::try_new(dir)?);
    let config = GatewayConfig {
        bind,
        access_key: access_key.clone(),
        secret_key,
        region: region.clone(),
    };
    println!("LISTENING {bind}");
    S3Gateway::new(volume, config).serve().await
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the S3 gateway's volume backend needs Linux (openat2)");
    std::process::exit(1);
}
