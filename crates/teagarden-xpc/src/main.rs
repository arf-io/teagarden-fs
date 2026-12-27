//! Binary entrypoint for the teagarden XPC daemon: initializes tracing, resolves
//! the socket and mount paths (from environment overrides or defaults), backs the
//! volume with a local-filesystem handle, and runs the Unix-socket server.

/// The daemon needs a volume backend, and the only one is Linux's
/// (`teagarden_s3::local_volume::LocalFsVolumeHandle`, built on `openat2`). Say so
/// instead of starting something that cannot serve.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!(
        "teagarden-xpc has no volume backend on this platform: the only one \
         (teagarden-s3's LocalFsVolumeHandle) needs Linux's openat2. Nothing was started."
    );
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use std::sync::Arc;
    use teagarden_s3::local_volume::LocalFsVolumeHandle;
    use teagarden_xpc::config::XpcConfig;

    let config = XpcConfig::default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&config.log_level)),
        )
        .init();

    let socket_path = std::env::var("TEAGARDEN_XPC_SOCKET")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| config.socket_path.clone());

    // The directory served is whatever this names, so it must be named: a default
    // under /tmp would serve (and let anyone pre-create) a plaintext directory.
    let mount_path = std::env::var("TEAGARDEN_XPC_MOUNT")
        .map(std::path::PathBuf::from)
        .map_err(|_| {
            anyhow::anyhow!(
                "TEAGARDEN_XPC_MOUNT is not set: name the mounted teagarden volume to serve"
            )
        })?;

    let volume = Arc::new(LocalFsVolumeHandle::try_new(&mount_path)?);

    teagarden_xpc::server::XpcServer::new(socket_path, volume)
        .serve()
        .await?;
    Ok(())
}
