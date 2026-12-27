use anyhow::Result;
use std::sync::Arc;

use teagarden_nfs::{LocalFsVfs, NfsServer, ServerConfig};

/// What `nfs serve` tells the operator once it is listening. Nothing here is a
/// secret; the gateway has none (access is the loopback allowlist plus the owner
/// check, see `docs/NFS_COMPATIBILITY.md`).
pub(crate) fn serve_banner(
    bind: &std::net::SocketAddr,
    mountpoint: &str,
    export_path: &str,
) -> Vec<String> {
    let port = bind.port();
    vec![
        format!("Starting NFSv3 server on {bind}"),
        format!("  Mountpoint: {mountpoint}"),
        format!("  Export:     {export_path}"),
        "  Clients:    127.0.0.1 only, and only connections owned by the user running this gateway"
            .to_string(),
        String::new(),
        "The kernel NFS client connects as root, so a `mount -t nfs` is expected to be refused"
            .to_string(),
        "unless this gateway also runs as root (not yet tested against a kernel client; see"
            .to_string(),
        "docs/NFS_COMPATIBILITY.md, \"Known limits\"). Run as root, mount with:".to_string(),
        format!("  mount -t nfs -o port={port},mountport={port},nfsvers=3,tcp,nolock \\"),
        format!("      127.0.0.1:{export_path} /mnt/teagarden"),
    ]
}

pub async fn serve(volume: &str, mountpoint: &str, bind: &str, export_path: &str) -> Result<()> {
    super::volume::require_active_teagarden_mount(volume, mountpoint)?;
    let addr: std::net::SocketAddr = bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address '{bind}': {e}"))?;

    let vfs = Arc::new(LocalFsVfs::try_new(mountpoint)?);
    let config = ServerConfig {
        bind: addr,
        allowed_clients: vec!["127.0.0.1/32".into()],
        export_path: export_path.to_string(),
        // The default: only the user running this command (see ServerConfig).
        ..Default::default()
    };

    for line in serve_banner(&addr, mountpoint, export_path) {
        println!("{line}");
    }

    NfsServer::new(config, vfs).serve().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_banner_uses_the_real_port_and_states_the_root_limit() {
        let addr: std::net::SocketAddr = "127.0.0.1:12049".parse().unwrap();
        let text = serve_banner(&addr, "/mnt/vol", "/teagarden").join("\n");
        assert!(text.contains("port=12049,mountport=12049"), "{text}");
        assert!(!text.contains("2049,mountport=2049"), "{text}");
        assert!(text.contains("connects as root"), "{text}");
        assert!(text.contains("/mnt/teagarden"), "{text}");
        assert!(!text.contains("tgcryptfs"), "{text}");
    }
}
