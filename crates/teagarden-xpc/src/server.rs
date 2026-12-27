use std::sync::Arc;
use teagarden_s3::volume::VolumeHandle;

use crate::{error::XpcError, handler::XpcHandler, proto};
use tokio::net::UnixListener;

/// Unix-socket server that accepts framed requests and dispatches them to a volume.
pub struct XpcServer {
    socket_path: std::path::PathBuf,
    volume: Arc<dyn VolumeHandle>,
}

impl XpcServer {
    /// Creates a server bound to `socket_path` that serves requests from `volume`.
    pub fn new(socket_path: impl Into<std::path::PathBuf>, volume: Arc<dyn VolumeHandle>) -> Self {
        Self {
            socket_path: socket_path.into(),
            volume,
        }
    }

    /// Returns the conventional per-user socket path under the macOS group container.
    pub fn default_socket_path() -> std::path::PathBuf {
        dirs::home_dir()
            .unwrap_or_default()
            .join("Library/Group Containers/io.teagarden/daemon.sock")
    }

    /// Binds the socket (removing any stale file) and serves connections forever,
    /// spawning a task per accepted connection.
    pub async fn serve(self) -> Result<(), XpcError> {
        if self.socket_path.exists() {
            std::fs::remove_file(&self.socket_path)?;
        }
        let listener = UnixListener::bind(&self.socket_path)?;
        // The socket is the only door to the volume: owner only, whatever the umask.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.socket_path, std::fs::Permissions::from_mode(0o600))?;
        }
        tracing::info!(path = %self.socket_path.display(), "XPC daemon listening");

        // SAFETY: geteuid has no preconditions and cannot fail.
        let owner = unsafe { libc::geteuid() };
        loop {
            let (mut stream, _addr) = listener.accept().await?;
            if !peer_is(&stream, owner) {
                tracing::warn!("XPC connection refused: peer is not the daemon's user");
                continue;
            }
            let handler = XpcHandler::new(self.volume.clone());
            tokio::spawn(async move {
                if let Err(e) = handle_connection(&mut stream, handler).await {
                    tracing::warn!("XPC connection error: {e}");
                }
            });
        }
    }
}

/// Whether the process on the other end of `stream` runs as `uid`. A peer whose
/// credentials cannot be read is not admitted.
fn peer_is(stream: &tokio::net::UnixStream, uid: u32) -> bool {
    stream.peer_cred().map(|c| c.uid() == uid).unwrap_or(false)
}

async fn handle_connection(
    stream: &mut tokio::net::UnixStream,
    handler: XpcHandler,
) -> Result<(), XpcError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    loop {
        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        const MAX_FRAME: usize = 64 * 1024 * 1024; // 64 MiB hard cap
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > MAX_FRAME {
            tracing::error!(len, "XPC frame exceeds maximum size; closing connection");
            return Err(XpcError::FrameTooLarge(len));
        }

        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;

        let req = proto::decode_request(&buf)?;
        let resp = handler.dispatch(req).await;

        let resp_bytes = proto::encode_response(&resp)?;
        let resp_len = (resp_bytes.len() as u32).to_le_bytes();
        stream.write_all(&resp_len).await?;
        stream.write_all(&resp_bytes).await?;
    }
}
