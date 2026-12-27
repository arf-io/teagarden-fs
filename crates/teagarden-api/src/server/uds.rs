//! Serving the REST API on a Unix domain socket.
//!
//! A local client (a desktop application, a script) can reach the API without
//! a TCP port. Three checks stand in front of the bearer token, which still
//! applies to every request:
//!
//! 1. the socket lives in a directory that is a real directory (not a
//!    symlink), owned by this user, with mode 0700;
//! 2. the socket file itself is mode 0600;
//! 3. each accepted connection's peer uid (`SO_PEERCRED` / `LOCAL_PEERCRED`) must
//!    equal the expected uid, or the connection is closed before a byte is read.
//!
//! A socket left behind by a dead server is replaced; one a live server is
//! listening on is never touched.

use std::io::{Error, ErrorKind, Result};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::net::UnixListener;

/// A bound listener that removes its socket file when dropped.
pub struct BoundSocket {
    listener: UnixListener,
    path: std::path::PathBuf,
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl BoundSocket {
    /// The socket's path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Check (or create) the private directory for the socket and return nothing
/// when it is acceptable. `uid` is the user the directory must belong to.
fn prepare_dir(dir: &Path, uid: u32) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("{} is not a directory", dir.display()),
                ));
            }
            if meta.uid() != uid {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    format!("{} is not owned by the serving user", dir.display()),
                ));
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o700 {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "{} must have mode 0700 so no other user can reach the socket (it is {mode:o})",
                        dir.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            // `recursive` leaves parents at the default mode; only the leaf
            // matters, and it was created 0700 above. Re-check it.
            prepare_dir(dir, uid)
        }
        Err(e) => Err(e),
    }
}

/// Bind `path` after the directory checks above, remove a stale socket, and
/// set the socket's mode to 0600.
pub fn bind(path: &Path, uid: u32) -> Result<BoundSocket> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "the socket path needs a directory"))?;
    prepare_dir(dir, uid)?;

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            // A socket is stale when nothing accepts on it.
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    return Err(Error::new(
                        ErrorKind::AddrInUse,
                        format!("{} is in use by a running server", path.display()),
                    ))
                }
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(_) => {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "{} exists and is not a socket; not replacing it",
                    path.display()
                ),
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let listener = UnixListener::bind(path)?;
    let bound = BoundSocket {
        listener,
        path: path.to_path_buf(),
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(bound)
}

/// Accept connections and serve `app` on each whose peer uid is `peer_uid`.
/// Runs until the listener fails.
pub async fn serve(bound: BoundSocket, app: axum::Router, peer_uid: u32) -> Result<()> {
    loop {
        let (stream, _) = bound.listener.accept().await?;
        match stream.peer_cred() {
            Ok(cred) if cred.uid() == peer_uid => {}
            Ok(cred) => {
                tracing::warn!(
                    peer_uid = cred.uid(),
                    "refused a Unix socket connection from another user"
                );
                continue; // dropping the stream closes it
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not read the peer credentials; refusing the connection");
                continue;
            }
        }
        let service = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!(error = %e, "Unix socket connection ended with an error");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::auth::BearerAuth;
    use crate::server::state::AppState;
    use crate::service::auth::AuthService;
    use crate::service::deadman::DeadmanService;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TOKEN: &str = "uds-test-token-0123456789abcdef0123456789abcdef";

    fn me() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn private_dir(root: &Path) -> std::path::PathBuf {
        let dir = root.join("run");
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    fn app(root: &Path) -> axum::Router {
        let auth = AuthService::with_credentials(1, "h".into(), root.join("s.session"));
        let state = AppState::with_deadman(
            root.to_path_buf(),
            auth,
            DeadmanService::with_data_dir(root.join("deadman")),
        );
        crate::server::build_app(state, BearerAuth::new(TOKEN))
    }

    /// One HTTP/1.1 request over the socket; returns the whole response text.
    async fn request(path: &Path, req: &str) -> String {
        let mut s = tokio::net::UnixStream::connect(path).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    fn get(path: &str, token: Option<&str>) -> String {
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n")
    }

    #[tokio::test]
    async fn serves_the_api_over_the_socket_with_the_token_still_required() {
        let root = tempfile::TempDir::new().unwrap();
        let sock = private_dir(root.path()).join("api.sock");
        let bound = bind(&sock, me()).unwrap();
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let server = tokio::spawn(serve(bound, app(root.path()), me()));

        let version = request(&sock, &get("/api/v1/version", None)).await;
        assert!(version.starts_with("HTTP/1.1 200"), "{version}");
        let denied = request(&sock, &get("/api/v1/volumes", None)).await;
        assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
        let allowed = request(&sock, &get("/api/v1/volumes", Some(TOKEN))).await;
        assert!(allowed.starts_with("HTTP/1.1 200"), "{allowed}");
        server.abort();
    }

    #[tokio::test]
    async fn a_connection_from_another_uid_is_closed_without_an_answer() {
        let root = tempfile::TempDir::new().unwrap();
        let sock = private_dir(root.path()).join("api.sock");
        let bound = bind(&sock, me()).unwrap();
        // The server expects a different user than the one connecting.
        let server = tokio::spawn(serve(bound, app(root.path()), me().wrapping_add(1)));

        let reply = request(&sock, &get("/api/v1/version", None)).await;
        assert!(reply.is_empty(), "a foreign uid must get nothing: {reply}");
        server.abort();
    }

    #[test]
    fn a_directory_other_users_can_enter_is_refused() {
        let root = tempfile::TempDir::new().unwrap();
        let dir = root.path().join("open");
        std::fs::DirBuilder::new().mode(0o755).create(&dir).unwrap();
        let err = bind(&dir.join("api.sock"), me()).err().unwrap();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(!dir.join("api.sock").exists());

        // A directory that belongs to someone else is refused whatever its mode.
        let err = bind(
            &private_dir(root.path()).join("api.sock"),
            me().wrapping_add(1),
        )
        .err()
        .unwrap();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn a_missing_directory_is_created_0700() {
        let root = tempfile::TempDir::new().unwrap();
        let sock = root.path().join("teagarden").join("api.sock");
        let bound = bind(&sock, me()).unwrap();
        let mode = std::fs::metadata(sock.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        drop(bound);
        assert!(!sock.exists(), "the socket file is removed on drop");
    }

    #[tokio::test]
    async fn a_stale_socket_is_replaced_and_a_live_one_is_not() {
        let root = tempfile::TempDir::new().unwrap();
        let sock = private_dir(root.path()).join("api.sock");

        // A dead server's leftover: bound, then its listener leaked away.
        let stale = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        drop(stale); // the file stays, nothing accepts
        assert!(sock.exists());
        let bound = bind(&sock, me()).expect("a stale socket is replaced");

        let err = bind(&sock, me()).err().unwrap();
        assert_eq!(
            err.kind(),
            ErrorKind::AddrInUse,
            "a live socket is left alone"
        );
        drop(bound);
    }

    #[test]
    fn something_that_is_not_a_socket_is_never_replaced() {
        let root = tempfile::TempDir::new().unwrap();
        let path = private_dir(root.path()).join("api.sock");
        std::fs::write(&path, b"precious").unwrap();
        let err = bind(&path, me()).err().unwrap();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"precious");
    }
}
