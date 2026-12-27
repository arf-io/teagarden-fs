use std::sync::{Arc, OnceLock};

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

use crate::error::ApiError;

/// Per-process random key used for keyed BLAKE3 token hashing.
/// Generated once on first use and held for the lifetime of the process.
/// This ensures that even if two servers hash the same token, the resulting
/// hashes differ, preventing cross-process hash precomputation attacks.
static TOKEN_HASH_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn token_hash_key() -> &'static [u8; 32] {
    TOKEN_HASH_KEY.get_or_init(|| {
        use rand::RngCore;
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        key
    })
}

/// Shared bearer token state for API authentication.
///
/// On server start, a random token is generated and displayed to the user.
/// A keyed BLAKE3 hash of the token is stored here; incoming requests must
/// present the token in the `Authorization: Bearer <token>` header.
#[derive(Clone)]
pub struct BearerAuth {
    /// Keyed BLAKE3 hash of the bearer token (we never store the raw token).
    token_hash: Arc<[u8; 32]>,
}

impl BearerAuth {
    /// Create a new BearerAuth from a raw token string.
    /// Stores only the keyed hash internally.
    pub fn new(token: &str) -> Self {
        let hash = blake3::keyed_hash(token_hash_key(), token.as_bytes());
        Self {
            token_hash: Arc::new(*hash.as_bytes()),
        }
    }

    /// Verify a candidate token against the stored hash.
    pub fn verify(&self, candidate: &str) -> bool {
        let candidate_hash = blake3::keyed_hash(token_hash_key(), candidate.as_bytes());
        // Constant-time comparison to prevent timing attacks
        constant_time_eq(self.token_hash.as_ref(), candidate_hash.as_bytes())
    }
}

/// Where [`resolve_token`] got the bearer token from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenOrigin {
    /// Handed in by the caller.
    Supplied,
    /// Read from (or created in) this token file.
    File(std::path::PathBuf),
    /// Generated for this run; the caller must show it on a terminal.
    Generated,
}

/// The shortest token a file may hold. Generated tokens are 64 hex characters.
const MIN_TOKEN_LEN: usize = 32;

/// Pick the bearer token for a server run.
///
/// 1. `explicit`, when given.
/// 2. `file`: its contents when it exists (it must be a regular file owned by
///    this user with no group or other permission bits, so a token anyone could
///    read is refused); otherwise a fresh token written to it with mode 0600.
///    This makes the token stable across restarts without printing it.
/// 3. Otherwise a fresh token for this run, only when stderr is a terminal the
///    caller can show it on; with nowhere to show it the call fails instead of
///    sending a credential to a log.
pub fn resolve_token(
    explicit: Option<String>,
    file: Option<&std::path::Path>,
) -> std::io::Result<(String, TokenOrigin)> {
    use std::io::{Error, ErrorKind, IsTerminal};

    if let Some(token) = explicit {
        let token = token.trim().to_string();
        if token.len() < MIN_TOKEN_LEN {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("the bearer token must be at least {MIN_TOKEN_LEN} characters"),
            ));
        }
        return Ok((token, TokenOrigin::Supplied));
    }
    if let Some(path) = file {
        let token = read_or_create_token_file(path)?;
        return Ok((token, TokenOrigin::File(path.to_path_buf())));
    }
    if !std::io::stderr().is_terminal() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "no bearer token configured and no terminal to show a generated one on; \
             pass a token file so the token is stored (mode 0600) instead of logged",
        ));
    }
    Ok((generate_token(), TokenOrigin::Generated))
}

#[cfg(unix)]
fn read_or_create_token_file(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    let euid = unsafe { libc::geteuid() };
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("{} is not a regular file", path.display()),
                ));
            }
            if meta.uid() != euid || meta.permissions().mode() & 0o077 != 0 {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "{} must be owned by this user with mode 0600 (it is mode {:o})",
                        path.display(),
                        meta.permissions().mode() & 0o777
                    ),
                ));
            }
            let mut text = String::new();
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?
                .take(4096)
                .read_to_string(&mut text)?;
            let token = text.trim().to_string();
            if token.len() < MIN_TOKEN_LEN || token.chars().any(|c| !c.is_ascii_graphic()) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "{} does not hold a token of at least {MIN_TOKEN_LEN} printable characters",
                        path.display()
                    ),
                ));
            }
            Ok(token)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            let token = generate_token();
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            f.write_all(token.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            Ok(token)
        }
        Err(e) => Err(e),
    }
}

#[cfg(not(unix))]
fn read_or_create_token_file(_path: &std::path::Path) -> std::io::Result<String> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "token files are supported on Unix only",
    ))
}

/// Generate a cryptographically random API token (32 bytes, hex-encoded).
pub fn generate_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

use subtle::ConstantTimeEq;

/// Constant-time byte comparison backed by the `subtle` crate.
/// The compiler cannot optimize away the work done by `subtle::ConstantTimeEq`.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Extract bearer token from Authorization header.
fn extract_bearer_token(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// Axum middleware that enforces bearer token authentication.
///
/// Allows unauthenticated access to:
/// - `GET /api/v1/status` (health check)
/// - `GET /api/v1/version` (version info)
///
/// All other endpoints require a valid `Authorization: Bearer <token>` header.
pub async fn require_auth(request: Request, next: Next) -> Result<Response, ApiError> {
    let path = request.uri().path();
    let method = request.method().clone();

    // Allow unauthenticated access to health/version endpoints
    if method == http::Method::GET && (path == "/api/v1/status" || path == "/api/v1/version") {
        return Ok(next.run(request).await);
    }

    // Extract BearerAuth from extensions
    let auth = request
        .extensions()
        .get::<BearerAuth>()
        .cloned()
        .ok_or(ApiError::Internal("auth middleware misconfigured".into()))?;

    // Verify bearer token
    let token = extract_bearer_token(&request).ok_or(ApiError::AuthRequired)?;
    if !auth.verify(token) {
        return Err(ApiError::AuthRequired);
    }

    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_token_is_64_hex_chars() {
        let token = generate_token();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn generate_token_is_unique() {
        let t1 = generate_token();
        let t2 = generate_token();
        assert_ne!(t1, t2);
    }

    #[test]
    fn bearer_auth_verify_correct_token() {
        let token = "test-token-abc123";
        let auth = BearerAuth::new(token);
        assert!(auth.verify(token));
    }

    #[test]
    fn bearer_auth_reject_wrong_token() {
        let auth = BearerAuth::new("correct-token");
        assert!(!auth.verify("wrong-token"));
    }

    #[test]
    fn bearer_auth_reject_empty_token() {
        let auth = BearerAuth::new("my-token");
        assert!(!auth.verify(""));
    }

    #[test]
    fn constant_time_eq_equal() {
        assert!(constant_time_eq(b"hello", b"hello"));
    }

    #[test]
    fn constant_time_eq_different() {
        assert!(!constant_time_eq(b"hello", b"world"));
    }

    #[test]
    fn constant_time_eq_different_lengths() {
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    fn token_dir() -> tempfile::TempDir {
        tempfile::TempDir::new().unwrap()
    }

    #[test]
    fn a_supplied_token_wins_and_a_short_one_is_refused() {
        let long = "x".repeat(40);
        let (t, o) = resolve_token(Some(format!("  {long}\n")), None).unwrap();
        assert_eq!((t.as_str(), o), (long.as_str(), TokenOrigin::Supplied));
        assert!(resolve_token(Some("short".into()), None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_token_file_is_created_0600_and_read_back_unchanged() {
        use std::os::unix::fs::PermissionsExt;
        let dir = token_dir();
        let path = dir.path().join("sub").join("api.token");
        let (first, origin) = resolve_token(None, Some(&path)).unwrap();
        assert_eq!(origin, TokenOrigin::File(path.clone()));
        assert_eq!(first.len(), 64);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let (second, _) = resolve_token(None, Some(&path)).unwrap();
        assert_eq!(first, second, "the token must survive a restart");
    }

    #[cfg(unix)]
    #[test]
    fn a_world_readable_token_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = token_dir();
        let path = dir.path().join("api.token");
        std::fs::write(&path, "a".repeat(64)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = resolve_token(None, Some(&path)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_or_short_token_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = token_dir();
        let real = dir.path().join("real.token");
        std::fs::write(&real, "a".repeat(64)).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.token");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(resolve_token(None, Some(&link)).is_err());

        let short = dir.path().join("short.token");
        std::fs::write(&short, "tiny").unwrap();
        std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            resolve_token(None, Some(&short)).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}
