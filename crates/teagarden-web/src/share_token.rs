//! HMAC-SHA256 share token generation and validation.
//!
//! Token format (before base64):
//!   HMAC-SHA256(secret, "{path}:{scope}:{expiry}") + ":" + path + ":" + scope + ":" + expiry
//!
//! The token is base64url-encoded (using `base64ct` with the URL_SAFE alphabet).
//! `expiry` is a Unix timestamp in seconds; 0 means the token never expires.

use base64ct::{Base64Url, Encoding};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// A generated share token and its decoded fields.
#[derive(Debug, Clone)]
pub struct ShareToken {
    /// Path prefix this token grants access to.
    pub path: String,
    /// Access scope: `"read"` or `"read-write"`.
    pub scope: String,
    /// Unix timestamp after which the token is invalid; 0 means never.
    pub expiry: u64,
    /// The full encoded token string to hand to users.
    pub token: String,
}

/// Create a new share token.
///
/// * `secret`      — HMAC signing secret (server-side)
/// * `path`        — path prefix the token covers
/// * `scope`       — `"read"` or `"read-write"`
/// * `expiry_secs` — Unix timestamp expiry (pass 0 for no expiry)
pub fn create(secret: &str, path: &str, scope: &str, expiry_secs: u64) -> ShareToken {
    let signed_msg = format!("{}:{}:{}", path, scope, expiry_secs);
    let mac = sign(secret, &signed_msg);
    let payload = format!("{}:{}:{}:{}", hex::encode(mac), path, scope, expiry_secs);
    let token = Base64Url::encode_string(payload.as_bytes());

    ShareToken {
        path: path.to_string(),
        scope: scope.to_string(),
        expiry: expiry_secs,
        token,
    }
}

/// Validate a token string.
///
/// Returns `true` if the token is correctly signed, not expired, covers
/// `required_path` (i.e. `required_path` starts with the token's path prefix),
/// and has at least the `required_scope` permissions.
pub fn validate(secret: &str, token_str: &str, required_path: &str, required_scope: &str) -> bool {
    // Decode base64.
    let Ok(decoded_bytes) = Base64Url::decode_vec(token_str) else {
        return false;
    };
    let Ok(decoded) = std::str::from_utf8(&decoded_bytes) else {
        return false;
    };

    // Expected format: {hmac_hex}:{path}:{scope}:{expiry}
    // Split on ':' but allow ':' in path by splitting at most 4 parts from the right.
    // We do a simple 4-field split: first 64 hex chars are the mac, then path, scope, expiry.
    // Because path itself might contain colons we split into at most 4 parts total.
    let parts: Vec<&str> = decoded.splitn(4, ':').collect();
    if parts.len() != 4 {
        return false;
    }
    let (stored_mac_hex, path, scope, expiry_str) = (parts[0], parts[1], parts[2], parts[3]);

    // Parse and check expiry.
    let Ok(expiry) = expiry_str.parse::<u64>() else {
        return false;
    };
    if expiry != 0 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > expiry {
            return false;
        }
    }

    // Verify HMAC.
    let signed_msg = format!("{}:{}:{}", path, scope, expiry_str);
    let expected_mac = sign(secret, &signed_msg);
    let Ok(stored_mac) = hex::decode(stored_mac_hex) else {
        return false;
    };
    if !constant_time_eq(&expected_mac, &stored_mac) {
        return false;
    }

    // Check path: required_path must be under the token's path prefix.
    // Normalise the stored path by trimming trailing slashes for comparison.
    let path_norm = path.trim_end_matches('/');
    let path_ok = path_norm.is_empty()
        || required_path == path_norm
        || required_path.starts_with(&format!("{}/", path_norm));
    if !path_ok {
        return false;
    }

    // Check scope: "read-write" token satisfies both "read" and "read-write" requirements.
    let scope_ok = scope == required_scope || (scope == "read-write" && required_scope == "read");
    if !scope_ok {
        return false;
    }

    true
}

fn sign(secret: &str, message: &str) -> Vec<u8> {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// Constant-time byte slice comparison.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "test-secret";

    #[test]
    fn roundtrip_read_token() {
        let tok = create(SECRET, "docs/", "read", 0);
        assert!(validate(SECRET, &tok.token, "docs/report.pdf", "read"));
    }

    #[test]
    fn readwrite_satisfies_read_requirement() {
        let tok = create(SECRET, "uploads/", "read-write", 0);
        assert!(validate(SECRET, &tok.token, "uploads/file.bin", "read"));
        assert!(validate(
            SECRET,
            &tok.token,
            "uploads/file.bin",
            "read-write"
        ));
    }

    #[test]
    fn read_does_not_satisfy_write_requirement() {
        let tok = create(SECRET, "docs/", "read", 0);
        assert!(!validate(SECRET, &tok.token, "docs/file.txt", "read-write"));
    }

    #[test]
    fn wrong_secret_rejected() {
        let tok = create(SECRET, "docs/", "read", 0);
        assert!(!validate(
            "wrong-secret",
            &tok.token,
            "docs/file.txt",
            "read"
        ));
    }

    #[test]
    fn wrong_path_rejected() {
        let tok = create(SECRET, "docs/", "read", 0);
        assert!(!validate(SECRET, &tok.token, "private/secret.txt", "read"));
    }

    #[test]
    fn expired_token_rejected() {
        // expiry = 1 (1970-01-01 00:00:01 UTC) is always in the past
        let tok = create(SECRET, "docs/", "read", 1);
        assert!(!validate(SECRET, &tok.token, "docs/file.txt", "read"));
    }

    #[test]
    fn never_expiry_accepted() {
        let tok = create(SECRET, "", "read", 0);
        assert!(validate(SECRET, &tok.token, "any/path.txt", "read"));
    }
}
