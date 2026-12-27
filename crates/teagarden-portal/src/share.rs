/// Share-link creation and validation for the teagarden portal.
///
/// Share links are HMAC-SHA256-signed URL tokens that encode a path, a scope
/// (read-only or read-write), and an expiry timestamp. They can be handed to
/// unauthenticated users and are safe to embed in URLs.
///
/// Token format (URL-safe):  `<payload_hex>.<hmac_hex>`
///
/// where `payload` is JSON: `{"path":"…","scope":"read","exp":<unix>}`.
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// The access scope granted by a share link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareScope {
    /// Token grants read access only.
    Read,
    /// Token grants read and write access.
    Write,
}

/// The decoded, verified contents of a share token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareClaims {
    /// Volume-relative path this token grants access to.
    pub path: String,
    /// Access scope.
    pub scope: ShareScope,
    /// Unix timestamp (seconds) at which the token expires.
    pub exp: u64,
}

// ---------------------------------------------------------------------------
// Token codec
// ---------------------------------------------------------------------------

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hmac_hex(key: &[u8], message: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    hex::encode(mac.finalize().into_bytes())
}

/// Create a signed share token.
///
/// # Arguments
///
/// * `key` – HMAC secret.
/// * `path` – volume-relative path being shared.
/// * `scope` – [`ShareScope::Read`] or [`ShareScope::Write`].
/// * `ttl_secs` – how many seconds until the token expires.
///
/// # Returns
///
/// An opaque string safe to embed in a URL path segment.
pub fn create_share_token(
    key: &[u8],
    path: impl Into<String>,
    scope: ShareScope,
    ttl_secs: u64,
) -> Result<String> {
    let claims = ShareClaims {
        path: path.into(),
        scope,
        exp: now_secs() + ttl_secs,
    };
    let payload_json = serde_json::to_vec(&claims)?;
    let payload_hex = hex::encode(&payload_json);
    let sig = hmac_hex(key, payload_json.as_slice());
    Ok(format!("{}.{}", payload_hex, sig))
}

/// Validate a share token produced by [`create_share_token`].
///
/// Returns the decoded [`ShareClaims`] or an error if the token is invalid,
/// tampered-with, or expired.
pub fn validate_share_token(key: &[u8], token: &str) -> Result<ShareClaims> {
    let dot = token
        .rfind('.')
        .context("malformed share token (no separator)")?;
    let payload_hex = &token[..dot];
    let sig_hex = &token[dot + 1..];

    let payload_bytes = hex::decode(payload_hex).context("malformed share token (bad hex)")?;

    // Verify HMAC before decoding.
    let expected = hmac_hex(key, &payload_bytes);
    if !constant_time_eq(sig_hex.as_bytes(), expected.as_bytes()) {
        bail!("share token has invalid signature");
    }

    let claims: ShareClaims =
        serde_json::from_slice(&payload_bytes).context("malformed share token (bad JSON)")?;

    if claims.exp < now_secs() {
        bail!("share token has expired");
    }

    Ok(claims)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"test-share-key";

    #[test]
    fn round_trip_read_token() {
        let token = create_share_token(KEY, "/docs/readme.md", ShareScope::Read, 3600).unwrap();
        let claims = validate_share_token(KEY, &token).unwrap();
        assert_eq!(claims.path, "/docs/readme.md");
        assert_eq!(claims.scope, ShareScope::Read);
    }

    #[test]
    fn round_trip_write_token() {
        let token = create_share_token(KEY, "/uploads/", ShareScope::Write, 7200).unwrap();
        let claims = validate_share_token(KEY, &token).unwrap();
        assert_eq!(claims.scope, ShareScope::Write);
    }

    #[test]
    fn tampered_token_is_rejected() {
        let token = create_share_token(KEY, "/secret", ShareScope::Read, 3600).unwrap();
        // Flip the last character of the payload hex.
        let mut bad = token.clone();
        let idx = bad.rfind('.').unwrap() - 1;
        let ch = bad.chars().nth(idx).unwrap();
        let replacement = if ch == 'a' { 'b' } else { 'a' };
        bad.replace_range(idx..idx + 1, &replacement.to_string());
        let err = validate_share_token(KEY, &bad);
        assert!(err.is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let token = create_share_token(KEY, "/file", ShareScope::Read, 3600).unwrap();
        let err = validate_share_token(b"wrong-key", &token);
        assert!(err.is_err());
    }

    #[test]
    fn expired_token_is_rejected() {
        // Build a token whose expiry is in the past by crafting the claims directly.
        let claims = ShareClaims {
            path: "/file".into(),
            scope: ShareScope::Read,
            exp: 1, // Unix timestamp 1 second — definitely in the past.
        };
        let payload_json = serde_json::to_vec(&claims).unwrap();
        let payload_hex = hex::encode(&payload_json);
        let sig = hmac_hex(KEY, &payload_json);
        let token = format!("{}.{}", payload_hex, sig);
        let err = validate_share_token(KEY, &token);
        assert!(err.is_err());
    }

    #[test]
    fn malformed_token_is_rejected() {
        let err = validate_share_token(KEY, "notavalidtoken");
        assert!(err.is_err());
        let err2 = validate_share_token(KEY, "dead.beef");
        assert!(err2.is_err());
    }
}
