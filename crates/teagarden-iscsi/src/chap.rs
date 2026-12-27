/// CHAP (RFC 1994) credentials for one iSCSI initiator: the shared secret used
/// to authenticate it, plus an optional secret for mutual (target) authentication.
///
/// # This type cannot be written to disk, by construction
///
/// It deliberately does **not** implement `Serialize`. `IscsiConfig` is a TOML
/// document, and while this type derived `Serialize` the shared secrets were
/// written to a plaintext file. Removing the derive makes that impossible to
/// express rather than merely discouraged — the compiler now rejects any attempt
/// to serialize a config containing one.
///
/// `Deserialize` is kept: an existing config must still be readable. Nothing in
/// the workspace ever serialized `IscsiConfig` (its only serde use is
/// `toml::from_str` at `config.rs`), so removing the write direction cost
/// nothing.
///
/// This is the proportionate fix, chosen over plumbing a credential vault into
/// this crate. The adversarial review of
/// `docs/tdds/secure-credential-storage.md` returned NO-GO partly on that point:
/// building a pluggable vault framework for secrets belonging to a target that
/// bails on invocation is the wrong priority next to simply removing the derive.
/// The broader "no secret in plaintext" work is still owed and still needs a
/// design — see that TDD.
///
/// `Debug` is also redacting and the secrets zeroize on drop; the derived `Debug`
/// previously printed both secrets as byte arrays, so one
/// `tracing::debug!("{config:?}")` would have logged them.
///
/// Reachability, so this is not overstated: `teagarden iscsi serve` fails closed
/// and starts no target (`commands/iscsi.rs`), so no shipped path wrote such a
/// config even before this change.
#[derive(Clone, serde::Deserialize, zeroize::ZeroizeOnDrop)]
pub struct ChapCredential {
    /// CHAP user name the initiator presents (its `CHAP_N`).
    #[zeroize(skip)]
    pub initiator_name: String,
    /// Shared secret used to verify the initiator's CHAP response.
    pub initiator_secret: [u8; 16],
    /// Secret used to answer a mutual-CHAP challenge from the initiator;
    /// `None` disables target-side (mutual) authentication.
    pub target_secret: Option<[u8; 16]>,
}

/// Redacting `Debug`: never print CHAP secrets.
///
/// The initiator name is not a secret and is the field you actually need when
/// reading a log, so it is kept. Whether a mutual secret is configured is also
/// shown, because it changes the authentication behaviour and revealing its
/// presence discloses nothing about its value.
impl std::fmt::Debug for ChapCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChapCredential")
            .field("initiator_name", &self.initiator_name)
            .field("initiator_secret", &"<redacted>")
            .field(
                "target_secret",
                &if self.target_secret.is_some() {
                    "<redacted>"
                } else {
                    "None"
                },
            )
            .finish()
    }
}

/// Compute a CHAP response: `MD5(id || secret || challenge)`, per RFC 1994.
pub fn compute_chap_response(id: u8, secret: &[u8; 16], challenge: &[u8]) -> [u8; 16] {
    let mut input = Vec::with_capacity(1 + secret.len() + challenge.len());
    input.push(id);
    input.extend_from_slice(secret);
    input.extend_from_slice(challenge);
    *md5::compute(&input)
}

/// Verify a CHAP response against the expected value for `(id, secret, challenge)`,
/// using a constant-time comparison to avoid leaking the secret via timing.
pub fn verify_chap_response(
    id: u8,
    secret: &[u8; 16],
    challenge: &[u8],
    response: &[u8; 16],
) -> bool {
    let expected = compute_chap_response(id, secret, challenge);
    // In constant time, so that the time tells nothing about the CHAP secret.
    use subtle::ConstantTimeEq as _;
    expected.ct_eq(response).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CHAP secret must never reach a log through `Debug`.
    ///
    /// The derived `Debug` printed both secrets as byte arrays, so one
    /// `tracing::debug!("{config:?}")` would have logged them. This asserts on
    /// the rendered string rather than on the impl, so it keeps failing if
    /// someone restores `#[derive(Debug)]`.
    #[test]
    fn debug_redacts_both_secrets() {
        let cred = ChapCredential {
            initiator_name: "iqn.2026-01.io.arf:initiator".to_string(),
            initiator_secret: [0xAB; 16],
            target_secret: Some([0xCD; 16]),
        };

        let rendered = format!("{cred:?}");

        // The name is not a secret and is what makes a log line useful.
        assert!(rendered.contains("iqn.2026-01.io.arf:initiator"));
        assert!(rendered.contains("<redacted>"));

        // No byte of either secret may appear, in any of the shapes Debug for
        // integers and arrays can produce.
        for forbidden in ["171", "205", "0xAB", "0xCD", "ab", "cd"] {
            assert!(
                !rendered.contains(forbidden),
                "secret material {forbidden:?} leaked into Debug output: {rendered}"
            );
        }
    }

    /// Absence of a mutual secret is safe to show; its value is not.
    #[test]
    fn debug_distinguishes_absent_target_secret() {
        let cred = ChapCredential {
            initiator_name: "iqn.2026-01.io.arf:i2".to_string(),
            initiator_secret: [0x11; 16],
            target_secret: None,
        };
        let rendered = format!("{cred:?}");
        assert!(rendered.contains("None"));
        assert!(!rendered.contains("17"), "leaked 0x11: {rendered}");
    }

    #[test]
    fn a_response_with_any_bit_changed_is_refused() {
        let secret = [9u8; 16];
        let response = compute_chap_response(3, &secret, b"challenge");
        assert!(verify_chap_response(3, &secret, b"challenge", &response));
        for bit in 0..128 {
            let mut changed = response;
            changed[bit / 8] ^= 1 << (bit % 8);
            assert!(
                !verify_chap_response(3, &secret, b"challenge", &changed),
                "bit {bit}"
            );
        }
    }
}
