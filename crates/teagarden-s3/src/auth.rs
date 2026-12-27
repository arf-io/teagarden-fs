/// AWS Signature Version 4 request authentication.
///
/// Verifies `Authorization: AWS4-HMAC-SHA256 ...` headers so standard AWS
/// CLI / SDK clients can authenticate against this gateway using a static
/// access_key / secret_key pair configured in [`GatewayConfig`].
use axum::http::{HeaderMap, Method, Uri};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Derive the AWS v4 signing key chain from the secret key.
pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// SHA-256 hex digest of a byte slice (used as the payload hash in v4 signing).
pub fn payload_hash(body: &[u8]) -> String {
    sha256_hex(body)
}

/// Verify a Signature V4 Authorization header.
///
/// Implements full canonical request construction:
/// <https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-authenticating-requests.html>
pub fn verify_request(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body_hash: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
) -> Result<(), &'static str> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing Authorization header")?;

    if !auth.starts_with("AWS4-HMAC-SHA256 ") {
        return Err("unsupported signature algorithm");
    }

    let (credential, signed_headers_str, provided_sig) = parse_authorization(auth)?;

    let parts: Vec<&str> = credential.split('/').collect();
    if parts.len() < 5 {
        return Err("malformed Credential");
    }
    let key_id = parts[0];
    let date = parts[1];
    let cred_region = parts[2];
    let service = parts[3];

    if key_id != access_key {
        return Err("unknown access key");
    }

    if cred_region != region {
        return Err("credential region does not match server region");
    }

    // Bind the credential scope to the S3 service. Without this, a signature
    // scoped to a different service ("sts", "ec2", ...) would be accepted as
    // long as the math worked out, weakening scope separation.
    if service != "s3" {
        return Err("credential service is not s3");
    }

    let timestamp = headers
        .get("x-amz-date")
        .or_else(|| headers.get("date"))
        .and_then(|v| v.to_str().ok())
        .ok_or("missing X-Amz-Date header")?;

    let signed_headers: Vec<&str> = signed_headers_str.split(';').collect();

    let canonical_request =
        build_canonical_request(method, uri, headers, &signed_headers, body_hash);

    let scope = format!("{date}/{cred_region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    // Use cred_region (validated == server region above) for spec-correct key derivation.
    let key = signing_key(secret_key, date, cred_region, service);
    let expected_sig = hex::encode(hmac_sha256(&key, string_to_sign.as_bytes()));

    // Constant-time comparison so a network attacker cannot recover the expected
    // signature byte-by-byte via response-timing of the short-circuiting `!=`.
    use subtle::ConstantTimeEq;
    let sig_ok = expected_sig.len() == provided_sig.len()
        && bool::from(expected_sig.as_bytes().ct_eq(provided_sig.as_bytes()));
    if !sig_ok {
        return Err("signature mismatch");
    }

    // Reject requests whose timestamp is more than 15 minutes from now.
    check_timestamp_freshness(timestamp)?;

    Ok(())
}

fn parse_authorization(auth: &str) -> Result<(&str, &str, &str), &'static str> {
    let params = auth.strip_prefix("AWS4-HMAC-SHA256 ").unwrap_or("");
    let mut credential = "";
    let mut signed_headers = "";
    let mut signature = "";

    for part in params.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            credential = v;
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_headers = v;
        } else if let Some(v) = part.strip_prefix("Signature=") {
            signature = v;
        }
    }

    if credential.is_empty() || signed_headers.is_empty() || signature.is_empty() {
        return Err("malformed Authorization header");
    }
    Ok((credential, signed_headers, signature))
}

/// Reject SigV4 timestamps more than 15 minutes from server time.
///
/// Timestamp format is `YYYYMMDDTHHmmssZ` as required by the SigV4 spec.
fn check_timestamp_freshness(timestamp: &str) -> Result<(), &'static str> {
    let ts = timestamp.as_bytes();
    if ts.len() < 15 {
        return Err("x-amz-date timestamp too short");
    }
    let parse = |s: &[u8]| -> Option<u64> { std::str::from_utf8(s).ok()?.parse().ok() };
    let (year, month, day, hour, min, sec) = match (
        parse(&ts[0..4]),
        parse(&ts[4..6]),
        parse(&ts[6..8]),
        parse(&ts[9..11]),
        parse(&ts[11..13]),
        parse(&ts[13..15]),
    ) {
        (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) => (y, mo, d, h, mi, s),
        _ => return Err("x-amz-date timestamp not parseable"),
    };

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || year < 1970 {
        return Err("x-amz-date timestamp out of range");
    }

    // Simplified Unix-epoch conversion (valid for dates after 1970).
    let is_leap = |y: u64| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let days_in_month = [0u64, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut days: u64 = (year.saturating_sub(1970)) * 365;
    // Leap years between 1970 and year-1
    let y1 = year.saturating_sub(1);
    days += (y1 / 4)
        .saturating_sub(1970 / 4)
        .saturating_sub((y1 / 100).saturating_sub(1970 / 100))
        + (y1 / 400).saturating_sub(1970 / 400);
    for m in 1..month {
        days += days_in_month[m as usize];
        if m == 2 && is_leap(year) {
            days += 1;
        }
    }
    days += day.saturating_sub(1);
    let req_epoch = days * 86400 + hour * 3600 + min * 60 + sec;

    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let skew = req_epoch.abs_diff(now_epoch);

    if skew > 900 {
        return Err("request timestamp too far from server time");
    }
    Ok(())
}

fn build_canonical_request(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    signed_headers: &[&str],
    payload_hash: &str,
) -> String {
    let path = uri.path();
    let canonical_uri = if path.is_empty() { "/" } else { path };
    let canonical_qs = canonical_query_string(uri.query().unwrap_or(""));

    let mut sorted_headers: Vec<(&str, String)> = signed_headers
        .iter()
        .filter_map(|name| {
            headers
                .get(*name)
                .and_then(|v| v.to_str().ok())
                .map(|v| (*name, v.trim().to_string()))
        })
        .collect();
    sorted_headers.sort_by_key(|(k, _)| *k);

    let mut canon_headers = String::new();
    let mut signed_list = String::new();
    for (i, (name, value)) in sorted_headers.iter().enumerate() {
        canon_headers.push_str(name);
        canon_headers.push(':');
        canon_headers.push_str(value);
        canon_headers.push('\n');
        if i > 0 {
            signed_list.push(';');
        }
        signed_list.push_str(name);
    }

    format!(
        "{}\n{canonical_uri}\n{canonical_qs}\n{canon_headers}\n{signed_list}\n{payload_hash}",
        method.as_str(),
    )
}

/// Generate the `Authorization` and `X-Amz-Date` header values for a request.
///
/// `body_hash` should be either a hex SHA-256 of the body or `"UNSIGNED-PAYLOAD"`.
/// Returns `(authorization_value, x_amz_date_value)`.
#[allow(clippy::too_many_arguments)]
pub fn sign_request_headers(
    method: &str,
    path: &str,
    query: &str,
    host: &str,
    body_hash: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
) -> (String, String) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Minimal timestamp: YYYYMMDDTHHMMSSZ
    let datetime = format_timestamp(now);
    let date = &datetime[..8];

    let canonical_qs = canonical_query_string(query);
    let canon_headers =
        format!("host:{host}\nx-amz-content-sha256:{body_hash}\nx-amz-date:{datetime}\n");
    let signed_list = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request =
        format!("{method}\n{path}\n{canonical_qs}\n{canon_headers}\n{signed_list}\n{body_hash}");

    let scope = format!("{date}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{datetime}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let key = signing_key(secret_key, date, region, "s3");
    let sig = hex::encode(hmac_sha256(&key, string_to_sign.as_bytes()));

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope},SignedHeaders={signed_list},Signature={sig}"
    );
    (auth, datetime)
}

fn format_timestamp(unix_secs: u64) -> String {
    // Minimal ISO 8601 basic format: YYYYMMDDTHHmmSSZ
    let s = unix_secs;
    let secs_per_min = 60u64;
    let secs_per_hr = 3600u64;
    let secs_per_day = 86400u64;
    // Days since epoch
    let days = s / secs_per_day;
    let rem = s % secs_per_day;
    let hh = rem / secs_per_hr;
    let mm = (rem % secs_per_hr) / secs_per_min;
    let ss = rem % secs_per_min;
    // Simple Gregorian date from days since 1970-01-01
    let (year, month, day) = days_to_ymd(days);
    format!("{year:04}{month:02}{day:02}T{hh:02}{mm:02}{ss:02}Z")
}

fn days_to_ymd(days: u64) -> (u32, u32, u32) {
    // Gregorian calendar computation
    let mut remaining = days as i64;
    let mut year = 1970u32;
    loop {
        let leap =
            (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
        let days_in_year = if leap { 366 } else { 365 };
        if remaining < days_in_year {
            break;
        }
        remaining -= days_in_year;
        year += 1;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let months = if leap {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut month = 1u32;
    for &days_in_month in &months {
        if remaining < days_in_month {
            break;
        }
        remaining -= days_in_month;
        month += 1;
    }
    (year, month, remaining as u32 + 1)
}

fn canonical_query_string(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    // Per AWS SigV4, the canonical query string is the request's parameters
    // URI-encoded EXACTLY ONCE under the strict ruleset. The parameters arrive on
    // the wire already percent-encoded, so we must decode them first and then
    // re-encode — otherwise an already-encoded value like `delimiter=%2F` would be
    // double-encoded to `%252F`, and a real AWS client (which encodes once) would
    // fail signature verification.
    let mut params: Vec<(String, String)> = query
        .split('&')
        .filter_map(|pair| {
            let mut it = pair.splitn(2, '=');
            let k = it.next()?;
            let v = it.next().unwrap_or("");
            Some((
                percent_encode_bytes(&percent_decode(k)),
                percent_encode_bytes(&percent_decode(v)),
            ))
        })
        .collect();
    params.sort();
    params
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Strict RFC 3986 / SigV4 percent-encoding of raw bytes: only unreserved
/// characters (`A-Za-z0-9-_.~`) pass through; everything else becomes `%XX`.
fn percent_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-decode `%XX` escapes to raw bytes. A literal `+` is left as-is (SigV4
/// treats query strings as RFC 3986, where `+` is a literal plus, not a space).
fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_key_deterministic() {
        let k1 = signing_key(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524",
            "us-east-1",
            "s3",
        );
        let k2 = signing_key(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524",
            "us-east-1",
            "s3",
        );
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 32);
    }

    #[test]
    fn canonical_qs_sorted() {
        let qs = canonical_query_string("prefix=hello&bucket=test&max-keys=100");
        assert_eq!(qs, "bucket=test&max-keys=100&prefix=hello");
    }

    #[test]
    fn canonical_qs_decodes_then_encodes_once() {
        // An already-encoded value (how a real AWS client sends it) must NOT be
        // double-encoded: %2F stays %2F, not %252F.
        assert_eq!(
            canonical_query_string("delimiter=%2F"),
            "delimiter=%2F",
            "already-encoded value must not be double-encoded"
        );
        // A raw reserved char on the wire is encoded exactly once.
        assert_eq!(canonical_query_string("delimiter=/"), "delimiter=%2F");
        // Encoded and raw forms canonicalize identically (so both verify).
        assert_eq!(
            canonical_query_string("prefix=a%2Fb"),
            canonical_query_string("prefix=a/b")
        );
        // A continuation-token (base64url, no padding) is unreserved-only and is
        // unchanged by canonicalization.
        assert_eq!(
            canonical_query_string("continuation-token=b2JqLzAwMQ"),
            "continuation-token=b2JqLzAwMQ"
        );
    }

    #[test]
    fn payload_hash_empty() {
        let h = payload_hash(b"");
        assert_eq!(
            h,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn payload_hash_known() {
        // SHA-256("hello world") = b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9
        let h = payload_hash(b"hello world");
        assert_eq!(
            h,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn percent_encode_unreserved() {
        assert_eq!(
            percent_encode_bytes(b"hello-world_test.foo~bar"),
            "hello-world_test.foo~bar"
        );
    }

    #[test]
    fn percent_encode_special() {
        assert_eq!(percent_encode_bytes(b"a b+c"), "a%20b%2Bc");
    }

    #[test]
    fn percent_decode_roundtrips() {
        assert_eq!(percent_decode("%2F"), b"/");
        assert_eq!(percent_decode("a%20b"), b"a b");
        assert_eq!(percent_decode("plain"), b"plain");
        // A literal '+' stays a '+' (RFC 3986, not form-encoding).
        assert_eq!(percent_decode("a+b"), b"a+b");
        // A malformed trailing '%' is passed through unchanged.
        assert_eq!(percent_decode("a%"), b"a%");
    }
}
