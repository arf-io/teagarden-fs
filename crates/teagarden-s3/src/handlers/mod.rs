/// Handlers for bucket-level operations (list, create, delete, list objects).
pub mod bucket;
/// Handlers for the S3 multipart upload API and its in-memory upload state.
pub mod multipart;
/// Handlers for object-level operations (get, put, head, delete) and dispatch.
pub mod object;

/// Reject a request whose query string carries a sub-resource this gateway does
/// not implement.
///
/// # Why this exists
///
/// S3 encodes whole sub-APIs in the query string — `?acl`, `?tagging`,
/// `?versioning`, `?lifecycle`, `?policy` and friends. The handlers here parse
/// their parameters with serde structs, and **serde silently ignores keys it
/// does not know**. Without this check, an unrecognized sub-resource does not
/// fail; it falls through to the plain object/bucket operation on the same
/// method and path.
///
/// That is not merely a wrong status code. Observed on 2026-09-01, before this
/// existed:
///
/// - `PUT /{bucket}/{key}?acl` — an `aws s3api put-object-acl` call — ran
///   PutObject and **overwrote the object's contents with the ACL XML body**;
/// - `DELETE /{bucket}/{key}?tagging` — `delete-object-tagging` — **deleted the
///   object**;
/// - `GET /{bucket}/{key}?acl` returned the object's data in place of an ACL.
///
/// Two of those destroy user data while returning a success status. A gateway
/// that cannot implement a sub-resource must refuse it, not guess at a
/// different operation, so this fails closed with `501 NotImplemented`.
pub fn reject_unknown_subresource(
    query: Option<&str>,
    allowed: &[&str],
) -> Result<(), crate::error::S3Error> {
    let Some(query) = query else { return Ok(()) };
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let key = pair.split('=').next().unwrap_or(pair);
        if key.is_empty() {
            continue;
        }
        if !allowed.contains(&key) {
            return Err(crate::error::S3Error::NotImplemented(format!(
                "unsupported sub-resource or query parameter '{key}'"
            )));
        }
    }
    Ok(())
}

/// S3 bucket naming rules (3 to 63 characters of lower-case letters, digits, dots
/// and hyphens; starting and ending with a letter or digit; no `..`; not shaped
/// like an IPv4 address). Applied when a bucket is created.
pub fn valid_bucket_name(name: &str) -> bool {
    let b = name.as_bytes();
    if !(3..=63).contains(&b.len()) {
        return false;
    }
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    if !alnum(b[0]) || !alnum(b[b.len() - 1]) {
        return false;
    }
    if !b.iter().all(|&c| alnum(c) || c == b'.' || c == b'-') || name.contains("..") {
        return false;
    }
    let parts: Vec<&str> = name.split('.').collect();
    let looks_like_ip = parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok());
    !looks_like_ip
}

/// Refuse a request for a bucket that is not there. Every object operation starts
/// here, so nothing is written into (or reported about) a bucket that does not
/// exist.
pub(crate) async fn require_bucket(
    state: &crate::gateway::GatewayState,
    bucket: &str,
) -> Result<(), crate::error::S3Error> {
    match state.volume.bucket_exists(bucket).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(crate::error::S3Error::NoSuchBucket(bucket.to_string())),
        Err(e) => Err(crate::error::S3Error::InternalError(e.to_string())),
    }
}

/// Refuse object keys the volume cannot represent faithfully. Keys are paths on
/// the volume, so `.`/`..`/empty segments would silently alias other keys, and a
/// key ending in `/` (a "folder" marker object) would become a plain file that
/// blocks the directory of that name.
pub(crate) fn validate_key(key: &str) -> Result<(), crate::error::S3Error> {
    use crate::error::S3Error;
    if key.is_empty() || key.contains('\0') {
        return Err(S3Error::InvalidArgument("invalid object key".into()));
    }
    if key.ends_with('/') {
        // Reads and deletes map this to "no such object" (see the callers); only a
        // write is refused outright.
        return Err(S3Error::NotImplemented(
            "keys ending in '/' (folder marker objects) are not stored; directories exist only as key prefixes".into(),
        ));
    }
    if key
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(S3Error::InvalidArgument(
            "object keys may not contain empty, '.' or '..' path segments".into(),
        ));
    }
    Ok(())
}

/// Headers that ask for something this gateway does not do. Ignoring one would
/// answer 200 for a request that was not carried out (a CopyObject that stores the
/// empty body, metadata or an ACL that is dropped), so a write that carries one is
/// refused with `501 NotImplemented` before anything is stored.
pub(crate) fn reject_unsupported_write_headers(
    headers: &axum::http::HeaderMap,
) -> Result<(), crate::error::S3Error> {
    use crate::error::S3Error;
    for (name, value) in headers {
        let n = name.as_str();
        let refused = n.starts_with("x-amz-copy-source")
            || n.starts_with("x-amz-meta-")
            || n == "x-amz-metadata-directive"
            || n == "x-amz-acl"
            || n.starts_with("x-amz-grant-")
            || n == "x-amz-tagging"
            || n == "x-amz-tagging-directive"
            || n.starts_with("x-amz-server-side-encryption")
            || n.starts_with("x-amz-object-lock-")
            || n == "x-amz-website-redirect-location"
            || n == "x-amz-expected-bucket-owner"
            || (n == "x-amz-storage-class" && value.as_bytes() != b"STANDARD")
            // Conditional writes are not atomic here.
            || n == "if-match"
            || n == "if-none-match"
            || n == "if-modified-since"
            || n == "if-unmodified-since";
        if refused {
            return Err(S3Error::NotImplemented(format!(
                "request header '{n}' is not supported by this gateway; nothing was stored"
            )));
        }
    }
    Ok(())
}

/// Query keys understood by the object-level handlers.
pub const OBJECT_QUERY_KEYS: &[&str] = &["partNumber", "uploadId", "uploads"];

/// Query keys understood by the bucket-level handlers.
pub const BUCKET_QUERY_KEYS: &[&str] = &[
    "list-type",
    "prefix",
    "delimiter",
    "max-keys",
    "marker",
    "continuation-token",
    "start-after",
    "encoding-type",
    "location",
    "delete",
    "uploads",
];

#[cfg(test)]
mod subresource_tests {
    use super::*;

    #[test]
    fn known_object_params_pass() {
        assert!(
            reject_unknown_subresource(Some("uploadId=abc&partNumber=2"), OBJECT_QUERY_KEYS)
                .is_ok()
        );
        assert!(reject_unknown_subresource(Some("uploads"), OBJECT_QUERY_KEYS).is_ok());
        assert!(reject_unknown_subresource(None, OBJECT_QUERY_KEYS).is_ok());
        assert!(reject_unknown_subresource(Some(""), OBJECT_QUERY_KEYS).is_ok());
    }

    /// The three that destroyed or leaked data before this check existed.
    #[test]
    fn destructive_subresources_are_refused() {
        for q in ["acl", "tagging", "acl=", "tagging=&uploadId=x", "retention"] {
            let err = reject_unknown_subresource(Some(q), OBJECT_QUERY_KEYS)
                .expect_err("must refuse unknown sub-resource");
            assert!(format!("{err:?}").contains("NotImplemented"), "{err:?}");
        }
    }

    #[test]
    fn bucket_listing_params_pass_but_versioning_is_refused() {
        assert!(reject_unknown_subresource(
            Some("list-type=2&prefix=a/&max-keys=10&encoding-type=url"),
            BUCKET_QUERY_KEYS
        )
        .is_ok());
        assert!(reject_unknown_subresource(Some("versioning"), BUCKET_QUERY_KEYS).is_err());
        assert!(reject_unknown_subresource(Some("lifecycle"), BUCKET_QUERY_KEYS).is_err());
    }
}
