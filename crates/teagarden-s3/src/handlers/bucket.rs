use axum::body::Bytes;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;

use crate::error::S3Error;
use crate::gateway::GatewayState;
use crate::handlers::{
    reject_unknown_subresource, require_bucket, valid_bucket_name, BUCKET_QUERY_KEYS,
};
use crate::listing;
use crate::volume::BucketDelete;
use crate::xml;

// ---------------------------------------------------------------------------
// Query-param structs for bucket-level dispatch
// ---------------------------------------------------------------------------

/// Query-string parameters parsed from a bucket-level request, used to
/// distinguish and configure the various bucket operations (list, location, etc.).
#[derive(Debug, Deserialize, Default)]
pub struct BucketQueryParams {
    /// Present for ListObjectsV2 (value = "2")
    #[serde(rename = "list-type")]
    pub list_type: Option<String>,
    /// Prefix filter for list operations
    pub prefix: Option<String>,
    /// Group delimiter (e.g. `/`) — rolls keys up into CommonPrefixes.
    pub delimiter: Option<String>,
    /// Max keys + common prefixes per page (default/cap 1000).
    #[serde(rename = "max-keys")]
    pub max_keys: Option<i64>,
    /// Marker for ListObjectsV1 continuation (raw key, exclusive)
    pub marker: Option<String>,
    /// Opaque continuation token for ListObjectsV2 paging.
    #[serde(rename = "continuation-token")]
    pub continuation_token: Option<String>,
    /// ListObjectsV2 exclusive start key.
    #[serde(rename = "start-after")]
    pub start_after: Option<String>,
    /// `url` to URL-encode keys/prefixes in the response.
    #[serde(rename = "encoding-type")]
    pub encoding_type: Option<String>,
    /// Present (key only, no value) for GetBucketLocation
    pub location: Option<String>,
    /// Present (key only, no value) for DeleteObjects
    pub delete: Option<String>,
    /// Present (key only, no value) for ListMultipartUploads
    pub uploads: Option<String>,
}

/// GET / — list the buckets of the volume: its top-level directories.
pub async fn list_buckets(State(state): State<GatewayState>) -> Response {
    let found = match state.volume.list_buckets().await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(error = %e, "list_buckets failed");
            return S3Error::InternalError(e.to_string()).into_response();
        }
    };
    let buckets: Vec<(&str, chrono::DateTime<Utc>)> =
        found.iter().map(|(n, t)| (n.as_str(), *t)).collect();
    let body = xml::list_buckets_response("teagarden-owner", "teagarden", &buckets);
    (StatusCode::OK, [("content-type", "application/xml")], body).into_response()
}

/// GET /{bucket}[?location | ?list-type=2 | (none)] — dispatch by query params.
///
/// - `?location`    → GetBucketLocation
/// - `?list-type=2` → ListObjectsV2
/// - `?list-type=1` → ListObjectsV1 (legacy)
/// - default        → ListObjectsV2
pub async fn list_objects_or_location(
    State(state): State<GatewayState>,
    Path(bucket): Path<String>,
    Query(params): Query<BucketQueryParams>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(e) = reject_unknown_subresource(raw_query.as_deref(), BUCKET_QUERY_KEYS) {
        return e.into_response();
    }
    if let Err(e) = require_bucket(&state, &bucket).await {
        return e.into_response();
    }
    // ListMultipartUploads
    if params.uploads.is_some() {
        return super::multipart::list_multipart_uploads(State(state), Path(bucket)).await;
    }

    // GetBucketLocation
    if params.location.is_some() {
        let body = xml::get_bucket_location_response(&state.config.region);
        return (StatusCode::OK, [("content-type", "application/xml")], body).into_response();
    }

    // V2 is the default; V1 only when list-type=1 is explicitly requested.
    let is_v2 = params.list_type.as_deref() != Some("1");

    // Validate max-keys (negative is a client error).
    let max_keys = match params.max_keys {
        Some(n) if n < 0 => {
            return S3Error::InvalidArgument("max-keys must be non-negative".into())
                .into_response();
        }
        Some(n) => n as usize,
        None => listing::MAX_KEYS_LIMIT,
    };

    let prefix = params.prefix.clone().unwrap_or_default();

    // Narrow the directory walk to the prefix's containing directory when the
    // prefix has a path segment (e.g. prefix "docs/2024/rep" walks only
    // "<bucket>/docs/2024/"); paginate() then applies the full prefix filter.
    // This avoids walking the whole bucket for a scoped list. A prefix with no
    // "/" cannot be narrowed and walks the bucket root. Listing is metadata-only
    // thanks to the volume's ETag cache, but very large buckets still pay an O(N)
    // directory walk per page (documented in docs/S3_COMPATIBILITY.md).
    let dir_part = match prefix.rfind('/') {
        Some(i) => &prefix[..=i],
        None => "",
    };
    let query_prefix = if dir_part.is_empty() {
        bucket.clone()
    } else {
        format!("{bucket}/{dir_part}")
    };
    let metas = match state.volume.list_objects(&query_prefix).await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(%bucket, error = %e, "list_objects failed");
            return S3Error::InternalError(e.to_string()).into_response();
        }
    };

    // Map bucket-relative key -> entry, and collect the key list for pagination.
    let bucket_prefix = format!("{bucket}/");
    let mut by_key: std::collections::HashMap<String, xml::ObjectEntry> =
        std::collections::HashMap::with_capacity(metas.len());
    for m in metas {
        let key = m
            .key
            .strip_prefix(&bucket_prefix)
            .unwrap_or(&m.key)
            .to_string();
        by_key.insert(
            key.clone(),
            xml::ObjectEntry {
                key,
                size: m.size,
                last_modified: m.last_modified,
                etag: m.etag,
            },
        );
    }
    let all_keys: Vec<String> = by_key.keys().cloned().collect();

    // Resolve the resume cursor:
    //  - A continuation-token (V2) takes precedence; if present but undecodable
    //    it is a client error (NOT a silent restart from the beginning).
    //  - Otherwise fall back to the V1 `marker` (raw key). It is accepted even
    //    on the bare V2-default path so a legacy client that omits list-type but
    //    sends `marker` can paginate large buckets instead of looping.
    let cursor: Option<String> = if let Some(tok) = params.continuation_token.as_deref() {
        match listing::decode_token(tok) {
            Some(k) => Some(k),
            None => {
                return S3Error::InvalidArgument(
                    "The continuation token provided is incorrect".into(),
                )
                .into_response();
            }
        }
    } else {
        params.marker.clone()
    };

    let list_params = listing::ListParams {
        prefix: prefix.clone(),
        delimiter: params.delimiter.clone().filter(|d| !d.is_empty()),
        max_keys,
        cursor,
        start_after: if is_v2 {
            params.start_after.clone()
        } else {
            None
        },
    };
    let page = listing::paginate(all_keys, &list_params);

    let contents: Vec<xml::ObjectEntry> = page
        .contents
        .iter()
        .filter_map(|k| by_key.remove(k))
        .collect();

    // V2 returns an opaque base64 token; V1 returns NextMarker (the raw key,
    // and only when a delimiter is in use).
    let next_token = page.next_cursor.as_deref().map(listing::encode_token);
    let next_marker = if !is_v2 && list_params.delimiter.is_some() {
        page.next_cursor.clone()
    } else {
        None
    };

    let out = xml::ListObjectsXml {
        bucket: &bucket,
        prefix: &prefix,
        delimiter: list_params.delimiter.as_deref(),
        max_keys,
        encoding_type: params.encoding_type.as_deref(),
        is_truncated: page.is_truncated,
        key_count: page.key_count,
        contents: &contents,
        common_prefixes: &page.common_prefixes,
        continuation_token: params.continuation_token.as_deref(),
        next_continuation_token: next_token.as_deref(),
        start_after: if is_v2 {
            params.start_after.as_deref()
        } else {
            None
        },
        marker: if is_v2 {
            None
        } else {
            params.marker.as_deref()
        },
        next_marker: next_marker.as_deref(),
    };
    let body = xml::list_bucket_result_xml(&out, is_v2);
    (StatusCode::OK, [("content-type", "application/xml")], body).into_response()
}

/// POST /{bucket}[?delete] — dispatch by query params.
///
/// - `?delete` → DeleteObjects (batch)
/// - otherwise → 501 Not Implemented
pub async fn post_bucket_dispatch(
    State(state): State<GatewayState>,
    Path(bucket): Path<String>,
    Query(params): Query<BucketQueryParams>,
    mut req: axum::extract::Request,
) -> Response {
    if params.delete.is_some() {
        if let Err(e) = require_bucket(&state, &bucket).await {
            return e.into_response();
        }
        // The authenticated body was spooled by the SigV4 middleware and removed
        // from the request; take it from there (reading the request body here
        // would see nothing).
        let spooled = match super::object::take_spooled_body(&mut req).await {
            Ok(b) => b,
            Err(resp) => return *resp,
        };
        let body = match crate::gateway::read_control_body(spooled).await {
            Ok(b) => Bytes::from(b),
            Err(e) => return S3Error::InvalidRequest(e.to_string()).into_response(),
        };
        return delete_objects(state, bucket, body).await;
    }
    S3Error::NotImplemented("POST on bucket without recognized query parameter".into())
        .into_response()
}

/// POST /{bucket}?delete — DeleteObjects (batch).
///
/// Accepts:
/// ```xml
/// <Delete>
///   <Object><Key>foo/bar.txt</Key></Object>
///   <Object><Key>baz.bin</Key></Object>
/// </Delete>
/// ```
async fn delete_objects(state: GatewayState, bucket: String, body: Bytes) -> Response {
    let text = match std::str::from_utf8(&body) {
        Ok(s) => s.to_string(),
        Err(_) => {
            return S3Error::InvalidRequest("request body is not valid UTF-8".into())
                .into_response()
        }
    };

    let keys = parse_delete_objects_body(&text);
    if keys.is_empty() {
        return S3Error::InvalidRequest("no Object keys found in Delete request".into())
            .into_response();
    }

    let mut deleted: Vec<String> = Vec::new();
    let mut errors: Vec<(String, String)> = Vec::new();

    for key in keys {
        if let Err(e) = crate::handlers::validate_key(&key) {
            errors.push((key, e.message()));
            continue;
        }
        let volume_key = format!("{bucket}/{key}");
        match state.volume.delete_object(&volume_key).await {
            Ok(()) => deleted.push(key),
            Err(e) => errors.push((key, e.to_string())),
        }
    }

    let deleted_refs: Vec<&str> = deleted.iter().map(String::as_str).collect();
    let error_refs: Vec<(&str, &str)> = errors
        .iter()
        .map(|(k, m)| (k.as_str(), m.as_str()))
        .collect();
    let body = xml::delete_objects_response(&deleted_refs, &error_refs);
    (StatusCode::OK, [("content-type", "application/xml")], body).into_response()
}

/// Undo XML character escaping in an element's text: the five predefined entities
/// and numeric references. Keys arrive escaped (`a&amp;b` is the key `a&b`);
/// deleting the escaped spelling would report success for an object that was never
/// touched.
pub(crate) fn xml_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let decoded = tail.find(';').and_then(|semi| {
            let ent = &tail[1..semi];
            let ch = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => ent
                    .strip_prefix("#x")
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                    .and_then(char::from_u32),
            }?;
            Some((ch, semi + 1))
        });
        match decoded {
            Some((ch, used)) => {
                out.push(ch);
                rest = &tail[used..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Parse `<Delete>` XML and return the list of keys to delete.
fn parse_delete_objects_body(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut remaining = text;
    while let Some(start) = remaining.find("<Key>") {
        let after_open = &remaining[start + "<Key>".len()..];
        if let Some(end) = after_open.find("</Key>") {
            keys.push(xml_unescape(after_open[..end].trim()));
            remaining = &after_open[end + "</Key>".len()..];
        } else {
            break;
        }
    }
    keys
}

/// PUT /{bucket} — create a bucket: a directory at the top of the volume.
///
/// The name must follow the S3 naming rules. Creating a bucket that already exists
/// answers 200 (what S3 does for the owner in `us-east-1`); no marker file is
/// written.
pub async fn create_bucket(
    State(state): State<GatewayState>,
    Path(bucket): Path<String>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(e) = reject_unknown_subresource(raw_query.as_deref(), BUCKET_QUERY_KEYS) {
        return e.into_response();
    }
    if !valid_bucket_name(&bucket) {
        return S3Error::InvalidBucketName(bucket).into_response();
    }
    if let Err(e) = state.volume.create_bucket(&bucket).await {
        tracing::error!(%bucket, error = %e, "create_bucket failed");
        return S3Error::InternalError(e.to_string()).into_response();
    }
    StatusCode::OK.into_response()
}

/// DELETE /{bucket} — remove an empty bucket (its directory). 204 only when the
/// directory is gone; a missing bucket is 404 and a bucket with entries is 409.
pub async fn delete_bucket(
    State(state): State<GatewayState>,
    Path(bucket): Path<String>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(e) = reject_unknown_subresource(raw_query.as_deref(), BUCKET_QUERY_KEYS) {
        return e.into_response();
    }
    match state.volume.delete_bucket(&bucket).await {
        Ok(BucketDelete::Deleted) => {
            tracing::info!(%bucket, "DELETE bucket");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(BucketDelete::Missing) => S3Error::NoSuchBucket(bucket).into_response(),
        Ok(BucketDelete::NotEmpty) => S3Error::BucketNotEmpty(bucket).into_response(),
        Err(e) => {
            tracing::error!(%bucket, error = %e, "delete_bucket failed");
            S3Error::InternalError(e.to_string()).into_response()
        }
    }
}

/// HEAD /{bucket} — 200 if the bucket exists, 404 if it does not.
pub async fn head_bucket(
    State(state): State<GatewayState>,
    Path(bucket): Path<String>,
) -> Response {
    match require_bucket(&state, &bucket).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => e.into_response(),
    }
}
