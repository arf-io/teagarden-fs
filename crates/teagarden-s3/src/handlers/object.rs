use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::error::S3Error;
use crate::gateway::GatewayState;
use crate::handlers::multipart;
use crate::handlers::{
    reject_unknown_subresource, reject_unsupported_write_headers, require_bucket, validate_key,
    OBJECT_QUERY_KEYS,
};

// ---------------------------------------------------------------------------
// Query-param structs
// ---------------------------------------------------------------------------

/// Query-string parameters parsed from an object-level request, used to route
/// between plain object operations and the multipart upload sub-API.
#[derive(Debug, Deserialize, Default)]
pub struct ObjectQueryParams {
    /// Present for UploadPart
    #[serde(rename = "partNumber")]
    pub part_number: Option<u32>,
    /// Present for UploadPart, CompleteMultipartUpload, AbortMultipartUpload, ListParts
    #[serde(rename = "uploadId")]
    pub upload_id: Option<String>,
    /// Present (key only) for CreateMultipartUpload
    pub uploads: Option<String>,
}

/// Pull the authenticated, already-spooled request body out of a request's
/// extensions. `sigv4_auth` stores it behind a `SpooledBodyCell` (see that
/// type's docs for why) so this takes it out of the cell rather than
/// cloning it — a `SpooledBody` owns a live file handle and must be
/// consumed exactly once.
pub(crate) async fn take_spooled_body(
    req: &mut axum::extract::Request,
) -> Result<crate::gateway::SpooledBody, Box<Response>> {
    let cell = req
        .extensions_mut()
        .remove::<crate::gateway::SpooledBodyCell>()
        .ok_or_else(|| {
            Box::new(
                S3Error::InternalError("authenticated request body was not spooled".into())
                    .into_response(),
            )
        })?;
    let taken = cell.lock().await.take();
    taken.ok_or_else(|| {
        Box::new(
            S3Error::InternalError("authenticated request body was already consumed".into())
                .into_response(),
        )
    })
}

/// GET /{bucket}/{key}[?uploadId=X] — GetObject or ListParts.
pub async fn get_object_dispatch(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<ObjectQueryParams>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = reject_unknown_subresource(raw_query.as_deref(), OBJECT_QUERY_KEYS) {
        return e.into_response();
    }
    if let Err(e) = require_bucket(&state, &bucket).await {
        return e.into_response();
    }
    if params.upload_id.is_some() {
        return multipart::list_parts(
            State(state),
            Path((bucket, key)),
            Query(multipart::MultipartActionParams {
                upload_id: params.upload_id,
            }),
        )
        .await;
    }
    get_or_head_object(&state, &bucket, &key, &headers, false).await
}

/// The ETag as it is compared in `If-Match` / `If-None-Match`: quotes and a weak
/// prefix removed.
fn etag_token(raw: &str) -> &str {
    raw.trim().trim_start_matches("W/").trim_matches('"')
}

/// Whether an `If-Match` / `If-None-Match` list names `etag` (or is `*`).
fn etag_list_matches(list: &str, etag: &str) -> bool {
    list.split(',')
        .map(etag_token)
        .any(|t| t == "*" || t == etag)
}

fn http_date(value: Option<&axum::http::HeaderValue>) -> Option<chrono::DateTime<chrono::Utc>> {
    let v = value?.to_str().ok()?;
    chrono::DateTime::parse_from_rfc2822(v)
        .ok()
        .map(|d| d.with_timezone(&chrono::Utc))
}

/// RFC 9110 §13.2 evaluation of the four precondition headers against an object.
/// `Err(response)` is the 412 or 304 to send instead of the object.
#[allow(clippy::result_large_err)]
fn check_preconditions(
    headers: &HeaderMap,
    meta: &crate::volume::ObjectMeta,
) -> Result<(), Response> {
    let etag = meta.etag.as_str();
    // Seconds resolution: HTTP dates carry no sub-second part.
    let modified = meta.last_modified.timestamp();
    if let Some(v) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
        if !etag_list_matches(v, etag) {
            return Err(S3Error::PreconditionFailed("If-Match failed".into()).into_response());
        }
    } else if let Some(t) = http_date(headers.get("if-unmodified-since")) {
        if modified > t.timestamp() {
            return Err(
                S3Error::PreconditionFailed("If-Unmodified-Since failed".into()).into_response(),
            );
        }
    }
    let not_modified = || {
        (
            StatusCode::NOT_MODIFIED,
            [
                ("etag", format!("\"{etag}\"")),
                ("last-modified", meta.last_modified.to_rfc2822()),
            ],
        )
            .into_response()
    };
    if let Some(v) = headers.get("if-none-match").and_then(|v| v.to_str().ok()) {
        if etag_list_matches(v, etag) {
            return Err(not_modified());
        }
    } else if let Some(t) = http_date(headers.get("if-modified-since")) {
        if modified <= t.timestamp() {
            return Err(not_modified());
        }
    }
    Ok(())
}

/// A single satisfiable byte range from a `Range` header, as `(start, len)`.
enum RangeSpec {
    /// No usable `Range` header (absent, another unit, malformed, or several
    /// ranges): serve the whole object, as S3 does.
    Whole,
    /// Serve this slice with `206`.
    Slice(u64, u64),
    /// Valid syntax, nothing to serve: `416`.
    Unsatisfiable,
}

fn parse_range(headers: &HeaderMap, size: u64) -> RangeSpec {
    let Some(raw) = headers.get("range").and_then(|v| v.to_str().ok()) else {
        return RangeSpec::Whole;
    };
    let Some(spec) = raw.trim().strip_prefix("bytes=") else {
        return RangeSpec::Whole;
    };
    if spec.contains(',') {
        return RangeSpec::Whole;
    }
    let Some((first, last)) = spec.split_once('-') else {
        return RangeSpec::Whole;
    };
    let (first, last) = (first.trim(), last.trim());
    if first.is_empty() {
        // Suffix: the last N bytes.
        let Ok(n) = last.parse::<u64>() else {
            return RangeSpec::Whole;
        };
        if n == 0 || size == 0 {
            return RangeSpec::Unsatisfiable;
        }
        let n = n.min(size);
        return RangeSpec::Slice(size - n, n);
    }
    let Ok(start) = first.parse::<u64>() else {
        return RangeSpec::Whole;
    };
    let end = if last.is_empty() {
        u64::MAX
    } else {
        match last.parse::<u64>() {
            Ok(e) => e,
            Err(_) => return RangeSpec::Whole,
        }
    };
    if end < start {
        return RangeSpec::Whole; // invalid per RFC 9110: ignored
    }
    if start >= size {
        return RangeSpec::Unsatisfiable;
    }
    let end = end.min(size - 1);
    RangeSpec::Slice(start, end - start + 1)
}

/// GET or HEAD of one object, with `Range` and conditional requests honoured.
async fn get_or_head_object(
    state: &GatewayState,
    bucket: &str,
    key: &str,
    headers: &HeaderMap,
    head_only: bool,
) -> Response {
    tracing::debug!(%bucket, %key, head_only, "GET/HEAD object");
    match validate_key(key) {
        Ok(()) => {}
        Err(S3Error::NotImplemented(_)) => {
            return S3Error::NoSuchKey(key.to_string()).into_response()
        }
        Err(e) => return e.into_response(),
    }
    let volume_key = format!("{bucket}/{key}");
    let content_type = mime_from_key(key);
    let conditional = [
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
    ]
    .iter()
    .any(|h| headers.contains_key(*h));
    // The ETag and modification time need a HEAD of the object (its ETag is a
    // content hash, cached by the volume); streaming a plain GET does not.
    let meta = if head_only || conditional || headers.contains_key("range") {
        match state.volume.head_object(&volume_key).await {
            Ok(Some(m)) => Some(m),
            Ok(None) => return S3Error::NoSuchKey(key.to_string()).into_response(),
            Err(e) => {
                tracing::error!(%bucket, %key, error = %e, "head_object failed");
                return S3Error::InternalError(e.to_string()).into_response();
            }
        }
    } else {
        None
    };
    if let Some(meta) = &meta {
        if let Err(resp) = check_preconditions(headers, meta) {
            return resp;
        }
    }
    let common = |meta: &crate::volume::ObjectMeta| {
        [
            ("etag", format!("\"{}\"", meta.etag)),
            ("last-modified", meta.last_modified.to_rfc2822()),
            ("content-type", content_type.to_string()),
            ("accept-ranges", "bytes".to_string()),
        ]
    };
    if head_only {
        let meta = meta.expect("fetched for HEAD");
        return (
            StatusCode::OK,
            [("content-length", meta.size.to_string())],
            common(&meta),
        )
            .into_response();
    }
    if let Some(meta) = &meta {
        match parse_range(headers, meta.size) {
            RangeSpec::Whole => {}
            RangeSpec::Unsatisfiable => {
                let mut resp =
                    S3Error::InvalidRange("The requested range is not satisfiable".into())
                        .into_response();
                resp.headers_mut().insert(
                    "content-range",
                    format!("bytes */{}", meta.size).parse().expect("header"),
                );
                return resp;
            }
            RangeSpec::Slice(start, len) => {
                return match state
                    .volume
                    .get_object_range_reader(&volume_key, start, len)
                    .await
                {
                    Ok(Some(reader)) => (
                        StatusCode::PARTIAL_CONTENT,
                        [
                            ("content-length", len.to_string()),
                            (
                                "content-range",
                                format!("bytes {start}-{}/{}", start + len - 1, meta.size),
                            ),
                        ],
                        common(meta),
                        axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(reader)),
                    )
                        .into_response(),
                    Ok(None) => S3Error::NoSuchKey(key.to_string()).into_response(),
                    Err(e) => {
                        tracing::error!(%bucket, %key, error = %e, "range read failed");
                        S3Error::InternalError(e.to_string()).into_response()
                    }
                };
            }
        }
    }
    // STREAMED — O(chunk) memory, no whole-object buffering. Content-Length comes from
    // the same open handle as the stream.
    match state.volume.get_object_reader(&volume_key).await {
        Ok(Some((reader, size))) => {
            let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(reader));
            let mut resp = (
                StatusCode::OK,
                [
                    ("content-type", content_type.to_string()),
                    ("content-length", size.to_string()),
                    ("accept-ranges", "bytes".to_string()),
                ],
                body,
            )
                .into_response();
            if let Some(meta) = &meta {
                resp.headers_mut().insert(
                    "etag",
                    format!("\"{}\"", meta.etag).parse().expect("header"),
                );
            }
            resp
        }
        Ok(None) => S3Error::NoSuchKey(key.to_string()).into_response(),
        Err(e) => {
            tracing::error!(%bucket, %key, error = %e, "get_object failed");
            S3Error::InternalError(e.to_string()).into_response()
        }
    }
}

/// PUT /{bucket}/{key}[?partNumber=N&uploadId=X] — PutObject or UploadPart.
pub async fn put_object_dispatch(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<ObjectQueryParams>,
    RawQuery(raw_query): RawQuery,
    mut req: axum::extract::Request,
) -> Response {
    if let Err(e) = reject_unknown_subresource(raw_query.as_deref(), OBJECT_QUERY_KEYS) {
        return e.into_response();
    }
    if let Err(e) =
        reject_unsupported_write_headers(req.headers()).and_then(|()| validate_key(&key))
    {
        return e.into_response();
    }
    if let Err(e) = require_bucket(&state, &bucket).await {
        return e.into_response();
    }
    let body = match take_spooled_body(&mut req).await {
        Ok(body) => body,
        Err(resp) => return *resp,
    };
    if params.upload_id.is_some() || params.part_number.is_some() {
        return multipart::upload_part(
            State(state),
            Path((bucket, key)),
            Query(multipart::UploadPartParams {
                part_number: params.part_number,
                upload_id: params.upload_id,
                uploads: None,
            }),
            body,
        )
        .await;
    }
    // Single PutObject — stream the authenticated spool straight to the volume
    // (atomic temp+rename; O(chunk) resident memory and one disk copy).
    tracing::debug!(%bucket, %key, "PUT object (streamed)");
    let volume_key = format!("{bucket}/{key}");
    let etag = body.sha256().to_string();
    let mut reader = body.into_reader();
    match crate::volume::stream_into_object(state.volume.as_ref(), &volume_key, &mut reader).await {
        Ok(()) => (StatusCode::OK, [("etag", format!("\"{etag}\""))]).into_response(),
        Err(e) => {
            tracing::error!(%bucket, %key, error = %e, "put_object failed");
            S3Error::InternalError(e.to_string()).into_response()
        }
    }
}

/// DELETE /{bucket}/{key}[?uploadId=X] — DeleteObject or AbortMultipartUpload.
pub async fn delete_object_dispatch(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<ObjectQueryParams>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = reject_unknown_subresource(raw_query.as_deref(), OBJECT_QUERY_KEYS)
        .and_then(|()| reject_unsupported_write_headers(&headers))
    {
        return e.into_response();
    }
    if let Err(e) = require_bucket(&state, &bucket).await {
        return e.into_response();
    }
    if params.upload_id.is_some() {
        return multipart::abort_multipart_upload(
            State(state),
            Path((bucket, key)),
            Query(multipart::MultipartActionParams {
                upload_id: params.upload_id,
            }),
        )
        .await;
    }
    delete_object(State(state), Path((bucket, key))).await
}

/// DELETE /{bucket}/{key} — delete an object.
async fn delete_object(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
) -> Response {
    tracing::debug!(%bucket, %key, "DELETE object");
    match validate_key(&key) {
        Ok(()) => {}
        // Nothing can be stored under a folder-marker key, so there is nothing to
        // delete; deleting it is a no-op that S3 reports as success.
        Err(S3Error::NotImplemented(_)) => return StatusCode::NO_CONTENT.into_response(),
        Err(e) => return e.into_response(),
    }
    let volume_key = format!("{bucket}/{key}");
    match state.volume.delete_object(&volume_key).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::error!(%bucket, %key, error = %e, "delete_object failed");
            S3Error::InternalError(e.to_string()).into_response()
        }
    }
}

/// POST /{bucket}/{key}[?uploads | ?uploadId=X] — CreateMultipartUpload or CompleteMultipartUpload.
pub async fn post_object_dispatch(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<ObjectQueryParams>,
    RawQuery(raw_query): RawQuery,
    mut req: axum::extract::Request,
) -> Response {
    if let Err(e) = reject_unknown_subresource(raw_query.as_deref(), OBJECT_QUERY_KEYS) {
        return e.into_response();
    }
    if let Err(e) =
        reject_unsupported_write_headers(req.headers()).and_then(|()| validate_key(&key))
    {
        return e.into_response();
    }
    if let Err(e) = require_bucket(&state, &bucket).await {
        return e.into_response();
    }
    let body = match take_spooled_body(&mut req).await {
        Ok(body) => body,
        Err(resp) => return *resp,
    };
    if params.uploads.is_some() {
        // POST /{bucket}/{key}?uploads → CreateMultipartUpload
        return multipart::create_multipart_upload(State(state), Path((bucket, key))).await;
    }
    if params.upload_id.is_some() {
        // POST /{bucket}/{key}?uploadId=X → CompleteMultipartUpload
        return multipart::complete_multipart_upload(
            State(state),
            Path((bucket, key)),
            Query(multipart::MultipartActionParams {
                upload_id: params.upload_id,
            }),
            body,
        )
        .await;
    }
    S3Error::NotImplemented("POST on object without recognized query parameter".into())
        .into_response()
}

/// HEAD /{bucket}/{key} — object metadata (conditional headers honoured).
pub async fn head_object(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = require_bucket(&state, &bucket).await {
        return e.into_response();
    }
    get_or_head_object(&state, &bucket, &key, &headers, true).await
}

/// Best-effort MIME type from file extension; defaults to `application/octet-stream`.
fn mime_from_key(key: &str) -> &'static str {
    match key.rsplit('.').next() {
        Some("txt") => "text/plain",
        Some("html") | Some("htm") => "text/html",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("mp4") => "video/mp4",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}
