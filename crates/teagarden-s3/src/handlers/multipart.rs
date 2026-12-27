/// Multipart upload handlers for the S3-compatible gateway.
///
/// Implements the S3 multipart upload API:
/// - CreateMultipartUpload  (POST /{bucket}/{key}?uploads)
/// - UploadPart             (PUT  /{bucket}/{key}?partNumber=N&uploadId=X)
/// - CompleteMultipartUpload(POST /{bucket}/{key}?uploadId=X  with XML body)
/// - AbortMultipartUpload   (DELETE /{bucket}/{key}?uploadId=X)
/// - ListParts              (GET  /{bucket}/{key}?uploadId=X)
///
/// Upload state is held in `GatewayState::multipart`.  Each part's body is
/// spooled to disk (not buffered in memory) by the same `spool_body` path
/// the single-object PUT uses, sharing its gateway-wide `ByteBudget` and
/// concurrency semaphore — so multipart cannot exceed the same resident-byte
/// bound a single large PUT is held to.  On CompleteMultipartUpload the parts
/// are streamed in order straight into the volume (`PartsReader` below),
/// never assembled into one in-memory buffer.
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, ReadBuf};

use crate::error::S3Error;
use crate::gateway::{GatewayState, SpooledBody, SpooledBodyReader};
use crate::xml;

// ---------------------------------------------------------------------------
// In-memory multipart state
// ---------------------------------------------------------------------------

/// One in-progress multipart upload.
#[derive(Debug)]
pub struct MultipartUpload {
    /// Target bucket the completed object will be written to.
    pub bucket: String,
    /// Target object key the completed object will be written to.
    pub key: String,
    /// Opaque identifier assigned at CreateMultipartUpload, echoed by clients.
    pub upload_id: String,
    /// When CreateMultipartUpload was accepted.
    pub initiated: chrono::DateTime<chrono::Utc>,
    /// partNumber (1-based) → disk-spooled part body (never resident in RAM)
    pub(crate) parts: BTreeMap<u32, SpooledBody>,
}

/// Reads a sequence of already-spooled parts back-to-back in order, computing
/// a running SHA-256 as bytes pass through so CompleteMultipartUpload's ETag
/// reflects the full assembled object without a second read pass or a
/// whole-object buffer.
struct PartsReader {
    parts: VecDeque<SpooledBodyReader>,
    hasher: Sha256,
}

impl PartsReader {
    fn new(parts: Vec<SpooledBodyReader>) -> Self {
        Self {
            parts: parts.into(),
            hasher: Sha256::new(),
        }
    }

    fn finalize_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

impl AsyncRead for PartsReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            let Some(front) = this.parts.front_mut() else {
                return Poll::Ready(Ok(()));
            };
            let before = buf.filled().len();
            match Pin::new(front).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == before {
                        // Current part is exhausted; move on to the next one.
                        this.parts.pop_front();
                        continue;
                    }
                    this.hasher.update(&buf.filled()[before..]);
                    return Poll::Ready(Ok(()));
                }
                other => return other,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Query-parameter structs
// ---------------------------------------------------------------------------

/// Query parameters for an UploadPart request (and CreateMultipartUpload, which
/// is distinguished by the presence of `uploads`).
#[derive(Debug, Deserialize, Default)]
pub struct UploadPartParams {
    /// 1-based part number being uploaded.
    #[serde(rename = "partNumber")]
    pub part_number: Option<u32>,
    /// Upload identifier the part belongs to.
    #[serde(rename = "uploadId")]
    pub upload_id: Option<String>,
    /// Present (key only) to select CreateMultipartUpload instead.
    pub uploads: Option<String>,
}

/// Query parameters for multipart actions keyed solely by upload id
/// (Complete, Abort, ListParts).
#[derive(Debug, Deserialize, Default)]
pub struct MultipartActionParams {
    /// Upload identifier the action applies to.
    #[serde(rename = "uploadId")]
    pub upload_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Maximum number of concurrent in-progress multipart uploads per gateway.
const MAX_CONCURRENT_UPLOADS: usize = 100;
/// Maximum total in-memory bytes per single multipart upload (500 MiB).
const MAX_TOTAL_UPLOAD_BYTES: usize = 500 * 1024 * 1024;
/// Maximum size of a single part (100 MiB — S3 minimum is 5 MiB, we cap at 100).
pub(crate) const MAX_PART_BYTES: usize = 100 * 1024 * 1024;

/// POST /{bucket}/{key}?uploads — CreateMultipartUpload
pub async fn create_multipart_upload(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
) -> Response {
    let upload_id = uuid::Uuid::new_v4().to_string();
    tracing::debug!(%bucket, %key, %upload_id, "CreateMultipartUpload");

    let upload = MultipartUpload {
        bucket: bucket.clone(),
        key: key.clone(),
        upload_id: upload_id.clone(),
        initiated: chrono::Utc::now(),
        parts: BTreeMap::new(),
    };

    let mut guard = state.multipart.write().await;
    if guard.len() >= MAX_CONCURRENT_UPLOADS {
        return S3Error::InvalidRequest(
            "too many in-progress multipart uploads — abort some before creating more".into(),
        )
        .into_response();
    }
    guard.insert(upload_id.clone(), upload);
    drop(guard);

    let body = xml::create_multipart_upload_response(&bucket, &key, &upload_id);
    (StatusCode::OK, [("content-type", "application/xml")], body).into_response()
}

/// PUT /{bucket}/{key}?partNumber=N&uploadId=X — UploadPart
pub(crate) async fn upload_part(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<UploadPartParams>,
    body: SpooledBody,
) -> Response {
    let upload_id = match &params.upload_id {
        Some(id) => id.clone(),
        None => return S3Error::InvalidRequest("missing uploadId".into()).into_response(),
    };
    let part_number = match params.part_number {
        Some(n) if (1..=10000).contains(&n) => n,
        Some(_) => {
            return S3Error::InvalidRequest("partNumber must be between 1 and 10000".into())
                .into_response()
        }
        None => return S3Error::InvalidRequest("missing partNumber".into()).into_response(),
    };

    tracing::debug!(%bucket, %key, %upload_id, part_number, bytes = body.len(), "UploadPart");

    // Reject oversized parts before acquiring the write lock. The body is
    // already spooled to disk under the gateway's shared byte budget by this
    // point, so this is an S3-semantics limit, not the memory-safety bound.
    if body.len() > MAX_PART_BYTES as u64 {
        return S3Error::InvalidRequest(format!(
            "part size {} exceeds maximum {} bytes",
            body.len(),
            MAX_PART_BYTES
        ))
        .into_response();
    }

    let mut guard = state.multipart.write().await;
    let upload = match guard.get_mut(&upload_id) {
        Some(u) if u.bucket == bucket && u.key == key => u,
        _ => return S3Error::NoSuchUpload(upload_id).into_response(),
    };

    // Enforce per-upload total size quota.
    let current_total: u64 = upload.parts.values().map(|p| p.len()).sum();
    if current_total + body.len() > MAX_TOTAL_UPLOAD_BYTES as u64 {
        return S3Error::InvalidRequest(format!(
            "total upload size would exceed {} bytes",
            MAX_TOTAL_UPLOAD_BYTES
        ))
        .into_response();
    }

    // The SHA-256 was already computed incrementally while spooling to disk.
    let etag = body.sha256().to_string();
    upload.parts.insert(part_number, body);

    (StatusCode::OK, [("etag", format!("\"{etag}\""))]).into_response()
}

/// POST /{bucket}/{key}?uploadId=X — CompleteMultipartUpload
///
/// Body is an XML document listing the parts to assemble:
/// ```xml
/// <CompleteMultipartUpload>
///   <Part><PartNumber>1</PartNumber><ETag>"abc"</ETag></Part>
///   …
/// </CompleteMultipartUpload>
/// ```
pub(crate) async fn complete_multipart_upload(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<MultipartActionParams>,
    body: SpooledBody,
) -> Response {
    let upload_id = match &params.upload_id {
        Some(id) => id.clone(),
        None => return S3Error::InvalidRequest("missing uploadId".into()).into_response(),
    };

    tracing::debug!(%bucket, %key, %upload_id, "CompleteMultipartUpload");

    // The completion request body is a small XML control document, already
    // bounded to MAX_CONTROL_BODY_BYTES while it was spooled.
    let body = match crate::gateway::read_control_body(body).await {
        Ok(b) => b,
        Err(e) => return S3Error::InvalidRequest(e.to_string()).into_response(),
    };

    // The parts the client names, in the order it names them.
    let requested = match parse_complete_multipart_body(&body) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    if requested.windows(2).any(|w| w[0].0 >= w[1].0) {
        return S3Error::InvalidPartOrder(
            "parts must be listed in ascending order, each once".into(),
        )
        .into_response();
    }

    // Validate against the stored upload before touching it, so a bad request
    // leaves the upload (and its parts) in place for a corrected retry.
    let mut guard = state.multipart.write().await;
    {
        let upload = match guard.get(&upload_id) {
            Some(u) if u.bucket == bucket && u.key == key => u,
            _ => return S3Error::NoSuchUpload(upload_id).into_response(),
        };
        for (num, etag) in &requested {
            match upload.parts.get(num) {
                None => {
                    return S3Error::InvalidPart(format!("part {num} was not uploaded"))
                        .into_response()
                }
                Some(part) if part.sha256() != etag => {
                    return S3Error::InvalidPart(format!(
                        "the ETag given for part {num} does not match the uploaded part"
                    ))
                    .into_response()
                }
                Some(_) => {}
            }
        }
    }
    let mut upload = guard.remove(&upload_id).expect("checked above");
    drop(guard);

    // Pull each part's spooled body out in the requested order, without
    // reading any of them into memory yet. Parts the client did not list are
    // discarded with the upload, as in S3.
    let mut readers = Vec::with_capacity(requested.len());
    for (num, _) in &requested {
        readers.push(
            upload
                .parts
                .remove(num)
                .expect("checked above")
                .into_reader(),
        );
    }

    let volume_key = format!("{bucket}/{key}");
    let mut parts_reader = PartsReader::new(readers);
    if let Err(e) =
        crate::volume::stream_into_object(state.volume.as_ref(), &volume_key, &mut parts_reader)
            .await
    {
        tracing::error!(%bucket, %key, error = %e, "CompleteMultipartUpload: stream_into_object failed");
        return S3Error::InternalError(e.to_string()).into_response();
    }
    let etag = parts_reader.finalize_hex();

    let location = format!(
        "http://{}:{}/{bucket}/{key}",
        state.config.bind.ip(),
        state.config.bind.port()
    );
    let body = xml::complete_multipart_upload_response(&location, &bucket, &key, &etag);
    (StatusCode::OK, [("content-type", "application/xml")], body).into_response()
}

/// DELETE /{bucket}/{key}?uploadId=X — AbortMultipartUpload
pub async fn abort_multipart_upload(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<MultipartActionParams>,
) -> Response {
    let upload_id = match &params.upload_id {
        Some(id) => id.clone(),
        None => return S3Error::InvalidRequest("missing uploadId".into()).into_response(),
    };

    tracing::debug!(%upload_id, "AbortMultipartUpload");
    let mut guard = state.multipart.write().await;
    // Only abort the upload that belongs to this bucket and key; an id that is
    // unknown (or already completed or aborted) is NoSuchUpload, not a success.
    match guard.get(&upload_id) {
        Some(u) if u.bucket == bucket && u.key == key => {
            guard.remove(&upload_id);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => S3Error::NoSuchUpload(upload_id).into_response(),
    }
}

/// GET /{bucket}/{key}?uploadId=X — ListParts
pub async fn list_parts(
    State(state): State<GatewayState>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<MultipartActionParams>,
) -> Response {
    let upload_id = match &params.upload_id {
        Some(id) => id.clone(),
        None => return S3Error::InvalidRequest("missing uploadId".into()).into_response(),
    };

    tracing::debug!(%bucket, %key, %upload_id, "ListParts");

    let guard = state.multipart.read().await;
    let upload = match guard.get(&upload_id) {
        Some(u) if u.bucket == bucket && u.key == key => u,
        _ => return S3Error::NoSuchUpload(upload_id).into_response(),
    };

    let parts: Vec<xml::PartEntry> = upload
        .parts
        .iter()
        .map(|(num, part)| xml::PartEntry {
            part_number: *num,
            etag: part.sha256().to_string(),
            size: part.len(),
        })
        .collect();

    let body = xml::list_parts_response(&bucket, &key, &upload_id, &parts);
    (StatusCode::OK, [("content-type", "application/xml")], body).into_response()
}

/// GET /{bucket}?uploads — ListMultipartUploads
///
/// Returns all in-progress multipart uploads for the given bucket.
pub async fn list_multipart_uploads(
    State(state): State<GatewayState>,
    Path(bucket): Path<String>,
) -> Response {
    tracing::debug!(%bucket, "ListMultipartUploads");

    let guard = state.multipart.read().await;
    let uploads: Vec<xml::MultipartUploadEntry> = guard
        .values()
        .filter(|u| u.bucket == bucket)
        .map(|u| xml::MultipartUploadEntry {
            upload_id: u.upload_id.clone(),
            key: u.key.clone(),
            initiated: u.initiated,
        })
        .collect();
    drop(guard);

    let body = xml::list_multipart_uploads_response(&bucket, &uploads);
    (StatusCode::OK, [("content-type", "application/xml")], body).into_response()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse a `<CompleteMultipartUpload>` body into `(part number, ETag)` pairs in
/// the order given. A body that lists no parts, or a part without a number or an
/// ETag, is `MalformedXML`: guessing "all parts" for a body that was not
/// understood would assemble an object the client did not ask for.
fn parse_complete_multipart_body(body: &[u8]) -> Result<Vec<(u32, String)>, S3Error> {
    let bad = |m: &str| S3Error::MalformedXml(m.to_string());
    let text = std::str::from_utf8(body).map_err(|_| bad("body is not valid UTF-8"))?;
    let element = |block: &str, tag: &str| -> Option<String> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let a = block.find(&open)? + open.len();
        let b = block[a..].find(&close)? + a;
        Some(block[a..b].trim().to_string())
    };
    let mut parts = Vec::new();
    let mut remaining = text;
    while let Some(start) = remaining.find("<Part>") {
        let after = &remaining[start + "<Part>".len()..];
        let end = after
            .find("</Part>")
            .ok_or_else(|| bad("unterminated <Part>"))?;
        let block = &after[..end];
        let num = element(block, "PartNumber")
            .and_then(|n| n.parse::<u32>().ok())
            .ok_or_else(|| bad("a <Part> has no valid <PartNumber>"))?;
        let etag = element(block, "ETag").ok_or_else(|| bad("a <Part> has no <ETag>"))?;
        let etag = crate::handlers::bucket::xml_unescape(&etag)
            .trim_matches('"')
            .to_string();
        parts.push((num, etag));
        remaining = &after[end + "</Part>".len()..];
    }
    if parts.is_empty() {
        return Err(bad("the request lists no parts"));
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_complete_multipart_body_ordered() {
        let xml = b"<CompleteMultipartUpload>\
            <Part><PartNumber>1</PartNumber><ETag>\"abc\"</ETag></Part>\
            <Part><PartNumber>2</PartNumber><ETag>\"def\"</ETag></Part>\
            </CompleteMultipartUpload>";
        let parts = parse_complete_multipart_body(xml).unwrap();
        assert_eq!(parts, vec![(1, "abc".to_string()), (2, "def".to_string())]);
    }

    #[test]
    fn parse_complete_multipart_body_empty() {
        assert!(parse_complete_multipart_body(b"garbage").is_err());
        assert!(parse_complete_multipart_body(b"<CompleteMultipartUpload/>").is_err());
        // A part without an ETag, or with a bad number, is not understood.
        assert!(parse_complete_multipart_body(b"<Part><PartNumber>1</PartNumber></Part>").is_err());
        assert!(parse_complete_multipart_body(
            b"<Part><PartNumber>x</PartNumber><ETag>a</ETag></Part>"
        )
        .is_err());
    }

    #[test]
    fn list_multipart_uploads_response_empty() {
        let out = xml::list_multipart_uploads_response("mybucket", &[]);
        assert!(out.contains("<Bucket>mybucket</Bucket>"));
        assert!(!out.contains("<Upload>"));
    }

    #[test]
    fn list_multipart_uploads_response_with_entries() {
        let entries = vec![xml::MultipartUploadEntry {
            upload_id: "upload-abc".to_string(),
            key: "path/to/file.bin".to_string(),
            initiated: chrono::Utc::now(),
        }];
        let out = xml::list_multipart_uploads_response("mybucket", &entries);
        assert!(out.contains("<UploadId>upload-abc</UploadId>"));
        assert!(out.contains("<Key>path/to/file.bin</Key>"));
        assert!(out.contains("<Bucket>mybucket</Bucket>"));
    }
}
