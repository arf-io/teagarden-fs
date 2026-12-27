//! REST API handlers for the teagarden web GUI.

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use serde::{Deserialize, Serialize};

use crate::server::WebState;
use crate::share_token;

// ---------------------------------------------------------------------------
// Helper types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

/// Verify `Authorization: Bearer <admin_password>` using constant-time comparison.
fn is_admin(headers: &HeaderMap, admin_password: &str) -> bool {
    let Some(val) = headers.get("authorization") else {
        return false;
    };
    let Ok(s) = val.to_str() else { return false };
    let Some(provided) = s.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), admin_password.as_bytes())
}

/// Constant-time byte comparison.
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

/// Check whether the request is authorised for `path` + `scope`.
/// Returns `true` if public_read is set and scope is "read", admin auth passes,
/// or a valid share token covers the requested path.
fn is_authorised(headers: &HeaderMap, state: &WebState, path: &str, scope: &str) -> bool {
    if state.config.public_read && scope == "read" {
        return true;
    }
    if is_admin(headers, &state.config.admin_password) {
        return true;
    }
    // Check X-Share-Token header or ?token query param (passed via header by convention).
    if let Some(tok) = headers.get("x-share-token").and_then(|v| v.to_str().ok()) {
        return share_token::validate(&state.config.share_secret, tok, path, scope);
    }
    false
}

// ---------------------------------------------------------------------------
// GET /api/config — public config (site title)
// ---------------------------------------------------------------------------

/// JSON body of `GET /api/config`, exposing only non-sensitive client config.
#[derive(Serialize)]
pub struct ConfigResponse {
    /// Title shown in the browser tab and page header.
    pub site_title: String,
}

/// `GET /api/config` — returns the public (non-sensitive) client configuration.
pub async fn get_config(State(state): State<WebState>) -> impl IntoResponse {
    Json(ConfigResponse {
        site_title: state.config.site_title.clone(),
    })
}

// ---------------------------------------------------------------------------
// GET /api/files — list objects
// ---------------------------------------------------------------------------

/// Query parameters for `GET /api/files`.
#[derive(Deserialize, Default)]
pub struct ListParams {
    /// Optional key prefix to restrict the listing to (defaults to the whole volume).
    pub prefix: Option<String>,
}

/// One object in a file listing response.
#[derive(Serialize)]
pub struct FileEntry {
    /// Object key (full path within the volume).
    pub key: String,
    /// Object size in bytes.
    pub size: u64,
    /// Last-modified timestamp, formatted as RFC 3339 / ISO 8601 UTC.
    pub last_modified: String,
    /// Object ETag (content hash / version identifier).
    pub etag: String,
}

/// JSON body of `GET /api/files`, wrapping the listed objects.
#[derive(Serialize)]
pub struct ListResponse {
    /// Objects matching the requested prefix.
    pub files: Vec<FileEntry>,
}

/// `GET /api/files` — list objects under an optional prefix (requires read auth).
pub async fn list_files(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(params): Query<ListParams>,
) -> Response {
    let prefix = params.prefix.unwrap_or_default();
    if !is_authorised(&headers, &state, &prefix, "read") {
        return err_resp(StatusCode::UNAUTHORIZED, "authentication required");
    }
    match state.volume.list_objects(&prefix).await {
        Ok(metas) => {
            let files = metas
                .into_iter()
                .map(|m| FileEntry {
                    key: m.key,
                    size: m.size,
                    last_modified: m.last_modified.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                    etag: m.etag,
                })
                .collect();
            Json(ListResponse { files }).into_response()
        }
        Err(e) => {
            tracing::error!(prefix, error = %e, "list_files failed");
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// GET /api/files/*key — download file
// ---------------------------------------------------------------------------

/// `GET /api/files/*key` — stream a single object back to the client (requires
/// read auth). Downloads are streamed chunk-by-chunk with no whole-file buffering.
pub async fn download_file(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Response {
    let key = key.trim_start_matches('/').to_string();
    if !is_authorised(&headers, &state, &key, "read") {
        return err_resp(StatusCode::UNAUTHORIZED, "authentication required");
    }
    // STREAMED download — O(chunk) memory, no whole-file buffering.
    let (reader, size) = match state.volume.get_object_reader(&key).await {
        Ok(Some(rs)) => rs,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "not found"),
        Err(e) => {
            tracing::error!(%key, error = %e, "download_file failed");
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    };
    let cd = format!(
        "attachment; filename=\"{}\"",
        key.rsplit('/').next().unwrap_or(&key)
    );
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        "content-type",
        HeaderValue::from_static(mime_from_key(&key)),
    );
    if let Ok(v) = HeaderValue::from_str(&cd) {
        hdrs.insert("content-disposition", v);
    }
    // Content-Length from the same open handle as the stream (no TOCTOU).
    hdrs.insert("content-length", HeaderValue::from(size));
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(reader));
    (StatusCode::OK, hdrs, body).into_response()
}

// ---------------------------------------------------------------------------
// POST /api/files/*key — upload file
// ---------------------------------------------------------------------------

/// `POST /api/files/*key` — stream a request body into the volume atomically
/// (requires read-write auth). A failed or cancelled upload never replaces a
/// good object with a partial one.
pub async fn upload_file(
    State(state): State<WebState>,
    Path(key): Path<String>,
    req: Request,
) -> Response {
    let key = key.trim_start_matches('/').to_string();
    if !is_authorised(req.headers(), &state, &key, "read-write") {
        return err_resp(StatusCode::UNAUTHORIZED, "authentication required");
    }
    // STREAMED upload — pump the body into the volume atomically (temp key + rename;
    // O(chunk) memory, no whole-body buffer, no artificial size cap). A failed/cancelled
    // upload never replaces a good object with a partial one.
    let stream =
        futures::TryStreamExt::map_err(req.into_body().into_data_stream(), std::io::Error::other);
    let mut reader = tokio_util::io::StreamReader::new(stream);
    match teagarden_s3::stream_into_object(state.volume.as_ref(), &key, &mut reader).await {
        Ok(()) => {
            tracing::info!(%key, "uploaded (streamed)");
            StatusCode::CREATED.into_response()
        }
        Err(e) => {
            tracing::error!(%key, error = %e, "streaming upload failed");
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// DELETE /api/files/*key — delete file
// ---------------------------------------------------------------------------

/// `DELETE /api/files/*key` — remove an object from the volume (admin auth only).
pub async fn delete_file(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Response {
    let key = key.trim_start_matches('/').to_string();
    if !is_admin(&headers, &state.config.admin_password) {
        return err_resp(StatusCode::UNAUTHORIZED, "admin authentication required");
    }
    match state.volume.delete_object(&key).await {
        Ok(()) => {
            tracing::info!(%key, "deleted");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => {
            tracing::error!(%key, error = %e, "delete_file failed");
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// POST /api/shares — create share token
// ---------------------------------------------------------------------------

/// JSON body of `POST /api/shares`, describing the share token to mint.
#[derive(Deserialize)]
pub struct CreateShareRequest {
    /// Path (key or prefix) the token grants access to.
    pub path: String,
    /// Granted scope, e.g. `"read"` or `"read-write"`.
    pub scope: String,
    /// Hours until expiry; 0 = never.
    pub expiry_hours: u64,
}

/// JSON body returned by `POST /api/shares` for a newly minted share token.
#[derive(Serialize)]
pub struct CreateShareResponse {
    /// The signed share token string.
    pub token: String,
    /// Path (key or prefix) the token grants access to.
    pub path: String,
    /// Granted scope, e.g. `"read"` or `"read-write"`.
    pub scope: String,
    /// Absolute expiry as a Unix timestamp in seconds, or 0 for never.
    pub expiry: u64,
}

/// `POST /api/shares` — mint an HMAC-signed share token for a path + scope
/// (admin auth only).
pub async fn create_share(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(req): Json<CreateShareRequest>,
) -> Response {
    if !is_admin(&headers, &state.config.admin_password) {
        return err_resp(StatusCode::UNAUTHORIZED, "admin authentication required");
    }
    let expiry_secs = if req.expiry_hours == 0 {
        0
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        now + req.expiry_hours * 3600
    };

    let tok = share_token::create(
        &state.config.share_secret,
        &req.path,
        &req.scope,
        expiry_secs,
    );
    tracing::info!(path = %req.path, scope = %req.scope, "share token created");

    Json(CreateShareResponse {
        token: tok.token,
        path: tok.path,
        scope: tok.scope,
        expiry: tok.expiry,
    })
    .into_response()
}

// ---------------------------------------------------------------------------
// GET /api/shares — share token capability description
//
// INTENTIONAL_STUB: share tokens are stateless HMAC blobs; the server never
// stores issued tokens, so listing or revoking them is by design impossible.
// ---------------------------------------------------------------------------

/// JSON body of `GET /api/shares`, describing the (stateless) share-token model
/// rather than enumerating issued tokens.
#[derive(Serialize)]
pub struct SharesResponse {
    /// Share-token storage mode; always `"stateless"`.
    pub mode: &'static str,
    /// Whether a list of active shares can be returned; always `false` because
    /// tokens are not stored server-side.
    pub active_shares_available: bool,
    /// Human-readable explanation of why shares cannot be listed.
    pub reason: &'static str,
}

/// `GET /api/shares` — report the share-token model (admin auth only). Tokens are
/// stateless HMAC blobs, so listing or revoking individual tokens is by design impossible.
pub async fn list_shares(State(state): State<WebState>, headers: HeaderMap) -> Response {
    if !is_admin(&headers, &state.config.admin_password) {
        return err_resp(StatusCode::UNAUTHORIZED, "admin authentication required");
    }
    Json(SharesResponse {
        mode: "stateless",
        active_shares_available: false,
        reason: "Share tokens are HMAC-signed and not stored by the server.",
    })
    .into_response()
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

fn mime_from_key(key: &str) -> &'static str {
    match key.rsplit('.').next() {
        Some("txt") | Some("log") => "text/plain",
        Some("html") | Some("htm") => "text/html",
        Some("css") => "text/css",
        Some("js") => "application/javascript",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("zip") => "application/zip",
        Some("gz") | Some("tgz") => "application/gzip",
        _ => "application/octet-stream",
    }
}
