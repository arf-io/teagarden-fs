/// File-browser HTTP handlers for the teagarden portal.
///
/// Serves the embedded single-page application and the JSON file-listing API
/// that backs it.
use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Json, Redirect, Response},
};
use serde::Serialize;
use teagarden_s3::VolumeHandle;

use crate::config::PortalState;

// ---------------------------------------------------------------------------
// Embedded SPA
// ---------------------------------------------------------------------------

/// The dark-theme file browser SPA, embedded at compile time.
const BROWSER_HTML: &str = include_str!("assets/browser.html");

/// The admin management SPA (user + session management), embedded at compile time.
const ADMIN_HTML: &str = include_str!("assets/admin.html");

// ---------------------------------------------------------------------------
// API types
// ---------------------------------------------------------------------------

/// A single entry in a directory listing returned by `GET /api/files/*path`.
#[derive(Debug, Serialize)]
pub struct FileEntry {
    /// File or directory name (last path component).
    pub name: String,
    /// Volume-relative path (no leading slash).
    pub path: String,
    /// `true` for directories, `false` for regular files.
    pub is_dir: bool,
    /// Size in bytes (`0` for directories).
    pub size: u64,
    /// ISO-8601 last-modified timestamp.
    pub last_modified: String,
    /// Hex ETag (SHA-256 of content); empty for directories.
    pub etag: String,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /` — redirect to the file browser root.
pub async fn root_redirect() -> Redirect {
    Redirect::to("/browse/")
}

/// `GET /browse/*path` — serve the SPA shell.
///
/// The JavaScript inside the SPA reads `location.pathname` to determine the
/// current directory and fetches `/api/files/*path` for listings.
pub async fn browser_spa(_path: Option<Path<String>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("Content-Type", "text/html; charset=utf-8")],
        BROWSER_HTML,
    )
}

/// `GET /admin` — serve the admin management SPA shell.
///
/// The page itself is public static HTML; every action it performs hits an
/// `/api/admin/*` endpoint gated by the Admin role, and the page redirects
/// non-admins back to the browser. No privileged data is embedded here.
pub async fn admin_spa() -> impl IntoResponse {
    (
        StatusCode::OK,
        [("Content-Type", "text/html; charset=utf-8")],
        ADMIN_HTML,
    )
}

/// `GET /api/files/*path` — list directory contents as JSON.
pub async fn list_files(State(state): State<PortalState>, req: Request) -> Response {
    let dir_path = api_path(req.uri(), "/api/files");

    match list_dir(&state.volume, &dir_path).await {
        Ok(entries) => Json(entries).into_response(),
        Err(e) => {
            tracing::error!(path = dir_path, err = %e, "list_files failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `GET /api/file/*path` — download a single file, STREAMED (no whole-file
/// buffering — O(chunk) memory regardless of file size).
pub async fn download_file(State(state): State<PortalState>, req: Request) -> Response {
    let key = api_path(req.uri(), "/api/file");
    let (reader, size) = match state.volume.get_object_reader(&key).await {
        Ok(Some(rs)) => rs,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(key, err = %e, "download_file failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let mime = mime_guess::from_path(&key)
        .first_or_octet_stream()
        .to_string();
    let fname = key.rsplit('/').next().unwrap_or(&key).to_string();
    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Type",
        HeaderValue::from_str(&mime)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    if let Ok(v) = HeaderValue::from_str(&content_disposition_header(&fname)) {
        headers.insert("Content-Disposition", v);
    }
    // Content-Length comes from the SAME open handle as the stream, so it can't
    // disagree with the streamed bytes even under concurrent mutation.
    headers.insert("Content-Length", HeaderValue::from(size));
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(reader));
    (StatusCode::OK, headers, body).into_response()
}

/// `PUT /api/file/*path` — upload a file, STREAMED straight to the volume (O(chunk)
/// memory; no whole-body buffering and no artificial size cap — Telegram's per-file
/// ceiling is the only limit, not RAM).
pub async fn upload_file(State(state): State<PortalState>, req: Request) -> Response {
    let key = api_path(req.uri(), "/api/file");
    stream_body_to_object(&state.volume, &key, req).await
}

/// Pump an HTTP request body into the volume as a streaming write. Shared by the
/// browser upload and the WebDAV `PUT` path.
pub(crate) async fn stream_body_to_object(
    volume: &Arc<dyn VolumeHandle + Send + Sync>,
    key: &str,
    req: Request,
) -> Response {
    // Adapt the body's `Result<Bytes, axum::Error>` stream into an `AsyncRead`, then
    // stream it into the object ATOMICALLY (temp key + rename) so a failed/cancelled
    // upload never replaces a good object with a truncated partial.
    let stream =
        futures::TryStreamExt::map_err(req.into_body().into_data_stream(), std::io::Error::other);
    let mut reader = tokio_util::io::StreamReader::new(stream);
    match teagarden_s3::stream_into_object(volume.as_ref(), key, &mut reader).await {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(e) => {
            tracing::error!(key, err = %e, "streaming upload failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `DELETE /api/file/*path` — delete a file.
pub async fn delete_file(State(state): State<PortalState>, req: Request) -> Response {
    let key = api_path(req.uri(), "/api/file");
    match state.volume.delete_object(&key).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::error!(key, err = %e, "delete_file failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Build a safe `Content-Disposition` header value for the given filename.
///
/// Uses RFC 5987 `filename*=UTF-8''<pct-encoded>` for the canonical value and
/// an ASCII-sanitised fallback in the plain `filename=` parameter so that all
/// clients get a usable name without header injection.
fn content_disposition_header(fname: &str) -> String {
    let mut pct = String::with_capacity(fname.len() * 3);
    for byte in fname.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            pct.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(pct, "%{byte:02X}");
        }
    }
    let ascii_fallback: String = fname
        .chars()
        .map(|c| {
            if c.is_ascii() && !matches!(c, '"' | '\\' | '\n' | '\r') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{pct}")
}

/// Extract the volume-relative path from a URI, stripping `prefix`.
fn api_path(uri: &axum::http::Uri, prefix: &str) -> String {
    let p = uri.path();
    p.strip_prefix(prefix)
        .unwrap_or(p)
        .trim_start_matches('/')
        .to_string()
}

/// List the contents of `dir_path` in the volume, returning `FileEntry` items.
async fn list_dir(
    volume: &Arc<dyn VolumeHandle + Send + Sync>,
    dir_path: &str,
) -> anyhow::Result<Vec<FileEntry>> {
    let objects = volume.list_objects(dir_path).await?;

    let prefix = if dir_path.is_empty() {
        String::new()
    } else {
        format!("{}/", dir_path.trim_end_matches('/'))
    };

    let mut entries: Vec<FileEntry> = Vec::new();
    let mut seen_dirs: std::collections::HashSet<String> = std::collections::HashSet::new();

    for obj in &objects {
        let rel = obj.key.strip_prefix(&prefix).unwrap_or(&obj.key);
        // Skip .keep files used to represent empty directories.
        if rel == ".keep" {
            continue;
        }
        if let Some((dir_name, _)) = rel.split_once('/') {
            // This is a nested entry — represent the first path component as a dir.
            let dir_path_full = format!("{}{}", prefix, dir_name);
            if seen_dirs.insert(dir_name.to_string()) {
                entries.push(FileEntry {
                    name: dir_name.to_string(),
                    path: dir_path_full,
                    is_dir: true,
                    size: 0,
                    last_modified: String::new(),
                    etag: String::new(),
                });
            }
        } else {
            // Direct child file.
            entries.push(FileEntry {
                name: rel.to_string(),
                path: obj.key.clone(),
                is_dir: false,
                size: obj.size,
                last_modified: obj.last_modified.to_rfc3339(),
                etag: obj.etag.clone(),
            });
        }
    }

    Ok(entries)
}
