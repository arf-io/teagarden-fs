/// WebDAV handlers for the teagarden portal.
///
/// Implements a WebDAV Class 1 and 2 server over the [`VolumeHandle`] abstraction.
/// Supported methods: OPTIONS, PROPFIND (depth 0 & 1), GET, PUT, DELETE, MKCOL,
/// COPY, MOVE.
///
/// The WebDAV endpoint is mounted under `/dav/` in the portal router.
use std::sync::Arc;

use anyhow::Result;
use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use teagarden_s3::VolumeHandle;

use crate::{
    auth::User,
    config::PortalState,
    rbac::{role_has_permission, Permission},
};

// ---------------------------------------------------------------------------
// XML helpers
// ---------------------------------------------------------------------------

/// Build a minimal RFC 4918 `multistatus` XML response.
///
/// `entries` is a list of `(href, props_xml)` pairs where `props_xml` is the
/// inner content of the `<D:prop>` element.
pub fn build_multistatus(entries: &[(String, String)]) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<D:multistatus xmlns:D="DAV:">
"#,
    );
    for (href, props) in entries {
        xml.push_str(&format!(
            "  <D:response>\n    <D:href>{}</D:href>\n    <D:propstat>\n      <D:prop>\n{}      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n  </D:response>\n",
            xml_escape(href),
            props,
        ));
    }
    xml.push_str("</D:multistatus>\n");
    xml
}

/// Format a [`DateTime<Utc>`] as RFC 1123 (HTTP date).
fn rfc1123(dt: DateTime<Utc>) -> String {
    dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

/// Build the `<D:prop>` inner XML for a file entry.
fn file_props(name: &str, size: u64, last_modified: DateTime<Utc>, etag: &str) -> String {
    format!(
        r#"        <D:displayname>{name}</D:displayname>
        <D:getcontentlength>{size}</D:getcontentlength>
        <D:getlastmodified>{modified}</D:getlastmodified>
        <D:getetag>"{etag}"</D:getetag>
        <D:resourcetype/>
"#,
        name = xml_escape(name),
        size = size,
        modified = rfc1123(last_modified),
        etag = etag,
    )
}

/// Build the `<D:prop>` inner XML for a collection (directory) entry.
fn collection_props(name: &str) -> String {
    format!(
        r#"        <D:displayname>{name}</D:displayname>
        <D:resourcetype><D:collection/></D:resourcetype>
"#,
        name = xml_escape(name),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

/// Extract the volume-relative path from a `/dav/*path` request URI.
fn dav_path(uri: &axum::http::Uri) -> &str {
    let p = uri.path();
    p.strip_prefix("/dav").unwrap_or(p).trim_start_matches('/')
}

/// Extract the filename component from a path.
fn filename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `OPTIONS /dav/*path` — advertise WebDAV support.
pub async fn options_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            ("DAV", "1, 2"),
            (
                "Allow",
                "OPTIONS, GET, PUT, DELETE, PROPFIND, MKCOL, COPY, MOVE",
            ),
            ("MS-Author-Via", "DAV"),
        ],
        "",
    )
}

/// `PROPFIND /dav/*path` — list properties for a resource.
pub async fn propfind_handler(State(state): State<PortalState>, req: Request) -> Response {
    let depth = req
        .headers()
        .get("Depth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("1");
    let path = dav_path(req.uri()).to_owned();
    let href_base = format!("/dav/{}", path.trim_end_matches('/'));

    match propfind_inner(&state.volume, &path, depth, &href_base).await {
        Ok(xml) => (
            StatusCode::MULTI_STATUS,
            [("Content-Type", "application/xml; charset=utf-8")],
            xml,
        )
            .into_response(),
        Err(e) => {
            tracing::error!(path, err = %e, "PROPFIND failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn propfind_inner(
    volume: &Arc<dyn VolumeHandle + Send + Sync>,
    path: &str,
    depth: &str,
    href_base: &str,
) -> Result<String> {
    // Depth-0: describe the resource itself.
    // Depth-1: also describe immediate children (for directories).

    // Try treating as a file first.
    if let Some(meta) = volume.head_object(path).await? {
        let name = filename(&meta.key);
        let props = file_props(name, meta.size, meta.last_modified, &meta.etag);
        return Ok(build_multistatus(&[(href_base.to_string(), props)]));
    }

    // Treat as a directory / collection.
    let mut entries: Vec<(String, String)> = Vec::new();
    // Self entry.
    entries.push((href_base.to_string(), collection_props(filename(path))));

    if depth != "0" {
        // List immediate children.
        let objects = volume.list_objects(path).await?;
        for obj in &objects {
            // Only include direct children (no nested slashes beyond prefix).
            let rel = obj
                .key
                .strip_prefix(path)
                .unwrap_or(&obj.key)
                .trim_start_matches('/');
            // Skip nested entries for depth-1.
            if rel.contains('/') {
                // It's a deeper nested file — represent the subdirectory instead.
                let subdir = rel.split('/').next().unwrap_or(rel);
                let href = format!("{}/{}/", href_base.trim_end_matches('/'), subdir);
                if !entries.iter().any(|(h, _)| h == &href) {
                    entries.push((href, collection_props(subdir)));
                }
                continue;
            }
            let href = format!("{}/{}", href_base.trim_end_matches('/'), rel);
            let props = file_props(filename(&obj.key), obj.size, obj.last_modified, &obj.etag);
            entries.push((href, props));
        }
    }

    Ok(build_multistatus(&entries))
}

/// `GET /dav/*path` — download a file, STREAMED (O(chunk) memory).
pub async fn get_handler(State(state): State<PortalState>, req: Request) -> Response {
    let path = dav_path(req.uri()).to_owned();
    let (reader, size) = match state.volume.get_object_reader(&path).await {
        Ok(Some(rs)) => rs,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(path, err = %e, "WebDAV GET failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let mime = mime_guess::from_path(&path)
        .first_or_octet_stream()
        .to_string();
    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Type",
        HeaderValue::from_str(&mime)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert("Content-Length", HeaderValue::from(size));
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(reader));
    (StatusCode::OK, headers, body).into_response()
}

/// `PUT /dav/*path` — upload a file, STREAMED straight to the volume (O(chunk)
/// memory; no whole-body buffering, no artificial size cap).
pub async fn put_handler(State(state): State<PortalState>, req: Request) -> Response {
    let path = dav_path(req.uri()).to_owned();
    crate::browser::stream_body_to_object(&state.volume, &path, req).await
}

/// `DELETE /dav/*path` — delete a file.
pub async fn delete_handler(State(state): State<PortalState>, req: Request) -> Response {
    let path = dav_path(req.uri()).to_owned();
    match state.volume.delete_object(&path).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::error!(path, err = %e, "WebDAV DELETE failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `MKCOL /dav/*path` — create a collection (directory).
///
/// The underlying [`VolumeHandle`] does not model directories directly, so we
/// create a hidden `.keep` file inside the new path to represent the
/// collection.
pub async fn mkcol_handler(State(state): State<PortalState>, req: Request) -> Response {
    let path = dav_path(req.uri()).to_owned();
    let keep = format!("{}/.keep", path.trim_end_matches('/'));
    match state.volume.put_object(&keep, Vec::new()).await {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(e) => {
            tracing::error!(path, err = %e, "WebDAV MKCOL failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `COPY /dav/*path` — copy a file to the `Destination` header path.
pub async fn copy_handler(State(state): State<PortalState>, req: Request) -> Response {
    let src = dav_path(req.uri()).to_owned();
    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let dst = match get_destination(req.headers(), host) {
        Some(d) => d,
        None => return StatusCode::BAD_REQUEST.into_response(),
    };
    match copy_or_move(&state.volume, &src, &dst, false).await {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(e) => {
            tracing::error!(src, dst, err = %e, "WebDAV COPY failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `MOVE /dav/*path` — move (rename) a file to the `Destination` header path.
pub async fn move_handler(State(state): State<PortalState>, req: Request) -> Response {
    let src = dav_path(req.uri()).to_owned();
    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let dst = match get_destination(req.headers(), host) {
        Some(d) => d,
        None => return StatusCode::BAD_REQUEST.into_response(),
    };
    match copy_or_move(&state.volume, &src, &dst, true).await {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(e) => {
            tracing::error!(src, dst, err = %e, "WebDAV MOVE failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Extract and normalise the `Destination` header into a volume-relative path.
///
/// If the header contains a full URL (http:// or https://), the host component
/// is validated against `expected_host` to reject cross-host Destination values.
fn get_destination(headers: &HeaderMap, expected_host: &str) -> Option<String> {
    let raw = headers.get("Destination")?.to_str().ok()?;
    // Strip the scheme+host prefix if present to get a path.
    let path = if let Some(after) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    {
        let mut iter = after.splitn(2, '/');
        let dest_host = iter.next().unwrap_or("");
        let rest = iter.next().unwrap_or("");
        // Reject cross-host Destination headers.
        if !expected_host.is_empty() && dest_host != expected_host {
            return None;
        }
        rest
    } else {
        raw.trim_start_matches('/')
    };
    // Strip the /dav/ prefix.
    let rel = path
        .strip_prefix("dav/")
        .unwrap_or(path)
        .trim_start_matches('/');
    Some(rel.to_string())
}

async fn copy_or_move(
    volume: &Arc<dyn VolumeHandle + Send + Sync>,
    src: &str,
    dst: &str,
    delete_source: bool,
) -> Result<()> {
    let data = volume
        .get_object(src)
        .await?
        .ok_or_else(|| anyhow::anyhow!("source not found: {}", src))?;
    volume.put_object(dst, data).await?;
    if delete_source {
        volume.delete_object(src).await?;
    }
    Ok(())
}

/// Central WebDAV dispatcher — routes by HTTP method.
///
/// Axum does not support custom methods natively, so all WebDAV traffic is
/// routed here and dispatched by [`Method`].
///
/// MKCOL, COPY, and MOVE are write operations that arrive via the router
/// fallback (not named routes), so this function enforces write permission
/// for them directly using the [`User`] injected by the auth middleware.
pub async fn dav_dispatch(State(state): State<PortalState>, req: Request) -> Response {
    // SECURITY: this handler is reachable BOTH via authenticated named routes
    // (where `route_layer(require_auth)` injects `User`) AND via the router
    // fallback that catches WebDAV custom methods (PROPFIND/MKCOL/COPY/MOVE) and
    // any otherwise-unmatched path. In axum, `route_layer` does NOT run for the
    // fallback, so we MUST enforce authentication directly here — otherwise an
    // unauthenticated client could read/write/delete arbitrary volume paths by
    // sending e.g. `PUT /anything` or `GET /anything` that misses every named
    // route. Enforce auth for every method except OPTIONS (which only returns
    // static WebDAV capability headers and carries no file data).
    let method_str = req.method().as_str();
    let is_write_op = matches!(method_str, "PUT" | "DELETE" | "MKCOL" | "COPY" | "MOVE");
    let is_options = matches!(*req.method(), Method::OPTIONS);
    if !is_options {
        match req.extensions().get::<User>() {
            Some(user) if !is_write_op || role_has_permission(user.role, Permission::Write) => {}
            Some(_) => return StatusCode::FORBIDDEN.into_response(),
            None => return StatusCode::UNAUTHORIZED.into_response(),
        }
    }

    match *req.method() {
        Method::OPTIONS => options_handler().await.into_response(),
        Method::GET => get_handler(State(state), req).await,
        Method::PUT => put_handler(State(state), req).await,
        Method::DELETE => delete_handler(State(state), req).await,
        ref m if m.as_str() == "PROPFIND" => propfind_handler(State(state), req).await,
        ref m if m.as_str() == "MKCOL" => mkcol_handler(State(state), req).await,
        ref m if m.as_str() == "COPY" => copy_handler(State(state), req).await,
        ref m if m.as_str() == "MOVE" => move_handler(State(state), req).await,
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multistatus_xml_is_well_formed() {
        let xml = build_multistatus(&[(
            "/dav/test.txt".to_string(),
            "        <D:displayname>test.txt</D:displayname>\n".to_string(),
        )]);
        assert!(xml.contains("multistatus"));
        assert!(xml.contains("/dav/test.txt"));
        assert!(xml.contains("200 OK"));
    }

    #[test]
    fn rfc1123_format_is_correct() {
        let dt: DateTime<Utc> = "2024-01-15T10:30:00Z".parse().unwrap();
        let formatted = rfc1123(dt);
        assert!(formatted.contains("2024"));
        assert!(formatted.contains("GMT"));
        assert!(formatted.contains("Mon"));
    }

    #[test]
    fn xml_escape_handles_special_chars() {
        let input = r#"<foo>&"bar"'baz'</foo>"#;
        let escaped = xml_escape(input);
        // Raw `<` and `>` must not appear (unescaped).
        assert!(!escaped.contains("</"));
        assert!(!escaped.contains("/>"));
        // The escape sequences must be present.
        assert!(escaped.contains("&lt;"));
        assert!(escaped.contains("&gt;"));
        assert!(escaped.contains("&amp;"));
        assert!(escaped.contains("&quot;"));
        assert!(escaped.contains("&apos;"));
    }

    #[test]
    fn file_props_contains_required_dav_properties() {
        let dt = Utc::now();
        let props = file_props("readme.txt", 1234, dt, "abc123");
        assert!(props.contains("displayname"));
        assert!(props.contains("getcontentlength"));
        assert!(props.contains("1234"));
        assert!(props.contains("getlastmodified"));
        assert!(props.contains("getetag"));
        assert!(props.contains("abc123"));
    }

    #[test]
    fn collection_props_contains_collection_resource_type() {
        let props = collection_props("my-dir");
        assert!(props.contains("collection"));
        assert!(props.contains("my-dir"));
    }

    #[test]
    fn destination_extraction_strips_dav_prefix() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "Destination",
            HeaderValue::from_static("http://localhost:8080/dav/new-name.txt"),
        );
        let dst = get_destination(&headers, "localhost:8080").unwrap();
        assert_eq!(dst, "new-name.txt");
    }
}
