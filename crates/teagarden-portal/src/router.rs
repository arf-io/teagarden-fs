/// Axum router construction for the teagarden portal.
///
/// All routes are wired here. Import [`build_router`] and call it with a
/// [`PortalState`] to get a fully configured [`axum::Router`].
use axum::{
    body::Bytes,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{delete, get, post, put},
    Router,
};
use serde::{Deserialize, Serialize};
use tower_http::cors::{Any, CorsLayer};

use uuid::Uuid;

use crate::{
    auth::User,
    browser::{
        admin_spa, browser_spa, delete_file, download_file, list_files, root_redirect, upload_file,
    },
    config::PortalState,
    rbac::{role_has_permission, Permission, Role},
    share::{create_share_token, validate_share_token, ShareScope},
    webdav::dav_dispatch,
};

// ---------------------------------------------------------------------------
// Auth request/response types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct TokenResponse {
    token: String,
}

#[derive(Deserialize)]
struct MagicRequest {
    email: String,
}

#[derive(Deserialize)]
struct ShareRequest {
    path: String,
    scope: Option<String>,
    ttl_secs: Option<u64>,
}

#[derive(Serialize)]
struct ShareResponse {
    url: String,
    token: String,
}

// ---------------------------------------------------------------------------
// Auth handlers
// ---------------------------------------------------------------------------

/// `POST /auth/login` — exchange username+password for a session token.
async fn auth_login(
    State(state): State<PortalState>,
    Json(body): Json<LoginRequest>,
) -> impl IntoResponse {
    match state
        .users
        .login_password(&body.username, &body.password)
        .await
    {
        Ok(session) => Json(TokenResponse {
            token: session.token,
        })
        .into_response(),
        Err(e) => {
            tracing::warn!(username = body.username, err = %e, "login failed");
            StatusCode::UNAUTHORIZED.into_response()
        }
    }
}

/// `POST /auth/magic` — request a magic-link email.
async fn auth_magic_request(
    State(state): State<PortalState>,
    Json(body): Json<MagicRequest>,
) -> impl IntoResponse {
    // Basic input validation: RFC 5321 max 254 chars, must contain '@'.
    if body.email.len() > 254 || !body.email.contains('@') {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match state
        .users
        .send_magic_link(&body.email, &state.base_url, state.email_sender.as_ref())
        .await
    {
        Ok(_) => StatusCode::ACCEPTED.into_response(),
        Err(e) => {
            // Always 202 to avoid leaking whether the email exists.
            tracing::warn!(email = body.email, err = %e, "magic link failed");
            StatusCode::ACCEPTED.into_response()
        }
    }
}

/// `GET /auth/magic/:token` — validate a magic-link and issue a session.
async fn auth_magic_validate(
    State(state): State<PortalState>,
    Path(token): Path<String>,
) -> impl IntoResponse {
    match state.users.consume_magic_link(&token).await {
        Ok(session) => Json(TokenResponse {
            token: session.token,
        })
        .into_response(),
        Err(e) => {
            tracing::warn!(err = %e, "invalid magic link");
            StatusCode::UNAUTHORIZED.into_response()
        }
    }
}

/// `DELETE /auth/session` — revoke the current session (logout).
async fn auth_logout(
    State(state): State<PortalState>,
    axum::http::request::Parts { headers, .. }: axum::http::request::Parts,
) -> impl IntoResponse {
    let token = extract_bearer(&headers);
    if let Some(t) = token {
        let _ = state.users.revoke_token(&t).await;
    }
    StatusCode::NO_CONTENT
}

/// `GET /auth/telegram/:link_token` — link a Telegram account.
///
/// In production the Telegram bot calls this endpoint after receiving the
/// `/link` command. For now it expects `?telegram_user_id=<id>` as a query
/// parameter so the bot can drive it via HTTP.
async fn auth_telegram_link(
    State(state): State<PortalState>,
    Path(link_token): Path<String>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let tg_id: i64 = match params.get("telegram_user_id").and_then(|s| s.parse().ok()) {
        Some(id) => id,
        None => return StatusCode::BAD_REQUEST.into_response(),
    };

    match state
        .users
        .consume_telegram_link_token(&link_token, tg_id)
        .await
    {
        Ok(_user) => StatusCode::OK.into_response(),
        Err(e) => {
            tracing::warn!(err = %e, "telegram link failed");
            StatusCode::UNAUTHORIZED.into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// Share handlers
// ---------------------------------------------------------------------------

/// `POST /api/share` — create a signed share link.
async fn create_share(
    State(state): State<PortalState>,
    Json(body): Json<ShareRequest>,
) -> impl IntoResponse {
    let scope = match body.scope.as_deref() {
        Some("write") => ShareScope::Write,
        _ => ShareScope::Read,
    };
    let ttl = body.ttl_secs.unwrap_or(86400);

    match create_share_token(&state.hmac_secret, &body.path, scope, ttl) {
        Ok(token) => {
            let url = format!("{}/s/{}", state.base_url.trim_end_matches('/'), token);
            Json(ShareResponse { url, token }).into_response()
        }
        Err(e) => {
            tracing::error!(err = %e, "create_share failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `GET /s/:token` — resolve a share link and stream the file.
async fn resolve_share(
    State(state): State<PortalState>,
    Path(token): Path<String>,
) -> impl IntoResponse {
    let claims = match validate_share_token(&state.hmac_secret, &token) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(err = %e, "invalid share token");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

    match state.volume.get_object(&claims.path).await {
        Ok(Some(data)) => {
            let mime = mime_guess::from_path(&claims.path)
                .first_or_octet_stream()
                .to_string();
            (StatusCode::OK, [("Content-Type", mime)], data).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(err = %e, "resolve_share volume error");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `PUT /s/:token` — upload a file via a write-scoped share link.
///
/// Rejects tokens with [`ShareScope::Read`] with 403 so that read-only share
/// links cannot be used to overwrite files.
async fn resolve_share_upload(
    State(state): State<PortalState>,
    Path(token): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    let claims = match validate_share_token(&state.hmac_secret, &token) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(err = %e, "invalid share token in upload");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

    if claims.scope != ShareScope::Write {
        return StatusCode::FORBIDDEN.into_response();
    }

    match state.volume.put_object(&claims.path, body.to_vec()).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::error!(err = %e, "resolve_share_upload volume error");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// Misc handlers
// ---------------------------------------------------------------------------

async fn metrics_handler(State(state): State<PortalState>) -> impl IntoResponse {
    let user_count = state.users.list_users().await.len();
    let session_count = state.users.active_session_count().await;
    let body = format!(
        "# HELP teagarden_portal_users_total Registered portal users\n\
         # TYPE teagarden_portal_users_total gauge\n\
         teagarden_portal_users_total {user_count}\n\
         # HELP teagarden_portal_sessions_active Active (non-expired) sessions\n\
         # TYPE teagarden_portal_sessions_active gauge\n\
         teagarden_portal_sessions_active {session_count}\n"
    );
    (
        StatusCode::OK,
        [("Content-Type", "text/plain; version=0.0.4")],
        body,
    )
}

// ---------------------------------------------------------------------------
// Helper: extract Bearer token from Authorization header
// ---------------------------------------------------------------------------

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get("Authorization").and_then(|v| v.to_str().ok())?;
    v.strip_prefix("Bearer ").map(str::to_owned)
}

/// Extract a session token from the `access_token` query parameter.
///
/// Browser downloads happen via plain navigation (`<a href download>` /
/// `window.location`), which cannot carry an `Authorization` header. The SPA
/// therefore appends `?access_token=<session token>` to download links so the GET
/// is authenticated while still streaming natively (no in-browser buffering).
///
/// Note: query-string tokens can appear in server access logs and proxy logs.
/// Portal session tokens are short-lived (24 h) and revocable, which bounds the
/// exposure; a dedicated single-use download ticket would remove it entirely and
/// is tracked as a follow-on.
fn extract_query_token(uri: &axum::http::Uri) -> Option<String> {
    use axum::extract::Query;
    use std::collections::HashMap;
    Query::<HashMap<String, String>>::try_from_uri(uri)
        .ok()
        .and_then(|q| q.0.get("access_token").cloned())
}

// ---------------------------------------------------------------------------
// Auth middleware
// ---------------------------------------------------------------------------

/// Reject requests that don't carry a valid session Bearer token.
/// On success, inserts the validated [`User`] into request extensions so
/// downstream middlewares and handlers can inspect the caller's role.
async fn require_auth(
    State(state): State<PortalState>,
    headers: HeaderMap,
    mut request: Request,
    next: Next,
) -> Response {
    // The `?access_token=` fallback exists only so browser DOWNLOADS (plain GET
    // navigations that cannot set a header) authenticate. Honour it on safe
    // methods only — every mutation (PUT/DELETE/POST) goes through the Bearer
    // header — so a token that leaks into a log can never drive a write.
    let token = match extract_bearer(&headers).or_else(|| {
        if request.method().is_safe() {
            extract_query_token(request.uri())
        } else {
            None
        }
    }) {
        Some(t) => t,
        None => return StatusCode::UNAUTHORIZED.into_response(),
    };
    match state.users.validate_token(&token).await {
        Some(user) => {
            request.extensions_mut().insert(user);
            next.run(request).await
        }
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// Require that the authenticated user has [`Permission::Write`].
async fn require_write(req: Request, next: Next) -> Response {
    match req.extensions().get::<User>() {
        Some(user) if role_has_permission(user.role, Permission::Write) => next.run(req).await,
        Some(_) => StatusCode::FORBIDDEN.into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// Require that the authenticated user has [`Permission::Share`].
async fn require_share_perm(req: Request, next: Next) -> Response {
    match req.extensions().get::<User>() {
        Some(user) if role_has_permission(user.role, Permission::Share) => next.run(req).await,
        Some(_) => StatusCode::FORBIDDEN.into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// Require that the authenticated user has [`Permission::Admin`] (i.e. is an
/// [`Role::Admin`]). Gates the entire `/api/admin/*` management surface so a
/// Viewer or Editor cannot list/create/modify/delete users or sessions — and,
/// critically, cannot reach the role-assignment endpoint to self-escalate.
async fn require_admin(req: Request, next: Next) -> Response {
    match req.extensions().get::<User>() {
        Some(user) if role_has_permission(user.role, Permission::Admin) => next.run(req).await,
        Some(_) => StatusCode::FORBIDDEN.into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// `GET /auth/me` — return the authenticated user's identity (sanitised).
///
/// The SPA calls this after login to display the current user and to decide
/// whether to surface the admin link. Requires a valid session (any role).
async fn auth_me(request: Request) -> Response {
    match request.extensions().get::<User>() {
        Some(u) => Json(UserView::from(u.clone())).into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Admin management handlers (`/api/admin/*`, Admin-only)
// ---------------------------------------------------------------------------

/// Sanitised user view for the admin UI — never exposes `password_hash`.
#[derive(Serialize)]
struct UserView {
    id: Uuid,
    username: String,
    email: Option<String>,
    role: Role,
    telegram_user_id: Option<i64>,
    has_password: bool,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl From<User> for UserView {
    fn from(u: User) -> Self {
        UserView {
            id: u.id,
            username: u.username,
            email: u.email,
            role: u.role,
            telegram_user_id: u.telegram_user_id,
            has_password: u.password_hash.is_some(),
            created_at: u.created_at,
        }
    }
}

#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    password: Option<String>,
    role: Role,
}

#[derive(Deserialize)]
struct UpdateUserRequest {
    #[serde(default)]
    role: Option<Role>,
    /// Present → set email (empty string clears it); absent → leave unchanged.
    #[serde(default, deserialize_with = "double_option")]
    email: Option<Option<String>>,
    #[serde(default)]
    password: Option<String>,
}

/// Distinguish "field absent" (`None`) from "field present and null/empty"
/// for the optional `email` update.
fn double_option<'de, D>(de: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // If the key is present at all, we get here; map "" to a cleared email.
    let v = Option::<String>::deserialize(de)?;
    Ok(Some(v.filter(|s| !s.is_empty())))
}

/// `GET /api/admin/users` — list all users (sanitised).
async fn admin_list_users(State(state): State<PortalState>) -> impl IntoResponse {
    let users: Vec<UserView> = state
        .users
        .list_users()
        .await
        .into_iter()
        .map(UserView::from)
        .collect();
    Json(users).into_response()
}

/// `POST /api/admin/users` — create a user.
async fn admin_create_user(
    State(state): State<PortalState>,
    Json(body): Json<CreateUserRequest>,
) -> impl IntoResponse {
    if body.username.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "username must not be empty").into_response();
    }
    match state
        .users
        .create_user(
            body.username,
            body.email,
            body.password.as_deref(),
            body.role,
        )
        .await
    {
        Ok(user) => (StatusCode::CREATED, Json(UserView::from(user))).into_response(),
        Err(e) => (StatusCode::CONFLICT, e.to_string()).into_response(),
    }
}

/// `PUT /api/admin/users/:id` — update a user's role, email, and/or password.
async fn admin_update_user(
    State(state): State<PortalState>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateUserRequest>,
) -> impl IntoResponse {
    match state
        .users
        .update_user(id, body.role, body.email, body.password.as_deref())
        .await
    {
        Ok(user) => Json(UserView::from(user)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

/// `DELETE /api/admin/users/:id` — delete a user and revoke their sessions.
async fn admin_delete_user(
    State(state): State<PortalState>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    match state.users.delete_user(id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

/// `GET /api/admin/sessions` — list active sessions.
async fn admin_list_sessions(State(state): State<PortalState>) -> impl IntoResponse {
    Json(state.users.list_sessions().await).into_response()
}

/// `DELETE /api/admin/sessions/:id` — revoke a session by its opaque id.
async fn admin_revoke_session(
    State(state): State<PortalState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.users.revoke_session_by_id(&id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::NOT_FOUND, e.to_string()).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Router builder
// ---------------------------------------------------------------------------

/// Build the complete axum [`Router`] for the teagarden portal.
///
/// All routes are wired here. The returned router has CORS headers set to
/// allow any origin (suitable for local use; tighten for production).
pub fn build_router(state: PortalState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    // Read-only routes: any authenticated user (Viewer+).
    let read_protected = Router::new()
        .route("/auth/me", get(auth_me))
        .route("/api/files/", get(list_files))
        .route("/api/files/*path", get(list_files))
        .route("/api/file/*path", get(download_file))
        .route("/dav/*path", get(dav_dispatch))
        .route("/metrics", get(metrics_handler))
        // Catch-all for WebDAV custom methods (PROPFIND, OPTIONS, MKCOL, COPY, MOVE).
        // dav_dispatch enforces write permission internally for mutation methods.
        .fallback(dav_dispatch)
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    // Write routes: authenticated Editor+ users only.
    let write_protected = Router::new()
        .route("/api/file/*path", put(upload_file).delete(delete_file))
        .route("/dav/*path", put(dav_dispatch).delete(dav_dispatch))
        .route_layer(middleware::from_fn(require_write))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    // Share creation: authenticated Editor+ users only.
    let share_protected = Router::new()
        .route("/api/share", post(create_share))
        .route_layer(middleware::from_fn(require_share_perm))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    // Admin management surface: authenticated Admin users only.
    let admin_protected = Router::new()
        .route(
            "/api/admin/users",
            get(admin_list_users).post(admin_create_user),
        )
        .route(
            "/api/admin/users/:id",
            put(admin_update_user).delete(admin_delete_user),
        )
        .route("/api/admin/sessions", get(admin_list_sessions))
        .route("/api/admin/sessions/:id", delete(admin_revoke_session))
        .route_layer(middleware::from_fn(require_admin))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let protected = Router::new()
        .merge(read_protected)
        .merge(write_protected)
        .merge(share_protected)
        .merge(admin_protected);

    Router::new()
        // ── Browser / SPA (public — serves static HTML only) ───────────────
        .route("/", get(root_redirect))
        .route("/browse/", get(browser_spa))
        .route("/browse/*path", get(browser_spa))
        .route("/admin", get(admin_spa))
        // ── Auth (public — issues tokens) ──────────────────────────────────
        .route("/auth/login", post(auth_login))
        .route("/auth/magic", post(auth_magic_request))
        .route("/auth/magic/:token", get(auth_magic_validate))
        .route("/auth/session", delete(auth_logout))
        .route("/auth/telegram/:link_token", get(auth_telegram_link))
        // ── Share resolve (token-gated by signed URL, no session needed) ───
        .route("/s/:token", get(resolve_share).put(resolve_share_upload))
        // ── Protected routes (includes /metrics) ──────────────────────────
        .merge(protected)
        // ── Middleware ─────────────────────────────────────────────────────
        // Per-frame IDLE timeouts on the request and response bodies: a stalled
        // client (slowloris up or down) is dropped, but a transfer that keeps making
        // progress is NEVER cut — the timer resets on every frame. This is essential
        // for the streaming transfers: a total-duration timeout would false-abort a
        // legitimate multi-GiB upload/download, and the bot-pool back-pressure can
        // legitimately pause a frame, so the window is generous (see http_*_timeout).
        .layer(tower_http::timeout::RequestBodyTimeoutLayer::new(
            http_body_idle_timeout(),
        ))
        .layer(tower_http::timeout::ResponseBodyTimeoutLayer::new(
            http_body_idle_timeout(),
        ))
        // Global concurrency cap — a DoS backstop bounding in-flight work. Generous
        // and CONFIGURABLE so it does not bottleneck a large multi-bot deployment
        // (the bot-pool semaphores + streaming back-pressure govern real throughput;
        // per-request memory is O(chunk)). `0` disables the cap.
        .layer(tower::limit::GlobalConcurrencyLimitLayer::new(
            max_concurrent_requests(),
        ))
        .layer(cors)
        .with_state(state)
}

/// Max requests processed concurrently — a DoS backstop, NOT a throughput limit.
/// Default 1024 (generous for a management surface); override with
/// `TEAGARDEN_HTTP_MAX_CONCURRENT` (0 → effectively unlimited) so an operator with a
/// large Telegram bot pool is never throttled at the HTTP door.
pub(crate) fn max_concurrent_requests() -> usize {
    match std::env::var("TEAGARDEN_HTTP_MAX_CONCURRENT")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    {
        Some(0) => usize::MAX >> 4, // "unlimited" (still finite for the semaphore)
        Some(n) => n,
        None => 1024,
    }
}

/// Per-frame idle timeout for request/response bodies — bounds a STALLED client
/// without ever cutting a progressing transfer. Default 300 s (generous: the bot-pool
/// back-pressure can legitimately pause a frame while upload/download semaphores are
/// saturated); override with `TEAGARDEN_HTTP_BODY_IDLE_SECS`.
pub(crate) fn http_body_idle_timeout() -> std::time::Duration {
    let secs = std::env::var("TEAGARDEN_HTTP_BODY_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(300);
    std::time::Duration::from_secs(secs)
}
