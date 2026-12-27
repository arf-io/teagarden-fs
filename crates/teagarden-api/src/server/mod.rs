/// Bearer-token authentication state and middleware.
pub mod auth;
/// Axum request handlers, grouped by resource.
pub mod handlers;
/// Tower middleware layers (e.g. request logging).
pub mod middleware;
/// In-memory exponential-backoff rate limiter for auth attempts.
pub mod rate_limit;
/// Router construction mapping paths to handlers.
pub mod routes;
/// Shared application state passed to handlers.
pub mod state;
/// Helpers for building test servers (enabled under `test` or the `test-helpers` feature).
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_helpers;
/// The Unix domain socket listener: private directory, 0600 socket, peer uid check.
#[cfg(unix)]
pub mod uds;

use std::net::SocketAddr;
use std::path::PathBuf;

use http::header;
use http::Method;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::service::auth::AuthService;

use self::auth::BearerAuth;
use self::routes::api_router;
use self::state::AppState;

/// Where the server listens.
#[derive(Debug, Clone)]
pub enum Listen {
    /// A TCP socket address.
    Tcp(SocketAddr),
    /// A Unix domain socket path (Unix only). The directory holding it must be
    /// owned by this user with mode 0700; the socket is created 0600 and
    /// connections from any other uid are dropped (see [`uds`]).
    Unix(PathBuf),
}

/// Configuration for the API server.
pub struct ServerConfig {
    /// Where to listen.
    pub listen: Listen,
    /// Directory under which volume data is stored.
    pub volumes_dir: PathBuf,
    /// Telegram authentication service backing the server.
    pub auth: AuthService,
    /// Optional pre-set bearer token. Takes precedence over `token_file`.
    pub bearer_token: Option<String>,
    /// File holding the bearer token (mode 0600). It is read when it exists
    /// and created with a fresh random token when it does not, so the token
    /// survives restarts and the server never has to print it.
    pub token_file: Option<PathBuf>,
}

/// Build the axum application with all middleware and routes.
pub fn build_app(state: AppState, bearer_auth: BearerAuth) -> axum::Router {
    // Restrictive CORS: localhost-only origins, specific methods and headers
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list([
            "http://localhost:3000".parse().unwrap(),
            "http://localhost:8080".parse().unwrap(),
            "http://127.0.0.1:3000".parse().unwrap(),
            "http://127.0.0.1:8080".parse().unwrap(),
        ]))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION, header::ACCEPT])
        .max_age(std::time::Duration::from_secs(3600));

    api_router(state, bearer_auth)
        .layer(axum::middleware::from_fn(middleware::request_logger))
        .layer(TraceLayer::new_for_http())
        .layer(cors)
}

/// Start the API server. This function blocks until the server shuts down.
///
/// The bearer token comes from `bearer_token`, else `token_file` (created if
/// absent), else it is generated for this run and shown once on the terminal.
/// With no terminal to show it on and no token file, the server refuses to
/// start rather than log a credential.
pub async fn run_server(config: ServerConfig) -> std::io::Result<()> {
    let (token, origin) = auth::resolve_token(config.bearer_token, config.token_file.as_deref())?;
    let bearer_auth = BearerAuth::new(&token);

    let state = AppState::new(config.volumes_dir, config.auth);
    let app = build_app(state, bearer_auth);

    match origin {
        auth::TokenOrigin::Generated => {
            // Shown on the terminal only (resolve_token refused otherwise).
            eprintln!("teagarden-api: bearer token for this run: {token}");
        }
        auth::TokenOrigin::File(ref path) => {
            tracing::info!(token_file = %path.display(), "bearer token loaded from file");
        }
        auth::TokenOrigin::Supplied => {}
    }

    match config.listen {
        Listen::Tcp(addr) => {
            tracing::info!(%addr, "starting API server");
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, app).await
        }
        #[cfg(unix)]
        Listen::Unix(path) => {
            let uid = unsafe { libc::geteuid() };
            tracing::info!(socket = %path.display(), "starting API server on a Unix socket");
            let listener = uds::bind(&path, uid)?;
            uds::serve(listener, app, uid).await
        }
        #[cfg(not(unix))]
        Listen::Unix(_) => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Unix domain sockets are not available on this platform",
        )),
    }
}
