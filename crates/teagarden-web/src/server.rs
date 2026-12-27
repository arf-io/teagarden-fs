//! Axum router and server lifecycle for the teagarden web GUI.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    response::Html,
    routing::{delete, get, post},
    Router,
};
use tracing::info;

use teagarden_s3::VolumeHandle;

use crate::handlers;

/// HTTP request-limit knobs, configurable via env so they never bottleneck a large
/// Telegram bot pool (the pool semaphores + streaming back-pressure govern real
/// throughput). Same contract as the portal.
pub mod http_limits {
    /// Max concurrent in-flight requests (DoS backstop, not a throughput limit).
    /// Default 1024; `TEAGARDEN_HTTP_MAX_CONCURRENT` overrides (`0` → unlimited).
    pub fn max_concurrent_requests() -> usize {
        match std::env::var("TEAGARDEN_HTTP_MAX_CONCURRENT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
        {
            Some(0) => usize::MAX >> 4,
            Some(n) => n,
            None => 1024,
        }
    }

    /// Per-frame idle timeout for request/response bodies — drops a stalled client
    /// without ever cutting a progressing transfer. Default 300 s (generous, to
    /// tolerate bot-pool back-pressure); `TEAGARDEN_HTTP_BODY_IDLE_SECS` overrides.
    pub fn body_idle_timeout() -> std::time::Duration {
        let secs = std::env::var("TEAGARDEN_HTTP_BODY_IDLE_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(300);
        std::time::Duration::from_secs(secs)
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for the web GUI server.
#[derive(Debug, Clone)]
pub struct WebConfig {
    /// Address to bind (e.g. `"0.0.0.0:8080"`).
    pub bind: SocketAddr,
    /// Admin password for protected operations (upload, delete, share management).
    pub admin_password: String,
    /// HMAC secret for signing share tokens.
    /// If left empty, a random UUID is used at startup.
    pub share_secret: String,
    /// Title shown in the browser tab and page header.
    pub site_title: String,
    /// Allow anonymous read access to all files.
    /// When `false`, a share token or admin auth is required.
    pub public_read: bool,
    /// Native TLS configuration. `None` serves plain HTTP; `Some` serves HTTPS
    /// directly with rustls.
    pub tls: Option<crate::tls::TlsConfig>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8080".parse().expect("valid default addr"),
            admin_password: String::new(),
            share_secret: String::new(),
            site_title: "teagarden".to_string(),
            public_read: false,
            tls: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

/// Axum shared state threaded through all handlers.
#[derive(Clone)]
pub struct WebState {
    /// Shared server configuration (auth, share secret, site title, access policy).
    pub config: Arc<WebConfig>,
    /// Handle to the backing teagarden volume that objects are read from and written to.
    pub volume: Arc<dyn VolumeHandle>,
}

// ---------------------------------------------------------------------------
// WebServer
// ---------------------------------------------------------------------------

/// Web GUI server for a teagarden volume.
pub struct WebServer {
    config: WebConfig,
    volume: Arc<dyn VolumeHandle>,
}

impl WebServer {
    /// Create a new web server wrapping `volume`.
    pub fn new(volume: Arc<dyn VolumeHandle>, mut config: WebConfig) -> Self {
        // Auto-generate a share secret if one was not provided.
        if config.share_secret.is_empty() {
            config.share_secret = uuid::Uuid::new_v4().to_string();
        }
        Self { config, volume }
    }

    /// Build the axum `Router` (useful for testing).
    pub fn router(&self) -> Router {
        let state = WebState {
            config: Arc::new(self.config.clone()),
            volume: Arc::clone(&self.volume),
        };

        Router::new()
            // Serve the embedded single-page app
            .route("/", get(serve_index))
            .route("/static/index.html", get(serve_index))
            // Config endpoint (public — returns non-sensitive fields only)
            .route("/api/config", get(handlers::get_config))
            // File API
            .route("/api/files", get(handlers::list_files))
            .route("/api/files/*key", get(handlers::download_file))
            .route("/api/files/*key", post(handlers::upload_file))
            .route("/api/files/*key", delete(handlers::delete_file))
            // Share token API
            .route("/api/shares", post(handlers::create_share))
            .route("/api/shares", get(handlers::list_shares))
            // Per-frame IDLE body timeouts (stalled client dropped; a progressing
            // transfer is never cut) + a generous, configurable concurrency cap that
            // won't bottleneck a large multi-bot deployment. See `http_limits`.
            .layer(tower_http::timeout::RequestBodyTimeoutLayer::new(
                http_limits::body_idle_timeout(),
            ))
            .layer(tower_http::timeout::ResponseBodyTimeoutLayer::new(
                http_limits::body_idle_timeout(),
            ))
            .layer(tower::limit::GlobalConcurrencyLimitLayer::new(
                http_limits::max_concurrent_requests(),
            ))
            .with_state(state)
    }

    /// Bind, start listening, and serve until shutdown.
    pub async fn serve(self) -> anyhow::Result<()> {
        let addr = self.config.bind;
        let tls = self.config.tls.clone();
        let title = self.config.site_title.clone();
        let router = self.router();

        match tls {
            Some(tls) => {
                let rustls = tls.into_rustls_config().await?;
                info!(%addr, %title, "teagarden-web listening (HTTPS)");
                axum_server::bind_rustls(addr, rustls)
                    .serve(router.into_make_service())
                    .await?;
            }
            None => {
                info!(%addr, %title, "teagarden-web listening (HTTP)");
                let listener = tokio::net::TcpListener::bind(addr).await?;
                axum::serve(listener, router).await?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Static asset handler
// ---------------------------------------------------------------------------

static INDEX_HTML: &str = include_str!("static/index.html");

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}
