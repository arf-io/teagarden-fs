use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{routing::get, Router};
use futures::StreamExt;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, RwLock, Semaphore};
use tracing::info;

use crate::error::S3Error;
use crate::handlers::multipart::MultipartUpload;
use crate::volume::VolumeHandle;

/// Maximum body retained for one request. The limit is a storage bound, not a
/// request-sized allocation: authenticated bodies are spooled to a temporary
/// file and never collected into a `Vec`.
pub(crate) const MAX_REQUEST_BODY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Control-plane XML bodies (CompleteMultipartUpload and DeleteObjects) are
/// intentionally much smaller than object payloads.
pub(crate) const MAX_CONTROL_BODY_BYTES: u64 = 1024 * 1024;
/// Total bytes retained by request spools and in-progress multipart parts.
pub(crate) const GATEWAY_BYTE_BUDGET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum number of requests which may be reading, spooling, or storing data.
pub(crate) const MAX_IN_FLIGHT_REQUESTS: usize = 16;

/// A gateway-wide byte budget with RAII release.
pub(crate) struct ByteBudget {
    limit: u64,
    used: std::sync::Mutex<u64>,
    changed: Notify,
}

impl ByteBudget {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            limit,
            used: std::sync::Mutex::new(0),
            changed: Notify::new(),
        }
    }

    async fn reserve(&self, bytes: u64) -> anyhow::Result<()> {
        if bytes > self.limit {
            anyhow::bail!("request exceeds the gateway byte budget")
        }
        loop {
            let notified = self.changed.notified();
            {
                let mut used = self.used.lock().expect("byte budget mutex poisoned");
                if *used <= self.limit - bytes {
                    *used += bytes;
                    return Ok(());
                }
            }
            notified.await;
        }
    }

    fn release(&self, bytes: u64) {
        let mut used = self.used.lock().expect("byte budget mutex poisoned");
        *used = used.saturating_sub(bytes);
        drop(used);
        self.changed.notify_waiters();
    }
}

/// A reservation which releases its bytes when the owning spool/part is gone.
pub(crate) struct ByteReservation {
    budget: Arc<ByteBudget>,
    bytes: u64,
}

impl ByteReservation {
    fn new(budget: Arc<ByteBudget>) -> Self {
        Self { budget, bytes: 0 }
    }

    async fn reserve_more(&mut self, bytes: u64) -> anyhow::Result<()> {
        self.budget.reserve(bytes).await?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or_else(|| anyhow::anyhow!("request byte count overflowed"))?;
        Ok(())
    }
}

impl Drop for ByteReservation {
    fn drop(&mut self) {
        if self.bytes != 0 {
            let budget = Arc::clone(&self.budget);
            let bytes = self.bytes;
            budget.release(bytes);
        }
    }
}

/// `http::Extensions::insert` requires `T: Clone` (so `Request`/`Response`
/// can themselves derive `Clone`), but a spooled body owns a live file
/// handle and a byte-budget reservation and must be consumed exactly once.
/// Wrapping it in a cell gives `Extensions` something `Clone` to hold while
/// the body itself is taken out (not cloned) by whichever handler needs it.
pub(crate) type SpooledBodyCell = Arc<tokio::sync::Mutex<Option<SpooledBody>>>;

/// The one disk-backed copy of an authenticated request body.
pub(crate) struct SpooledBody {
    file: tokio::fs::File,
    len: u64,
    sha256: String,
    reservation: ByteReservation,
}

impl std::fmt::Debug for SpooledBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpooledBody")
            .field("len", &self.len)
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}

impl SpooledBody {
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    pub(crate) fn into_parts(self) -> (tokio::fs::File, u64, String, ByteReservation) {
        (self.file, self.len, self.sha256, self.reservation)
    }

    pub(crate) fn into_reader(self) -> SpooledBodyReader {
        let (file, _, _, reservation) = self.into_parts();
        SpooledBodyReader {
            file,
            _reservation: reservation,
        }
    }
}

/// Async reader retaining the request's byte reservation for its lifetime.
pub(crate) struct SpooledBodyReader {
    file: tokio::fs::File,
    _reservation: ByteReservation,
}

impl AsyncRead for SpooledBodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.file).poll_read(cx, buf)
    }
}

/// Read a body to disk, hashing it incrementally and enforcing both the
/// declared Content-Length and the configured hard limit.
pub(crate) async fn spool_body(
    body: Body,
    content_length: Option<u64>,
    max_bytes: u64,
    budget: Arc<ByteBudget>,
) -> anyhow::Result<SpooledBody> {
    if content_length.is_some_and(|len| len > max_bytes) {
        anyhow::bail!("request body exceeds the maximum permitted size")
    }

    let file = tempfile::tempfile()?;
    let mut file = tokio::fs::File::from_std(file);
    let mut stream = body.into_data_stream();
    let mut reservation = ByteReservation::new(budget);
    let mut hasher = Sha256::new();
    let mut len = 0u64;

    while let Some(frame) = stream.next().await {
        let chunk = frame.map_err(|e| anyhow::anyhow!("request body read failed: {e}"))?;
        let chunk_len = u64::try_from(chunk.len())?;
        len = len
            .checked_add(chunk_len)
            .ok_or_else(|| anyhow::anyhow!("request body length overflowed"))?;
        if len > max_bytes {
            anyhow::bail!("request body exceeds the maximum permitted size")
        }
        reservation.reserve_more(chunk_len).await?;
        file.write_all(&chunk).await?;
        hasher.update(&chunk);
    }

    if content_length != Some(len) && content_length.is_some() {
        anyhow::bail!("Content-Length does not match the received body")
    }
    file.flush().await?;
    file.seek(std::io::SeekFrom::Start(0)).await?;
    Ok(SpooledBody {
        file,
        len,
        sha256: hex::encode(hasher.finalize()),
        reservation,
    })
}

/// Read a control-plane body from its spool without allowing a large Vec.
pub(crate) async fn read_control_body(body: SpooledBody) -> anyhow::Result<Vec<u8>> {
    if body.len() > MAX_CONTROL_BODY_BYTES {
        anyhow::bail!("control request body exceeds the maximum permitted size")
    }
    let len = body.len() as usize;
    let mut reader = body.into_reader();
    let mut out = Vec::with_capacity(len);
    tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut out).await?;
    Ok(out)
}

/// Configuration for the S3-compatible gateway.
///
/// `Debug` hides the secret key: a config that is logged or printed with `{:?}`
/// must not leak it.
#[derive(Clone)]
pub struct GatewayConfig {
    /// Address to bind (e.g. "127.0.0.1:9000")
    pub bind: SocketAddr,
    /// S3 access key ID presented by clients
    pub access_key: String,
    /// S3 secret access key used for Signature V4 verification
    pub secret_key: String,
    /// AWS region string returned in responses (e.g. "us-east-1")
    pub region: String,
}

impl std::fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayConfig")
            .field("bind", &self.bind)
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("region", &self.region)
            .finish()
    }
}

/// Shared gateway state threaded through axum handlers.
#[derive(Clone)]
pub struct GatewayState {
    /// Shared, immutable gateway configuration (bind address, credentials, region).
    pub config: Arc<GatewayConfig>,
    /// The teagarden volume (or compatible mount) that backs this gateway.
    pub volume: Arc<dyn VolumeHandle>,
    /// In-memory multipart upload state: upload_id → MultipartUpload.
    pub multipart: Arc<RwLock<HashMap<String, MultipartUpload>>>,
    /// Shared byte budget for all request spools and multipart part files.
    pub(crate) byte_budget: Arc<ByteBudget>,
    /// Shared request concurrency limiter.
    pub(crate) request_limit: Arc<Semaphore>,
}

/// S3-compatible API gateway server.
pub struct S3Gateway {
    config: GatewayConfig,
    volume: Arc<dyn VolumeHandle>,
}

impl S3Gateway {
    /// Create a new gateway.
    ///
    /// `volume` is typically a `LocalFsVolumeHandle` pointing at the teagarden
    /// FUSE mount point, but any `VolumeHandle` implementation is accepted.
    pub fn new(volume: Arc<dyn VolumeHandle>, config: GatewayConfig) -> Self {
        Self { config, volume }
    }

    /// Build the axum router.
    pub fn router(&self) -> Router {
        use crate::handlers::{bucket, object};

        let state = GatewayState {
            config: Arc::new(self.config.clone()),
            volume: Arc::clone(&self.volume),
            multipart: Arc::new(RwLock::new(HashMap::new())),
            byte_budget: Arc::new(ByteBudget::new(GATEWAY_BYTE_BUDGET_BYTES)),
            request_limit: Arc::new(Semaphore::new(MAX_IN_FLIGHT_REQUESTS)),
        };

        Router::new()
            // Service-level operations
            .route("/", get(bucket::list_buckets).options(cors_preflight))
            // Bucket operations: /{bucket}
            .route(
                "/:bucket",
                get(bucket::list_objects_or_location)
                    .put(bucket::create_bucket)
                    .delete(bucket::delete_bucket)
                    .head(bucket::head_bucket)
                    .post(bucket::post_bucket_dispatch)
                    .options(cors_preflight),
            )
            // Object operations: /{bucket}/{key+}
            .route(
                "/:bucket/*key",
                get(object::get_object_dispatch)
                    .put(object::put_object_dispatch)
                    .delete(object::delete_object_dispatch)
                    .head(object::head_object)
                    .post(object::post_object_dispatch)
                    .options(cors_preflight),
            )
            .layer(middleware::from_fn_with_state(state.clone(), sigv4_auth))
            .with_state(state)
    }

    /// Start the gateway and serve until shutdown.
    pub async fn serve(self) -> anyhow::Result<()> {
        let addr = self.config.bind;
        let router = self.router();

        info!(%addr, "S3 gateway listening");

        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(listener, router).await?;
        Ok(())
    }
}

/// OPTIONS /* — CORS preflight.
///
/// This is a local gateway; we allow all origins so browser-based S3 clients
/// (MinIO console, etc.) can talk to the gateway without CORS errors.
async fn cors_preflight() -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            ("access-control-allow-origin", "*"),
            (
                "access-control-allow-methods",
                "GET, PUT, POST, DELETE, HEAD, OPTIONS",
            ),
            (
                "access-control-allow-headers",
                "Authorization, Content-Type, X-Amz-Date, X-Amz-Content-SHA256, \
                 X-Amz-Security-Token, X-Amz-User-Agent",
            ),
            ("access-control-max-age", "86400"),
        ],
    )
        .into_response()
}

/// Axum middleware that verifies AWS Signature V4 on every request.
///
/// All requests must carry a valid `Authorization: AWS4-HMAC-SHA256 ...` header.
///
/// Signed payloads are verified against an incremental SHA-256 while their
/// body is spooled to a temporary file. `UNSIGNED-PAYLOAD` remains supported;
/// SigV4 chunked streaming sentinels are rejected because this gateway does not
/// implement per-chunk signature verification.
async fn sigv4_auth(State(state): State<GatewayState>, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();

    let declared_hash = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("UNSIGNED-PAYLOAD");

    let is_signed_payload =
        declared_hash.len() == 64 && declared_hash.chars().all(|c| c.is_ascii_hexdigit());
    if !is_signed_payload && declared_hash != "UNSIGNED-PAYLOAD" {
        return S3Error::InvalidRequest(
            "unsupported x-amz-content-sha256 streaming sentinel".into(),
        )
        .into_response();
    }

    // Queue behind the concurrency limit rather than rejecting outright — a
    // burst of legitimate concurrent requests (e.g. a client uploading many
    // small objects in parallel) should back-pressure, not spuriously fail.
    // Still bounded: a request that can't get a permit within the timeout
    // means the gateway is genuinely saturated, not just momentarily busy.
    const REQUEST_PERMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
    let _request_permit = match tokio::time::timeout(
        REQUEST_PERMIT_WAIT,
        state.request_limit.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            return S3Error::InternalError("gateway concurrency limiter closed".into())
                .into_response()
        }
        Err(_) => {
            return S3Error::SlowDown("gateway request concurrency limit reached".into())
                .into_response()
        }
    };

    if let Err(reason) = crate::auth::verify_request(
        &method,
        &uri,
        &headers,
        declared_hash,
        &state.config.access_key,
        &state.config.secret_key,
        &state.config.region,
    ) {
        tracing::warn!(%reason, %method, %uri, "S3 auth rejected");
        return (
            StatusCode::FORBIDDEN,
            [("content-type", "application/xml")],
            format!(
                "<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code>\
                 <Message>{reason}</Message></Error>"
            ),
        )
            .into_response();
    }

    let content_length = match headers.get("content-length") {
        Some(value) => match value.to_str().ok().and_then(|v| v.parse::<u64>().ok()) {
            Some(len) => Some(len),
            None => {
                return S3Error::InvalidRequest("invalid Content-Length".into()).into_response()
            }
        },
        None => None,
    };
    let max_bytes = if method == axum::http::Method::PUT {
        MAX_REQUEST_BODY_BYTES
    } else {
        MAX_CONTROL_BODY_BYTES
    };
    let (parts, body) = req.into_parts();
    let spooled = match spool_body(
        body,
        content_length,
        max_bytes,
        Arc::clone(&state.byte_budget),
    )
    .await
    {
        Ok(body) => body,
        Err(e) => return S3Error::InvalidRequest(e.to_string()).into_response(),
    };
    if is_signed_payload && spooled.sha256() != declared_hash {
        tracing::warn!(%method, %uri, "S3 body hash mismatch");
        return S3Error::InvalidRequest("x-amz-content-sha256 does not match the body".into())
            .into_response();
    }
    let mut req = Request::from_parts(parts, Body::empty());
    req.extensions_mut()
        .insert(SpooledBodyCell::new(tokio::sync::Mutex::new(Some(spooled))));
    next.run(req).await
}
