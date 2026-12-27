use serde::Serialize;
use thiserror::Error;

/// Structured, serializable error report (message, stable code, suggestion).
#[derive(Debug, Clone, Serialize)]
pub struct ErrorResponse {
    /// Human-readable error message.
    pub error: String,
    /// Stable machine-readable error code (e.g. `VOLUME_NOT_FOUND`).
    pub code: String,
    /// Actionable hint for how the caller can resolve the error.
    pub suggestion: String,
}

/// All error conditions the service layer can return, each mapped to a stable
/// error code and a user-facing suggestion.
#[derive(Debug, Error)]
pub enum ApiError {
    /// No volume exists with the given ID.
    #[error("volume not found: {0}")]
    VolumeNotFound(String),

    /// A volume with the requested name/ID already exists.
    #[error("volume already exists: {0}")]
    VolumeAlreadyExists(String),

    /// The operation requires the volume to be unmounted, but it is mounted.
    #[error("volume is mounted: {0}")]
    VolumeIsMounted(String),

    /// The operation requires the volume to be mounted, but it is not.
    #[error("volume is not mounted: {0}")]
    VolumeNotMounted(String),

    /// An authenticated Telegram session is required but absent.
    #[error("authentication required")]
    AuthRequired,

    /// The Telegram backend returned an error.
    #[error("telegram error: {0}")]
    Telegram(String),

    /// A cryptographic operation failed, e.g. key derivation or decryption.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// The storage backend (database / disk) failed.
    #[error("storage error: {0}")]
    Storage(String),

    /// A request parameter or body was malformed or invalid.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// The volume must be opened first; no live session exists.
    #[error("session not open: {0}")]
    SessionNotOpen(String),

    /// The volume already has an open session.
    #[error("session already open: {0}")]
    SessionAlreadyOpen(String),

    /// An unexpected internal failure.
    #[error("internal error: {0}")]
    Internal(String),

    /// A wrapped `std::io::Error`.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Too many attempts; the caller is throttled until `retry_after_secs` elapses.
    #[error("rate limit exceeded; retry after {retry_after_secs}s")]
    RateLimited {
        /// Seconds the caller should wait before retrying.
        retry_after_secs: u64,
    },
}

impl ApiError {
    /// Returns a user-facing suggestion for how to resolve this error.
    pub fn suggestion(&self) -> &'static str {
        match self {
            ApiError::VolumeNotFound(_) => {
                "Check the volume name or ID with `teagarden volume list`"
            }
            ApiError::VolumeAlreadyExists(_) => {
                "Use a different name or delete the existing volume first"
            }
            ApiError::VolumeIsMounted(_) => {
                "Unmount the volume first with `teagarden volume unmount`"
            }
            ApiError::VolumeNotMounted(_) => "Mount the volume with `teagarden volume mount`",
            ApiError::AuthRequired => "Authenticate first with `teagarden auth login`",
            ApiError::Telegram(_) => "Check your Telegram connection and try again",
            ApiError::Crypto(_) => "Verify your password is correct",
            ApiError::Storage(_) => "The storage backend encountered an error; check disk space",
            ApiError::SessionNotOpen(_) => "The volume has no open session; open it and retry",
            ApiError::SessionAlreadyOpen(_) => {
                "The volume is already open in this process; close it before reopening"
            }
            ApiError::InvalidArgument(_) => "Check the command arguments and try again",
            ApiError::Internal(_) => {
                "An unexpected error occurred; re-run with --verbose for details"
            }
            ApiError::Io(_) => "Check file permissions and available disk space",
            ApiError::RateLimited { .. } => {
                "Wait before retrying; repeated failed attempts are throttled"
            }
        }
    }

    /// Returns a short error code string for programmatic consumption.
    pub fn error_code(&self) -> &'static str {
        match self {
            ApiError::VolumeNotFound(_) => "VOLUME_NOT_FOUND",
            ApiError::VolumeAlreadyExists(_) => "VOLUME_EXISTS",
            ApiError::VolumeIsMounted(_) => "VOLUME_MOUNTED",
            ApiError::VolumeNotMounted(_) => "VOLUME_NOT_MOUNTED",
            ApiError::AuthRequired => "AUTH_REQUIRED",
            ApiError::Telegram(_) => "TELEGRAM_ERROR",
            ApiError::Crypto(_) => "CRYPTO_ERROR",
            ApiError::Storage(_) => "STORAGE_ERROR",
            ApiError::SessionNotOpen(_) => "SESSION_NOT_OPEN",
            ApiError::SessionAlreadyOpen(_) => "SESSION_ALREADY_OPEN",
            ApiError::InvalidArgument(_) => "INVALID_ARGUMENT",
            ApiError::Internal(_) => "INTERNAL_ERROR",
            ApiError::Io(_) => "IO_ERROR",
            ApiError::RateLimited { .. } => "RATE_LIMITED",
        }
    }

    /// Builds the structured ErrorResponse for this error.
    pub fn to_error_response(&self) -> ErrorResponse {
        ErrorResponse {
            error: self.to_string(),
            code: self.error_code().to_string(),
            suggestion: self.suggestion().to_string(),
        }
    }
}

#[cfg(feature = "server")]
impl ApiError {
    /// The HTTP status code the REST server answers this error with.
    pub fn status_code(&self) -> http::StatusCode {
        use http::StatusCode;
        match self {
            ApiError::VolumeNotFound(_) => StatusCode::NOT_FOUND,
            ApiError::VolumeAlreadyExists(_) => StatusCode::CONFLICT,
            ApiError::VolumeIsMounted(_) => StatusCode::CONFLICT,
            ApiError::VolumeNotMounted(_) => StatusCode::BAD_REQUEST,
            ApiError::AuthRequired => StatusCode::UNAUTHORIZED,
            ApiError::Telegram(_) => StatusCode::BAD_GATEWAY,
            ApiError::Crypto(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::SessionNotOpen(_) => StatusCode::BAD_REQUEST,
            ApiError::SessionAlreadyOpen(_) => StatusCode::CONFLICT,
            ApiError::InvalidArgument(_) => StatusCode::BAD_REQUEST,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
        }
    }

    /// The suggestion a REST client gets: it names routes, where
    /// [`ApiError::suggestion`] (printed by the CLI) names CLI commands.
    pub fn rest_suggestion(&self) -> &'static str {
        match self {
            ApiError::VolumeNotFound(_) => "Check the volume ID with GET /api/v1/volumes",
            ApiError::VolumeIsMounted(_) => {
                "Unmount the volume first with POST /api/v1/volumes/:id/unmount"
            }
            ApiError::VolumeNotMounted(_) => {
                "REST mounting is unavailable; mount with `teagarden volume mount`"
            }
            ApiError::AuthRequired => {
                "Send the server's bearer token as `Authorization: Bearer <token>`"
            }
            ApiError::SessionNotOpen(_) => {
                "Open the volume first with POST /api/v1/volumes/:id/open"
            }
            ApiError::SessionAlreadyOpen(_) => {
                "The volume is already open; close it first with POST /api/v1/volumes/:id/close"
            }
            ApiError::InvalidArgument(_) => "Check the request body and query parameters",
            ApiError::Internal(_) => "An unexpected error occurred; check server logs for details",
            // The rest read the same for a REST client as for the CLI.
            other => other.suggestion(),
        }
    }

    /// The structured JSON body the REST server sends for this error.
    pub fn to_rest_error_response(&self) -> ErrorResponse {
        ErrorResponse {
            error: self.to_string(),
            code: self.error_code().to_string(),
            suggestion: self.rest_suggestion().to_string(),
        }
    }
}

#[cfg(feature = "server")]
impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let status = self.status_code();
        let json = axum::Json(self.to_rest_error_response());

        // Attach Retry-After header for rate-limited responses
        if let ApiError::RateLimited { retry_after_secs } = &self {
            let mut resp = (status, json).into_response();
            resp.headers_mut().insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from_str(&retry_after_secs.to_string())
                    .unwrap_or(http::HeaderValue::from_static("60")),
            );
            return resp;
        }

        (status, json).into_response()
    }
}

/// Convenience alias for results that fail with an `ApiError`.
pub type Result<T> = std::result::Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_response_serializes_to_json() {
        let err = ApiError::VolumeNotFound("test-vol".into());
        let resp = err.to_error_response();
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("VOLUME_NOT_FOUND"));
        assert!(json.contains("test-vol"));
        assert!(json.contains("suggestion"));
    }

    #[test]
    fn all_variants_have_suggestions() {
        let errors: Vec<ApiError> = vec![
            ApiError::VolumeNotFound("x".into()),
            ApiError::VolumeAlreadyExists("x".into()),
            ApiError::VolumeIsMounted("x".into()),
            ApiError::VolumeNotMounted("x".into()),
            ApiError::AuthRequired,
            ApiError::Telegram("x".into()),
            ApiError::Crypto("x".into()),
            ApiError::Storage("x".into()),
            ApiError::SessionNotOpen("x".into()),
            ApiError::SessionAlreadyOpen("x".into()),
            ApiError::InvalidArgument("x".into()),
            ApiError::Internal("x".into()),
        ];

        for err in &errors {
            assert!(!err.suggestion().is_empty(), "Empty suggestion for: {err}");
            assert!(!err.error_code().is_empty(), "Empty error code for: {err}");
        }
    }

    #[test]
    fn auth_required_suggests_auth_login() {
        let err = ApiError::AuthRequired;
        assert!(err.suggestion().contains("teagarden auth login"));
    }

    #[test]
    fn no_suggestion_points_at_a_removed_http_endpoint() {
        // The REST server was removed for 1.0; suggestions are shown by the CLI
        // and must not send users to HTTP routes that no longer exist.
        let errors: Vec<ApiError> = vec![
            ApiError::VolumeNotFound("x".into()),
            ApiError::VolumeAlreadyExists("x".into()),
            ApiError::VolumeIsMounted("x".into()),
            ApiError::VolumeNotMounted("x".into()),
            ApiError::AuthRequired,
            ApiError::Telegram("x".into()),
            ApiError::Crypto("x".into()),
            ApiError::Storage("x".into()),
            ApiError::SessionNotOpen("x".into()),
            ApiError::SessionAlreadyOpen("x".into()),
            ApiError::InvalidArgument("x".into()),
            ApiError::Internal("x".into()),
            ApiError::RateLimited {
                retry_after_secs: 1,
            },
        ];
        for err in &errors {
            let s = err.suggestion();
            assert!(!s.contains("/api/"), "HTTP route in suggestion: {s}");
            assert!(
                !s.contains("POST ") && !s.contains("GET "),
                "HTTP verb in suggestion: {s}"
            );
        }
    }

    #[cfg(feature = "server")]
    #[test]
    fn status_codes_are_correct() {
        use http::StatusCode;
        assert_eq!(
            ApiError::VolumeNotFound("x".into()).status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            ApiError::VolumeAlreadyExists("x".into()).status_code(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            ApiError::AuthRequired.status_code(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            ApiError::InvalidArgument("x".into()).status_code(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            ApiError::Telegram("x".into()).status_code(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            ApiError::Internal("x".into()).status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            ApiError::RateLimited {
                retry_after_secs: 3
            }
            .status_code(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[cfg(feature = "server")]
    #[test]
    fn into_response_produces_correct_status() {
        use axum::response::IntoResponse;
        let response = ApiError::VolumeNotFound("test".into()).into_response();
        assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
    }

    #[cfg(feature = "server")]
    #[test]
    fn rate_limited_response_carries_retry_after() {
        use axum::response::IntoResponse;
        let response = ApiError::RateLimited {
            retry_after_secs: 7,
        }
        .into_response();
        assert_eq!(response.status(), http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[http::header::RETRY_AFTER], "7");
    }

    /// The REST body names routes; the CLI suggestion keeps naming commands.
    #[cfg(feature = "server")]
    #[test]
    fn rest_suggestions_name_routes_and_cli_suggestions_do_not() {
        let err = ApiError::AuthRequired;
        assert!(err.rest_suggestion().contains("Bearer"));
        assert!(err.suggestion().contains("teagarden auth login"));
        let body = ApiError::SessionNotOpen("v".into()).to_rest_error_response();
        assert!(body.suggestion.contains("/api/v1/volumes/:id/open"));
        assert!(!ApiError::SessionNotOpen("v".into())
            .suggestion()
            .contains("/api/"));
    }
}
