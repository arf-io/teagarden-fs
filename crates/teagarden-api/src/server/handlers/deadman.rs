use axum::extract::State;
use axum::Json;

use crate::error::ApiError;
use crate::server::state::AppState;
use crate::service::deadman::DeadmanStatus;

/// GET /api/v1/deadman/status — the persisted state and the config on disk.
pub async fn status(State(state): State<AppState>) -> Json<DeadmanStatus> {
    Json(state.inner.deadman.status().await)
}

/// POST /api/v1/deadman/arm — refused: arming starts a foreground daemon that
/// holds volume locks, which is `teagarden deadman arm`'s job, not a request's.
pub async fn arm(
    State(state): State<AppState>,
    _body: Option<Json<serde_json::Value>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state
        .inner
        .deadman
        .arm(teagarden_deadman::config::DeadmanConfig::default())
        .await?;
    // `arm` never succeeds over the API.
    Err(ApiError::Internal("deadman arm returned success".into()))
}

/// POST /api/v1/deadman/disarm — clears the persisted armed flag (the running
/// daemon watches it) and audit-logs the disarm.
pub async fn disarm(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    state.inner.deadman.disarm().await?;
    Ok(Json(serde_json::json!({ "status": "disarmed" })))
}
