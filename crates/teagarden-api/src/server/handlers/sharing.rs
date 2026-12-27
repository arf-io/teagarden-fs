use axum::extract::{Path, State};
use axum::Json;

use crate::error::ApiError;
use crate::server::state::AppState;
use crate::service::sharing::SharingService;

/// GET /api/v1/shares/volume/:volume_id
pub async fn list(
    State(state): State<AppState>,
    Path(volume_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = state.inner.sessions.get(&volume_id).await?;
    let shares = SharingService::list_shares(&session)?;

    let share_list: Vec<serde_json::Value> = shares
        .iter()
        .map(|s| {
            serde_json::json!({
                "user_id": s.user_id,
                "display_name": s.display_name,
                "access_level": format!("{:?}", s.access_level),
                "granted_at": s.granted_at,
                "active": s.active,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "volume_id": volume_id,
        "shares": share_list,
    })))
}

/// POST /api/v1/shares
pub async fn create(
    State(_state): State<AppState>,
    Json(_body): Json<serde_json::Value>,
) -> Result<(http::StatusCode, Json<serde_json::Value>), ApiError> {
    Err(ApiError::InvalidArgument(
        "share creation is unavailable: current records do not grant a recipient volume access or enforce access levels; no share was created".into(),
    ))
}

/// DELETE /api/v1/shares/:id — revoke a share by user ID (passed as path param).
pub async fn revoke(
    State(_state): State<AppState>,
    Path(_share_user_id): Path<String>,
    Json(_body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Err(ApiError::InvalidArgument(
        "share revocation is unavailable: removing a local record cannot revoke cryptographic access; no share state was changed".into(),
    ))
}

/// POST /api/v1/invites
pub async fn create_invite(
    State(_state): State<AppState>,
    Json(_body): Json<serde_json::Value>,
) -> Result<(http::StatusCode, Json<serde_json::Value>), ApiError> {
    Err(ApiError::InvalidArgument(
        "invite creation is unavailable: current invites cannot grant passwordless volume access or enforce access levels; no invite was created".into(),
    ))
}

/// POST /api/v1/invites/accept — unavailable; refuses without consuming an invite.
pub async fn accept_invite(
    State(_state): State<AppState>,
    Json(_body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Err(ApiError::InvalidArgument(
        "invite acceptance is unavailable: current invites cannot install an opening credential or enforce access levels; no invite was consumed".into(),
    ))
}
