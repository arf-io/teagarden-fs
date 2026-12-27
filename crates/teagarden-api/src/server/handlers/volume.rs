use crate::error::ApiError;
use crate::server::state::AppState;
use crate::types::{CreateVolumeRequest, CreateVolumeResponse, VolumeSummary};
use axum::extract::{Path, State};
use axum::Json;

/// POST /api/v1/volumes
pub async fn create(
    State(_state): State<AppState>,
    Json(_req): Json<CreateVolumeRequest>,
) -> Result<(http::StatusCode, Json<CreateVolumeResponse>), ApiError> {
    Err(ApiError::InvalidArgument(
        "REST volume creation is unavailable: this server has no Telegram transport/topic provisioning path; use `teagarden volume create` and no local-only volume was created".into(),
    ))
}

/// GET /api/v1/volumes
pub async fn list(State(state): State<AppState>) -> Result<Json<Vec<VolumeSummary>>, ApiError> {
    let mut volumes = state.inner.volumes.list().await?;

    for volume in &mut volumes {
        if let Ok(session) = state.inner.sessions.get(&volume.volume_id).await {
            volume.mounted = session.is_mounted();
            volume.mount_point = session
                .is_mounted()
                .then(|| session.mount_point())
                .flatten()
                .map(|path| path.display().to_string());
        }
    }

    Ok(Json(volumes))
}

/// GET /api/v1/volumes/:id
pub async fn info(
    State(state): State<AppState>,
    Path(volume_id): Path<String>,
) -> Result<Json<VolumeSummary>, ApiError> {
    let volumes = state.inner.volumes.list().await?;
    let mut vol = volumes
        .into_iter()
        .find(|v| v.volume_id == volume_id)
        .ok_or(ApiError::VolumeNotFound(volume_id.clone()))?;

    // An open key session is not a FUSE mount.
    if let Ok(session) = state.inner.sessions.get(&volume_id).await {
        vol.mounted = session.is_mounted();
        if vol.mounted {
            vol.mount_point = session.mount_point().map(|p| p.display().to_string());
        }
    }

    Ok(Json(vol))
}

/// DELETE /api/v1/volumes/:id
pub async fn delete(
    State(_state): State<AppState>,
    Path(_volume_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Err(ApiError::InvalidArgument(
        "REST volume deletion is unavailable: the handler cannot delete or prove deletion of Telegram data; no local or remote data was deleted".into(),
    ))
}

/// POST /api/v1/volumes/:id/open — Open a volume session with password.
pub async fn open(
    State(state): State<AppState>,
    Path(volume_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Fast pre-check: in-memory exponential-backoff per volume.
    // (Authoritative lockout lives in {volume_dir}/auth_lockout.json via core.)
    if let Some(retry_after) = state.inner.auth_rate_limiter.check(&volume_id) {
        return Err(ApiError::RateLimited {
            retry_after_secs: retry_after,
        });
    }

    let password = body
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::InvalidArgument("password is required".into()))?;

    match state.inner.sessions.open(&volume_id, password).await {
        Ok(session) => {
            state.inner.auth_rate_limiter.record_success(&volume_id);
            Ok(Json(serde_json::json!({
                "status": "opened",
                "volume_id": session.volume_id,
                "display_name": session.display_name,
            })))
        }
        // Wrong password → record failure, surface retry delay
        Err(ApiError::InvalidArgument(ref msg)) if msg.contains("wrong password") => {
            let retry = state.inner.auth_rate_limiter.record_failure(&volume_id);
            tracing::warn!(volume_id, retry_after = retry, "failed volume open attempt");
            Err(ApiError::RateLimited {
                retry_after_secs: retry,
            })
        }
        // Locked by core library (persisted across restarts)
        Err(ApiError::Crypto(ref msg)) if msg.contains("locked after too many") => {
            let retry = state.inner.auth_rate_limiter.check(&volume_id).unwrap_or(1);
            Err(ApiError::RateLimited {
                retry_after_secs: retry,
            })
        }
        Err(e) => Err(e),
    }
}

/// POST /api/v1/volumes/:id/close — Close an open volume session.
pub async fn close(
    State(state): State<AppState>,
    Path(volume_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.inner.sessions.close(&volume_id).await?;

    Ok(Json(serde_json::json!({
        "status": "closed",
        "volume_id": volume_id,
    })))
}

/// POST /api/v1/volumes/:id/mount — Mount an open volume at a directory.
pub async fn mount(
    State(_state): State<AppState>,
    Path(_volume_id): Path<String>,
    Json(_body): Json<serde_json::Value>,
) -> Result<(http::StatusCode, Json<serde_json::Value>), ApiError> {
    Err(ApiError::InvalidArgument(
        "REST mounting is unavailable: this server has no Telegram block transport, so mounting here would create a local-only filesystem; use `teagarden volume mount` and no mount was started".into(),
    ))
}

/// POST /api/v1/volumes/:id/unmount
pub async fn unmount(
    State(state): State<AppState>,
    Path(volume_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = state.inner.sessions.get(&volume_id).await?;

    let mp = session
        .mount_point()
        .ok_or_else(|| ApiError::InvalidArgument(format!("volume {volume_id} is not mounted")))?;

    let mp_str = mp.display().to_string();

    // Signal FUSE to unmount via the platform utility.
    #[cfg(target_os = "linux")]
    let status = tokio::process::Command::new("fusermount")
        .args(["-u", &mp_str])
        .status()
        .await
        .map_err(|e| ApiError::Internal(format!("fusermount: {e}")))?;

    #[cfg(target_os = "macos")]
    let status = tokio::process::Command::new("umount")
        .arg(&mp_str)
        .status()
        .await
        .map_err(|e| ApiError::Internal(format!("umount: {e}")))?;

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    return Err(ApiError::Internal(
        "unmount not supported on this platform".into(),
    ));

    if !status.success() {
        return Err(ApiError::Internal(format!(
            "unmount exited with: {}",
            status.code().unwrap_or(-1)
        )));
    }

    // Clear session mount state (the spawn_blocking handle will complete naturally).
    *session.mount_point.lock().unwrap() = None;

    tracing::info!(volume_id = %volume_id, mount_point = %mp_str, "volume unmounted");

    Ok(Json(serde_json::json!({
        "status": "unmounted",
        "volume_id": volume_id,
        "mount_point": mp_str,
    })))
}

// (The former mount_validation_tests exercised a `validate_mount_point` helper
// that no longer exists: the REST mount handler now fails closed before any path
// handling, so there is no mount-point path to validate here.)
