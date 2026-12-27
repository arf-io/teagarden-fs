use std::path::PathBuf;
use std::sync::Arc;

use crate::server::rate_limit::AuthRateLimiter;
use crate::service::auth::AuthService;
use crate::service::deadman::DeadmanService;
use crate::service::session::SessionManager;
use crate::service::system::SystemService;
use crate::service::volume::VolumeService;

/// Shared application state, wrapped in Arc for axum handlers.
#[derive(Clone)]
pub struct AppState {
    /// Shared inner state, cloned cheaply via `Arc` across handler invocations.
    pub inner: Arc<AppStateInner>,
}

/// The owned backend services shared behind `AppState`'s `Arc`.
pub struct AppStateInner {
    /// System-wide status and version tracking.
    pub system: SystemService,
    /// Volume creation, listing, and mount tracking.
    pub volumes: VolumeService,
    /// Telegram authentication service.
    pub auth: AuthService,
    /// Open volume sessions with live keys and connections.
    pub sessions: SessionManager,
    /// Deadman switch lifecycle management.
    pub deadman: DeadmanService,
    /// Brute-force protection: per-key exponential lockout starting at the
    /// FIRST failure — 1 s, doubling, capped at 3600 s (`lockout_duration` in
    /// `teagarden-core/src/volume/lockout.rs`). This comment previously said
    /// "10 volume-open attempts per 60s window", which described neither this
    /// code nor anything else in the tree.
    pub auth_rate_limiter: AuthRateLimiter,
}

impl AppState {
    /// Construct application state rooted at `volumes_dir` with the given auth service.
    ///
    /// The deadman service reads the same files as `teagarden deadman`.
    pub fn new(volumes_dir: PathBuf, auth: AuthService) -> Self {
        Self::with_deadman(volumes_dir, auth, DeadmanService::new())
    }

    /// Like [`AppState::new`] with an explicit deadman service (isolated tests).
    pub fn with_deadman(volumes_dir: PathBuf, auth: AuthService, deadman: DeadmanService) -> Self {
        Self {
            inner: Arc::new(AppStateInner {
                system: SystemService::new(),
                volumes: VolumeService::new(volumes_dir.clone()),
                auth,
                sessions: SessionManager::new(volumes_dir),
                deadman,
                auth_rate_limiter: AuthRateLimiter::new(),
            }),
        }
    }
}
