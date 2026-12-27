//! Dead man's switch status and disarm for the REST server.
//!
//! Everything here reads or writes the same persisted state the
//! `teagarden deadman` CLI and the daemon use (`deadman.state.json`, MAC-sealed
//! with the audit key), so what the server reports is what the daemon will do.
//! Arming is not offered here: arming starts a daemon that owns volume locks and
//! runs in the foreground, which is `teagarden deadman arm`'s job.

use std::path::{Path, PathBuf};

use teagarden_deadman::audit::AuditLog;
use teagarden_deadman::config::DeadmanConfig;
use teagarden_deadman::daemon::DeadmanDaemon;
use teagarden_deadman::state::PersistentState;
use teagarden_deadman::watch::Watch;

use crate::error::{ApiError, Result};

/// Reads the dead man's switch's persisted state and can disarm it.
#[derive(Default)]
pub struct DeadmanService {
    /// Override directory for config, state, audit log and key (isolated tests).
    data_dir: Option<PathBuf>,
}

impl DeadmanService {
    /// Create a service that uses the canonical on-disk config, state and audit paths.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a service that keeps everything under `data_dir` (for isolation in tests).
    pub fn with_data_dir(data_dir: PathBuf) -> Self {
        Self {
            data_dir: Some(data_dir),
        }
    }

    fn config_path(&self) -> PathBuf {
        match &self.data_dir {
            Some(dir) => dir.join("deadman.json"),
            // The same directory the CLI's `teagarden deadman configure` writes to.
            None => std::env::var_os("TEAGARDEN_CONFIG_DIR")
                .filter(|d| !d.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    dirs::config_dir()
                        .unwrap_or_else(|| PathBuf::from("."))
                        .join("teagarden")
                })
                .join("deadman.json"),
        }
    }

    fn state_path(&self) -> PathBuf {
        match &self.data_dir {
            Some(dir) => dir.join("deadman.state.json"),
            None => PersistentState::state_path(),
        }
    }

    fn audit_path(&self) -> PathBuf {
        match &self.data_dir {
            Some(dir) => dir.join("deadman-audit.jsonl"),
            None => AuditLog::log_path(),
        }
    }

    /// Directory holding the audit/MAC key (`deadman_audit.key`).
    fn key_dir(&self) -> PathBuf {
        match &self.data_dir {
            Some(dir) => dir.clone(),
            None => teagarden_deadman::data_dir(),
        }
    }

    /// The MAC key, if one exists. Reading status must not create key material.
    fn existing_mac_key(&self) -> Result<Option<[u8; 32]>> {
        if !self.key_dir().join("deadman_audit.key").exists() {
            return Ok(None);
        }
        let key = teagarden_deadman::audit::load_or_generate_audit_key(&self.key_dir())
            .map_err(|e| ApiError::Storage(format!("deadman audit key: {e}")))?;
        Ok(Some(*key))
    }

    fn load_config(&self) -> Result<DeadmanConfig> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(DeadmanConfig::default());
        }
        let text = std::fs::read_to_string(&path)?;
        serde_json::from_str(&text)
            .map_err(|e| ApiError::InvalidArgument(format!("{}: {e}", path.display())))
    }

    /// Persisted state, or `None` when no switch has ever been armed here.
    /// Reading does not create the state file or the key.
    fn load_state(&self) -> Result<Option<PersistentState>> {
        PersistentState::peek(&self.state_path(), &self.key_dir())
            .map_err(|e| ApiError::Storage(format!("deadman state: {e}")))
    }

    /// Refuse to arm: arming runs a foreground daemon that holds volume locks
    /// and is started with `teagarden deadman arm`.
    pub async fn arm(&self, _config: DeadmanConfig) -> Result<()> {
        Err(ApiError::InvalidArgument(
            "deadman arm is not offered over the API: run `teagarden deadman arm --volume <name>` \
             (or as a service); nothing was armed"
                .into(),
        ))
    }

    /// Disarm the switch: clears the persisted armed flag (which a running
    /// daemon in another process watches every tick) and records the disarm in
    /// the audit log. Fails with `InvalidArgument` when the switch is not armed.
    pub async fn disarm(&self) -> Result<()> {
        let config = self.load_config()?;
        let state_path = self.state_path();
        let audit_path = self.audit_path();
        let key = self.existing_mac_key()?;
        tokio::task::spawn_blocking(move || {
            let mut daemon = DeadmanDaemon::with_paths(config, state_path, audit_path);
            if let Some(key) = key {
                daemon = daemon.with_mac_key(key);
            }
            daemon.disarm()
        })
        .await
        .map_err(|e| ApiError::Internal(format!("spawn_blocking: {e}")))?
        .map_err(|e| match e {
            teagarden_deadman::error::DeadmanError::NotArmed => {
                ApiError::InvalidArgument("the deadman switch is not armed".into())
            }
            other => ApiError::Storage(format!("disarm: {other}")),
        })
    }

    /// Whether the persisted state says the switch is armed. An unreadable or
    /// unverifiable state file reports `false` here; [`Self::status`] carries
    /// the reason.
    pub async fn is_armed(&self) -> bool {
        matches!(self.load_state(), Ok(Some(state)) if state.armed)
    }

    /// Status from the persisted state and the deadman config on disk.
    pub async fn status(&self) -> DeadmanStatus {
        let config_path = self.config_path();
        let configured = config_path.exists();
        let (config, config_error) = match self.load_config() {
            Ok(c) => (c, None),
            Err(e) => (DeadmanConfig::default(), Some(e.to_string())),
        };
        let (state, state_error) = match self.load_state() {
            Ok(s) => (s, None),
            Err(e) => (None, Some(e.to_string())),
        };
        let daemon = state.as_ref().filter(|s| s.armed).map(|s| {
            Watch::of(
                &self.state_path(),
                s,
                config.check_interval_secs,
                config.grace_period_secs,
            )
        });
        DeadmanStatus {
            configured,
            armed: state.as_ref().is_some_and(|s| s.armed),
            daemon,
            check_interval_secs: config.check_interval_secs,
            grace_period_secs: config.grace_period_secs,
            trigger_count: config.triggers.len(),
            config_path: display(&config_path),
            armed_at: state.as_ref().filter(|s| s.armed).map(|s| s.armed_at),
            grace_period_started_at: state.as_ref().and_then(|s| s.grace_period_started_at),
            error: config_error.or(state_error),
        }
    }
}

fn display(path: &Path) -> String {
    path.display().to_string()
}

/// Serializable snapshot of the deadman switch state for the status endpoint.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeadmanStatus {
    /// Whether a deadman config file exists on disk (defaults apply when not).
    pub configured: bool,
    /// Whether the persisted state says the switch is armed. It outlives the
    /// daemon: only with `daemon` = `running` are the triggers evaluated.
    pub armed: bool,
    /// When armed, whether a daemon (`teagarden deadman arm`, or a service
    /// running it) is alive to evaluate the triggers.
    pub daemon: Option<Watch>,
    /// How often the daemon checks triggers, in seconds (from the config).
    pub check_interval_secs: u64,
    /// Grace period before the switch fires, in seconds (from the config).
    pub grace_period_secs: u64,
    /// Number of configured triggers.
    pub trigger_count: usize,
    /// Display path of the deadman config file.
    pub config_path: String,
    /// Unix time the switch was armed, when armed.
    pub armed_at: Option<u64>,
    /// Unix time a grace period began, when one is running.
    pub grace_period_started_at: Option<u64>,
    /// Why the config or state could not be read, when it could not. Armed is
    /// reported `false` in that case; this field says the answer is unknown.
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn isolated_svc() -> (DeadmanService, TempDir) {
        let dir = TempDir::new().unwrap();
        let svc = DeadmanService::with_data_dir(dir.path().to_path_buf());
        (svc, dir)
    }

    /// An enabled config with one trigger, written where the service reads it.
    fn write_config(svc: &DeadmanService) -> DeadmanConfig {
        use teagarden_deadman::config::{TriggerConfig, TriggerParams, TriggerType};
        let config = DeadmanConfig {
            enabled: true,
            check_interval_secs: 45,
            grace_period_secs: 900,
            max_missed_checks: 3,
            triggers: vec![TriggerConfig {
                id: "t".into(),
                name: "t".into(),
                trigger_type: TriggerType::Incoming,
                active: true,
                params: TriggerParams::Custom {
                    command: "true".into(),
                    timeout_secs: 5,
                },
            }],
            destruction: Default::default(),
        };
        std::fs::write(svc.config_path(), serde_json::to_string(&config).unwrap()).unwrap();
        config
    }

    /// Arm the way the CLI does, against the service's files.
    fn arm_like_the_cli(svc: &DeadmanService) -> DeadmanDaemon {
        let config = write_config(svc);
        let key = teagarden_deadman::audit::load_or_generate_audit_key(&svc.key_dir()).unwrap();
        let mut daemon = DeadmanDaemon::with_paths(config, svc.state_path(), svc.audit_path())
            .with_mac_key(*key);
        daemon.arm().unwrap();
        daemon
    }

    #[tokio::test]
    async fn initially_not_armed_and_status_reads_nothing_into_existence() {
        let (svc, dir) = isolated_svc();
        assert!(!svc.is_armed().await);
        let status = svc.status().await;
        assert!(!status.armed);
        assert!(!status.configured);
        assert!(status.error.is_none());
        assert!(!dir.path().join("deadman.state.json").exists());
        assert!(!dir.path().join("deadman_audit.key").exists());
    }

    #[tokio::test]
    async fn status_reports_the_persisted_armed_state_and_config() {
        let (svc, _dir) = isolated_svc();
        let _daemon = arm_like_the_cli(&svc);
        assert!(svc.is_armed().await);
        let status = svc.status().await;
        assert!(status.armed);
        assert!(status.armed_at.unwrap() > 0);
        assert!(status.configured);
        assert_eq!(status.check_interval_secs, 45);
        assert_eq!(status.grace_period_secs, 900);
        assert_eq!(status.trigger_count, 1);
    }

    /// Armed and watched are two things: after its daemon ended, however it
    /// ended, the state still says armed and the status says nobody watches.
    #[tokio::test]
    async fn status_says_whether_a_daemon_watches_the_armed_switch() {
        let (svc, _dir) = isolated_svc();
        assert_eq!(svc.status().await.daemon, None);
        let mut daemon = arm_like_the_cli(&svc);
        let running = tokio::spawn(async move { daemon.run().await });
        for _ in 0..200 {
            if svc.status().await.daemon == Some(Watch::Running) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(svc.status().await.daemon, Some(Watch::Running));
        running.abort();
        let _ = running.await;
        let status = svc.status().await;
        assert!(status.armed);
        assert_eq!(status.daemon, Some(Watch::NotRunning));
    }

    #[tokio::test]
    async fn a_tampered_state_file_is_reported_not_trusted() {
        let (svc, dir) = isolated_svc();
        let _daemon = arm_like_the_cli(&svc);
        let path = dir.path().join("deadman.state.json");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("\\\"armed\\\":true", "\\\"armed\\\":false"),
        )
        .unwrap();
        let status = svc.status().await;
        assert!(
            status.error.is_some(),
            "tampering must be surfaced: {status:?}"
        );
        assert!(!status.armed);
    }

    #[tokio::test]
    async fn arm_is_refused_with_a_pointer_to_the_cli() {
        let (svc, _dir) = isolated_svc();
        let err = svc.arm(DeadmanConfig::default()).await.unwrap_err();
        assert!(
            matches!(&err, ApiError::InvalidArgument(m) if m.contains("teagarden deadman arm"))
        );
        assert!(!svc.is_armed().await);
    }

    #[tokio::test]
    async fn disarm_clears_the_persisted_flag_from_another_process() {
        let (svc, _dir) = isolated_svc();
        let _daemon = arm_like_the_cli(&svc);
        svc.disarm().await.unwrap();
        assert!(!svc.is_armed().await);
        // A second disarm has nothing to do.
        let err = svc.disarm().await.unwrap_err();
        assert!(matches!(err, ApiError::InvalidArgument(_)));
    }

    #[tokio::test]
    async fn disarm_when_never_armed_fails() {
        let (svc, _dir) = isolated_svc();
        let err = svc.disarm().await.unwrap_err();
        assert!(matches!(err, ApiError::InvalidArgument(_)));
    }
}
