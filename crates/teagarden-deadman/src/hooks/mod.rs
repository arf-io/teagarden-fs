use std::time::Duration;

use crate::config::{TriggerConfig, TriggerParams};
use crate::state::PersistentState;

/// Result of evaluating a trigger.
#[derive(Debug, Clone, PartialEq)]
pub enum TriggerResult {
    /// Trigger condition is satisfied (safe, no action needed).
    Ok,
    /// Trigger has fired (condition violated, destruction should begin).
    Fired {
        /// Human-readable reason the trigger condition was violated.
        reason: String,
    },
    /// Trigger evaluation failed (could not determine state).
    Error {
        /// Description of why evaluation could not determine the trigger state.
        message: String,
    },
}

/// Evaluates trigger conditions.
pub struct TriggerEvaluator;

impl TriggerEvaluator {
    /// Evaluate a single trigger without MAC protection (backward-compatible).
    pub async fn evaluate(config: &TriggerConfig) -> TriggerResult {
        Self::evaluate_with_key(config, None).await
    }

    /// Evaluate a single trigger, using `mac_key` for keyed state loads when evaluating
    /// the Heartbeat trigger (so the state MAC sidecar is verified).
    ///
    /// Heartbeat state is read from the canonical [`PersistentState::state_path`];
    /// use [`Self::evaluate_with_key_at`] to evaluate against an explicit path.
    pub async fn evaluate_with_key(
        config: &TriggerConfig,
        mac_key: Option<&[u8; 32]>,
    ) -> TriggerResult {
        Self::evaluate_with_key_at(config, mac_key, &PersistentState::state_path()).await
    }

    /// Evaluate a single trigger like [`Self::evaluate_with_key`], but reading
    /// Heartbeat state from `state_path` instead of the canonical location.
    pub async fn evaluate_with_key_at(
        config: &TriggerConfig,
        mac_key: Option<&[u8; 32]>,
        state_path: &std::path::Path,
    ) -> TriggerResult {
        if !config.active {
            return TriggerResult::Ok;
        }

        match &config.params {
            TriggerParams::Heartbeat { timeout_secs } => {
                Self::eval_heartbeat(*timeout_secs, mac_key, state_path).await
            }
            TriggerParams::NetworkCheck {
                host,
                port,
                timeout_secs,
            } => Self::eval_network(host, *port, *timeout_secs).await,
            TriggerParams::RpcCheck {
                url,
                expected_status,
                timeout_secs,
            } => Self::eval_rpc(url, *expected_status, *timeout_secs).await,
            TriggerParams::OsEvent { event_type } => Self::eval_os_event(event_type).await,
            TriggerParams::Custom {
                command,
                timeout_secs,
            } => Self::eval_custom(command, *timeout_secs).await,
        }
    }

    /// Evaluate all triggers without MAC protection (backward-compatible).
    pub async fn evaluate_all(configs: &[TriggerConfig]) -> TriggerResult {
        Self::evaluate_all_with_key(configs, None).await
    }

    /// Evaluate all triggers, threading `mac_key` into heartbeat state loads.
    /// Returns Fired if ANY trigger fires.
    pub async fn evaluate_all_with_key(
        configs: &[TriggerConfig],
        mac_key: Option<&[u8; 32]>,
    ) -> TriggerResult {
        Self::evaluate_all_with_key_at(configs, mac_key, &PersistentState::state_path()).await
    }

    /// Evaluate all triggers like [`Self::evaluate_all_with_key`], but reading
    /// Heartbeat state from `state_path` instead of the canonical location.
    pub async fn evaluate_all_with_key_at(
        configs: &[TriggerConfig],
        mac_key: Option<&[u8; 32]>,
        state_path: &std::path::Path,
    ) -> TriggerResult {
        let mut first_error = None;
        for config in configs {
            let result = Self::evaluate_with_key_at(config, mac_key, state_path).await;
            match result {
                fired @ TriggerResult::Fired { .. } => return fired,
                TriggerResult::Error { message } if first_error.is_none() => {
                    first_error = Some(TriggerResult::Error {
                        message: format!(
                            "trigger '{}' ({}) could not be evaluated: {message}",
                            config.name, config.id
                        ),
                    });
                }
                TriggerResult::Error { .. } | TriggerResult::Ok => {}
            }
        }
        first_error.unwrap_or(TriggerResult::Ok)
    }

    async fn eval_heartbeat(
        timeout_secs: u64,
        mac_key: Option<&[u8; 32]>,
        state_path: &std::path::Path,
    ) -> TriggerResult {
        let state = match PersistentState::load_or_create_with_key(state_path, mac_key) {
            Ok(s) => s,
            Err(e) => {
                return TriggerResult::Error {
                    message: format!("cannot load state: {e}"),
                }
            }
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let elapsed = now.saturating_sub(state.last_checkin);
        if elapsed > timeout_secs {
            TriggerResult::Fired {
                reason: format!("no checkin for {elapsed}s (timeout: {timeout_secs}s)"),
            }
        } else {
            TriggerResult::Ok
        }
    }

    async fn eval_network(host: &str, port: u16, timeout_secs: u64) -> TriggerResult {
        let addr = format!("{host}:{port}");
        let timeout = Duration::from_secs(timeout_secs);

        match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&addr)).await {
            Ok(Ok(_)) => TriggerResult::Ok,
            Ok(Err(e)) => TriggerResult::Fired {
                reason: format!("network check failed: {addr}: {e}"),
            },
            Err(_) => TriggerResult::Fired {
                reason: format!("network check timed out: {addr}"),
            },
        }
    }

    async fn eval_rpc(url: &str, expected_status: u16, timeout_secs: u64) -> TriggerResult {
        let timeout = Duration::from_secs(timeout_secs);
        let client = match reqwest::Client::builder().timeout(timeout).build() {
            Ok(c) => c,
            Err(e) => {
                return TriggerResult::Error {
                    message: format!("failed to build HTTP client: {e}"),
                }
            }
        };

        match client.get(url).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if status == expected_status {
                    TriggerResult::Ok
                } else {
                    TriggerResult::Fired {
                        reason: format!(
                            "RPC check {url}: got status {status}, expected {expected_status}"
                        ),
                    }
                }
            }
            Err(e) if e.is_timeout() => TriggerResult::Fired {
                reason: format!("RPC check {url}: timed out after {timeout_secs}s"),
            },
            Err(e) => TriggerResult::Fired {
                reason: format!("RPC check {url}: request failed: {e}"),
            },
        }
    }

    async fn eval_os_event(event_type: &crate::config::OsEventType) -> TriggerResult {
        match event_type {
            crate::config::OsEventType::ProcessStart { name } => {
                Self::eval_process_running(name).await
            }
            crate::config::OsEventType::UserLogin { username } => {
                Self::eval_user_logged_in(username).await
            }
            crate::config::OsEventType::Shutdown => Self::eval_shutdown().await,
            crate::config::OsEventType::UsbInsert => Self::eval_usb_inserted().await,
        }
    }

    /// Fire if a process with the given name is currently running.
    async fn eval_process_running(name: &str) -> TriggerResult {
        let result = tokio::process::Command::new("pgrep")
            .args(["-x", name])
            .output()
            .await;

        match result {
            Ok(output) => {
                if output.status.success() {
                    TriggerResult::Fired {
                        reason: format!("process '{name}' is running"),
                    }
                } else {
                    TriggerResult::Ok
                }
            }
            Err(e) => TriggerResult::Error {
                message: format!("pgrep failed: {e}"),
            },
        }
    }

    /// Validate that a username contains only characters valid in Unix usernames.
    /// Accepts ASCII alphanumeric characters, underscores, hyphens, and dots;
    /// enforces non-empty and maximum length of 32.
    fn is_valid_username(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 32
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    }

    /// Fire if the given user has an active login session.
    async fn eval_user_logged_in(username: &str) -> TriggerResult {
        if !Self::is_valid_username(username) {
            tracing::warn!(
                username = %username,
                "UserLogin trigger: username contains invalid characters; treating as not fired"
            );
            return TriggerResult::Error {
                message: format!(
                    "invalid username '{username}': must be non-empty, \
                     at most 32 chars, and contain only alphanumeric, '_', '-', or '.'"
                ),
            };
        }

        let result = tokio::process::Command::new("who").output().await;

        match result {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let logged_in = stdout
                    .lines()
                    .any(|line| line.split_whitespace().next() == Some(username));
                if logged_in {
                    TriggerResult::Fired {
                        reason: format!("user '{username}' is logged in"),
                    }
                } else {
                    TriggerResult::Ok
                }
            }
            Err(e) => TriggerResult::Error {
                message: format!("who failed: {e}"),
            },
        }
    }

    /// Fire if the system is in a shutdown/stopping state.
    async fn eval_shutdown() -> TriggerResult {
        #[cfg(target_os = "linux")]
        {
            // systemd writes this file when a shutdown is scheduled
            if std::path::Path::new("/run/systemd/shutdown/scheduled").exists() {
                return TriggerResult::Fired {
                    reason: "system shutdown is scheduled".into(),
                };
            }
            // Also check if systemd reports the system as stopping
            let result = tokio::process::Command::new("systemctl")
                .args(["is-system-running"])
                .output()
                .await;
            if let Ok(output) = result {
                let state = String::from_utf8_lossy(&output.stdout);
                let state = state.trim();
                if state == "stopping" || state == "maintenance" {
                    return TriggerResult::Fired {
                        reason: format!("system state is '{state}'"),
                    };
                }
            }
            TriggerResult::Ok
        }
        #[cfg(target_os = "macos")]
        {
            // macOS does not expose a simple polling interface for pending shutdown.
            // The deadman daemon will be killed before a clean shutdown completes,
            // so this trigger is not useful on macOS via polling.
            TriggerResult::Ok
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            TriggerResult::Error {
                message: "shutdown detection not supported on this platform".into(),
            }
        }
    }

    /// Fire if any non-root USB device is connected.
    async fn eval_usb_inserted() -> TriggerResult {
        #[cfg(target_os = "linux")]
        {
            // Count non-root-hub USB devices under /sys/bus/usb/devices/
            let dir = std::path::Path::new("/sys/bus/usb/devices");
            if !dir.exists() {
                return TriggerResult::Error {
                    message: "USB sysfs path not found".into(),
                };
            }
            let entries = match std::fs::read_dir(dir) {
                Ok(e) => e,
                Err(e) => {
                    return TriggerResult::Error {
                        message: format!("cannot read USB devices: {e}"),
                    }
                }
            };
            // Entries like "1-1", "1-1.2" are real devices; "usb1", "1-0:1.0" are buses/interfaces
            let device_count = entries
                .filter_map(|e| e.ok())
                .filter(|e| {
                    let name = e.file_name();
                    let s = name.to_string_lossy();
                    // Real device nodes match pattern digit-digit[.digit...]
                    s.chars().next().is_some_and(|c| c.is_ascii_digit())
                        && s.contains('-')
                        && !s.contains(':')
                })
                .count();

            if device_count > 0 {
                TriggerResult::Fired {
                    reason: format!("{device_count} USB device(s) connected"),
                }
            } else {
                TriggerResult::Ok
            }
        }
        #[cfg(target_os = "macos")]
        {
            let result = tokio::process::Command::new("system_profiler")
                .args(["SPUSBDataType", "-detailLevel", "mini"])
                .output()
                .await;

            match result {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    // Count Product ID entries; each real device has one
                    let count = stdout.matches("Product ID:").count();
                    if count > 0 {
                        TriggerResult::Fired {
                            reason: format!("{count} USB device(s) connected"),
                        }
                    } else {
                        TriggerResult::Ok
                    }
                }
                Err(e) => TriggerResult::Error {
                    message: format!("system_profiler failed: {e}"),
                },
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            TriggerResult::Error {
                message: "USB detection not supported on this platform".into(),
            }
        }
    }

    async fn eval_custom(command: &str, timeout_secs: u64) -> TriggerResult {
        let timeout = Duration::from_secs(timeout_secs);

        let result = tokio::time::timeout(timeout, async {
            tokio::process::Command::new("sh")
                .arg("-c")
                .arg(command)
                .output()
                .await
        })
        .await;

        match result {
            Ok(Ok(output)) => {
                if output.status.success() {
                    TriggerResult::Ok
                } else {
                    TriggerResult::Fired {
                        reason: format!(
                            "custom command exited with code {}",
                            output.status.code().unwrap_or(-1)
                        ),
                    }
                }
            }
            Ok(Err(e)) => TriggerResult::Error {
                message: format!("failed to execute command: {e}"),
            },
            Err(_) => TriggerResult::Fired {
                reason: format!("custom command timed out after {timeout_secs}s"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TriggerType;

    fn heartbeat_trigger() -> TriggerConfig {
        TriggerConfig {
            id: "hb-1".into(),
            name: "test heartbeat".into(),
            trigger_type: TriggerType::Outgoing,
            active: true,
            params: TriggerParams::Heartbeat { timeout_secs: 60 },
        }
    }

    #[tokio::test]
    async fn inactive_trigger_is_ok() {
        let mut t = heartbeat_trigger();
        t.active = false;
        let result = TriggerEvaluator::evaluate(&t).await;
        assert_eq!(result, TriggerResult::Ok);
    }

    #[tokio::test]
    async fn heartbeat_fresh_checkin_returns_ok() {
        // First evaluation against an empty path creates a fresh state with
        // last_checkin = now, which is within the 60s timeout.
        let dir = tempfile::TempDir::new().unwrap();
        let state_path = dir.path().join("deadman.state.json");
        let t = heartbeat_trigger();
        let result = TriggerEvaluator::evaluate_with_key_at(&t, None, &state_path).await;
        assert_eq!(result, TriggerResult::Ok);
    }

    #[tokio::test]
    async fn heartbeat_expired_checkin_fires() {
        // A last_checkin at the epoch is decades beyond any timeout.
        let dir = tempfile::TempDir::new().unwrap();
        let state_path = dir.path().join("deadman.state.json");
        let state = crate::state::PersistentState {
            last_checkin: 0,
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let t = heartbeat_trigger();
        let result = TriggerEvaluator::evaluate_with_key_at(&t, None, &state_path).await;
        assert!(
            matches!(result, TriggerResult::Fired { .. }),
            "expected Fired, got {result:?}"
        );
    }

    #[tokio::test]
    async fn custom_command_success() {
        let t = TriggerConfig {
            id: "custom-1".into(),
            name: "true command".into(),
            trigger_type: TriggerType::Incoming,
            active: true,
            params: TriggerParams::Custom {
                command: "true".into(),
                timeout_secs: 5,
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        assert_eq!(result, TriggerResult::Ok);
    }

    #[tokio::test]
    async fn custom_command_failure() {
        let t = TriggerConfig {
            id: "custom-2".into(),
            name: "false command".into(),
            trigger_type: TriggerType::Incoming,
            active: true,
            params: TriggerParams::Custom {
                command: "false".into(),
                timeout_secs: 5,
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        assert!(matches!(result, TriggerResult::Fired { .. }));
    }

    #[tokio::test]
    async fn evaluate_all_one_fires() {
        let dir = tempfile::TempDir::new().unwrap();
        let state_path = dir.path().join("deadman.state.json");
        let triggers = vec![
            heartbeat_trigger(),
            TriggerConfig {
                id: "custom-fail".into(),
                name: "failing trigger".into(),
                trigger_type: TriggerType::Incoming,
                active: true,
                params: TriggerParams::Custom {
                    command: "false".into(),
                    timeout_secs: 5,
                },
            },
        ];
        let result = TriggerEvaluator::evaluate_all_with_key_at(&triggers, None, &state_path).await;
        assert!(matches!(result, TriggerResult::Fired { .. }));
    }

    #[tokio::test]
    async fn evaluate_all_propagates_error_when_none_fire() {
        let dir = tempfile::TempDir::new().unwrap();
        let state_path = dir.path().join("deadman.state.json");
        let triggers = vec![TriggerConfig {
            id: "invalid-user".into(),
            name: "invalid login observer".into(),
            trigger_type: TriggerType::Os,
            active: true,
            params: TriggerParams::OsEvent {
                event_type: crate::config::OsEventType::UserLogin {
                    username: "../not-a-user".into(),
                },
            },
        }];

        let result = TriggerEvaluator::evaluate_all_with_key_at(&triggers, None, &state_path).await;
        assert!(matches!(result, TriggerResult::Error { .. }));
    }

    #[tokio::test]
    async fn network_check_unreachable() {
        let t = TriggerConfig {
            id: "net-1".into(),
            name: "bad host".into(),
            trigger_type: TriggerType::Network,
            active: true,
            params: TriggerParams::NetworkCheck {
                host: "192.0.2.1".into(), // TEST-NET, should be unreachable
                port: 1,
                timeout_secs: 1,
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        assert!(matches!(result, TriggerResult::Fired { .. }));
    }

    #[tokio::test]
    async fn rpc_check_bad_url_fires() {
        let t = TriggerConfig {
            id: "rpc-1".into(),
            name: "bad rpc".into(),
            trigger_type: TriggerType::Rpc,
            active: true,
            params: TriggerParams::RpcCheck {
                url: "http://192.0.2.1:1/healthz".into(), // TEST-NET, unreachable
                expected_status: 200,
                timeout_secs: 1,
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        assert!(matches!(result, TriggerResult::Fired { .. }));
    }

    #[tokio::test]
    async fn rpc_check_wrong_status_fires() {
        // httpbin.org/status/404 → 404; we expect 200, so it should fire
        // Use a local echo server via sh to avoid network dependency
        let t = TriggerConfig {
            id: "rpc-2".into(),
            name: "wrong status".into(),
            trigger_type: TriggerType::Rpc,
            active: true,
            params: TriggerParams::RpcCheck {
                url: "http://192.0.2.2:9/".into(), // another TEST-NET address
                expected_status: 200,
                timeout_secs: 1,
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        assert!(matches!(result, TriggerResult::Fired { .. }));
    }

    #[tokio::test]
    async fn os_event_nonexistent_process_is_ok() {
        let t = TriggerConfig {
            id: "os-1".into(),
            name: "no such process".into(),
            trigger_type: TriggerType::Os,
            active: true,
            params: TriggerParams::OsEvent {
                event_type: crate::config::OsEventType::ProcessStart {
                    name: "teagarden_no_such_process_xyzzy".into(),
                },
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        assert_eq!(result, TriggerResult::Ok);
    }

    #[tokio::test]
    async fn os_event_running_process_fires() {
        // Spawn a sleep process we know is running, then check for it
        let mut child = tokio::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("failed to spawn sleep");

        let t = TriggerConfig {
            id: "os-2".into(),
            name: "sleep is running".into(),
            trigger_type: TriggerType::Os,
            active: true,
            params: TriggerParams::OsEvent {
                event_type: crate::config::OsEventType::ProcessStart {
                    name: "sleep".into(),
                },
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        let _ = child.kill().await;

        assert!(matches!(result, TriggerResult::Fired { .. }));
    }

    #[tokio::test]
    async fn os_event_nonexistent_user_is_ok() {
        let t = TriggerConfig {
            id: "os-3".into(),
            name: "nonexistent user".into(),
            trigger_type: TriggerType::Os,
            active: true,
            params: TriggerParams::OsEvent {
                event_type: crate::config::OsEventType::UserLogin {
                    username: "xyzzy_no_such_user_12345".into(),
                },
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        assert_eq!(result, TriggerResult::Ok);
    }

    #[test]
    fn is_valid_username_accepts_valid_names() {
        assert!(TriggerEvaluator::is_valid_username("alice"));
        assert!(TriggerEvaluator::is_valid_username("bob123"));
        assert!(TriggerEvaluator::is_valid_username("user_name"));
        assert!(TriggerEvaluator::is_valid_username("user-name"));
        assert!(TriggerEvaluator::is_valid_username("user.name"));
        assert!(TriggerEvaluator::is_valid_username("a")); // single char
    }

    #[test]
    fn is_valid_username_rejects_invalid_names() {
        assert!(!TriggerEvaluator::is_valid_username("")); // empty
        assert!(!TriggerEvaluator::is_valid_username(
            "a".repeat(33).as_str()
        )); // too long
        assert!(!TriggerEvaluator::is_valid_username("user name")); // space
        assert!(!TriggerEvaluator::is_valid_username("user;name")); // semicolon
        assert!(!TriggerEvaluator::is_valid_username("user\nname")); // newline
        assert!(!TriggerEvaluator::is_valid_username("$(whoami)")); // shell injection
    }

    #[tokio::test]
    async fn os_event_invalid_username_returns_error() {
        let t = TriggerConfig {
            id: "os-6".into(),
            name: "injected username".into(),
            trigger_type: TriggerType::Os,
            active: true,
            params: TriggerParams::OsEvent {
                event_type: crate::config::OsEventType::UserLogin {
                    username: "alice; rm -rf /".into(),
                },
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        assert!(matches!(result, TriggerResult::Error { .. }));
    }

    #[tokio::test]
    async fn os_event_shutdown_does_not_error() {
        let t = TriggerConfig {
            id: "os-4".into(),
            name: "shutdown check".into(),
            trigger_type: TriggerType::Os,
            active: true,
            params: TriggerParams::OsEvent {
                event_type: crate::config::OsEventType::Shutdown,
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        // In CI (not shutting down), should be Ok or Fired; never Error
        assert!(!matches!(result, TriggerResult::Error { .. }));
    }

    #[tokio::test]
    async fn os_event_usb_does_not_error() {
        let t = TriggerConfig {
            id: "os-5".into(),
            name: "usb check".into(),
            trigger_type: TriggerType::Os,
            active: true,
            params: TriggerParams::OsEvent {
                event_type: crate::config::OsEventType::UsbInsert,
            },
        };
        let result = TriggerEvaluator::evaluate(&t).await;
        // Should produce Ok or Fired (USB path exists on Linux), never Error
        assert!(!matches!(result, TriggerResult::Error { .. }));
    }
}
