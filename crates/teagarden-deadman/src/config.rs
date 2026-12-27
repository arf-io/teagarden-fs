use serde::{Deserialize, Serialize};

use crate::error::{DeadmanError, Result};

/// Top-level deadman configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadmanConfig {
    /// Whether the deadman option is enabled.
    pub enabled: bool,
    /// Check interval in seconds.
    pub check_interval_secs: u64,
    /// Grace period in seconds after trigger fires before destruction begins.
    pub grace_period_secs: u64,
    /// Maximum number of missed checks before auto-trigger.
    pub max_missed_checks: u32,
    /// List of trigger configurations.
    pub triggers: Vec<TriggerConfig>,
    /// Destruction sequence configuration.
    pub destruction: DestructionConfig,
}

impl Default for DeadmanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            check_interval_secs: 300, // 5 minutes
            grace_period_secs: 60,
            max_missed_checks: 3,
            triggers: Vec::new(),
            destruction: DestructionConfig::default(),
        }
    }
}

impl DeadmanConfig {
    /// Validate the configuration before arming an irreversible switch.
    pub fn validate_for_arm(&self) -> Result<()> {
        if !self.enabled {
            return Err(DeadmanError::Config(
                "deadman configuration is disabled".into(),
            ));
        }
        if self.max_missed_checks == 0 {
            return Err(DeadmanError::Config(
                "max_missed_checks must be greater than zero".into(),
            ));
        }

        let mut active_count = 0usize;
        for trigger in self.triggers.iter().filter(|trigger| trigger.active) {
            active_count += 1;
            if trigger.id.trim().is_empty() {
                return Err(DeadmanError::Config(
                    "an active trigger must have a non-empty id".into(),
                ));
            }
            if trigger.name.trim().is_empty() {
                return Err(DeadmanError::Config(format!(
                    "active trigger '{}' must have a non-empty name",
                    trigger.id
                )));
            }
            validate_trigger_params(trigger)?;
        }

        if active_count == 0 {
            return Err(DeadmanError::Config(
                "at least one active trigger is required before arming".into(),
            ));
        }
        Ok(())
    }
}

fn validate_trigger_params(trigger: &TriggerConfig) -> Result<()> {
    let invalid = |message: String| Err(DeadmanError::Config(message));
    match &trigger.params {
        TriggerParams::Heartbeat { timeout_secs } if *timeout_secs == 0 => invalid(format!(
            "active trigger '{}' heartbeat timeout must be greater than zero",
            trigger.id
        )),
        TriggerParams::NetworkCheck {
            host,
            port,
            timeout_secs,
        } => {
            if host.trim().is_empty() {
                return invalid(format!(
                    "active trigger '{}' network host must not be empty",
                    trigger.id
                ));
            }
            if *port == 0 {
                return invalid(format!(
                    "active trigger '{}' network port must be non-zero",
                    trigger.id
                ));
            }
            if *timeout_secs == 0 {
                return invalid(format!(
                    "active trigger '{}' network timeout must be greater than zero",
                    trigger.id
                ));
            }
            Ok(())
        }
        TriggerParams::RpcCheck {
            url,
            expected_status,
            timeout_secs,
        } => {
            let parsed = reqwest::Url::parse(url).map_err(|e| {
                DeadmanError::Config(format!(
                    "active trigger '{}' has invalid RPC URL: {e}",
                    trigger.id
                ))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return invalid(format!(
                    "active trigger '{}' RPC URL must use http or https",
                    trigger.id
                ));
            }
            if !(100..=599).contains(expected_status) {
                return invalid(format!(
                    "active trigger '{}' RPC expected status must be 100..=599",
                    trigger.id
                ));
            }
            if *timeout_secs == 0 {
                return invalid(format!(
                    "active trigger '{}' RPC timeout must be greater than zero",
                    trigger.id
                ));
            }
            Ok(())
        }
        TriggerParams::OsEvent { event_type } => match event_type {
            OsEventType::UserLogin { username } if username.trim().is_empty() => invalid(format!(
                "active trigger '{}' user-login username must not be empty",
                trigger.id
            )),
            OsEventType::ProcessStart { name } if name.trim().is_empty() => invalid(format!(
                "active trigger '{}' process name must not be empty",
                trigger.id
            )),
            _ => Ok(()),
        },
        TriggerParams::Custom {
            command,
            timeout_secs,
        } => {
            if command.trim().is_empty() {
                return invalid(format!(
                    "active trigger '{}' custom command must not be empty",
                    trigger.id
                ));
            }
            if *timeout_secs == 0 {
                return invalid(format!(
                    "active trigger '{}' custom timeout must be greater than zero",
                    trigger.id
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Configuration for a single trigger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerConfig {
    /// Unique trigger identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Type of trigger.
    pub trigger_type: TriggerType,
    /// Whether this trigger is active.
    pub active: bool,
    /// Trigger-specific parameters.
    pub params: TriggerParams,
}

/// Classification metadata for the five trigger families in the BRD.
///
/// The current evaluator dispatches on [`TriggerConfig::params`], not this
/// field, and polls every condition. These values do not install event-source
/// subscriptions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TriggerType {
    /// Classifies an incoming-signal condition.
    Incoming,
    /// Classifies an outgoing-signal condition.
    Outgoing,
    /// Classifies an OS-state condition.
    Os,
    /// Classifies a network condition.
    Network,
    /// Classifies an RPC condition.
    Rpc,
}

/// Trigger-specific parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TriggerParams {
    /// Heartbeat: if no check-in within timeout, trigger fires.
    Heartbeat {
        /// Seconds without a check-in after which the trigger fires.
        timeout_secs: u64,
    },
    /// Network: monitor connectivity to a host.
    NetworkCheck {
        /// Hostname or IP address to probe.
        host: String,
        /// TCP port to connect to.
        port: u16,
        /// Connection timeout in seconds.
        timeout_secs: u64,
    },
    /// RPC: check an HTTP/gRPC endpoint.
    RpcCheck {
        /// Endpoint URL to request.
        url: String,
        /// HTTP status code that indicates a healthy endpoint.
        expected_status: u16,
        /// Request timeout in seconds.
        timeout_secs: u64,
    },
    /// OS: monitor for specific process or user session.
    OsEvent {
        /// The OS-level event to watch for.
        event_type: OsEventType,
    },
    /// Custom: user-defined shell command that returns exit code 0 (ok) or non-zero (trigger).
    Custom {
        /// Shell command to execute; exit code 0 means ok, non-zero fires the trigger.
        command: String,
        /// Command timeout in seconds.
        timeout_secs: u64,
    },
}

/// OS event types that can trigger the deadman.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum OsEventType {
    /// Triggered when a specific user logs in.
    UserLogin {
        /// Username whose login fires the trigger.
        username: String,
    },
    /// Triggered when system is shutting down.
    Shutdown,
    /// Triggered when a specific process starts.
    ProcessStart {
        /// Name of the process whose start fires the trigger.
        name: String,
    },
    /// Triggered when a USB device is inserted.
    UsbInsert,
}

/// Configuration for the destruction sequence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestructionConfig {
    /// Phases of destruction, executed in order.
    pub phases: Vec<DestructionPhase>,
    /// Whether to delete Telegram messages.
    pub delete_telegram_messages: bool,
    /// Whether to overwrite the metadata database.
    pub shred_metadata_db: bool,
    /// Number of overwrite passes for shredding.
    pub shred_passes: u32,
    /// Whether to wipe the key hierarchy from memory.
    pub wipe_key_hierarchy: bool,
    /// Whether to wipe the local cache.
    pub wipe_cache: bool,
}

impl Default for DestructionConfig {
    fn default() -> Self {
        Self {
            phases: vec![
                DestructionPhase::WipeKeys,
                DestructionPhase::ShredDatabase,
                DestructionPhase::WipeCache,
                DestructionPhase::DeleteTelegramMessages,
            ],
            delete_telegram_messages: true,
            shred_metadata_db: true,
            shred_passes: 3,
            wipe_key_hierarchy: true,
            wipe_cache: true,
        }
    }
}

/// Individual destruction phase.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DestructionPhase {
    /// Wipe all keys from memory.
    WipeKeys,
    /// Overwrite and delete the metadata SQLite database.
    ShredDatabase,
    /// Delete the local block cache.
    WipeCache,
    /// Delete messages from Telegram Saved Messages.
    DeleteTelegramMessages,
    /// Run a custom cleanup command.
    CustomCommand {
        /// Shell command to execute during this phase.
        command: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config() {
        let config = DeadmanConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.check_interval_secs, 300);
        assert_eq!(config.grace_period_secs, 60);
        assert!(config.triggers.is_empty());
    }

    #[test]
    fn serialization_roundtrip() {
        let config = DeadmanConfig {
            enabled: true,
            check_interval_secs: 60,
            grace_period_secs: 30,
            max_missed_checks: 5,
            triggers: vec![TriggerConfig {
                id: "heartbeat-1".into(),
                name: "Main heartbeat".into(),
                trigger_type: TriggerType::Outgoing,
                active: true,
                params: TriggerParams::Heartbeat { timeout_secs: 120 },
            }],
            destruction: DestructionConfig::default(),
        };

        let json = serde_json::to_string(&config).unwrap();
        let deserialized: DeadmanConfig = serde_json::from_str(&json).unwrap();
        assert!(deserialized.enabled);
        assert_eq!(deserialized.triggers.len(), 1);
        assert_eq!(deserialized.triggers[0].trigger_type, TriggerType::Outgoing);
    }

    #[test]
    fn trigger_types() {
        let types = vec![
            TriggerType::Incoming,
            TriggerType::Outgoing,
            TriggerType::Os,
            TriggerType::Network,
            TriggerType::Rpc,
        ];
        for t in types {
            let json = serde_json::to_string(&t).unwrap();
            let rt: TriggerType = serde_json::from_str(&json).unwrap();
            assert_eq!(rt, t);
        }
    }

    fn active_trigger() -> TriggerConfig {
        TriggerConfig {
            id: "heartbeat-1".into(),
            name: "heartbeat".into(),
            trigger_type: TriggerType::Incoming,
            active: true,
            params: TriggerParams::Heartbeat { timeout_secs: 60 },
        }
    }

    #[test]
    fn arm_validation_rejects_empty_triggers() {
        let config = DeadmanConfig {
            enabled: true,
            triggers: Vec::new(),
            ..DeadmanConfig::default()
        };

        let error = config.validate_for_arm().unwrap_err();
        assert!(error.to_string().contains("at least one active trigger"));
    }

    #[test]
    fn arm_validation_rejects_all_inactive_triggers() {
        let mut trigger = active_trigger();
        trigger.active = false;
        let config = DeadmanConfig {
            enabled: true,
            triggers: vec![trigger],
            ..DeadmanConfig::default()
        };

        let error = config.validate_for_arm().unwrap_err();
        assert!(error.to_string().contains("at least one active trigger"));
    }

    #[test]
    fn arm_validation_rejects_invalid_active_trigger() {
        let mut trigger = active_trigger();
        trigger.params = TriggerParams::Heartbeat { timeout_secs: 0 };
        let config = DeadmanConfig {
            enabled: true,
            triggers: vec![trigger],
            ..DeadmanConfig::default()
        };

        let error = config.validate_for_arm().unwrap_err();
        assert!(error
            .to_string()
            .contains("timeout must be greater than zero"));
    }

    #[test]
    fn destruction_phases() {
        let config = DestructionConfig::default();
        assert_eq!(config.phases.len(), 4);
        assert_eq!(config.phases[0], DestructionPhase::WipeKeys);
        assert_eq!(config.shred_passes, 3);
    }
}
