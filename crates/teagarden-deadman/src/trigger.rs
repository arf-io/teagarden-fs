use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, MutexGuard};

use crate::config::DeadmanConfig;
use crate::error::{DeadmanError, Result};
use crate::hooks::{TriggerEvaluator, TriggerResult};

/// Deadman state machine.
#[derive(Debug, Clone, PartialEq)]
pub enum DeadmanState {
    /// Deadman is disarmed (disabled).
    Disarmed,
    /// Deadman is armed and monitoring triggers.
    Armed,
    /// A trigger has fired, waiting for grace period.
    GracePeriod {
        /// Human-readable reason the trigger fired.
        reason: String,
        /// Seconds remaining before destruction begins.
        remaining_secs: u64,
    },
    /// Destruction sequence is in progress.
    Destroying,
    /// Destruction complete.
    Destroyed,
}

/// Controls the deadman lifecycle.
pub struct DeadmanController {
    config: DeadmanConfig,
    armed: AtomicBool,
    state: std::sync::Mutex<DeadmanState>,
    shutdown: Arc<AtomicBool>,
}

impl DeadmanController {
    /// Create a new controller in the [`DeadmanState::Disarmed`] state from `config`.
    pub fn new(config: DeadmanConfig) -> Self {
        Self {
            armed: AtomicBool::new(false),
            state: std::sync::Mutex::new(DeadmanState::Disarmed),
            config,
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Recover the small state enum after mutex poisoning instead of panicking
    /// the armed daemon forever. Atomic `armed` remains the authoritative gate;
    /// this mutex only carries the status reported to callers.
    fn lock_state(&self) -> MutexGuard<'_, DeadmanState> {
        self.state.lock().unwrap_or_else(|poisoned| {
            tracing::error!("deadman state mutex was poisoned; recovering guarded state");
            let state = poisoned.into_inner();
            self.state.clear_poison();
            state
        })
    }

    /// Arm the deadman switch.
    pub fn arm(&self) -> Result<()> {
        if self.armed.load(Ordering::SeqCst) {
            return Err(DeadmanError::AlreadyArmed);
        }
        self.config.validate_for_arm()?;
        self.armed.store(true, Ordering::SeqCst);
        *self.lock_state() = DeadmanState::Armed;
        tracing::info!("Deadman switch armed");
        Ok(())
    }

    /// Disarm the deadman switch.
    pub fn disarm(&self) -> Result<()> {
        if !self.armed.load(Ordering::SeqCst) {
            return Err(DeadmanError::NotArmed);
        }
        self.armed.store(false, Ordering::SeqCst);
        *self.lock_state() = DeadmanState::Disarmed;
        self.shutdown.store(true, Ordering::SeqCst);
        tracing::info!("Deadman switch disarmed");
        Ok(())
    }

    /// Check if armed.
    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::SeqCst)
    }

    /// Get current state.
    pub fn state(&self) -> DeadmanState {
        self.lock_state().clone()
    }

    /// Run a single check cycle. Returns the trigger result.
    ///
    /// `mac_key` is forwarded to the Heartbeat trigger evaluator so that
    /// the persistent state MAC sidecar is verified on load.  Pass `None`
    /// to use the unkeyed (backward-compatible) path.
    pub async fn check(&self, mac_key: Option<&[u8; 32]>) -> TriggerResult {
        if !self.is_armed() {
            return TriggerResult::Ok;
        }

        TriggerEvaluator::evaluate_all_with_key(&self.config.triggers, mac_key).await
    }

    /// Signal the controller to stop.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Get the config.
    pub fn config(&self) -> &DeadmanConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TriggerConfig, TriggerParams, TriggerType};

    fn test_config() -> DeadmanConfig {
        DeadmanConfig {
            enabled: true,
            check_interval_secs: 1,
            grace_period_secs: 5,
            max_missed_checks: 3,
            triggers: vec![TriggerConfig {
                id: "test".into(),
                name: "test trigger".into(),
                trigger_type: TriggerType::Incoming,
                active: true,
                params: TriggerParams::Custom {
                    command: "true".into(),
                    timeout_secs: 5,
                },
            }],
            destruction: Default::default(),
        }
    }

    #[test]
    fn arm_disarm() {
        let ctrl = DeadmanController::new(test_config());
        assert!(!ctrl.is_armed());
        assert_eq!(ctrl.state(), DeadmanState::Disarmed);

        ctrl.arm().unwrap();
        assert!(ctrl.is_armed());
        assert_eq!(ctrl.state(), DeadmanState::Armed);

        ctrl.disarm().unwrap();
        assert!(!ctrl.is_armed());
        assert_eq!(ctrl.state(), DeadmanState::Disarmed);
    }

    #[test]
    fn double_arm_error() {
        let ctrl = DeadmanController::new(test_config());
        ctrl.arm().unwrap();
        assert!(ctrl.arm().is_err());
    }

    #[test]
    fn disarm_when_not_armed() {
        let ctrl = DeadmanController::new(test_config());
        assert!(ctrl.disarm().is_err());
    }

    #[test]
    fn arm_rejects_empty_or_inactive_triggers() {
        let mut empty = test_config();
        empty.triggers.clear();
        assert!(matches!(
            DeadmanController::new(empty).arm(),
            Err(DeadmanError::Config(message)) if message.contains("at least one active trigger")
        ));

        let mut inactive = test_config();
        inactive.triggers[0].active = false;
        assert!(matches!(
            DeadmanController::new(inactive).arm(),
            Err(DeadmanError::Config(message)) if message.contains("at least one active trigger")
        ));
    }

    #[tokio::test]
    async fn check_when_disarmed() {
        let ctrl = DeadmanController::new(test_config());
        let result = ctrl.check(None).await;
        assert_eq!(result, TriggerResult::Ok);
    }

    #[tokio::test]
    async fn check_when_armed_ok() {
        let ctrl = DeadmanController::new(test_config());
        ctrl.arm().unwrap();
        let result = ctrl.check(None).await;
        assert_eq!(result, TriggerResult::Ok);
    }

    #[tokio::test]
    async fn check_fires_on_failure() {
        let mut config = test_config();
        config.triggers[0].params = TriggerParams::Custom {
            command: "false".into(),
            timeout_secs: 5,
        };
        let ctrl = DeadmanController::new(config);
        ctrl.arm().unwrap();
        let result = ctrl.check(None).await;
        assert!(matches!(result, TriggerResult::Fired { .. }));
    }

    #[test]
    fn poisoned_state_lock_does_not_panic_the_daemon() {
        let ctrl = Arc::new(DeadmanController::new(test_config()));
        let poisoner = Arc::clone(&ctrl);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.state.lock().unwrap();
            panic!("deliberately poison the deadman state mutex");
        })
        .join();

        ctrl.arm().unwrap();
        assert_eq!(ctrl.state(), DeadmanState::Armed);
    }
}
