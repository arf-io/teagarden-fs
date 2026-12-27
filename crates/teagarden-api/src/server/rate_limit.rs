use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use teagarden_core::volume::lockout::lockout_duration;

/// In-memory exponential-backoff rate limiter for the REST API.
///
/// Acts as a fast pre-check before the expensive Argon2id KDF.
/// The authoritative per-volume lockout state lives in
/// `{volume_dir}/auth_lockout.json` (managed by `teagarden_core`).
///
/// This limiter is keyed by an arbitrary string (e.g. volume ID or "global")
/// and resets on server restart — it exists to prevent rapid-fire attempts
/// within a single server session.
pub struct AuthRateLimiter {
    state: Mutex<HashMap<String, LockoutEntry>>,
}

struct LockoutEntry {
    failure_count: u32,
    locked_until: Option<Instant>,
}

impl AuthRateLimiter {
    /// Create an empty rate limiter with no tracked keys.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Some(remaining_secs)` if the key is locked, `None` if allowed.
    pub fn check(&self, key: &str) -> Option<u64> {
        let map = self.state.lock().unwrap();
        map.get(key).and_then(|e| {
            e.locked_until.and_then(|until| {
                let now = Instant::now();
                if until > now {
                    Some((until - now).as_secs() + 1)
                } else {
                    None
                }
            })
        })
    }

    /// Record a wrong-password failure. Returns the lockout duration in seconds.
    pub fn record_failure(&self, key: &str) -> u64 {
        let mut map = self.state.lock().unwrap();
        let entry = map.entry(key.to_string()).or_insert(LockoutEntry {
            failure_count: 0,
            locked_until: None,
        });
        entry.failure_count = entry.failure_count.saturating_add(1);
        let secs = lockout_duration(entry.failure_count);
        entry.locked_until = Some(Instant::now() + Duration::from_secs(secs));
        secs
    }

    /// Record a successful open. Clears the lockout.
    pub fn record_success(&self, key: &str) {
        let mut map = self.state.lock().unwrap();
        map.remove(key);
    }
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_failures_is_allowed() {
        let rl = AuthRateLimiter::new();
        assert!(rl.check("vol1").is_none());
    }

    #[test]
    fn failure_blocks_subsequent_check() {
        let rl = AuthRateLimiter::new();
        rl.record_failure("vol1");
        assert!(rl.check("vol1").is_some());
    }

    #[test]
    fn success_clears_lockout() {
        let rl = AuthRateLimiter::new();
        rl.record_failure("vol1");
        rl.record_success("vol1");
        assert!(rl.check("vol1").is_none());
    }

    #[test]
    fn different_keys_are_independent() {
        let rl = AuthRateLimiter::new();
        rl.record_failure("vol1");
        assert!(rl.check("vol2").is_none());
    }

    #[test]
    fn lockout_doubles_with_failures() {
        let rl = AuthRateLimiter::new();
        let d1 = rl.record_failure("v");
        rl.record_success("v");
        // Not testing timing, just that duration increases with count
        let rl2 = AuthRateLimiter::new();
        rl2.record_failure("v");
        let d2 = rl2.record_failure("v");
        assert!(d2 >= d1, "second failure should lock at least as long");
    }
}
