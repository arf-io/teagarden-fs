//! Is anybody watching? Whether a daemon is alive to evaluate the triggers.
//!
//! The persisted state says whether the switch was armed. It outlives the
//! daemon: after a restart, a crash or Ctrl+C it still says "armed" while
//! nothing evaluates a trigger and nothing can fire. A running daemon therefore
//! holds a lock on a file next to the state. The lock belongs to the process, so
//! it is gone with it however it ended. The file stays and names the arming its
//! daemon served, so a reader knows that this arming's daemon takes a lock.
//!
//! This only reports. It changes nothing about when the switch fires.

use std::fs::OpenOptions;
use std::io::{Read as _, Seek as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use teagarden_core::fsutil::ScopedFileLock;

use crate::state::{now_secs, PersistentState};

fn lock_path(state_path: &Path) -> PathBuf {
    state_path.with_extension("json.running")
}

/// The lock a daemon holds while it evaluates triggers.
pub(crate) struct Running(#[allow(dead_code)] ScopedFileLock);

impl Running {
    /// Mark this process as the daemon of the switch armed at `armed_at`. A
    /// reader's probe can hold the file for a moment, so this tries for a second
    /// before it gives up.
    pub(crate) fn mark(state_path: &Path, armed_at: u64) -> std::io::Result<Self> {
        if let Some(parent) = state_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            // Not before the lock is held: another daemon may have written it.
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(lock_path(state_path))?;
        let mut tries = 0;
        loop {
            match fs2::FileExt::try_lock_exclusive(&file) {
                Ok(()) => {
                    file.set_len(0)?;
                    file.rewind()?;
                    file.write_all(armed_at.to_string().as_bytes())?;
                    return Ok(Self(ScopedFileLock::from_locked_file(file)));
                }
                Err(_) if tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// What is known about the daemon of an armed switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Watch {
    /// A daemon is running and evaluates the triggers.
    Running,
    /// No daemon is running: no trigger is evaluated and nothing will fire.
    NotRunning,
    /// No daemon holds the lock, but the state was in use a moment ago. A daemon
    /// of a version that takes no lock may still be running.
    Unknown,
}

impl Watch {
    /// Look for the daemon of the switch whose state is at `state_path`.
    /// `check_interval_secs` and `grace_period_secs` are the configured ones.
    /// Creates nothing.
    pub fn of(
        state_path: &Path,
        state: &PersistentState,
        check_interval_secs: u64,
        grace_period_secs: u64,
    ) -> Self {
        match std::fs::File::open(lock_path(state_path)) {
            Ok(mut file) => match fs2::FileExt::try_lock_shared(&file) {
                Ok(()) => {
                    let mut armed_at = String::new();
                    let read = file.read_to_string(&mut armed_at);
                    let _ = fs2::FileExt::unlock(&file);
                    if read.is_ok() && armed_at == state.armed_at.to_string() {
                        return Self::NotRunning;
                    }
                }
                Err(e) if e.kind() == fs2::lock_contended_error().kind() => return Self::Running,
                Err(_) => return Self::Unknown,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Self::Unknown,
        }
        // This arming's daemon took no lock. If it runs it shows itself by what
        // it writes: a check every interval, and during a grace period its start.
        let within = |since: u64, secs: u64| now_secs() < since.saturating_add(secs);
        let checked = state.last_trigger_check.max(state.armed_at);
        let checking = within(checked, check_interval_secs.saturating_mul(2).max(60));
        let counting = state
            .grace_period_started_at
            .is_some_and(|started| within(started, grace_period_secs.saturating_add(60)));
        if checking || counting {
            Self::Unknown
        } else {
            Self::NotRunning
        }
    }

    /// One sentence for a person, to follow "armed".
    pub fn describe(self) -> &'static str {
        match self {
            Self::Running => "a daemon is running and checks the triggers",
            Self::NotRunning => {
                "but NOT RUNNING: no daemon checks the triggers and nothing will be destroyed \
                 (after a restart the switch does not start by itself; `teagarden deadman arm` \
                 starts it)"
            }
            Self::Unknown => {
                "but it is not known whether a daemon is running: the switch was in use a short \
                 time ago by a version that does not say. Ask again after two check intervals"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed(ago: u64) -> PersistentState {
        PersistentState {
            armed: true,
            armed_at: now_secs() - ago,
            last_trigger_check: now_secs() - ago,
            ..PersistentState::default()
        }
    }

    #[test]
    fn the_lock_says_running_and_goes_with_its_holder() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadman.state.json");
        let state = armed(1000);
        assert_eq!(Watch::of(&path, &state, 60, 60), Watch::NotRunning);
        assert!(!lock_path(&path).exists(), "reading created a file");
        let state = armed(0);
        let running = Running::mark(&path, state.armed_at).unwrap();
        assert_eq!(Watch::of(&path, &state, 60, 60), Watch::Running);
        let second = Running::mark(&path, state.armed_at);
        assert!(second.is_err(), "two daemons hold one lock");
        drop(running);
        // Certain at once, however fresh its last check is.
        assert_eq!(Watch::of(&path, &state, 60, 60), Watch::NotRunning);
    }

    /// A daemon of an earlier version takes no lock. Its recent traces are never
    /// read as "nothing will be destroyed".
    #[test]
    fn recent_traces_without_a_lock_are_not_called_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadman.state.json");
        assert_eq!(Watch::of(&path, &armed(100), 60, 60), Watch::Unknown);
        assert_eq!(Watch::of(&path, &armed(130), 60, 60), Watch::NotRunning);
        let mut counting = armed(5000);
        counting.grace_period_started_at = Some(now_secs() - 3000);
        assert_eq!(Watch::of(&path, &counting, 60, 3600), Watch::Unknown);
        assert_eq!(Watch::of(&path, &counting, 60, 60), Watch::NotRunning);
        // The file of an earlier arming's daemon says nothing about this one.
        drop(Running::mark(&path, now_secs() - 9000).unwrap());
        assert_eq!(Watch::of(&path, &armed(100), 60, 60), Watch::Unknown);
    }
}
