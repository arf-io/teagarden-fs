//! Unmounting while other programs and other mounts are there.

use super::*;

fn mounts(list: &[(&str, &str)]) -> Vec<(String, String)> {
    let own = |(id, at): &(&str, &str)| (id.to_string(), at.to_string());
    list.iter().map(own).collect()
}

#[test]
fn the_volume_is_found_by_its_mountpoint_or_a_link_to_it() {
    let folder = tempfile::tempdir().unwrap();
    let real = folder.path().canonicalize().unwrap().join("mnt");
    std::fs::create_dir(&real).unwrap();
    let link = folder.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let real = real.to_str().unwrap();
    let list = mounts(&[("other", "/somewhere/else"), ("this", real)]);
    for target in [real, link.to_str().unwrap(), &format!("{real}/")] {
        let found = volume_mounted_at(target, list.clone());
        assert_eq!(found.as_deref(), Some("this"), "{target}");
    }
    let nowhere = folder.path().join("nowhere");
    assert_eq!(volume_mounted_at(nowhere.to_str().unwrap(), list), None);
}

/// A mount that is gone from the disk is still found by the name the system has for it.
#[test]
fn a_mountpoint_that_cannot_be_looked_up_is_found_by_its_name() {
    let list = mounts(&[("this", "/no/such/folder")]);
    let found = volume_mounted_at("/no/such/folder", list);
    assert_eq!(found.as_deref(), Some("this"));
}

/// Another volume's mountpoint is compared and not looked up: here looking it up would
/// lead to the target.
#[test]
fn no_other_mount_is_looked_up() {
    let folder = tempfile::tempdir().unwrap();
    let real = folder.path().canonicalize().unwrap();
    let foreign = real.join("foreign");
    std::os::unix::fs::symlink(&real, &foreign).unwrap();
    let list = mounts(&[("foreign", foreign.to_str().unwrap())]);
    assert_eq!(volume_mounted_at(real.to_str().unwrap(), list), None);
}

#[cfg(target_os = "linux")]
mod detaching {
    use super::*;
    use std::time::{Duration, Instant};

    /// A stand-in for fusermount3. It says `says` and fails for the first `failures`
    /// calls. Each call leaves a line in the file `calls`.
    fn helper(folder: &std::path::Path, failures: usize, says: &str) -> String {
        use std::os::unix::fs::PermissionsExt as _;
        let calls = folder.join("calls");
        let calls = calls.display();
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> '{calls}'\n\
             [ $(wc -l < '{calls}') -gt {failures} ] && exit 0\necho '{says}' >&2\nexit 1\n"
        );
        let path = folder.join("helper");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().into()
    }

    fn calls(folder: &std::path::Path) -> usize {
        let calls = std::fs::read_to_string(folder.join("calls")).unwrap();
        assert!(calls.lines().all(|call| call == "-u /mnt/it"), "{calls}");
        calls.lines().count()
    }

    const BUSY: &str = "fusermount3: failed to unmount /mnt/it: Device or resource busy";

    #[test]
    fn a_mount_that_is_busy_for_a_moment_is_detached() {
        let folder = tempfile::tempdir().unwrap();
        let helper = helper(folder.path(), 3, BUSY);
        detach_with(&[&helper], "/mnt/it", Duration::from_secs(60)).unwrap();
        assert_eq!(calls(folder.path()), 4);
    }

    #[test]
    fn a_mount_that_stays_busy_is_an_error() {
        let folder = tempfile::tempdir().unwrap();
        let helper = helper(folder.path(), usize::MAX >> 1, BUSY);
        let start = Instant::now();
        let error = detach_with(&[&helper], "/mnt/it", Duration::from_millis(300)).unwrap_err();
        assert!(start.elapsed() >= Duration::from_millis(300));
        assert!(error.to_string().contains(BUSY), "{error}");
        assert!(calls(folder.path()) > 1);
    }

    #[test]
    fn another_error_is_told_at_once() {
        let folder = tempfile::tempdir().unwrap();
        let helper = helper(folder.path(), 1, "entry for /mnt/it not found");
        let error = detach_with(&[&helper], "/mnt/it", Duration::from_secs(60)).unwrap_err();
        assert!(error.to_string().contains("not found"), "{error}");
        assert_eq!(calls(folder.path()), 1);
    }

    #[test]
    fn a_missing_helper_is_told_and_the_next_one_is_used() {
        let folder = tempfile::tempdir().unwrap();
        let error = detach_with(&["/no/helper"], "/mnt/it", Duration::from_secs(60)).unwrap_err();
        assert!(error.to_string().contains("is not installed"), "{error}");
        let helper = helper(folder.path(), 0, "");
        detach_with(&["/no/helper", &helper], "/mnt/it", Duration::ZERO).unwrap();
    }
}
