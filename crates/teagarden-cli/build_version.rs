//! What `teagarden --version` prints after the name. `build.rs` asks for it, and
//! `tests/version_line.rs` tries it on repositories of its own.
//!
//! The bare number means: this is the release of that number. It is printed only when
//! that is known. A build of any other commit has the commit beside the number, and a
//! build that cannot know says so.

use std::path::{Path, PathBuf};
use std::process::Command;

/// `version`, and what sets this build apart from the release of that number.
/// `package` is the folder of this crate, `release` whether a release script builds it.
pub fn describe(version: &str, package: &Path, release: bool) -> String {
    // Cargo adds this file to a package for a registry, which takes a number only once.
    if release || package.join("Cargo.toml.orig").exists() {
        return version.to_string();
    }
    let Some(commit) = commit(package) else {
        return format!("{version} (commit not known)");
    };
    let changed = git(
        package,
        &[
            "status",
            "--porcelain",
            "-uno",
            "--",
            ":/crates",
            ":/Cargo.*",
        ],
    )
    .is_none_or(|changes| !changes.is_empty());
    let tag = format!("refs/tags/v{version}^{{commit}}");
    let tagged = git(package, &["rev-parse", "--verify", "--quiet", &tag]);
    if tagged.is_some() && tagged == git(package, &["rev-parse", "HEAD"]) && !changed {
        return version.to_string();
    }
    let after = tagged.is_some_and(|released| {
        git(package, &["merge-base", "--is-ancestor", &released, "HEAD"]).is_some()
    });
    let place = if after {
        format!("after {version}, ")
    } else {
        "commit ".into()
    };
    let changed = if changed { ", with changes" } else { "" };
    format!("{version} ({place}{commit}{changed})")
}

/// What has to be looked at again before the next build: where Git keeps the current
/// commit and the tags, and the sources. Empty without Git.
pub fn watched(package: &Path) -> Vec<PathBuf> {
    if commit(package).is_none() {
        return Vec::new();
    }
    let mut paths: Vec<PathBuf> = ["HEAD", "logs/HEAD", "refs/tags"]
        .iter()
        .filter_map(|name| git(package, &["rev-parse", "--git-path", name]))
        .map(|path| package.join(path))
        .collect();
    let crates = package.join("..");
    paths.extend(["../Cargo.toml", "../Cargo.lock"].map(|name| crates.join(name)));
    if let Ok(folders) = std::fs::read_dir(&crates) {
        paths.extend(folders.flatten().map(|folder| folder.path().join("src")));
    }
    // Cargo builds again every time when a path it was given does not exist.
    paths.retain(|path| path.exists());
    paths
}

/// The short id of the commit this source was checked out from. None for an unpacked
/// source, even if it lies inside some other repository.
fn commit(package: &Path) -> Option<String> {
    let place = git(package, &["rev-parse", "--show-prefix"])?;
    if place != "crates/teagarden-cli/" {
        return None;
    }
    git(package, &["ls-files", "--error-unmatch", "Cargo.toml"])?;
    git(package, &["rev-parse", "--short=7", "HEAD"])
}

/// What Git prints, or None if it is missing or refuses.
fn git(package: &Path, arguments: &[&str]) -> Option<String> {
    let mut command = Command::new("git");
    // Only reads: `status` would otherwise write what it has learned to the index.
    command
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(package)
        .args(arguments);
    // Set while a hook runs, and then they name the repository of the hook.
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_PREFIX",
        "GIT_COMMON_DIR",
    ] {
        command.env_remove(name);
    }
    let output = command.output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    output.status.success().then_some(text)
}
