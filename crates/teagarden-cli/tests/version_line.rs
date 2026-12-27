//! `teagarden --version` tells the released program from any other build.

#[path = "../build_version.rs"]
mod build_version;

use build_version::{describe, watched};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A repository with the layout of this one, in a folder of its own.
struct Source {
    root: tempfile::TempDir,
}

impl Source {
    fn unpacked() -> Self {
        let source = Self {
            root: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(source.package().join("src")).unwrap();
        source.write("Cargo.lock", "");
        source.write("Cargo.toml", "");
        source.write("crates/teagarden-cli/Cargo.toml", "");
        source.write("crates/teagarden-cli/src/main.rs", "first");
        source
    }

    fn committed() -> Self {
        let source = Self::unpacked();
        source.git(&["init", "-q"]);
        source.commit();
        source
    }

    fn package(&self) -> PathBuf {
        self.root.path().join("crates/teagarden-cli")
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.root.path().join(name), text).unwrap();
    }

    fn git(&self, arguments: &[&str]) -> String {
        git(self.root.path(), arguments)
    }

    /// Commit everything and return the short id.
    fn commit(&self) -> String {
        self.git(&["add", "."]);
        self.git(&["commit", "-q", "--allow-empty", "-m", "a commit"]);
        self.git(&["rev-parse", "--short=7", "HEAD"])
    }

    fn line(&self) -> String {
        describe("1.0.0", &self.package(), false)
    }
}

fn git(folder: &Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(folder)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(arguments)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{arguments:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

#[test]
fn only_the_released_commit_has_the_bare_number() {
    let source = Source::committed();
    source.git(&["tag", "v1.0.0"]);
    assert_eq!(source.line(), "1.0.0");

    source.write("crates/teagarden-cli/src/main.rs", "changed");
    let released = source.git(&["rev-parse", "--short=7", "HEAD"]);
    assert_eq!(
        source.line(),
        format!("1.0.0 (after 1.0.0, {released}, with changes)")
    );

    let next = source.commit();
    assert_eq!(source.line(), format!("1.0.0 (after 1.0.0, {next})"));
}

#[test]
fn a_tag_with_a_message_counts_as_well() {
    let source = Source::committed();
    source.git(&["tag", "-a", "v1.0.0", "-m", "the release"]);
    assert_eq!(source.line(), "1.0.0");
}

#[test]
fn without_the_tag_the_commit_is_named() {
    let source = Source::committed();
    let first = source.git(&["rev-parse", "--short=7", "HEAD"]);
    assert_eq!(source.line(), format!("1.0.0 (commit {first})"));

    // The tag of another version, and one that is not in the past of this commit.
    source.git(&["tag", "v0.9.0"]);
    source.commit();
    source.git(&["tag", "v1.0.0"]);
    source.git(&["checkout", "-q", "v0.9.0"]);
    assert_eq!(source.line(), format!("1.0.0 (commit {first})"));
}

#[test]
fn a_change_outside_the_program_does_not_count() {
    let source = Source::unpacked();
    source.write("README.md", "first");
    source.git(&["init", "-q"]);
    source.commit();
    source.git(&["tag", "v1.0.0"]);
    source.write("README.md", "changed");
    assert_eq!(source.line(), "1.0.0");
}

#[test]
fn an_unpacked_source_says_that_the_commit_is_not_known() {
    let source = Source::unpacked();
    assert_eq!(source.line(), "1.0.0 (commit not known)");
    assert!(watched(&source.package()).is_empty());

    // The same inside another repository, whose commit says nothing about it.
    source.git(&["init", "-q"]);
    source.git(&["commit", "-q", "--allow-empty", "-m", "something else"]);
    assert_eq!(source.line(), "1.0.0 (commit not known)");

    let outer = tempfile::tempdir().unwrap();
    let inner = outer.path().join("vendor/crates/teagarden-cli");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::write(inner.join("Cargo.toml"), "").unwrap();
    git(outer.path(), &["init", "-q"]);
    git(outer.path(), &["add", "."]);
    git(outer.path(), &["commit", "-q", "-m", "vendored"]);
    assert_eq!(describe("1.0.0", &inner, false), "1.0.0 (commit not known)");
}

#[test]
fn a_release_script_and_a_registry_package_have_the_bare_number() {
    let source = Source::unpacked();
    assert_eq!(describe("1.1.0", &source.package(), true), "1.1.0");
    source.write("crates/teagarden-cli/Cargo.toml.orig", "");
    assert_eq!(source.line(), "1.0.0");
}

#[test]
fn a_new_commit_or_tag_is_noticed_by_the_next_build() {
    let source = Source::committed();
    source.git(&["tag", "v0.9.0"]);
    let paths = watched(&source.package());
    assert!(paths.iter().all(|path| path.exists()), "{paths:?}");
    let ends = |end: &str| paths.iter().any(|path| path.ends_with(end));
    for end in [
        ".git/HEAD",
        ".git/logs/HEAD",
        ".git/refs/tags",
        "teagarden-cli/src",
        "Cargo.lock",
    ] {
        assert!(ends(end), "{end} is not in {paths:?}");
    }
}

#[test]
fn the_program_prints_what_its_build_found_out() {
    let output = Command::new(assert_cmd::cargo::cargo_bin!("teagarden"))
        .arg("--version")
        .output()
        .unwrap();
    let line = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        line,
        format!("teagarden {}\n", env!("TEAGARDEN_VERSION_LINE"))
    );
    assert!(
        line.starts_with(concat!("teagarden ", env!("CARGO_PKG_VERSION"))),
        "{line}"
    );
}
