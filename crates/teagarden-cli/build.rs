//! Tells the program which commit it was built from, for `teagarden --version`.

mod build_version;

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build_version.rs");
    // `true` or `1`, set by the scripts that build a release: they do so before the tag
    // exists, and from a source without Git.
    println!("cargo:rerun-if-env-changed=TEAGARDEN_RELEASE");
    let release =
        std::env::var("TEAGARDEN_RELEASE").is_ok_and(|value| value == "true" || value == "1");
    let package = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let version = std::env::var("CARGO_PKG_VERSION").expect("set by cargo");
    for path in build_version::watched(&package) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let line = build_version::describe(&version, &package, release);
    println!("cargo:rustc-env=TEAGARDEN_VERSION_LINE={line}");
}
