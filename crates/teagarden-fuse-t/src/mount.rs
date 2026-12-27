/// Mount configuration for FUSE-T (macOS) or standard FUSE (Linux/macFUSE).
///
/// On Linux: maps to `fuser::MountOption` directly.
/// On macOS without the `fuse-t` feature: maps to macFUSE options.
/// On macOS with the `fuse-t` feature: requests FUSE-T-specific options
/// (`local`, `volname`). The feature does not select the linked libfuse.
#[derive(Debug, Clone, Default)]
pub struct MountOptions {
    /// Filesystem name reported to the OS (e.g. "teagarden:my-volume").
    pub fsname: Option<String>,
    /// Allow root to access the mount (FUSE allow_root).
    pub allow_root: bool,
    /// Allow other users to access the mount (FUSE allow_other).
    pub allow_other: bool,
    /// Automatically unmount when the process exits.
    pub auto_unmount: bool,
    /// Enforce FUSE default permissions (kernel checks mode bits).
    pub default_permissions: bool,
    /// macOS FUSE-T: show as local volume in Finder sidebar.
    pub local: bool,
    /// macOS FUSE-T: volume display name in Finder sidebar.
    pub volname: Option<String>,
}

impl MountOptions {
    /// Set the filesystem name.
    pub fn fsname(mut self, name: impl Into<String>) -> Self {
        self.fsname = Some(name.into());
        self
    }

    /// Set allow_root.
    pub fn allow_root(mut self, v: bool) -> Self {
        self.allow_root = v;
        self
    }

    /// Set allow_other.
    pub fn allow_other(mut self, v: bool) -> Self {
        self.allow_other = v;
        self
    }

    /// Set auto_unmount.
    pub fn auto_unmount(mut self, v: bool) -> Self {
        self.auto_unmount = v;
        self
    }

    /// Set default_permissions.
    pub fn default_permissions(mut self, v: bool) -> Self {
        self.default_permissions = v;
        self
    }

    /// macOS FUSE-T: mark as local volume.
    pub fn local(mut self, v: bool) -> Self {
        self.local = v;
        self
    }

    /// macOS FUSE-T: set Finder sidebar volume name.
    pub fn volname(mut self, name: impl Into<String>) -> Self {
        self.volname = Some(name.into());
        self
    }

    /// Convert to `fuser::MountOption` list.
    ///
    /// On macOS with the `fuse-t` feature, FUSE-T-specific options
    /// (`local`, `volname`) are appended as custom option strings.
    pub fn to_fuser_options(&self) -> Vec<fuser::MountOption> {
        let mut opts = Vec::new();
        if let Some(ref name) = self.fsname {
            opts.push(fuser::MountOption::FSName(name.clone()));
        }
        if self.default_permissions {
            opts.push(fuser::MountOption::DefaultPermissions);
        }
        if self.auto_unmount {
            opts.push(fuser::MountOption::AutoUnmount);
        }
        if self.allow_root {
            opts.push(fuser::MountOption::AllowRoot);
        }
        if self.allow_other {
            opts.push(fuser::MountOption::AllowOther);
        }
        // FUSE-T macOS-specific mount options.
        #[cfg(all(target_os = "macos", feature = "fuse-t"))]
        {
            if self.local {
                opts.push(fuser::MountOption::CUSTOM("local".into()));
            }
            if let Some(ref name) = self.volname {
                opts.push(fuser::MountOption::CUSTOM(format!("volname={name}")));
            }
        }
        opts
    }
}

/// Mount a teagarden FUSE filesystem.
///
/// On Linux: wraps `fuser::mount2` using the kernel FUSE module.
/// On macOS without `fuse-t` feature: uses macFUSE (requires macFUSE installed).
/// On macOS with `fuse-t`: emits FUSE-T-specific mount options. The build must
/// resolve the intended FUSE-T-compatible `fuse.pc` through `PKG_CONFIG_PATH`;
/// otherwise `fuser` may link macFUSE. This path is not part of the teagarden
/// 1.0 CLI artifact matrix and has no native release-runner proof.
///
/// Blocks until the filesystem is unmounted.
pub async fn mount<FS: fuser::Filesystem + Send + 'static>(
    fs: FS,
    mountpoint: &str,
    opts: MountOptions,
) -> anyhow::Result<()> {
    let options = opts.to_fuser_options();
    let mp = mountpoint.to_string();

    tokio::task::spawn_blocking(move || {
        fuser::mount2(fs, &mp, &options).map_err(|e| anyhow::anyhow!("FUSE mount failed: {e}"))
    })
    .await??;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_has_no_fsname() {
        let opts = MountOptions::default();
        assert!(opts.fsname.is_none());
        assert!(!opts.allow_root);
        assert!(!opts.allow_other);
    }

    #[test]
    fn builder_chain_sets_fields() {
        let opts = MountOptions::default()
            .fsname("x")
            .allow_root(true)
            .allow_other(true)
            .auto_unmount(true)
            .default_permissions(true)
            .local(true)
            .volname("My Vol");

        assert_eq!(opts.fsname.as_deref(), Some("x"));
        assert!(opts.allow_root);
        assert!(opts.allow_other);
        assert!(opts.auto_unmount);
        assert!(opts.default_permissions);
        assert!(opts.local);
        assert_eq!(opts.volname.as_deref(), Some("My Vol"));
    }

    #[test]
    fn to_fuser_options_fsname() {
        let opts = MountOptions::default().fsname("teagarden:vol");
        let fuser_opts = opts.to_fuser_options();
        assert!(
            fuser_opts
                .iter()
                .any(|o| matches!(o, fuser::MountOption::FSName(_))),
            "expected FSName in options, got: {fuser_opts:?}"
        );
    }

    #[test]
    fn to_fuser_options_empty_no_fsname() {
        let opts = MountOptions::default();
        let fuser_opts = opts.to_fuser_options();
        assert!(
            !fuser_opts
                .iter()
                .any(|o| matches!(o, fuser::MountOption::FSName(_))),
            "expected no FSName in default options, got: {fuser_opts:?}"
        );
    }

    #[test]
    fn to_fuser_options_allow_root() {
        let opts = MountOptions::default().allow_root(true);
        let fuser_opts = opts.to_fuser_options();
        assert!(
            fuser_opts
                .iter()
                .any(|o| matches!(o, fuser::MountOption::AllowRoot)),
            "expected AllowRoot in options, got: {fuser_opts:?}"
        );
    }

    #[test]
    fn to_fuser_options_default_perms() {
        let opts = MountOptions::default().default_permissions(true);
        let fuser_opts = opts.to_fuser_options();
        assert!(
            fuser_opts
                .iter()
                .any(|o| matches!(o, fuser::MountOption::DefaultPermissions)),
            "expected DefaultPermissions in options, got: {fuser_opts:?}"
        );
    }
}
