# Distribution and dotfile policy

teagarden release archives, website uploads, wiki export bundles, and benchmark
uploads include **no dotfiles and no directory whose path contains a component
beginning with `.`**. Missing hidden content is intentional; it is not a best
effort filter.

Every automated bundle is checked by:

```bash
scripts/release/verify-no-dotfiles.sh PATH
```

The command fails the build or upload when it observes a forbidden path. Release
archives are assembled from an explicit allowlist rather than from the working
tree. Both contain only the binary, license, README, non-secret `BUILD-INFO.txt`,
generated man page, and generated Bash, Zsh, and Fish completions. Build info
binds the archive to its source commit, version, target, feature set, toolchain,
and source-date epoch; provenance generation rejects an archive whose recorded
commit differs. The Linux archive additionally contains its mount/NBD helpers
and systemd unit; those Linux-only files are absent from the macOS archive.
Credentials, sessions, local benchmark configuration, VCS metadata, and private
work directories therefore cannot be swept into an archive.

This policy governs automated inclusion and publication. teagarden is a mounted
filesystem, not a home-directory backup scanner: it never automatically walks a
user's home directory or implicitly uploads hidden files. An explicit filesystem
operation made by a user or application through a mounted volume retains normal
filesystem naming semantics.

Cargo packages follow the same rule. Final rehearsal and publication run from a
clean `git archive` export rather than from inside the working repository, so
Cargo does not inject `.cargo_vcs_info.json`. Every package file list and every
crate uploaded to the disposable staging registry is checked for hidden path
components. A package containing any dot path fails before crates.io publication.
