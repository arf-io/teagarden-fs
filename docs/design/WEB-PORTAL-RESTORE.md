# Restoring `teagarden web` and `teagarden portal` (parked)

Solution-Design: docs/SECURITY_MODEL.md

## State

The `teagarden-web` and `teagarden-portal` crates and the CLI modules
`crates/teagarden-cli/src/commands/{web,portal}.rs` are back in the tree as
source, restored from 68c48bc^ and 5300148^ (the pre-release names
`tgcryptfs-*` renamed to `teagarden-*`). They are **not workspace members and
not compiled**, and no test of theirs has been run in this tree.

## Why

Both servers are built on `teagarden-s3`: `VolumeHandle`, `LocalFsVolumeHandle`
and `stream_into_object`. That crate is restored on the `restore/gateways`
branch and is Linux-only (it needs `teagarden-core`'s openat2 `fs_safe`). A
workspace member with a missing path dependency stops `cargo` from resolving
the whole workspace, so the two crates cannot be members until `teagarden-s3`
is in the tree. On the macOS machine this branch was built on, `teagarden-s3`
does not compile at all, so their tests could not be run.

## To finish, once `teagarden-s3` is merged

1. Root `Cargo.toml`: add `crates/teagarden-web` and `crates/teagarden-portal`
   to `members`, and
   `teagarden-web = { path = "crates/teagarden-web", version = "1.0.0" }` and the
   same for `teagarden-portal` to `[workspace.dependencies]`, and add the four pins
   they need that nothing else uses yet (cargo warns about unused workspace
   dependencies, so they are not in the root manifest while the crates are
   parked), from 68c48bc^:
   `tokio-util = "0.7"`,
   `axum-server = { version = "0.7", default-features = false, features = ["tls-rustls"] }`,
   `rcgen = "0.13"` and
   `lettre = { version = "0.11", default-features = false, features = ["tokio1-rustls-tls", "smtp-transport", "builder", "hostname", "tracing"] }`.
2. Remove the `# PARKED` header from both crates' `Cargo.toml`.
3. `crates/teagarden-cli/Cargo.toml`: add optional dependencies
   `teagarden-web`, `teagarden-portal` and `teagarden-s3` (Linux target table, as
   the nfs/s3 gateway features do) and the features
   `web = ["dep:teagarden-web", "dep:teagarden-s3"]`,
   `portal = ["dep:teagarden-portal", "dep:teagarden-s3"]`.
4. `commands/mod.rs`: `#[cfg(all(feature = "web", target_os = "linux"))] pub mod web;`
   and the same for `portal`; remove the `// PARKED` first two lines of each file.
5. `main.rs`: the fragments below, gated `all(feature = ..., target_os = "linux")`.
   `resolve_secret` (used by `web serve`) is the helper the s3 gateway already
   has in main.rs on `restore/gateways`.
6. Run both crates' tests (`tests/auth_bypass.rs` and `tests/admin_api.rs` in the
   portal) and the CLI help tests, then decide the default: both belong in
   `full` only if those pass on Linux.

## Defects recorded in the source

- The portal's WebDAV handler is mounted as the router fallback, where
  `route_layer(require_auth)` does not run. The restored source already has the
  fix (`dav_dispatch` checks authentication itself) and the regression tests in
  `tests/auth_bypass.rs`; the later fixes named in the task (arf-io/tgcryptfs
  01c57fb, 374452c, e8e3b76) are not in the mirror this was restored from, so
  they could not be checked against it.
- The CLI default for the portal HMAC secret is a placeholder; the command
  replaces it with a persisted random secret and rejects one shorter than 16 bytes.

- `teagarden-web`: `WebConfig::default()` has an empty `admin_password` and
  `is_admin` does not reject an empty one, so a library user who keeps the
  default has an admin password that the empty string matches (the header
  parser may refuse to carry an empty bearer, which was not tested). The doc
  example in `src/lib.rs` also shows `admin_password: "changeme"`. Before the
  web server is switched on, `serve` must refuse an empty or short admin
  password (as the portal command already refuses a short HMAC secret), and the
  doc example should use a placeholder that is plainly not a value to copy.

## CLI fragments from 5300148^ (main.rs)

`Commands` variants:

```rust
    /// Start the web GUI server (browser-based file browser + sharing).
    #[cfg(all(feature = "web", target_os = "linux"))]
    Web {
        #[command(subcommand)]
        action: WebAction,
    },
    /// Start the portal server (RBAC file browser, WebDAV, magic links).
    #[cfg(all(feature = "portal", target_os = "linux"))]
    Portal {
        #[command(subcommand)]
        action: PortalAction,
    },
```

Action enums:

```rust
#[cfg(feature = "web")]
#[derive(Subcommand)]
enum WebAction {
    /// Start the web GUI after verifying the named volume's live FUSE mount.
    Serve {
        /// Volume to expose (display name or UUID).
        #[arg(long)]
        volume: String,
        /// Mount point the volume is already mounted at.
        #[arg(long)]
        mountpoint: String,
        /// Address to bind (host:port). Default: 127.0.0.1:8090
        #[arg(long, default_value = "127.0.0.1:8090")]
        bind: String,
        /// Admin password for protected operations (upload, delete, share management).
        /// Prefer --admin-password-file or the TEAGARDEN_ADMIN_PASSWORD env var over
        /// passing it here — a CLI value is visible in `ps` and shell history.
        #[arg(long, env = "TEAGARDEN_ADMIN_PASSWORD", hide_env_values = true)]
        admin_password: Option<String>,
        /// Read the admin password from this file (recommended; not visible in `ps`).
        #[arg(long, value_name = "PATH")]
        admin_password_file: Option<String>,
        /// Site title shown in the browser.
        #[arg(long, default_value = "teagarden")]
        title: String,
        /// Allow anonymous read access without authentication.
        #[arg(long)]
        public_read: bool,
        /// Serve HTTPS using this PEM certificate (chain) file. Requires --tls-key.
        #[arg(long)]
        tls_cert: Option<String>,
        /// PEM private-key file for --tls-cert (PKCS#8 or RSA).
        #[arg(long)]
        tls_key: Option<String>,
        /// Serve HTTPS with a self-signed certificate generated at startup
        /// (comma-separated SANs, default `localhost`). Browsers warn.
        #[arg(long)]
        tls_self_signed: Option<Option<String>>,
    },
}


#[cfg(feature = "portal")]
#[derive(Subcommand)]
enum PortalAction {
    /// Start the portal after verifying the named volume's live FUSE mount.
    Serve {
        /// Volume to expose (display name or UUID).
        #[arg(long)]
        volume: String,
        /// Mount point the volume is already mounted at.
        #[arg(long)]
        mountpoint: String,
        /// Address to bind (host:port). Default: 127.0.0.1:8088
        #[arg(long, default_value = "127.0.0.1:8088")]
        bind: String,
        /// Directory for portal data (user store, session DB).
        #[arg(long, default_value = "~/.local/share/teagarden/portal")]
        data_dir: String,
        /// Public base URL for magic links and share links.
        #[arg(long, default_value = "http://localhost:8088")]
        base_url: String,
        /// HMAC secret for session tokens (32+ chars recommended).
        #[arg(long, default_value = "change-me-in-production")]
        hmac_secret: String,
        /// Serve HTTPS using this PEM certificate (chain) file. Requires --tls-key.
        #[arg(long)]
        tls_cert: Option<String>,
        /// PEM private-key file for --tls-cert (PKCS#8 or RSA).
        #[arg(long)]
        tls_key: Option<String>,
        /// Serve HTTPS with a self-signed certificate generated at startup
        /// (for the given comma-separated SANs, default `localhost`). Browsers warn.
        #[arg(long)]
        tls_self_signed: Option<Option<String>>,
    },
}

#[cfg(feature = "bot")]
```

Dispatch arms:

```rust
        #[cfg(feature = "web")]
        Commands::Web { action } => match action {
            WebAction::Serve {
                volume,
                mountpoint,
                bind,
                admin_password,
                admin_password_file,
                title,
                public_read,
                tls_cert,
                tls_key,
                tls_self_signed,
            } => {
                let admin_password = resolve_secret(
                    admin_password_file.as_deref(),
                    admin_password,
                    "--admin-password",
                    "web admin password",
                )?;
                commands::web::serve(
                    &volume,
                    &mountpoint,
                    &bind,
                    &admin_password,
                    &title,
                    public_read,
                    tls_cert,
                    tls_key,
                    tls_self_signed,
                )
                .await?;
            }
        },

        #[cfg(feature = "portal")]
        Commands::Portal { action } => match action {
            PortalAction::Serve {
                volume,
                mountpoint,
                bind,
                data_dir,
                base_url,
                hmac_secret,
                tls_cert,
                tls_key,
                tls_self_signed,
            } => {
                commands::portal::serve(
                    &volume,
                    &mountpoint,
                    &bind,
                    &data_dir,
                    &base_url,
                    &hmac_secret,
                    tls_cert,
                    tls_key,
                    tls_self_signed,
                )
                .await?;
            }
        },
```
