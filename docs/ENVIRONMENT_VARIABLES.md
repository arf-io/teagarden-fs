# Environment variables

Every variable below is read in the TeaGarden source or its helper
scripts; the source location is given for each. Values in the process environment
take precedence over the configuration `.env` file. When `teagarden` starts, it
loads every `KEY=VALUE` line of `.env` (in the configuration directory) into its
environment unless that key is already set, except `TEAGARDEN_CONFIG_DIR`.

## Telegram

| Variable | Used for | Read in |
|---|---|---|
| `TG_API_ID` | Telegram API ID (a positive integer). Also accepted as `auth login --api-id`. | `crates/teagarden-cli/src/main.rs` (clap `env`), `commands/utils.rs` |
| `TG_API_HASH` | Telegram API hash. Also accepted as `auth login --api-hash`. | same |

`--help` does not print the values of `TG_API_ID` or `TG_API_HASH` (clap
`hide_env_values`).

### Client identity

TeaGarden builds the device name, system version, app version and language that
Telegram shows in **Settings → Devices** from the computer, once, and stores
them in `client-profile.json` next to the session file. These variables replace
single fields each time the profile is loaded; they are not written to the
file, and an unset or empty variable keeps the stored value. Set them before the
first login if you want the first entry in Telegram's list to carry them, and
keep them the same on every command (put them in `.env`), because a profile that
differs between runs appears as a new device.

| Variable | Replaces | Read in |
|---|---|---|
| `TEAGARDEN_CLIENT_DEVICE_MODEL` | `device_model` (for example "MacBook Pro") | `crates/teagarden-telegram/src/client_profile.rs`, `ClientProfileOverrides::from_env` |
| `TEAGARDEN_CLIENT_SYSTEM_VERSION` | `system_version` (for example "macOS 15.2") | same |
| `TEAGARDEN_CLIENT_APP_VERSION` | `app_version` (default: TeaGarden's version) | same |
| `TEAGARDEN_CLIENT_SYSTEM_LANG_CODE` | `system_lang_code` (default: from `LC_ALL`/`LANG`, else `en`) | same |
| `TEAGARDEN_CLIENT_LANG_CODE` | `lang_code` (same default) | same |

## Locations

| Variable | Default | Read in |
|---|---|---|
| `TEAGARDEN_CONFIG_DIR` | `~/.config/teagarden` (Linux, or `$XDG_CONFIG_HOME/teagarden`), `~/Library/Application Support/teagarden` (macOS). Names the directory itself. Ignored if set inside `.env`. | `commands/utils.rs`, `config_dir` |
| `TEAGARDEN_SESSION_PATH` | `teagarden.session` in the configuration directory | `commands/utils.rs`, `session_file_path` |
| `TEAGARDEN_VOLUMES_DIR` | `~/.local/share/teagarden/volumes` (Linux), `~/Library/Application Support/teagarden/volumes` (macOS) | `crates/teagarden-core/src/volume/manager.rs`, `default_volumes_dir` |
| `TEAGARDEN_DEV_REGISTRY_DIR` | `~/.local/share/teagarden/devices` (Linux), `~/Library/Application Support/teagarden/devices` (macOS) | `commands/dev.rs`, `registry_dir` |
| `TEAGARDEN_DEADMAN_DIR` | `~/.local/share/teagarden` (Linux), `~/Library/Application Support/teagarden` (macOS). Holds the dead man's switch's state, audit log, audit key and fan-out signal; its config (`deadman.json`) is in the configuration directory. | `crates/teagarden-deadman/src/lib.rs`, `data_dir` |
| `HOME` | Used to find the cache directory when the platform cache directory is unknown, and by the platform directory lookups | `crates/teagarden-cache/src/block_cache.rs` |

`teagarden configure` writes `TEAGARDEN_VOLUMES_DIR` and `TEAGARDEN_SESSION_PATH`
into `.env` along with the API credentials.

## Secrets for non-interactive use

| Variable | Used for | Read in |
|---|---|---|
| `TEAGARDEN_DEV_PASSWORD` | Block-device credential, used by `dev` commands when `--password-file` is not given | `commands/dev.rs`, `read_credential` |
| `TEAGARDEN_S3_SECRET` | S3 gateway secret access key for `s3 serve` (Linux), when neither `--secret-key-file` nor `--secret-key` is given. Never printed by `--help` or the start-up banner | `main.rs`, `S3Action::Serve`; `commands/s3.rs`, `resolve_secret` |
| `TEAGARDEN_FACTOR_PIN` | PKCS#11 user PIN for `keyslot enroll/unlock/remove-slot` and `volume mount` with `--pkcs11-module`, instead of a prompt | `commands/mfa.rs`, `prompt_pin` |

| `TEAGARDEN_API_TOKEN` | Bearer token for `teagarden serve` (at least 32 characters), instead of `--token-file` | `main.rs` (clap `env`), `commands/serve.rs` |

A variable holding a secret is visible to other processes of the same user (for
example through `/proc/<pid>/environ` on Linux). Use `--password-file` with a
mode-0600 file where a command offers it.

## Logging and other

| Variable | Used for | Read in |
|---|---|---|
| `RUST_LOG` | Log filter (default `warn`). `-v` / `--verbose` overrides it with `debug`. | `crates/teagarden-cli/src/main.rs` |
| `PATH` | Where `age-plugin-fido2-hmac`, `tpm2-tools` and `clevis` are looked up | `crates/teagarden-mfa/src/kslot/protectors/` |

## `teagarden-xpc` daemon and the mock serve bins (not part of the `teagarden` binary)

| Variable | Used for | Read in |
|---|---|---|
| `TEAGARDEN_XPC_SOCKET` | Unix socket the `teagarden-xpc` daemon listens on (default `~/Library/Group Containers/io.teagarden/daemon.sock`); created mode 0600 | `crates/teagarden-xpc/src/main.rs` |
| `TEAGARDEN_XPC_MOUNT` | Required. The mounted volume directory the daemon serves; there is no default | `crates/teagarden-xpc/src/main.rs` |
| `TEAGARDEN_DEV_PASSWORD` | Credential the in-memory `teagarden-dev-nbd-serve` and `teagarden-dev-iscsi-serve` bins (feature `mock-serve`) derive their device keys from; also read by the `scripts/test/teagarden-dev-*-mock-*.sh` scripts, which default it to a harness-only value | `crates/teagarden-transport-test/src/bin/` |

## Helper scripts

| Variable | Used for | Read in |
|---|---|---|
| `TEAGARDEN_BIN` | The `teagarden` binary to run (default: `teagarden` on `PATH`) | `scripts/mount.teagarden`, `scripts/umount.fuse.teagarden`, `scripts/teagarden-dev-attach` |
| `TEAGARDEN_DEV_STOP_TIMEOUT` | Seconds `teagarden-dev-attach --detach` waits for `dev serve nbd` to finish its final upload and checkpoint (default 840; the systemd unit's `TimeoutStopSec` is 900) | `scripts/teagarden-dev-attach` |

## Build time

| Variable | Used for | Read in |
|---|---|---|
| `TEAGARDEN_BUILD_API_ID`, `TEAGARDEN_BUILD_API_HASH` | If both are set when compiling, the binary carries these application credentials and every command that connects to Telegram uses them when you configured neither an API ID nor a hash | `commands/utils.rs` (`option_env!`, `resolve_credentials`) |

Every command resolves the credentials the same way: for each of the two values,
the `--api-id` / `--api-hash` flag (only `auth login` has them), then the
environment, then the `.env` file; empty values count as unset. Only if neither
value is set anywhere is the built-in pair used, and only as a pair: an ID you
set is never combined with a built-in hash. An invalid value is an error, not a
reason to try the next source. Built-in credentials can be read out of the
binary and are public.

## Test suite

These make a missing prerequisite a test failure instead of a skip:
`TEAGARDEN_REQUIRE_FUSE`, `TEAGARDEN_REQUIRE_TPM`, `TEAGARDEN_REQUIRE_HSM`,
`TEAGARDEN_REQUIRE_TANG`, `TEAGARDEN_REQUIRE_FIDO2`. They are read only by the
tests, not by the `teagarden` binary.

`TEAGARDEN_DEV_P1_REPORT` names the file the unpublished live-Telegram probe
`p1-feasibility` (in `teagarden-transport-test`) writes its report to; without it
the report goes to `teagarden-dev-p1-go-nogo.md` in the system temp directory.
