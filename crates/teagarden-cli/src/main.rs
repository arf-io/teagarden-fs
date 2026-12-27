//! `teagarden` command-line interface.
//!
//! This binary is the user-facing entry point for TeaGarden, an encrypted FUSE
//! filesystem that stores data as opaque, individually encrypted blocks in a
//! private Telegram group (one forum topic per volume). It parses the `teagarden` command tree with clap
//! and dispatches each subcommand (authentication, volume lifecycle and
//! mounting, sharing, key slots, the fstab-style mount table, and the
//! TeaGarden block device) to the corresponding handler in the `commands`
//! module. It also handles startup concerns such as
//! loading the config `.env` file, initializing tracing, and generating shell
//! completions and the man page.

#![deny(missing_docs)]

use std::io::Write as _;

use anyhow::Context as _;
use clap::{CommandFactory, Parser, Subcommand};
use tracing_subscriber::EnvFilter;

mod commands;
mod teagarden_fstab;

/// Load KEY=VALUE pairs from the TeaGarden config .env file into the process
/// environment. Only sets vars that aren't already set (shell env takes precedence).
fn load_config_env() {
    let Ok(dir) = commands::utils::config_dir() else {
        return;
    };
    let path = dir.join(".env");
    let Ok(content) = std::fs::read_to_string(&path) else {
        return;
    };

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            // TEAGARDEN_CONFIG_DIR decides where this very file lives; importing
            // it from the file would make later lookups resolve somewhere else.
            if key == "TEAGARDEN_CONFIG_DIR" {
                continue;
            }
            if std::env::var_os(key).is_none() {
                std::env::set_var(key, value);
            }
        }
    }
}

/// Keep `decrypt` fully offline: it must not discover or load local TeaGarden
/// configuration before parsing its downloaded objects and supplied credential.
fn is_offline_decrypt_invocation(args: &[std::ffi::OsString]) -> bool {
    args.iter()
        .skip(1)
        .find(|arg| arg.as_os_str() != "-v" && arg.as_os_str() != "--verbose")
        .is_some_and(|arg| arg == "decrypt")
}

/// TeaGarden — Telegram Encrypted Filesystem.
///
/// An encrypted FUSE filesystem that stores data as opaque blocks in private
/// Telegram channels. All blocks are encrypted with ChaCha20-Poly1305 before
/// upload; Telegram sees only binary documents with random filenames.
#[derive(Parser)]
#[command(
    name = "teagarden",
    // The number and, unless this is the release of that number, the commit: build.rs.
    version = env!("TEAGARDEN_VERSION_LINE"),
    about = "TeaGarden - Telegram Encrypted Filesystem",
    long_about = None,
    // Allow the mount-esque shorthand `teagarden [options] <volume> [mountpoint]`
    // (like `mount [options] device dir`) to coexist with the subcommands: a word
    // naming a subcommand ALWAYS dispatches that subcommand; only non-subcommand
    // words reach the VOLUME positional. (We deliberately do NOT use
    // `args_conflicts_with_subcommands`: it commits clap to args-mode as soon as a
    // leading global flag appears, so `teagarden --verbose status` swallowed
    // `status` as a volume name and died with a confusing teagarden.fstab error. The
    // no-mixing rule is enforced manually in `main` instead.)
    subcommand_precedence_over_arg = true,
)]
pub struct Cli {
    /// Enable verbose logging (sets RUST_LOG=debug).
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Option<Commands>,

    // ---- mount-esque shorthand: `teagarden [options] <volume> [mountpoint]` ----
    // Used only when no subcommand is given. Equivalent to `volume mount`, so a
    // volume can be mounted just like a real filesystem (`mount device dir`).
    /// Volume to mount (display name or UUID) — shorthand for `volume mount`.
    #[arg(value_name = "VOLUME")]
    volume: Option<String>,
    /// Directory to mount at (defaults to the teagarden.fstab mountpoint for the volume).
    #[arg(value_name = "MOUNTPOINT")]
    mountpoint: Option<String>,
    /// (shorthand mount) Allow other users to access the mount.
    #[arg(long)]
    allow_other: bool,
    /// (shorthand mount) Read the password from this file instead of prompting.
    #[arg(long, value_name = "PATH")]
    password_file: Option<String>,
    /// (shorthand mount) Background the mount and return once it is up (for
    /// `mount.teagarden` / `/etc/fstab`). Requires --password-file.
    #[arg(long)]
    daemonize: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Authenticate with Telegram.
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Volume management (create, mount, unmount, list, delete, info).
    Volume {
        #[command(subcommand)]
        action: VolumeAction,
    },
    /// The shared Telegram storage group (its hidden description).
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },
    /// Manage multi-computer installations in a portable volume.
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
    /// Interactive setup wizard.
    Configure,
    /// Show system status.
    Status,
    /// Encryption key rotation and recovery-root export/verification.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Share a volume: grant real cryptographic access (`share grant`), import a
    /// grant (`share import`), and manage your identity key (`share key`).
    #[cfg(feature = "share")]
    Share {
        #[command(subcommand)]
        action: ShareAction,
    },
    /// Volume mount table — like /etc/fstab but for TeaGarden.
    ///
    /// Stored as `teagarden.fstab` (TOML) in the config directory: ~/.config/teagarden on
    /// Linux, ~/Library/Application Support/teagarden on macOS, or
    /// $TEAGARDEN_CONFIG_DIR.
    /// Entries with auto=true are mounted by `fstab mount-all` and the
    /// systemd service installer.
    Fstab {
        #[command(subcommand)]
        action: FstabAction,
    },
    /// Key slots: any ONE enrolled slot opens the volume (like LUKS key slots).
    ///
    /// A device slot (TPM2, Tang, PKCS#11/HSM, FIDO2) ADDS a way in; it never makes
    /// the passphrase or the recovery sentence insufficient. At least one
    /// passphrase or recovery-sentence slot always remains: `keyslot remove-slot`
    /// refuses to remove the last one, so a volume can never be opened only with a
    /// device. After you remove the passphrase slot, the recovery sentence still
    /// opens the volume without any device. Slot ids are listed by
    /// `teagarden keyslot status <VOLUME>`. Owner enrollment/removal commands
    /// publish slot changes to Telegram; status and unlock checks work offline.
    ///
    /// `keyslot policy` is the one command that changes the any-one-of rule: it
    /// makes several factors required together (a threshold group), keeps the
    /// recovery sentence as the way in that survives a lost key, and says which
    /// slots still open the volume on their own. `keyslot setup` enrolls factors
    /// and proves each by unlocking with it; `keyslot rotate` replaces one
    /// device slot's credential after proving the new one opens.
    ///
    /// `mfa` is accepted as a hidden alias, so existing scripts keep working.
    #[command(alias = "mfa")]
    Keyslot {
        #[command(subcommand)]
        action: KeyslotAction,
    },
    /// Run the role-based (RBAC) Telegram control bot (`bot start`).
    ///
    /// A chat bot that takes commands from Telegram users according to an
    /// owner / admin / member role store, and answers file and volume commands by
    /// calling the TeaGarden REST API (`--api-url`). It is not a storage bot:
    /// storage bots are the upload helpers added with `teagarden volume add-bot`
    /// (see docs/BOTFATHER_SETUP.md).
    #[cfg(feature = "bot")]
    Bot {
        #[command(subcommand)]
        action: BotAction,
    },
    /// Download NZB/Usenet content to a mounted volume (`nzb download`).
    #[cfg(feature = "nzb")]
    Nzb {
        #[command(subcommand)]
        action: NzbAction,
    },
    /// TeaGarden dev — encrypted BLOCK DEVICE (put a real filesystem on top).
    ///
    /// Modelled on cryptsetup: `create` formats (like luksFormat), `serve nbd`
    /// exposes the decrypted device (like open), then you `mkfs.ext4 /dev/nbd0`
    /// yourself. There is deliberately no `mkfs.teagarden` — the filesystem you
    /// make on the device is the GUEST filesystem.
    #[cfg(feature = "dev")]
    Dev {
        #[command(subcommand)]
        action: DevAction,
    },
    /// Start an NFSv3 server exposing a mounted TeaGarden volume.
    #[cfg(all(feature = "nfs", target_os = "linux"))]
    Nfs {
        #[command(subcommand)]
        action: NfsAction,
    },
    /// Start an S3-compatible gateway exposing a mounted TeaGarden volume.
    #[cfg(all(feature = "s3", target_os = "linux"))]
    S3 {
        #[command(subcommand)]
        action: S3Action,
    },
    /// Unavailable: refuses because real initiator discovery/LUN interop is incomplete.
    #[cfg(feature = "iscsi")]
    Iscsi {
        #[command(subcommand)]
        action: IscsiAction,
    },
    // --- Restored commands (restore/api-services) -------------------------------
    /// Dead man's switch: arm (destroys named volumes' key material on trigger),
    /// disarm, checkin, status, test-fire (preflight), and audit.
    #[cfg(feature = "deadman")]
    Deadman {
        #[command(subcommand)]
        action: DeadmanAction,
    },
    /// Start the REST API server (TCP, or a Unix domain socket for a local client).
    #[cfg(feature = "serve")]
    Serve {
        /// Address to bind (host:port). Ignored with --unix-socket.
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        /// Listen on this Unix domain socket instead of TCP. Its directory must
        /// be yours with mode 0700 (created if missing); the socket is mode 0600
        /// and connections from any other user are closed. The bearer token is
        /// still required.
        #[arg(long, value_name = "PATH")]
        unix_socket: Option<std::path::PathBuf>,
        /// File holding the bearer token (created, mode 0600, with a random token
        /// if it does not exist), so the token survives restarts and is never
        /// printed. Without it a token is generated and shown once on the
        /// terminal; with no terminal the server refuses to start.
        #[arg(long, value_name = "PATH")]
        token_file: Option<std::path::PathBuf>,
        /// The bearer token itself. Prefer --token-file: a value here is visible
        /// in `ps` and shell history.
        #[arg(long, env = "TEAGARDEN_API_TOKEN", hide_env_values = true)]
        api_token: Option<String>,
    },
    /// Start a standalone Prometheus/OpenMetrics metrics endpoint.
    #[cfg(feature = "metrics")]
    Metrics {
        #[command(subcommand)]
        action: MetricsAction,
    },
    // --- end of restored commands -------------------------------------------------
    /// Generate or install shell completions.
    ///
    /// Without --install, prints the completion script to stdout so you can
    /// redirect it manually.  With --install, writes to the user-local
    /// location for the given shell and prints the path.
    Completions {
        /// Shell to generate completions for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
        /// Install to the user-local completions directory instead of printing.
        #[arg(long)]
        install: bool,
    },
    /// Print the TeaGarden man page in roff format.
    ///
    /// Pipe to `man -l -` to read immediately, or install:
    ///   teagarden man | gzip > /usr/local/share/man/man1/teagarden.1.gz
    Man,
    /// Decrypt downloaded TGFV file objects without local volume state or a Telegram login.
    Decrypt {
        /// One downloaded file object or a directory of objects and its TGHD header.
        input: std::path::PathBuf,
        /// Write files here (defaults to `decrypted` beside the input).
        #[arg(long, value_name = "DIR")]
        out: Option<std::path::PathBuf>,
        /// Read the volume passphrase from a file (`-` reads stdin); otherwise prompt.
        #[arg(long, conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Read a recovery-slot or exported-root sentence from a file (`-` reads stdin).
        #[arg(long, conflicts_with = "password_file")]
        recovery_file: Option<String>,
        /// Show only this file's version history by permanent UUID.
        #[arg(long, value_name = "UUID")]
        file_id: Option<uuid::Uuid>,
        /// Enforce a previously established owner public key during recovery.
        #[arg(long, value_name = "HEX")]
        owner_public_key: Option<String>,
        /// Recover objects with missing owner source provenance and label them UNVERIFIED.
        #[arg(long)]
        include_unverified: bool,
        /// The volume's Telegram group and topic (GROUP_ID:TOPIC_ID). Opening
        /// documents downloaded straight from Telegram with a password needs
        /// them; without this flag the volumes attached on this computer are
        /// tried. A recovery or exported-root sentence does not need them.
        #[arg(long, value_name = "GROUP_ID:TOPIC_ID")]
        volume: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuthAction {
    /// Log in to Telegram (phone number + verification code).
    Login {
        /// Telegram API ID (or set TG_API_ID env var).
        #[arg(long, env = "TG_API_ID", hide_env_values = true)]
        api_id: Option<i32>,
        /// Telegram API hash (or set TG_API_HASH env var).
        #[arg(long, env = "TG_API_HASH", hide_env_values = true)]
        api_hash: Option<String>,
        /// Use Telegram's QR based device login instead of a phone code.
        #[arg(long)]
        qr: bool,
        /// Read the Telegram cloud password from this file if QR login requires it.
        #[arg(long, value_name = "PATH")]
        cloud_password_file: Option<std::path::PathBuf>,
    },
    /// Approve a QR login token on this already authenticated computer.
    Approve {
        /// The tg://login?token=... line shown on the new computer, or - to read it from stdin with --yes.
        token: String,
        /// Approve without the interactive YES prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Log out and delete the local session file.
    Logout,
    /// Show authentication status.
    Status,
    /// Copy this computer's Telegram login (API settings, storage-group record,
    /// session) into DIR, to move it to another computer.
    ///
    /// DIR must be empty or not exist; it is created with mode 0700 and each
    /// file in it with mode 0600. DIR then holds the login to your Telegram
    /// account, unencrypted: move it only over a channel you trust and delete it
    /// afterwards.
    Export {
        /// Directory to write into.
        dir: std::path::PathBuf,
    },
    /// Install a login written by `auth export` into this computer's config
    /// directory, then show the authentication status.
    ///
    /// Checks the files first (regular files, not symbolic links; a signed-in
    /// session) and refuses to replace an existing configuration unless --force
    /// is given. Nothing is left half-written.
    Import {
        /// Directory written by `teagarden auth export`.
        dir: std::path::PathBuf,
        /// Replace the API settings, storage-group record and session already on
        /// this computer.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum VolumeAction {
    /// Create a new encrypted volume, stored as its own topic in your private Telegram storage group.
    Create {
        /// Human-readable name (auto-generated "noun verb adverb" if omitted).
        #[arg(short, long)]
        name: Option<String>,
        /// Read the password from this file instead of prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Root the volume in a key-slot vault: its keys derive from a random
        /// master key that only an enrolled slot can unwrap. Key slots — any one
        /// enrolled slot opens the volume (like LUKS). The passphrase becomes one
        /// slot and a recovery co-slot is auto-enrolled (its sentence is printed
        /// once). Add device slots with `keyslot enroll`; remove slots (e.g. the
        /// passphrase) with `keyslot remove-slot`.
        #[arg(long)]
        key_protection: bool,
        /// Name for the shared Telegram storage group, created once on your first
        /// volume and reused by every volume after (has no effect if the group
        /// already exists). If omitted, a random name that reads like an ordinary
        /// group title is used (the form varies), so it reveals nothing about
        /// your data. Telegram and everyone in the group see a name you give
        /// exactly as you type it.
        #[arg(long, value_name = "NAME")]
        group_name: Option<String>,
        /// A short note to hide in the storage group's description, encrypted
        /// and written as ordinary-looking sentences (at most 17 bytes). Read
        /// it back with `teagarden group description`. Applies only when this
        /// command creates the group; to change it later use `group
        /// description --set`. If omitted, the description is random text.
        #[arg(long, value_name = "TEXT")]
        group_description: Option<String>,
        /// How many extra forum topics to create besides the volume's own
        /// topic (0 to 3). The volume's documents are spread over all of its
        /// topics. If omitted, one to three are made at random. With 0 the
        /// volume has one topic, as volumes did before several topics were
        /// supported, and an older teagarden can attach it; a volume with
        /// extra topics cannot be attached by an older teagarden.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(0..=3))]
        extra_topics: Option<u8>,
        /// Leave the storage group where it is. By default a new volume moves
        /// the group into your Telegram Archive folder and mutes it, so the
        /// chat that holds your volumes does not sit in your chat list. Only
        /// this Telegram account is affected; `teagarden volume unhide`
        /// undoes it.
        #[arg(long)]
        no_hide: bool,
    },
    /// Make more topics for a volume (the owner's computer; unmount it first).
    ///
    /// Each new topic is titled like the first and joins the set new uploads
    /// are spread over; the header names it, signed by the owner. A command
    /// that stopped part-way is finished by running it again. A computer that
    /// has the volume mounted keeps reading the topics it had until it mounts
    /// again. A volume has at most 16 extra topics, deleted ones included.
    AddTopic {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
        /// How many topics to add.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=3))]
        count: u8,
        /// Read the volume password from a file instead of prompting.
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Read the recovery sentence from this file.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Repair a volume after a topic was deleted from Telegram (the owner's
    /// computer; unmount it first).
    ///
    /// Publishes the header revision that retires the deleted topic, makes a
    /// replacement topic if the volume would have none left, uploads again
    /// from this computer's index the objects that were only in the deleted
    /// topic and have no content (directories, deletions, empty files), and
    /// lists by name the files whose content cannot be recovered because
    /// this computer keeps no copy of file content once Telegram has it.
    Repair {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
        /// Read the volume password from a file instead of prompting.
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Read the recovery sentence from this file.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Move the storage group into your Telegram Archive folder and mute it.
    ///
    /// Applies to the whole group, which holds every volume made on this
    /// account. Only this Telegram account is affected.
    Hide {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
    },
    /// Put the storage group back in your main Telegram chat list and unmute it.
    Unhide {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
    },
    /// Attach this computer to an existing Telegram forum topic.
    Attach {
        /// Telegram group and topic in GROUP_ID:TOPIC_ID form.
        group_topic: String,
        /// Read the current volume password from a file instead of prompting.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the current recovery sentence from this file.
        #[arg(long, value_name = "PATH", conflicts_with = "password_file")]
        recovery_file: Option<String>,
        /// Owner public key copied from the creating computer (required for TGHD2).
        #[arg(long, value_name = "HEX")]
        owner_public_key: Option<String>,
    },
    /// Seal what a volume sends to Telegram (volumes created with 1.0.0).
    ///
    /// On the owner's computer this gives the volume its wire-seal keys and
    /// publishes them in the sealed header; on any other computer it fetches
    /// them. A key-protected volume is sealed with both its password and its
    /// recovery sentence.
    ///
    /// Update Tea Garden on every computer of the volume first. A computer that still
    /// runs 1.0.0 does not see what is saved after the seal, and what it saves is held
    /// back (`volume held-back`). The command names the computers that have mounted the
    /// volume and asks before it seals.
    Seal {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
        /// Read the volume password from a file instead of prompting.
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Read the recovery sentence from this file.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// Do not ask for confirmation: every computer is updated.
        #[arg(long)]
        yes: bool,
    },
    /// Mount a volume at the given path, or at the teagarden.fstab mountpoint if omitted.
    Mount {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
        /// Directory to mount at.  If omitted, the mountpoint from teagarden.fstab is used.
        mountpoint: Option<String>,
        /// Let other users (including root) into the mount. Off by default, so
        /// only you can access it and no /etc/fuse.conf change is needed. As a
        /// non-root user this needs `user_allow_other` in /etc/fuse.conf.
        #[arg(long)]
        allow_other: bool,
        /// Read the password from this file instead of prompting (for automation).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock with a 22-word recovery sentence read from this file (use `-` for
        /// stdin) instead of the passphrase: a key-protected volume's recovery-slot
        /// sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// Background the mount and return once it is up (for `mount.teagarden` /
        /// `/etc/fstab` / boot). Requires --password-file or a device factor that
        /// doesn't need interaction (--tpm2, --tang) — a boot mount can't prompt.
        #[arg(long)]
        daemonize: bool,
        /// Unlock via the TPM2 slot instead of a password (the volume must have a
        /// TPM2 slot enrolled via `keyslot enroll --tpm2`). Combine with
        /// --password-file/--recovery-file and the other device flags to unlock a
        /// volume whose policy (`keyslot policy`) requires several factors together.
        #[arg(long)]
        tpm2: bool,
        /// Unlock via a Tang slot bound to this server URL.
        #[arg(long, value_name = "URL")]
        tang: Option<String>,
        /// Expected Tang advertised-key thumbprint.
        #[arg(long, value_name = "THUMBPRINT")]
        tang_thumbprint: Option<String>,
        /// Unlock via a PKCS#11 slot using this provider module. Foreground only —
        /// the PIN prompt needs a terminal, so this cannot combine with --daemonize.
        #[arg(long, value_name = "PATH")]
        pkcs11_module: Option<String>,
        /// PKCS#11 token label.
        #[arg(long, value_name = "LABEL")]
        pkcs11_token_label: Option<String>,
        /// PKCS#11 key id in hex (default: 01).
        #[arg(long, value_name = "HEX")]
        pkcs11_key_id: Option<String>,
        /// Unlock via a FIDO2 hardware authenticator slot. Foreground only — needs
        /// a physical touch, so this cannot combine with --daemonize.
        #[arg(long)]
        fido2: bool,
    },
    /// Unmount a mounted volume.
    Unmount {
        /// Mount point path or volume name.
        target: String,
    },
    /// Legacy-only: restore a block volume's metadata DB from its latest Telegram snapshot.
    ///
    /// Disaster recovery with anti-rollback: a snapshot older than the volume's
    /// known version is refused. The volume must be unmounted. Refuses while the
    /// metadata journal holds changes that are in no snapshot yet (the last
    /// session did not end with a clean unmount) unless --discard-journal is
    /// given. If the restore is interrupted, the next mount rebuilds the local
    /// metadata DB from Telegram.
    Restore {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
        /// Restore a specific snapshot message ID instead of the recorded latest.
        /// Still subject to the anti-rollback checks: a snapshot older than the
        /// recorded version is refused, and at the recorded version only the
        /// recorded snapshot is accepted.
        #[arg(long, value_name = "MESSAGE_ID")]
        snapshot_id: Option<i64>,
        /// Read the password from this file instead of prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Skip the destructive-overwrite confirmation prompt. Without it the
        /// restore asks on the terminal, and exits non-zero when there is no
        /// terminal or the answer is not yes.
        #[arg(long)]
        force: bool,
        /// Unlock with the recovery sentence in this file (use `-` for stdin)
        /// instead of the passphrase: a key-protected volume's recovery-slot
        /// sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// Restore even though the volume's metadata journal has entries that
        /// are not in any snapshot yet (the last session did not end with a
        /// clean unmount). Those changes are on Telegram and the next mount
        /// would replay them; restoring DISCARDS them. Without this option
        /// `restore` refuses and says how many entries would be lost.
        #[arg(long)]
        discard_journal: bool,
    },
    /// Legacy-only: publish a block volume's local metadata DB as its metadata (explicit recovery).
    ///
    /// For a volume whose metadata cannot be rebuilt from Telegram (a mount
    /// fails because the base snapshot or a journal entry is gone from the
    /// group, the volume names no snapshot, or journal.head is missing or
    /// unreadable) while the local metadata DB is intact. Takes the volume's
    /// exclusive lock (refuses while the volume is mounted or another
    /// TeaGarden command uses it), requires a readable DB with a root
    /// directory, and refuses a DB stamped as another volume's, or one whose
    /// lineage stamp is not the one journal.head records (an older copy)
    /// unless --replace-newer-metadata is given. It prints how many entries
    /// the DB holds, whether its stamp is journal.head's, the journal HEAD, the
    /// snapshot it supersedes (which `volume restore` refuses afterwards) and
    /// what will be overwritten, and asks before going on. It then
    /// publishes the DB as a new snapshot (at the next reserved version),
    /// stamps it and resets the journal HEAD onto it. Journal entries past the
    /// old base are no longer replayed: the local DB holds what this machine
    /// committed of them. Nothing on Telegram is deleted.
    Republish {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
        /// Publish the local metadata database (the only source; required, so
        /// the choice is explicit).
        #[arg(long, required = true)]
        from_local_db: bool,
        /// Read the password from this file instead of prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file (use `-` for stdin)
        /// instead of the passphrase: a key-protected volume's recovery-slot
        /// sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// Skip the confirmation prompt. Does not imply
        /// --replace-newer-metadata.
        #[arg(long)]
        force: bool,
        /// Republish even though the local DB's lineage stamp is not the one
        /// journal.head records (an older copy of the DB, or one a publish did
        /// not finish): the newer metadata on Telegram is replaced, and
        /// `volume restore` then refuses the snapshot it supersedes.
        #[arg(long)]
        replace_newer_metadata: bool,
    },
    /// Restore a file to a prior manifest version in a legacy block volume only.
    ///
    /// For TGFV history, use `volume restore-version` with a version UUID prefix.
    /// Non-destructive git-revert: appends a new version whose content matches the
    /// target version (older versions stay in `history`). A journaled, single-writer
    /// operation — the volume must be unmounted and Telegram must be configured.
    Revert {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
        /// Absolute in-volume path of the file to revert (e.g. `/dir/file.txt`).
        path: String,
        /// Target manifest version to restore (see `volume history` for versions).
        version: u64,
        /// Read the password from this file instead of prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file (use `-` for stdin)
        /// instead of the passphrase: a key-protected volume's recovery-slot
        /// sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Download raw TGHD and TGFV documents from a volume for offline decryption.
    ExportObjects {
        /// Volume name or UUID.
        volume: String,
        /// Directory to create for the downloaded raw objects.
        #[arg(long, value_name = "DIR")]
        out: std::path::PathBuf,
        /// Read the volume password from a file.
        #[arg(long, conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Read a recovery sentence from a file.
        #[arg(long, conflicts_with = "password_file")]
        recovery_file: Option<String>,
    },
    /// List all configured volumes.
    List,
    /// Permanently delete a volume: first its Telegram forum topic, with every
    /// message in it (every file version, volume header and device record; on a
    /// legacy block volume also its blocks, metadata snapshots and journal), then
    /// the local state. Requires a credential (`--password-file`,
    /// `--recovery-file`, or the passphrase prompt). Refuses if the volume is
    /// mounted or in use by another TeaGarden command (mount, revert, restore,
    /// key rotate), and deletes nothing in that case. A shared copy (from `share import`) can only be deleted with
    /// --local-only, because its topic belongs to the owner.
    Delete {
        /// Volume display name or UUID.
        volume: String,
        /// Skip the confirmation prompt (still requires a credential). Without
        /// it the delete asks on the terminal, and exits non-zero when there is
        /// no terminal or the answer is not yes.
        #[arg(long)]
        force: bool,
        /// Read the volume password from this file (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file: a key-protected volume's
        /// recovery-slot sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// Destroy ONLY local state and knowingly abandon the volume's data on
        /// Telegram (its topic and every message in it stay there). Without
        /// this, deletion requires a Telegram login so the topic is removed.
        #[arg(long)]
        local_only: bool,
    },
    /// Show detailed information about a volume.
    Info {
        /// Volume display name or UUID.
        volume: String,
    },
    /// Show the version history of a file in a volume.
    ///
    /// Read-only: never creates or changes the local metadata DB. Refuses while
    /// the volume is mounted or another command is changing it. TGFV history reads
    /// Telegram directly and does not require a local metadata DB. Legacy block
    /// history requires a local metadata DB rebuilt by a mount.
    History {
        /// Volume display name or UUID.
        volume: String,
        /// File path inside the volume (omit to show every file).
        path: Option<String>,
        /// Read the volume password / passphrase from this file instead of
        /// prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file (use `-` for stdin)
        /// instead of the passphrase: a key-protected volume's recovery-slot
        /// sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Restore a TGFV version by publishing its bytes as a new current version.
    RestoreVersion {
        /// Volume display name or UUID.
        volume: String,
        /// Destination path inside the volume.
        path: String,
        /// Prefix of the historical TGFV version UUID.
        version_uuid: String,
        /// Read the volume password / passphrase from this file instead of prompting.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// List what a computer that still runs 1.0.0 sent after the volume was sealed,
    /// and take it over.
    ///
    /// 1.0.0 cannot read a sealed volume. It goes on without an error, does not see
    /// what the others save, and sends its own saves, deletions and renames. These do
    /// not become the current version by themselves: they are held back, and nothing
    /// of them is lost. This command lists them with the time and the computer.
    /// Taking one over publishes it as a new version; the version before it stays in
    /// the history. A deletion is only listed: delete the file in the mounted volume
    /// if it should go. Refuses while the volume is mounted.
    HeldBack {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
        /// Make this saved file or folder the current version. Takes the id from the
        /// list, or its beginning. Can be given more than once.
        #[arg(long, value_name = "ID")]
        take: Vec<String>,
        /// Take over every saved file and folder in the list.
        #[arg(long)]
        take_all: bool,
        /// Leave this one as it is and do not mention it on this computer again.
        /// Can be given more than once.
        #[arg(long, value_name = "ID")]
        set_aside: Vec<String>,
        /// Read the volume password / passphrase from this file instead of prompting.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// List the interrupted saves that a mount set aside, and write them out.
    ///
    /// A mount first finishes the saves that a crash interrupted. One that it cannot
    /// finish safely is set aside on this computer and stays there: it may hold the
    /// only copy of what was being written. This command lists these saves with
    /// their time, path, size and cause, and `--save-to` writes out what can still be
    /// read of them. Nothing is deleted unless you name it with `--delete`. Works on
    /// this computer alone, without Telegram, also while the volume is mounted.
    Quarantine {
        /// Volume display name or UUID (prefix match accepted).
        volume: String,
        /// With `--save-to`: only these, by the id from the list or its beginning.
        #[arg(value_name = "ID", requires = "save_to")]
        ids: Vec<String>,
        /// Write them to this folder, each into a folder of its own named after its
        /// id. Never writes over a file.
        #[arg(long, value_name = "FOLDER", conflicts_with = "delete")]
        save_to: Option<std::path::PathBuf>,
        /// Delete this one for good, after asking. Takes the id from the list, or its
        /// beginning. Can be given more than once.
        #[arg(long, value_name = "ID")]
        delete: Vec<String>,
        /// Delete without asking.
        #[arg(long, requires = "delete")]
        yes: bool,
        /// Read the volume password / passphrase from this file instead of prompting.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Compare TGFV versions by content hash and size, or legacy manifests by block IDs.
    ///
    /// Read-only; refuses while the volume is mounted or another command is changing it.
    /// TGFV diff reads Telegram directly and does not require a local metadata DB.
    /// Legacy block diff requires a local metadata DB rebuilt by a mount.
    Diff {
        /// Volume display name or UUID.
        volume: String,
        /// First version UUID prefix (TGFV) or manifest ID prefix (legacy).
        version_a: String,
        /// Second version UUID prefix (TGFV) or manifest ID prefix (legacy).
        version_b: String,
        /// Read the volume password / passphrase from this file instead of
        /// prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file (use `-` for stdin)
        /// instead of the passphrase: a key-protected volume's recovery-slot
        /// sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Add a storage bot created in @BotFather for parallel uploads in legacy and block transport.
    ///
    /// Validates the token with the Bot API (getMe), gives the bot a random
    /// human-style display name (setMyName; its description stays empty), makes
    /// the bot an administrator of the volume's storage group with post rights
    /// only and an ordinary administrator title (using your own Telegram
    /// login), and records the token as the next TELEGRAM_BOT_TOKEN_N in the
    /// config .env (mode 0600). The token is read from a file or stdin, never
    /// from the command line, and is never printed. A username that contains
    /// "teagarden", "storage", "relay", "vault" or "sync", or looks like
    /// adjective_noun_number_bot, produces a warning: the username is chosen
    /// in @BotFather and cannot be changed afterwards. Running the command
    /// again for a bot that is already added updates its title and name.
    /// A bot serves legacy and block transport volumes in the group.
    /// TGFV uploads use the user session. Optional: volumes work with your
    /// own login alone.
    AddBot {
        /// Volume display name or UUID (locates the storage group).
        volume: String,
        /// File containing the bot token (`-` for stdin).
        #[arg(long, value_name = "PATH|-")]
        token_file: String,
    },
    /// Create storage bots through @BotFather and add them to the volume's group.
    ///
    /// Drives @BotFather through your own Telegram login: `/newbot`, a display
    /// name, a username, then the token. Each new bot goes through the same
    /// steps as `volume add-bot` (token check with getMe, a human-style display
    /// name, administrator of the storage group with post rights only, token
    /// recorded as the next TELEGRAM_BOT_TOKEN_N in the config .env). A token is
    /// never printed. Display names and administrator titles are random
    /// human-style names; usernames are random, ordinary-looking names ending in
    /// "bot", and a username BotFather refuses is replaced.
    ///
    /// The command sends one message at a time and waits for BotFather's reply.
    /// When BotFather or Telegram says to wait N seconds it waits exactly N
    /// seconds, up to 15 minutes; a longer wait stops the command with the
    /// number so you can run it later. BotFather allows 20 bots per account and
    /// the command stops with a clear error at that limit. Telegram may
    /// rate-limit or restrict an account that creates bots quickly, so create
    /// only the bots you need.
    ///
    /// A bot created just before an interruption is not lost: the usernames
    /// sent are recorded in botfather.json (no tokens) in the config directory,
    /// and the next run asks BotFather for such a bot's token with /token. That
    /// command issues a NEW token for the bot (the old one stops working), which
    /// is harmless for a bot nothing uses yet. Bots counted by an earlier run
    /// as pending count toward --count.
    CreateBots {
        /// Volume display name or UUID (locates the storage group).
        volume: String,
        /// Bots to add to the group in this run, including any an interrupted
        /// run left behind (1 to 20).
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=20))]
        count: u8,
        /// First take bots this command created earlier that are no longer in
        /// the group's .env (for example after `volume remove-bot`), instead of
        /// creating new ones. Never touches a bot this command did not create.
        /// Their tokens are replaced: BotFather's /token revokes the old one.
        #[arg(long)]
        reuse: bool,
    },
    /// Remove a storage bot added with `volume add-bot`.
    ///
    /// The bot leaves the storage group, its TELEGRAM_BOT_TOKEN_N entry is
    /// deleted, and later entries are renumbered. Revoke the token in
    /// @BotFather (/revoke) to make it useless.
    RemoveBot {
        /// Volume display name or UUID (locates the storage group).
        volume: String,
        /// The bot's numeric id: the part of its token before ':' (printed by
        /// `volume add-bot`).
        #[arg(long, value_name = "ID")]
        bot_id: String,
    },
}

#[derive(Subcommand)]
enum DeviceAction {
    /// List every installation, this computer's id, and Telegram authorizations.
    List {
        /// Volume display name or UUID.
        volume: String,
        /// Read the volume password from this file (`-` reads stdin).
        #[arg(long, conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence from this file (`-` reads stdin).
        #[arg(long, conflicts_with = "password_file")]
        recovery_file: Option<String>,
    },

    /// Revoke one installation from a volume. Requires the owner signing capability.
    ///
    /// Immediately stops the target from reaching the volume through Telegram
    /// and publishes an owner-signed cutoff for its later writes. The password
    /// and root key stay unchanged: a removed device that obtains encrypted files
    /// another way can still decrypt them with the password it knows. Root-key
    /// rotation is planned for a later release.
    Revoke {
        /// Volume display name or UUID.
        volume: String,
        /// Full installation UUID shown by the device registry.
        installation_id: uuid::Uuid,
        /// Read the volume password from this file.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence from this file.
        #[arg(long, value_name = "PATH", conflicts_with = "password_file")]
        recovery_file: Option<String>,
        /// End exactly this Telegram authorization when the device binding is known.
        #[arg(
            long,
            value_name = "HASH",
            conflicts_with = "log_out_all_other_telegram_sessions"
        )]
        telegram_session: Option<i64>,
        /// Owner-confirmed JSON bindings for sessions Telegram masks in their own view.
        #[arg(long, value_name = "PATH", requires = "telegram_session")]
        confirmed_session_map: Option<std::path::PathBuf>,
        /// Explicitly sign out every other Telegram authorization on this account.
        /// Requires the exact response YES on stdin; there is no bypass flag.
        #[arg(long)]
        log_out_all_other_telegram_sessions: bool,
    },
}

#[cfg(feature = "bot")]
#[derive(Subcommand)]
enum BotAction {
    /// Start the RBAC Telegram control bot and poll until Ctrl+C or SIGTERM.
    ///
    /// The bot token comes from @BotFather. Pass it with `--token-file` (or the
    /// TEAGARDEN_BOT_TOKEN environment variable) rather than `--token`, so it
    /// stays out of the process list. The role store is a JSON file that records
    /// who holds the owner, admin and member roles. Commands that list files or
    /// volumes need the REST API at `--api-url`; without it those commands reply
    /// with an error and the role commands still work.
    Start {
        /// Telegram bot token (from @BotFather). Prefer `--token-file`.
        #[arg(long, env = "TEAGARDEN_BOT_TOKEN", conflicts_with = "token_file")]
        token: Option<String>,
        /// Read the bot token from this file (`-` reads stdin).
        #[arg(long, value_name = "PATH|-")]
        token_file: Option<String>,
        /// Telegram user ID of the bot owner (gets the Owner role).
        #[arg(long, env = "TEAGARDEN_BOT_OWNER_ID")]
        owner_id: i64,
        /// Path to the role store JSON file.
        #[arg(long, default_value = "~/.local/share/teagarden/bot-roles.json")]
        role_store: String,
        /// Base URL of the TeaGarden REST API.
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        api_url: String,
        /// Bearer token for the REST API.
        #[arg(long, env = "TEAGARDEN_API_TOKEN", default_value = "")]
        api_token: String,
    },
}

#[cfg(feature = "nzb")]
#[derive(Subcommand)]
enum NzbAction {
    /// Download an NZB file from a Usenet server into a directory (for example
    /// a mounted volume).
    ///
    /// `--dry-run` parses and validates the NZB and prints the NNTP commands it
    /// would send, without opening a connection. A real download opens
    /// `--connections` connections to the server (TLS unless `--ssl false`).
    Download {
        /// Path to the .nzb file.
        nzb_file: String,
        /// Usenet server hostname.
        #[arg(long, env = "NZB_SERVER")]
        server: String,
        /// Usenet server port.
        #[arg(long, default_value = "563")]
        port: u16,
        /// Use SSL/TLS. Pass `--ssl false` for a plain-TCP (port 119) server.
        #[arg(long, action = clap::ArgAction::Set, default_value_t = true)]
        ssl: bool,
        /// Usenet account username.
        #[arg(long, env = "NZB_USERNAME")]
        username: Option<String>,
        /// Usenet account password. Prefer `--password-file`.
        #[arg(long, env = "NZB_PASSWORD", conflicts_with = "password_file")]
        password: Option<String>,
        /// Read the Usenet account password from this file (`-` reads stdin).
        #[arg(long, value_name = "PATH|-")]
        password_file: Option<String>,
        /// Number of parallel NNTP connections.
        #[arg(long, default_value = "4")]
        connections: u8,
        /// Output directory (mounted volume path).
        #[arg(long, default_value = ".")]
        output_dir: String,
        /// Plan the download without making network connections.
        #[arg(long)]
        dry_run: bool,
    },
}

#[cfg(feature = "share")]
#[derive(Subcommand)]
enum ShareAction {
    /// Grant real cryptographic access to a volume: produce a recipient-encrypted
    /// grant that lets them open it with NO password of yours. Wraps the volume
    /// key hierarchy root to the recipient's public key (from `share key show`).
    /// This is an IRREVOCABLE bearer capability — `key rotate` does not evict a
    /// holder; only moving the data to a new volume does. Every share is
    /// read-only in 1.0; read-only is client-enforced, not a cryptographic
    /// barrier (the holder has the key). A share shows the snapshot the grant
    /// names and does not follow the owner's newer ones until it is
    /// re-imported from a new grant.
    Grant {
        /// Volume display name or UUID.
        #[arg(long)]
        volume: String,
        /// Access level: read-only, the only level 1.0 grants (read-write and
        /// admin are refused: there is no multi-writer design).
        #[arg(long, default_value = "read-only")]
        access: String,
        /// Recipient's ML-KEM encapsulation key (hex), from their
        /// `teagarden share key show`.
        #[arg(long, value_name = "HEX")]
        recipient_key: String,
        /// Write the grant artifact here (e.g. `grant.tgci`).
        #[arg(long, value_name = "PATH")]
        out: String,
        /// Read the volume password / passphrase from this file instead of
        /// prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file (use `-` for stdin)
        /// instead of the passphrase: a key-protected volume's recovery-slot
        /// sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Accept a grant produced by `share grant`: materialize the volume locally so
    /// you can mount it. Needs your identity key (`share key generate`) and asks
    /// for a NEW local passphrase to protect your copy. No owner password needed.
    /// The exact fingerprint printed by the owner is mandatory and must arrive
    /// over a separate authenticated channel.
    Import {
        /// Path to the grant artifact (from `share grant --out`).
        grant: String,
        /// Exact `b3:...` artifact fingerprint printed by `share grant`; obtain it
        /// from the owner over an authenticated channel, separate from the grant.
        #[arg(long, value_name = "B3:FINGERPRINT")]
        expected_fingerprint: String,
        /// Read the new local passphrase from this file (`-` for stdin) instead of
        /// prompting.
        #[arg(long, value_name = "PATH")]
        passphrase_file: Option<String>,
    },
    /// Roster only: record a share entry in the volume's local roster. Grants
    /// nothing; use `share grant` for real access.
    ///
    /// Writes one row to this computer's copy of the volume's roster table.
    /// Nobody gains or loses the ability to decrypt anything: the access label is
    /// not enforced, and a recipient key given here is wrapped into the row but no
    /// command opens it. Built only with the `share-roster` cargo feature.
    #[cfg(feature = "share-roster")]
    Create {
        /// Volume display name or UUID.
        #[arg(long)]
        volume: String,
        /// User identifier (Telegram username or UID).
        #[arg(long)]
        user: String,
        /// Recorded access label: read-only, read-write, or admin (not enforced).
        #[arg(long, default_value = "read-write")]
        access: String,
        /// Recipient's ML-KEM encapsulation key (hex), from their `share key show`.
        /// Wrapped into the roster row; no command opens it.
        #[arg(long, value_name = "HEX")]
        recipient_key: Option<String>,
        /// Read the password from this file instead of prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock a key-protected volume with the recovery sentence in this file
        /// (use `-` for stdin) instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Roster only: list the entries of this computer's roster for a volume.
    #[cfg(feature = "share-roster")]
    List {
        /// Volume display name or UUID.
        #[arg(long)]
        volume: String,
        /// Read the password from this file instead of prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock a key-protected volume with the recovery sentence in this file
        /// (use `-` for stdin) instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Roster only: mark a roster entry inactive. Does NOT revoke access.
    ///
    /// The holder of a grant, the volume password or a recovery sentence keeps
    /// full cryptographic access: a grant carries the volume root key and cannot be
    /// recalled, and `device revoke` applies to installations, not to roster
    /// entries. Built only with the `share-roster` cargo feature.
    #[cfg(feature = "share-roster")]
    Revoke {
        /// Volume display name or UUID.
        #[arg(long)]
        volume: String,
        /// User to mark inactive.
        #[arg(long)]
        user: String,
        /// Read the password from this file instead of prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock a key-protected volume with the recovery sentence in this file
        /// (use `-` for stdin) instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Roster only: record an invite in the local roster. Grants nothing.
    ///
    /// Prints a signed invite code that only this computer's roster can redeem
    /// (`share accept`). Expiry and max-uses are enforced only against this
    /// roster, never against a recipient's computer. To give someone real access,
    /// use `share grant`. Built only with the `share-roster` cargo feature.
    #[cfg(feature = "share-roster")]
    Invite {
        /// Volume display name or UUID.
        #[arg(long)]
        volume: String,
        /// Recorded access label for the invite (not enforced).
        #[arg(long, default_value = "read-only")]
        access: String,
        /// Maximum number of redemptions (unlimited if omitted).
        #[arg(long)]
        max_uses: Option<u32>,
        /// Hours until the invite expires (never if omitted).
        #[arg(long)]
        expires_in: Option<u64>,
        /// Recipient's ML-KEM encapsulation key (hex), from their `share key show`.
        /// Wrapped into the invite; `share accept` only checks that it opens.
        #[arg(long, value_name = "HEX")]
        recipient_key: Option<String>,
        /// Read the password from this file instead of prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock a key-protected volume with the recovery sentence in this file
        /// (use `-` for stdin) instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Roster only: redeem an invite code into this computer's roster. Grants nothing.
    ///
    /// Opens the volume with the owner's credential on THIS computer, so it works
    /// only where the volume already exists. For real access on another computer
    /// use `share import`. Built only with the `share-roster` cargo feature.
    #[cfg(feature = "share-roster")]
    Accept {
        /// The invite code string.
        invite_code: String,
        /// Read the password from this file instead of prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Unlock a key-protected volume with the recovery sentence in this file
        /// (use `-` for stdin) instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Identity key management for post-quantum key exchange.
    Key {
        #[command(subcommand)]
        action: ShareKeyAction,
    },
}

#[cfg(feature = "share")]
#[derive(Subcommand)]
enum ShareKeyAction {
    /// Generate a new ML-KEM identity keypair and save it locally.
    Generate,
    /// Show the public encapsulation key to share with volume owners.
    Show,
}

#[derive(Subcommand)]
enum GroupAction {
    /// Show or set the description hidden in the storage group's about text.
    ///
    /// The group's description looks like ordinary sentences. It carries a short
    /// note, encrypted with a key kept in `group.json` on your computers, so
    /// without that key the sentences are all anyone can read. With no options
    /// this prints the note, read from Telegram. The note holds at most 17 bytes.
    Description {
        /// Replace the note with TEXT (an empty TEXT clears it). Needs your
        /// Telegram login.
        #[arg(long, value_name = "TEXT")]
        set: Option<String>,
    },
}

#[derive(Subcommand)]
enum KeyAction {
    /// Rotate legacy block-volume encryption epochs. TGFV rotation is planned for a later release.
    ///
    /// Refuses while the legacy volume's last session did not end with a clean
    /// unmount (mount and unmount it once first). Old messages are deleted only
    /// after a metadata snapshot naming the re-encrypted ones is published.
    /// If a rotation is interrupted, run it again to finish it.
    /// Before it uploads anything it says what Telegram will see, the exact size
    /// of every re-encrypted block, and asks.
    #[cfg_attr(
        feature = "key-rotation",
        doc = "Experimental key-rotation builds also rotate TGFV roots and migrate history."
    )]
    Rotate {
        /// Volume display name or UUID.
        volume: String,
        /// Read the volume password / passphrase from this file instead of
        /// prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file (use `-` for stdin)
        /// instead of the passphrase: a key-protected volume's recovery-slot
        /// sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// Distinct replacement password for a TGFV root rotation (`-` reads stdin).
        #[cfg(feature = "key-rotation")]
        #[arg(long, value_name = "PATH")]
        new_password_file: Option<String>,
        /// Go on without asking although Telegram sees the exact size of every
        /// re-encrypted block. Only volumes from before 1.0 are concerned.
        #[arg(long)]
        allow_visible_sizes: bool,
    },
    /// Export the volume's key-hierarchy root as a 22-word recovery sentence — a
    /// real recovery credential (verify with `key import --recovery-file`, or
    /// open the volume with any volume, key or share command's `--recovery-file`;
    /// `keyslot enroll`/`remove-slot` need a key slot instead). WARNING: the
    /// exported root opens the volume without a slot or factor. Device revocation
    /// removes Telegram access; it does not invalidate an exported root or change
    /// the password. TGFV root rotation is planned for a later release.
    Export {
        /// Volume display name or UUID.
        volume: String,
        /// Read the volume password / passphrase from this file instead of
        /// prompting (use `-` for stdin).
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock with the recovery sentence in this file (use `-` for stdin)
        /// instead of the passphrase: a key-protected volume's recovery-slot
        /// sentence, or the key-hierarchy root printed by `key export`.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Verify a recovery sentence against the local volumes and report which volume
    /// it opens (a root alone cannot rebuild a volume whose config is absent).
    Import {
        /// Read the mnemonic sentence from this file (use `-` for stdin). The
        /// sentence is intentionally never accepted in argv or shell history.
        #[arg(long, value_name = "PATH")]
        recovery_file: String,
    },
}

#[derive(Subcommand)]
enum KeyslotAction {
    /// Guided setup: enroll the factors you choose as key slots, then PROVE each
    /// one by unlocking with it.
    ///
    /// Each factor goes through the same enroll path as `keyslot enroll`, then the
    /// new slot is opened by itself with that factor alone. A slot that does not
    /// open is removed again and reported, so nothing that cannot unlock is left
    /// behind. Choose factors with the flags, or run with none on a terminal to be
    /// asked. The slots are additional ways in (any one opens the volume); make
    /// several required together with `keyslot policy`. The TOTP, hardware-key and
    /// Secure Enclave flags of the removed `mfa setup` are refused: that vault was
    /// never consulted when opening a volume, so those factors protected nothing.
    #[cfg(feature = "slot-policy")]
    Setup {
        /// Volume display name or UUID.
        volume: String,
        /// Set up a TPM2 slot.
        #[arg(long)]
        tpm2: bool,
        /// Bind the TPM2 seal to PCR values (e.g. "sha256:0,1,7").
        #[arg(long, value_name = "PCRS")]
        pcrs: Option<String>,
        /// Set up a Tang slot against this server URL.
        #[arg(long, value_name = "URL")]
        tang: Option<String>,
        /// Pin the Tang server's advertised-key thumbprint.
        #[arg(long, value_name = "THUMBPRINT")]
        tang_thumbprint: Option<String>,
        /// Set up a PKCS#11 / HSM slot with this provider module.
        #[arg(long, value_name = "PATH")]
        pkcs11_module: Option<String>,
        /// PKCS#11 token label.
        #[arg(long, value_name = "LABEL")]
        pkcs11_token_label: Option<String>,
        /// PKCS#11 key id in hex (default: 01).
        #[arg(long, value_name = "HEX")]
        pkcs11_key_id: Option<String>,
        /// Set up a FIDO2 hmac-secret slot (needs `age-plugin-fido2-hmac` v0.5.0+).
        #[arg(long)]
        fido2: bool,
        /// What the security key must check at every unlock (asked if absent).
        #[arg(long, value_enum, value_name = "MODE", requires = "fido2")]
        fido2_mode: Option<commands::mfa::Fido2ModeChoice>,
        /// Wrap with the FIDO2 plugin's ML-KEM-768/X25519 hybrid stanza.
        #[arg(long, requires = "fido2")]
        fido2_post_quantum: bool,
        /// Unlock the existing vault with the passphrase read from this file.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock the existing vault with the recovery sentence read from this file.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// REFUSED: factor of the removed vault; it protected nothing.
        #[arg(long, hide = true)]
        totp: bool,
        /// REFUSED: factor of the removed vault; it protected nothing.
        #[arg(long, hide = true)]
        hardware: bool,
        /// REFUSED: factor of the removed vault; it protected nothing.
        #[arg(long, hide = true)]
        sep: bool,
    },
    /// Make unlocking REQUIRE several factors together (a threshold policy), or
    /// show the current policy when no `--require` is given.
    ///
    /// `--require passphrase --require fido2` means the passphrase AND the key;
    /// add `--threshold 2` with three factors for 2-of-3. Every required factor is
    /// enrolled as a new slot and proved by unlocking with it, then the slots that
    /// would open the volume without the group are removed. A recovery slot is
    /// deliberately kept: it is the way in that survives a lost key, so a volume is
    /// never locked out and never left openable only by hardware you can lose.
    /// The command prints which slots still open the volume on their own. Unlock a
    /// policy volume with the factors together, e.g. `volume mount --password-file
    /// PATH --fido2`. Publishes the changed slot vault to Telegram.
    #[cfg(feature = "slot-policy")]
    Policy {
        /// Volume display name or UUID.
        volume: String,
        /// A factor to require (repeatable).
        #[arg(long, value_enum, value_name = "FACTOR")]
        require: Vec<commands::keyslot_policy::RequiredFactor>,
        /// How many of the required factors must be presented together
        /// (default: all of them).
        #[arg(long, value_name = "N")]
        threshold: Option<u32>,
        /// Keep this standalone slot as an additional way in (repeatable). Recovery
        /// slots always stay.
        #[arg(long, value_name = "SLOT")]
        keep: Vec<u32>,
        /// Bind a required TPM2 to PCR values (e.g. "sha256:0,1,7").
        #[arg(long, value_name = "PCRS")]
        pcrs: Option<String>,
        /// The Tang server for `--require tang`.
        #[arg(long, value_name = "URL")]
        tang: Option<String>,
        /// Pin the Tang server's advertised-key thumbprint.
        #[arg(long, value_name = "THUMBPRINT")]
        tang_thumbprint: Option<String>,
        /// The PKCS#11 provider module for `--require pkcs11`.
        #[arg(long, value_name = "PATH")]
        pkcs11_module: Option<String>,
        /// PKCS#11 token label.
        #[arg(long, value_name = "LABEL")]
        pkcs11_token_label: Option<String>,
        /// PKCS#11 key id in hex (default: 01).
        #[arg(long, value_name = "HEX")]
        pkcs11_key_id: Option<String>,
        /// What a required FIDO2 key must check (asked if absent).
        #[arg(long, value_enum, value_name = "MODE")]
        fido2_mode: Option<commands::mfa::Fido2ModeChoice>,
        /// Wrap a required FIDO2 key with the ML-KEM-768/X25519 hybrid stanza.
        #[arg(long)]
        fido2_post_quantum: bool,
        /// Read the new passphrase for `--require passphrase` from this file
        /// (`-` = stdin) instead of asking.
        #[arg(long, value_name = "PATH")]
        new_password_file: Option<String>,
        /// Authorise with the existing passphrase read from this file.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Authorise with the recovery sentence read from this file.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Show a volume's key slots — any one enrolled slot opens the volume (like
    /// LUKS) — with the slot ids `keyslot remove-slot` takes. A legacy vault is
    /// reported as NOT enforced.
    Status {
        /// Volume display name or UUID.
        volume: String,
    },
    /// Delete a LEGACY (non-enforcing) mfa vault. REFUSES on a key-protected volume —
    /// deleting its slot vault would destroy the volume permanently.
    Remove {
        /// Volume display name or UUID.
        volume: String,
        /// Skip confirmation prompt.
        #[arg(long)]
        force: bool,
    },
    /// Replace one device slot's credential: enroll a new one of the same kind,
    /// PROVE it opens, then remove the old slot.
    ///
    /// Use it after a lost or replaced key, a changed TPM or PCR set, or to retire
    /// a credential. The new slot is opened by itself before the old one goes, so a
    /// credential that cannot unlock never replaces one that can; on any failure
    /// nothing is changed. Name the slot (ids from `keyslot status`). Authorise
    /// with a DIFFERENT slot: `--password-file` or `--recovery-file`. Passphrase and
    /// recovery slots are not rotated here (the wire seal ties them to the creation
    /// password and sentence; `key rotate` replaces them with the seal), and a
    /// member of a threshold policy is replaced by running `keyslot policy` again.
    #[cfg(feature = "slot-policy")]
    Rotate {
        /// Volume display name or UUID.
        volume: String,
        /// Id of the slot to replace (from `teagarden keyslot status`).
        slot: u32,
        /// Bind the new TPM2 seal to PCR values (e.g. "sha256:0,1,7").
        #[arg(long, value_name = "PCRS")]
        pcrs: Option<String>,
        /// The Tang server of the new slot (needed to rotate a Tang slot).
        #[arg(long, value_name = "URL")]
        tang: Option<String>,
        /// Pin the Tang server's advertised-key thumbprint.
        #[arg(long, value_name = "THUMBPRINT")]
        tang_thumbprint: Option<String>,
        /// The PKCS#11 provider module (needed to rotate a PKCS#11 slot).
        #[arg(long, value_name = "PATH")]
        pkcs11_module: Option<String>,
        /// PKCS#11 token label.
        #[arg(long, value_name = "LABEL")]
        pkcs11_token_label: Option<String>,
        /// PKCS#11 key id in hex (default: 01).
        #[arg(long, value_name = "HEX")]
        pkcs11_key_id: Option<String>,
        /// What the new FIDO2 key must check (asked if absent).
        #[arg(long, value_enum, value_name = "MODE")]
        fido2_mode: Option<commands::mfa::Fido2ModeChoice>,
        /// Wrap the new FIDO2 slot with the ML-KEM-768/X25519 hybrid stanza.
        #[arg(long)]
        fido2_post_quantum: bool,
        /// Authorise with the passphrase read from this file.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Authorise with the recovery sentence read from this file.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Enroll a hardware/device factor as a new key slot of a key-protected
    /// (`--key-protection`) volume. Key slots — any one enrolled slot opens the
    /// volume (like LUKS): the new factor is an ADDITIONAL way in, not a
    /// requirement; your passphrase still opens the volume until you remove its
    /// slot with `keyslot remove-slot`, and the recovery sentence keeps opening it
    /// either way. Unlock the existing vault with your
    /// passphrase (or `--recovery-file`). Publishes the changed slot vault to Telegram
    /// with the volume owner's signature. Choose exactly ONE factor per invocation;
    /// each enrolls its own independent slot. A failed publication remains pending
    /// and is retried by the next mount.
    Enroll {
        /// Volume display name or UUID.
        volume: String,
        /// Enroll a TPM2 sealing slot (requires tpm2-tools + a reachable TPM).
        #[arg(long)]
        tpm2: bool,
        /// Bind the TPM2 seal to a PCR selection (e.g. "sha256:0,1,7");
        /// changed selected PCR values refuse unseal of this slot. Other slots
        /// remain independent. Omit for a TPM-only bind.
        #[arg(long, value_name = "PCRS")]
        pcrs: Option<String>,
        /// Enroll a Tang (network-bound decryption) slot against this server URL.
        /// Only this Tang slot requires the server; other slots remain independent.
        #[arg(long, value_name = "URL")]
        tang: Option<String>,
        /// Pin the Tang server's advertised-key thumbprint (trust-on-first-use if omitted).
        #[arg(long, value_name = "THUMBPRINT")]
        tang_thumbprint: Option<String>,
        /// Enroll a PKCS#11 / HSM slot using this provider module
        /// (e.g. /usr/lib/softhsm/libsofthsm2.so).
        #[arg(long, value_name = "PATH")]
        pkcs11_module: Option<String>,
        /// PKCS#11 token label to select among multiple tokens.
        #[arg(long, value_name = "LABEL")]
        pkcs11_token_label: Option<String>,
        /// PKCS#11 key id in hex (default: 01).
        #[arg(long, value_name = "HEX")]
        pkcs11_key_id: Option<String>,
        /// Enroll a FIDO2 hmac-secret slot on a hardware authenticator, with the
        /// verification mode from --fido2-mode (asked on the terminal if absent).
        /// Needs `age-plugin-fido2-hmac` v0.5.0 or later installed.
        #[arg(long)]
        fido2: bool,
        /// What the security key must check at every unlock of this slot. The
        /// mode is recorded in the slot; unlock and mount use it.
        #[arg(long, value_enum, value_name = "MODE", requires = "fido2")]
        fido2_mode: Option<commands::mfa::Fido2ModeChoice>,
        /// Wrap with the FIDO2 plugin's ML-KEM-768/X25519 hybrid stanza.
        #[arg(long, requires = "fido2")]
        fido2_post_quantum: bool,
        /// Unlock the existing vault with the passphrase read from this file
        /// (use `-` for stdin) instead of prompting.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock the existing vault with the recovery sentence from this file
        /// (use `-` for stdin) instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Give a key-protected volume another password, for one more computer. The
    /// new password opens the volume on its own, like any slot, and a computer
    /// with nothing of the volume can `volume attach` with it: the owner
    /// publishes a copy of the newest header sealed for it. Run this on the
    /// computer that created the volume (it needs the owner key). Authorise with
    /// an existing passphrase (or `--recovery-file`); the new password is asked
    /// twice, or read from `--new-password-file`. Publishes the changed slot
    /// vault to Telegram. A volume created without `--key-protection` has one
    /// password its keys are derived from, so it takes no second password.
    EnrollPassword {
        /// Volume display name or UUID.
        volume: String,
        /// Name for the slot, shown by `keyslot status` (default: password).
        #[arg(long, value_name = "LABEL")]
        label: Option<String>,
        /// Read the new password from this file (use `-` for stdin) instead of
        /// asking for it.
        #[arg(long, value_name = "PATH")]
        new_password_file: Option<String>,
        /// Unlock the existing vault with the passphrase read from this file
        /// (use `-` for stdin) instead of prompting.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock the existing vault with the recovery sentence from this file
        /// (use `-` for stdin) instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Replace the recovery sentence of a key-protected volume with a new one,
    /// printed once. The old sentence stops opening the volume and attaching to
    /// it. A computer with nothing of the volume can attach with the new
    /// sentence. Run this on the computer that created the volume. Authorise
    /// with the passphrase or the recovery sentence being replaced. The volume's
    /// keys do not change; `key rotate` replaces them.
    ReplaceRecovery {
        /// Volume display name or UUID.
        volume: String,
        /// Unlock the existing vault with the passphrase read from this file
        /// (use `-` for stdin) instead of prompting.
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Unlock the existing vault with the recovery sentence from this file
        /// (use `-` for stdin) instead of the passphrase.
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
    },
    /// Remove one key slot from a key-protected volume. Key slots are
    /// any-one-of (like LUKS): every enrolled slot opens the volume on its own.
    /// Authorise with a DIFFERENT slot that will remain. Refuses to remove the
    /// last slot, and the last passphrase or recovery-sentence slot: removing the
    /// passphrase slot leaves the recovery sentence, which still opens the volume
    /// without any device. See `keyslot status` for slot ids.
    /// Publishes the changed slot vault to Telegram with the volume owner's signature.
    /// A failed publication remains pending and is retried by the next mount.
    RemoveSlot {
        /// Volume display name or UUID.
        volume: String,
        /// Id of the slot to remove (from `teagarden keyslot status`).
        slot: u32,
        /// Authorise with the passphrase read from this file (`-` = stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Authorise with the recovery sentence read from this file (`-` = stdin).
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// Authorise with the TPM2 slot.
        #[arg(long)]
        tpm2: bool,
        /// Authorise with a Tang slot bound to this server URL.
        #[arg(long, value_name = "URL")]
        tang: Option<String>,
        /// Expected Tang advertised-key thumbprint.
        #[arg(long, value_name = "THUMBPRINT")]
        tang_thumbprint: Option<String>,
        /// Authorise with a PKCS#11 slot using this provider module.
        #[arg(long, value_name = "PATH")]
        pkcs11_module: Option<String>,
        /// PKCS#11 token label.
        #[arg(long, value_name = "LABEL")]
        pkcs11_token_label: Option<String>,
        /// PKCS#11 key id in hex (default: 01).
        #[arg(long, value_name = "HEX")]
        pkcs11_key_id: Option<String>,
        /// Authorise with a FIDO2 hardware authenticator slot.
        #[arg(long)]
        fido2: bool,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Verify a key-protected volume opens with the factors given (offline check —
    /// does NOT mount). Proves enrolled factors work end-to-end. Give several
    /// together (for example `--password-file PATH --fido2`) to check a threshold
    /// policy set with `keyslot policy`.
    Unlock {
        /// Volume display name or UUID.
        volume: String,
        /// Include the passphrase read from this file (`-` = stdin).
        #[arg(long, value_name = "PATH", conflicts_with = "recovery_file")]
        password_file: Option<String>,
        /// Include the recovery sentence read from this file (`-` = stdin).
        #[arg(long, value_name = "PATH")]
        recovery_file: Option<String>,
        /// Open via the TPM2 slot.
        #[arg(long)]
        tpm2: bool,
        /// Open via a Tang slot bound to this server URL.
        #[arg(long, value_name = "URL")]
        tang: Option<String>,
        /// Expected Tang advertised-key thumbprint.
        #[arg(long, value_name = "THUMBPRINT")]
        tang_thumbprint: Option<String>,
        /// Open via a PKCS#11 slot using this provider module.
        #[arg(long, value_name = "PATH")]
        pkcs11_module: Option<String>,
        /// PKCS#11 token label.
        #[arg(long, value_name = "LABEL")]
        pkcs11_token_label: Option<String>,
        /// PKCS#11 key id in hex (default: 01).
        #[arg(long, value_name = "HEX")]
        pkcs11_key_id: Option<String>,
        /// Open via a FIDO2 hardware authenticator slot.
        #[arg(long)]
        fido2: bool,
    },
}

#[cfg(all(feature = "nfs", target_os = "linux"))]
#[derive(Subcommand)]
enum NfsAction {
    /// Start NFSv3 after verifying the named volume's live FUSE mount.
    ///
    /// Serves 127.0.0.1 only, and only to processes running as the user who
    /// runs this command. File handles are authenticated and do not survive a
    /// restart of the gateway.
    Serve {
        /// Volume to expose (display name or UUID).
        #[arg(long)]
        volume: String,
        /// Mount point the volume is already mounted at.
        #[arg(long)]
        mountpoint: String,
        /// Address to bind (host:port).
        #[arg(long, default_value = "127.0.0.1:2049")]
        bind: String,
        /// NFS export path (shown to clients).
        #[arg(long, default_value = "/teagarden")]
        export_path: String,
    },
}

#[cfg(all(feature = "s3", target_os = "linux"))]
#[derive(Subcommand)]
enum S3Action {
    /// Start S3 after verifying the named volume's live FUSE mount.
    ///
    /// Buckets are the top-level directories of the volume. Requests are
    /// authenticated with AWS Signature V4 (Authorization header). Operations
    /// the gateway does not implement fail with 501 instead of being ignored.
    Serve {
        /// Volume to expose (display name or UUID).
        #[arg(long)]
        volume: String,
        /// Mount point the volume is already mounted at.
        #[arg(long)]
        mountpoint: String,
        /// Address to bind (host:port).
        #[arg(long, default_value = "127.0.0.1:9000")]
        bind: String,
        /// S3 access key ID.
        #[arg(long, default_value = "teagarden")]
        access_key: String,
        /// S3 secret access key. Prefer --secret-key-file or the TEAGARDEN_S3_SECRET
        /// env var — a CLI value is visible in `ps` and shell history.
        #[arg(long, env = "TEAGARDEN_S3_SECRET", hide_env_values = true)]
        secret_key: Option<String>,
        /// Read the S3 secret key from this file (recommended; not visible in `ps`).
        #[arg(long, value_name = "PATH")]
        secret_key_file: Option<String>,
        /// AWS region string.
        #[arg(long, default_value = "us-east-1")]
        region: String,
    },
}

#[cfg(feature = "iscsi")]
#[derive(Subcommand)]
enum IscsiAction {
    /// Refuse to serve: real initiator discovery/LUN interop is incomplete.
    Serve {
        /// Path to the backing disk image. Put it inside a mounted teagarden
        /// volume to keep the block device encrypted at rest.
        #[arg(long)]
        image: String,
        /// Create the image at this size in GiB if it does not exist.
        #[arg(long)]
        size_gib: Option<u64>,
        /// Address to bind (host:port); 3260 is the iSCSI port.
        #[arg(long, default_value = "127.0.0.1:3260")]
        bind: String,
        /// Target IQN advertised to initiators.
        #[arg(long, default_value = "iqn.2025-01.io.arf.teagarden:lun0")]
        target_iqn: String,
    },
}

// --- Restored command actions (restore/api-services) ----------------------------
#[cfg(feature = "deadman")]
#[derive(Subcommand)]
enum DeadmanAction {
    /// Arm the deadman switch (start the monitoring service).
    ///
    /// When a trigger fires, the switch SHREDS every file in the named volume(s)'
    /// directory (the config, the key slot vaults including the MFA vault, the
    /// device and wire-seal keys), then the metadata database and the cache. For
    /// a key-protected volume this makes the Telegram-stored data unrecoverable.
    /// It refuses to arm unless it has at least one real target. The encrypted
    /// blocks themselves are not deleted from Telegram.
    Arm {
        /// A volume (name or UUID) to destroy on fire. Repeatable.
        #[arg(long = "volume", value_name = "NAME")]
        volumes: Vec<String>,
        /// Target ALL local volumes. You are shown the list before arming.
        #[arg(long)]
        all: bool,
    },
    /// Disarm the deadman switch.
    Disarm,
    /// Load a deadman trigger configuration from a JSON file.
    Configure {
        /// Path to trigger config JSON.
        config: String,
    },
    /// Show deadman switch status.
    Status,
    /// Reset the heartbeat timer (use with Heartbeat trigger type).
    Checkin,
    /// View and verify the tamper-evident audit log.
    Audit,
    /// Preflight: report exactly what the switch would destroy on fire, and flag
    /// any misconfiguration. Destroys nothing.
    TestFire,
}

#[cfg(feature = "metrics")]
#[derive(Subcommand)]
enum MetricsAction {
    /// Start the metrics HTTP server.
    ///
    /// The counters are not yet fed by the mount or upload paths, so /metrics and
    /// /stats report zeros except for what is recorded inside this process.
    Serve {
        /// Address to bind (host:port). Default: 127.0.0.1:9090
        #[arg(long, default_value = "127.0.0.1:9090")]
        bind: String,
    },
}
// --- end of restored command actions ---------------------------------------------

/// TeaGarden block-device verbs.
#[cfg(feature = "dev")]
#[derive(Subcommand)]
enum DevAction {
    /// Format a new encrypted block device (the `luksFormat` step): allocate its
    /// Telegram topic, write the superblock, and register it locally.
    Create {
        /// Device name.
        #[arg(long)]
        name: String,
        /// Logical capacity in GiB.
        #[arg(long)]
        size_gib: u64,
        /// Segment size in MiB — one segment is one Telegram document (default 45,
        /// matching the cloud Bot API document ceiling).
        #[arg(long, default_value = "45")]
        segment_mib: u64,
        /// Directory for local device state (default: under the registry).
        #[arg(long, value_name = "PATH")]
        dir: Option<String>,
        /// Read the device credential from this file (`-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Name for the shared Telegram storage group (see `volume create
        /// --group-name`; same group, shared with volumes). Telegram and
        /// everyone in the group see it exactly as you type it.
        #[arg(long, value_name = "NAME")]
        group_name: Option<String>,
        /// A short note to hide in the storage group's description (see `volume
        /// create --group-description`).
        #[arg(long, value_name = "TEXT")]
        group_description: Option<String>,
    },
    /// List registered devices.
    List,
    /// Show real engine state for a device (capacity, epoch, segments, head).
    Status {
        /// Device name.
        name: String,
        /// Read the device credential from this file (`-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
    },
    /// Expose a device over a network block protocol.
    Serve {
        #[command(subcommand)]
        action: DevServeAction,
    },
    /// Reclaim segments superseded by newer writes.
    ///
    /// NOTE: after GC only the NEWEST head is a viable recovery point.
    Gc {
        /// Device name.
        name: String,
        /// Read the device credential from this file (`-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
    },
    /// Grow a device's logical capacity (shrinking is refused).
    Resize {
        /// Device name.
        name: String,
        /// New capacity in GiB.
        #[arg(long)]
        size_gib: u64,
        /// Read the device credential from this file (`-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
    },
    /// Rebuild a block device's local state from Telegram (disaster recovery).
    /// Requires this device's local registry record with its salt, geometry, topic
    /// and checkpoint ID, as well as the credential.
    Recover {
        /// Device name.
        name: String,
        /// Head message id to recover from (defaults to the registry's record).
        #[arg(long)]
        head_msg_id: Option<i64>,
        /// Read the device credential from this file (`-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
    },
    /// Permanently delete a device: its Telegram topic (every segment, head and
    /// checkpoint in it), then its local state and registry entry.
    ///
    /// Refuses while the device is open (e.g. served by `dev serve nbd`) or the
    /// credential is wrong, and deletes nothing in that case. If the topic cannot
    /// be deleted the local state is kept so the command can be rerun. Without
    /// --force it asks for confirmation, and refuses when there is no terminal.
    Delete {
        /// Device name.
        name: String,
        /// Read the device credential from this file (`-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
        /// Remove only the local state and leave the Telegram topic (and
        /// everything in it) in place, abandoned.
        #[arg(long)]
        local_only: bool,
    },
}

/// How to expose a TeaGarden block device.
#[cfg(feature = "dev")]
#[derive(Subcommand)]
enum DevServeAction {
    /// Serve over NBD. Attach with `nbd-client -b 4096 <host> <port> /dev/nbd0`.
    ///
    /// Stop with Ctrl+C, SIGTERM, or `nbd-client -d /dev/nbd0`: the open segment
    /// is uploaded and a final checkpoint published and recorded before exit;
    /// the exit status is non-zero if any of that fails. While serving, a
    /// checkpoint is published after every 8 uploaded segments and at least
    /// every 60 s while uploaded segments are not yet covered by one.
    ///
    /// SECURITY: NBD has no authentication — while serving, ANY local user who
    /// can reach the bind address has full read/write access to the DECRYPTED
    /// device. On shared machines, do not serve, or isolate the socket in a
    /// network namespace. See docs/BLOCK_DEVICE.md ("Security of the NBD socket").
    Nbd {
        /// Device name.
        name: String,
        /// Address to bind (host:port).
        #[arg(long, default_value = "127.0.0.1:10809")]
        bind: String,
        /// Read the device credential from this file (`-` for stdin).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
    },
}

#[derive(Subcommand)]
enum FstabAction {
    /// List all entries in teagarden.fstab.
    List,
    /// Add a volume mount entry to teagarden.fstab.
    Add {
        /// Volume display name or UUID.
        #[arg(long)]
        volume: String,
        /// Mount point path (~ is expanded).
        #[arg(long)]
        mountpoint: String,
        /// Mount automatically (default: true).
        #[arg(long, default_value = "true")]
        auto: bool,
        /// Let other users (including root) into the mount (as a non-root user,
        /// needs `user_allow_other` in /etc/fuse.conf).
        #[arg(long)]
        allow_other: bool,
        /// Path to a file containing the volume password (enables non-interactive mounts).
        #[arg(long, value_name = "PATH")]
        password_file: Option<String>,
    },
    /// Remove a volume entry from teagarden.fstab.
    Remove {
        /// Volume display name or UUID.
        #[arg(long)]
        volume: String,
    },
    /// Mount all auto=true entries that have a password_file configured.
    MountAll,
    /// Unmount all teagarden.fstab volumes that are currently mounted.
    UnmountAll,
}

/// Mount a volume, resolving the mountpoint from `teagarden.fstab` when omitted. Shared by
/// the `volume mount` subcommand and the mount-esque shorthand `teagarden <vol> [mp]`.
async fn do_mount(
    volume: String,
    mountpoint: Option<String>,
    allow_other: bool,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
    daemonize: bool,
    factor: commands::mfa::FactorSelect,
) -> anyhow::Result<()> {
    let mp = match mountpoint {
        Some(m) => m,
        None => {
            let tab = teagarden_fstab::TeagardenFstab::load()?;
            match tab.find(&volume) {
                Some(entry) => entry.expanded_mountpoint().to_string_lossy().to_string(),
                None => anyhow::bail!(
                    "No mountpoint given and no entry for '{}' in teagarden.fstab.\n\
                     Provide a mountpoint: teagarden \"{}\" ~/vault\n\
                     Or add one: teagarden fstab add --volume \"{}\" --mountpoint ~/vault",
                    volume,
                    volume,
                    volume
                ),
            }
        }
    };
    if daemonize {
        if recovery_file.is_some() {
            // A backgrounded/boot mount can't hold a recovery sentence securely; a
            // key-protected volume's passphrase slot works with --password-file.
            anyhow::bail!(
                "--daemonize with --recovery-file is not supported; unlock a protected \
                 volume's passphrase slot via --password-file instead"
            );
        }
        if factor.pkcs11_module.is_some() || factor.fido2 {
            // Both need interactive input (a PIN prompt, a physical touch) that a
            // backgrounded/boot mount cannot provide.
            anyhow::bail!(
                "--daemonize does not support --pkcs11-module or --fido2 (both need \
                 interactive input); use --tpm2, --tang, or --password-file instead"
            );
        }
        return spawn_mount_daemon(&volume, &mp, allow_other, password_file, &factor);
    }
    commands::volume::mount(
        &volume,
        &mp,
        allow_other,
        password_file,
        recovery_file,
        &factor,
    )
    .await
}

/// `--daemonize`: re-exec ourselves as a detached foreground mount, then wait
/// (bounded) for the mount to appear and return — so `mount.teagarden` / `mount -a`
/// / boot get a real exit code without the FUSE process blocking them. We re-exec
/// (not fork) because the tokio runtime is already multi-threaded and forking it is
/// unsafe; a fresh child is clean. Requires `--password-file` because a backgrounded
/// mount cannot prompt.
fn spawn_mount_daemon(
    volume: &str,
    mp: &str,
    allow_other: bool,
    password_file: Option<&str>,
    factor: &commands::mfa::FactorSelect,
) -> anyhow::Result<()> {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};

    if factor.chosen() == 0 && password_file.is_none() {
        anyhow::bail!(
            "--daemonize requires --password-file, --tpm2, or --tang: a backgrounded / \
             fstab / boot mount cannot prompt for a password"
        );
    }
    // Resolve the secret before spawning and pass it through an anonymous pipe.
    // The long-lived mount process therefore never exposes either the password or
    // its source path in argv, including for teagarden.fstab/boot mounts.
    let password = password_file
        .map(|source| commands::utils::read_password_input(Some(source)))
        .transpose()?;
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.args(["volume", "mount", volume, mp]);
    if password.is_some() {
        cmd.args(["--password-file", "-"]);
    }
    if allow_other {
        cmd.arg("--allow-other");
    }
    if factor.tpm2 {
        cmd.arg("--tpm2");
    }
    if let Some(url) = &factor.tang {
        cmd.args(["--tang", url]);
        if let Some(tp) = &factor.tang_thumbprint {
            cmd.args(["--tang-thumbprint", tp]);
        }
    }
    cmd.stdin(if password.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    // Detach into its own session so it outlives this process + the controlling
    // terminal (and isn't reaped by `mount`'s short-lived context).
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    if let Some(password) = password {
        let mut stdin = child
            .stdin
            .take()
            .context("mount daemon password pipe was not created")?;
        stdin
            .write_all(password.as_bytes())
            .context("write mount daemon password")?;
        // Closing the pipe is required because `--password-file -` reads to EOF.
        drop(stdin);
    }
    for _ in 0..120 {
        if is_mountpoint(mp) {
            println!("Mounted '{volume}' at {mp} (daemon pid {}).", child.id());
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            anyhow::bail!(
                "mount daemon exited ({status}) before the mount came up — \
                 check the volume name and the --password-file"
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    anyhow::bail!("mount did not come up within 30s");
}

/// Whether `path` is a mount point (its device id differs from its parent's).
fn is_mountpoint(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let p = std::path::Path::new(path);
    match (
        std::fs::metadata(p),
        p.parent().and_then(|q| std::fs::metadata(q).ok()),
    ) {
        (Ok(m), Some(pm)) => m.dev() != pm.dev(),
        _ => false,
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if !is_offline_decrypt_invocation(&args) {
        load_config_env();
    }
    let cli = Cli::parse();

    // The mount-shorthand arguments and a subcommand must not mix. Enforced
    // manually (not via `args_conflicts_with_subcommands` — see the Cli struct
    // note) so that a leading global flag like --verbose cannot derail subcommand
    // dispatch. E.g. `teagarden myvol status` is ambiguous and rejected here; a
    // volume literally named like a subcommand mounts via `volume mount <name>`.
    if cli.command.is_some()
        && (cli.volume.is_some()
            || cli.mountpoint.is_some()
            || cli.allow_other
            || cli.password_file.is_some()
            || cli.daemonize)
    {
        use clap::CommandFactory;
        Cli::command()
            .error(
                clap::error::ErrorKind::ArgumentConflict,
                "the mount-shorthand arguments (<VOLUME>, <MOUNTPOINT>, --allow-other, \
                 --password-file, --daemonize) cannot be combined with a subcommand",
            )
            .exit();
    }

    // Log level priority: --verbose > RUST_LOG > default (warn)
    let filter = if cli.verbose {
        EnvFilter::new("debug")
    } else {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"))
    };

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_level(true)
        // Without this a log line that cannot be written is reported with `eprintln!`,
        // which panics when the terminal is gone.
        .log_internal_errors(false)
        .init();

    // No subcommand → mount-esque shorthand (`teagarden <volume> [mountpoint]`),
    // or print help if nothing was given.
    let command = match cli.command {
        Some(c) => c,
        None => {
            return match cli.volume {
                Some(volume) => {
                    do_mount(
                        volume,
                        cli.mountpoint,
                        cli.allow_other,
                        cli.password_file.as_deref(),
                        None, // shorthand mount has no --recovery-file; use `volume mount`
                        cli.daemonize,
                        // shorthand mount has no device-factor flags; use `volume mount`
                        commands::mfa::FactorSelect::default(),
                    )
                    .await
                }
                None => {
                    use clap::CommandFactory;
                    Cli::command().print_help()?;
                    println!();
                    Ok(())
                }
            };
        }
    };

    match command {
        Commands::Auth { action } => match action {
            AuthAction::Login {
                api_id,
                api_hash,
                qr,
                cloud_password_file,
            } => {
                if qr {
                    commands::auth::login_qr(api_id, api_hash, cloud_password_file).await?;
                } else {
                    if cloud_password_file.is_some() {
                        anyhow::bail!("--cloud-password-file requires --qr");
                    }
                    commands::auth::login(api_id, api_hash).await?;
                }
            }
            AuthAction::Approve { token, yes } => {
                commands::auth::approve(&token, yes).await?;
            }
            AuthAction::Logout => {
                commands::auth::logout().await?;
            }
            AuthAction::Status => {
                commands::auth::status().await?;
            }
            AuthAction::Export { dir } => {
                commands::auth::export(&dir).await?;
            }
            AuthAction::Import { dir, force } => {
                commands::auth::import(&dir, force).await?;
            }
        },

        Commands::Device { action } => match action {
            DeviceAction::List {
                volume,
                password_file,
                recovery_file,
            } => {
                commands::volume::device_list(
                    &volume,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }

            DeviceAction::Revoke {
                volume,
                installation_id,
                password_file,
                recovery_file,
                telegram_session,
                confirmed_session_map,
                log_out_all_other_telegram_sessions,
            } => {
                commands::volume::revoke_device(
                    &volume,
                    installation_id,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    telegram_session,
                    log_out_all_other_telegram_sessions,
                    confirmed_session_map.as_deref(),
                )
                .await?;
            }
        },

        Commands::Group { action } => match action {
            GroupAction::Description { set } => {
                commands::group::description(set.as_deref()).await?;
            }
        },

        Commands::Volume { action } => match action {
            VolumeAction::Create {
                name,
                password_file,
                key_protection,
                group_name,
                group_description,
                extra_topics,
                no_hide,
            } => {
                commands::volume::create(
                    name,
                    password_file.as_deref(),
                    key_protection,
                    group_name,
                    group_description,
                    extra_topics.map(usize::from),
                    no_hide,
                )
                .await?;
            }
            VolumeAction::AddTopic {
                volume,
                count,
                password_file,
                recovery_file,
            } => {
                commands::volume::add_topic(
                    &volume,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    usize::from(count),
                )
                .await?;
            }
            VolumeAction::Repair {
                volume,
                password_file,
                recovery_file,
            } => {
                commands::volume::repair(
                    &volume,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            VolumeAction::Hide { volume } => {
                commands::volume::set_hidden(&volume, true).await?;
            }
            VolumeAction::Unhide { volume } => {
                commands::volume::set_hidden(&volume, false).await?;
            }
            VolumeAction::Seal {
                volume,
                password_file,
                recovery_file,
                yes,
            } => {
                commands::volume::seal(
                    &volume,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    yes,
                )
                .await?;
            }
            VolumeAction::Attach {
                group_topic,
                password_file,
                recovery_file,
                owner_public_key,
            } => {
                commands::volume::attach(
                    &group_topic,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    owner_public_key.as_deref(),
                )
                .await?;
            }
            VolumeAction::Mount {
                volume,
                mountpoint,
                allow_other,
                password_file,
                recovery_file,
                daemonize,
                tpm2,
                tang,
                tang_thumbprint,
                pkcs11_module,
                pkcs11_token_label,
                pkcs11_key_id,
                fido2,
            } => {
                let factor = commands::mfa::FactorSelect {
                    tpm2,
                    pcrs: None,
                    tang,
                    tang_thumbprint,
                    pkcs11_module,
                    pkcs11_token_label,
                    pkcs11_key_id,
                    fido2,
                    fido2_mode: None,
                    fido2_post_quantum: false,
                };
                do_mount(
                    volume,
                    mountpoint,
                    allow_other,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    daemonize,
                    factor,
                )
                .await?;
            }
            VolumeAction::Unmount { target } => {
                commands::volume::unmount(&target).await?;
            }
            VolumeAction::Restore {
                volume,
                snapshot_id,
                password_file,
                recovery_file,
                force,
                discard_journal,
            } => {
                commands::volume::restore(
                    &volume,
                    snapshot_id,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    force,
                    discard_journal,
                )
                .await?;
            }
            VolumeAction::Republish {
                volume,
                from_local_db: _,
                password_file,
                recovery_file,
                force,
                replace_newer_metadata,
            } => {
                commands::volume::republish(
                    &volume,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    force,
                    replace_newer_metadata,
                )
                .await?;
            }
            VolumeAction::Revert {
                volume,
                path,
                version,
                password_file,
                recovery_file,
            } => {
                commands::history::ensure_legacy_revert_only(&volume)?;
                commands::volume::revert(
                    &volume,
                    &path,
                    version,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            VolumeAction::ExportObjects {
                volume,
                out,
                password_file,
                recovery_file,
            } => {
                commands::volume::export_objects(
                    &volume,
                    &out,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            VolumeAction::List => {
                commands::volume::list().await?;
            }
            VolumeAction::Delete {
                volume,
                force,
                password_file,
                recovery_file,
                local_only,
            } => {
                commands::volume::delete(
                    &volume,
                    force,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    local_only,
                )
                .await?;
            }
            VolumeAction::Info { volume } => {
                commands::volume::info(&volume).await?;
            }
            VolumeAction::History {
                volume,
                path,
                password_file,
                recovery_file,
            } => {
                commands::history::run(
                    &volume,
                    path.as_deref(),
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            VolumeAction::RestoreVersion {
                volume,
                path,
                version_uuid,
                password_file,
                recovery_file,
            } => {
                commands::history::restore_version(
                    &volume,
                    &path,
                    &version_uuid,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            VolumeAction::HeldBack {
                volume,
                take,
                take_all,
                set_aside,
                password_file,
                recovery_file,
            } => {
                commands::volume::held_back(
                    &volume,
                    commands::volume::HeldBackChoice {
                        take: &take,
                        take_all,
                        set_aside: &set_aside,
                    },
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            VolumeAction::Quarantine {
                volume,
                ids,
                save_to,
                delete,
                yes,
                password_file,
                recovery_file,
            } => {
                commands::volume::quarantine(
                    &volume,
                    commands::volume::QuarantineChoice {
                        save_to: save_to.as_deref(),
                        only: &ids,
                        delete: &delete,
                        yes,
                    },
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )?;
            }
            VolumeAction::Diff {
                volume,
                version_a,
                version_b,
                password_file,
                recovery_file,
            } => {
                commands::history::diff(
                    &volume,
                    &version_a,
                    &version_b,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            VolumeAction::AddBot { volume, token_file } => {
                commands::volume::add_bot(&volume, &token_file).await?;
            }
            VolumeAction::CreateBots {
                volume,
                count,
                reuse,
            } => {
                commands::volume::create_bots(&volume, usize::from(count), reuse).await?;
            }
            VolumeAction::RemoveBot { volume, bot_id } => {
                commands::volume::remove_bot(&volume, &bot_id).await?;
            }
        },

        Commands::Configure => {
            commands::configure::run().await?;
        }

        Commands::Status => {
            commands::status::show().await?;
        }

        #[cfg(feature = "bot")]
        Commands::Bot { action } => match action {
            BotAction::Start {
                token,
                token_file,
                owner_id,
                role_store,
                api_url,
                api_token,
            } => {
                let token = match (token, token_file) {
                    (_, Some(path)) => commands::utils::read_password_input(Some(path.as_str()))
                        .context("read the bot token file")?,
                    (Some(token), None) => commands::utils::SecretString::new(token),
                    (None, None) => anyhow::bail!(
                        "a bot token is required: pass --token-file PATH (or set TEAGARDEN_BOT_TOKEN)"
                    ),
                };
                commands::bot::start(token.as_str(), owner_id, &role_store, &api_url, &api_token)
                    .await?;
            }
        },

        #[cfg(feature = "nzb")]
        Commands::Nzb { action } => match action {
            NzbAction::Download {
                nzb_file,
                server,
                port,
                ssl,
                username,
                password,
                password_file,
                connections,
                output_dir,
                dry_run,
            } => {
                let password = match (password, password_file) {
                    (_, Some(path)) => Some(
                        commands::utils::read_password_input(Some(path.as_str()))
                            .context("read the NZB password file")?
                            .as_str()
                            .to_owned(),
                    ),
                    (password, None) => password,
                };
                commands::nzb::download(
                    &nzb_file,
                    &server,
                    port,
                    ssl,
                    username.as_deref(),
                    password.as_deref(),
                    connections,
                    &output_dir,
                    dry_run,
                )
                .await?;
            }
        },

        #[cfg(feature = "share")]
        Commands::Share { action } => match action {
            ShareAction::Grant {
                volume,
                access,
                recipient_key,
                out,
                password_file,
                recovery_file,
            } => {
                commands::sharing::create_grant(
                    &volume,
                    &access,
                    &recipient_key,
                    &out,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            ShareAction::Import {
                grant,
                expected_fingerprint,
                passphrase_file,
            } => {
                commands::sharing::import_grant(
                    &grant,
                    &expected_fingerprint,
                    passphrase_file.as_deref(),
                )
                .await?;
            }
            #[cfg(feature = "share-roster")]
            ShareAction::Create {
                volume,
                user,
                access,
                recipient_key,
                password_file,
                recovery_file,
            } => {
                commands::sharing_roster::create_share(
                    &volume,
                    &user,
                    &access,
                    recipient_key.as_deref(),
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            #[cfg(feature = "share-roster")]
            ShareAction::List {
                volume,
                password_file,
                recovery_file,
            } => {
                commands::sharing_roster::list_shares(
                    &volume,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            #[cfg(feature = "share-roster")]
            ShareAction::Revoke {
                volume,
                user,
                password_file,
                recovery_file,
            } => {
                commands::sharing_roster::revoke_share(
                    &volume,
                    &user,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            #[cfg(feature = "share-roster")]
            ShareAction::Invite {
                volume,
                access,
                max_uses,
                expires_in,
                recipient_key,
                password_file,
                recovery_file,
            } => {
                commands::sharing_roster::create_invite(
                    &volume,
                    &access,
                    max_uses,
                    expires_in,
                    recipient_key.as_deref(),
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            #[cfg(feature = "share-roster")]
            ShareAction::Accept {
                invite_code,
                password_file,
                recovery_file,
            } => {
                commands::sharing_roster::accept_invite(
                    &invite_code,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            ShareAction::Key { action } => match action {
                ShareKeyAction::Generate => {
                    commands::sharing::key_generate().await?;
                }
                ShareKeyAction::Show => {
                    commands::sharing::key_show().await?;
                }
            },
        },

        Commands::Fstab { action } => match action {
            FstabAction::List => {
                commands::fstab::list().await?;
            }
            FstabAction::Add {
                volume,
                mountpoint,
                auto,
                allow_other,
                password_file,
            } => {
                commands::fstab::add(
                    &volume,
                    &mountpoint,
                    auto,
                    allow_other,
                    password_file.as_deref(),
                )
                .await?;
            }
            FstabAction::Remove { volume } => {
                commands::fstab::remove(&volume).await?;
            }
            FstabAction::MountAll => {
                commands::fstab::mount_all().await?;
            }
            FstabAction::UnmountAll => {
                commands::fstab::unmount_all().await?;
            }
        },

        Commands::Keyslot { action } => match action {
            #[cfg(feature = "slot-policy")]
            KeyslotAction::Setup {
                volume,
                tpm2,
                pcrs,
                tang,
                tang_thumbprint,
                pkcs11_module,
                pkcs11_token_label,
                pkcs11_key_id,
                fido2,
                fido2_mode,
                fido2_post_quantum,
                password_file,
                recovery_file,
                totp,
                hardware,
                sep,
            } => {
                let mut legacy = Vec::new();
                if totp {
                    legacy.push("--totp");
                }
                if hardware {
                    legacy.push("--hardware");
                }
                if sep {
                    legacy.push("--sep");
                }
                commands::keyslot_policy::setup(
                    &volume,
                    commands::keyslot_policy::SetupArgs {
                        sel: commands::mfa::FactorSelect {
                            tpm2,
                            pcrs,
                            tang,
                            tang_thumbprint,
                            pkcs11_module,
                            pkcs11_token_label,
                            pkcs11_key_id,
                            fido2,
                            fido2_mode,
                            fido2_post_quantum,
                        },
                        password_file,
                        recovery_file,
                        legacy,
                    },
                )
                .await?;
            }
            #[cfg(feature = "slot-policy")]
            KeyslotAction::Policy {
                volume,
                require,
                threshold,
                keep,
                pcrs,
                tang,
                tang_thumbprint,
                pkcs11_module,
                pkcs11_token_label,
                pkcs11_key_id,
                fido2_mode,
                fido2_post_quantum,
                new_password_file,
                password_file,
                recovery_file,
                yes,
            } => {
                commands::keyslot_policy::policy(
                    &volume,
                    commands::keyslot_policy::PolicyArgs {
                        require,
                        threshold,
                        keep,
                        sel: commands::mfa::FactorSelect {
                            tpm2: false,
                            pcrs,
                            tang,
                            tang_thumbprint,
                            pkcs11_module,
                            pkcs11_token_label,
                            pkcs11_key_id,
                            fido2: false,
                            fido2_mode,
                            fido2_post_quantum,
                        },
                        new_password_file,
                        password_file,
                        recovery_file,
                        yes,
                    },
                )
                .await?;
            }
            KeyslotAction::Status { volume } => {
                commands::mfa::status(&volume).await?;
            }
            KeyslotAction::Remove { volume, force } => {
                commands::mfa::remove(&volume, force).await?;
            }
            #[cfg(feature = "slot-policy")]
            KeyslotAction::Rotate {
                volume,
                slot,
                pcrs,
                tang,
                tang_thumbprint,
                pkcs11_module,
                pkcs11_token_label,
                pkcs11_key_id,
                fido2_mode,
                fido2_post_quantum,
                password_file,
                recovery_file,
            } => {
                commands::keyslot_policy::rotate(
                    &volume,
                    commands::keyslot_policy::RotateArgs {
                        slot,
                        sel: commands::mfa::FactorSelect {
                            tpm2: false,
                            pcrs,
                            tang,
                            tang_thumbprint,
                            pkcs11_module,
                            pkcs11_token_label,
                            pkcs11_key_id,
                            fido2: false,
                            fido2_mode,
                            fido2_post_quantum,
                        },
                        password_file,
                        recovery_file,
                    },
                )
                .await?;
            }
            KeyslotAction::Enroll {
                volume,
                tpm2,
                pcrs,
                tang,
                tang_thumbprint,
                pkcs11_module,
                pkcs11_token_label,
                pkcs11_key_id,
                fido2,
                fido2_mode,
                fido2_post_quantum,
                password_file,
                recovery_file,
            } => {
                let sel = commands::mfa::FactorSelect {
                    tpm2,
                    pcrs,
                    tang,
                    tang_thumbprint,
                    pkcs11_module,
                    pkcs11_token_label,
                    pkcs11_key_id,
                    fido2,
                    fido2_mode,
                    fido2_post_quantum,
                };
                commands::mfa::enroll(
                    &volume,
                    sel,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            KeyslotAction::EnrollPassword {
                volume,
                label,
                new_password_file,
                password_file,
                recovery_file,
            } => {
                commands::mfa::enroll_password(
                    &volume,
                    label.as_deref(),
                    new_password_file.as_deref(),
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            KeyslotAction::ReplaceRecovery {
                volume,
                password_file,
                recovery_file,
            } => {
                commands::mfa::replace_recovery(
                    &volume,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            KeyslotAction::Unlock {
                volume,
                password_file,
                recovery_file,
                tpm2,
                tang,
                tang_thumbprint,
                pkcs11_module,
                pkcs11_token_label,
                pkcs11_key_id,
                fido2,
            } => {
                let sel = commands::mfa::FactorSelect {
                    tpm2,
                    pcrs: None,
                    tang,
                    tang_thumbprint,
                    pkcs11_module,
                    pkcs11_token_label,
                    pkcs11_key_id,
                    fido2,
                    fido2_mode: None,
                    fido2_post_quantum: false,
                };
                commands::mfa::unlock(
                    &volume,
                    sel,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                )
                .await?;
            }
            KeyslotAction::RemoveSlot {
                volume,
                slot,
                password_file,
                recovery_file,
                tpm2,
                tang,
                tang_thumbprint,
                pkcs11_module,
                pkcs11_token_label,
                pkcs11_key_id,
                fido2,
                yes,
            } => {
                let sel = commands::mfa::FactorSelect {
                    tpm2,
                    pcrs: None,
                    tang,
                    tang_thumbprint,
                    pkcs11_module,
                    pkcs11_token_label,
                    pkcs11_key_id,
                    fido2,
                    fido2_mode: None,
                    fido2_post_quantum: false,
                };
                commands::mfa::remove_slot(
                    &volume,
                    slot,
                    sel,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    yes,
                )
                .await?;
            }
        },

        #[cfg(all(feature = "nfs", target_os = "linux"))]
        Commands::Nfs { action } => match action {
            NfsAction::Serve {
                volume,
                mountpoint,
                bind,
                export_path,
            } => {
                commands::nfs::serve(&volume, &mountpoint, &bind, &export_path).await?;
            }
        },

        #[cfg(all(feature = "s3", target_os = "linux"))]
        Commands::S3 { action } => match action {
            S3Action::Serve {
                volume,
                mountpoint,
                bind,
                access_key,
                secret_key,
                secret_key_file,
                region,
            } => {
                let secret_key = commands::s3::resolve_secret(
                    secret_key_file.as_deref(),
                    secret_key,
                    "--secret-key",
                    "S3 secret key",
                )?;
                commands::s3::serve(
                    &volume,
                    &mountpoint,
                    &bind,
                    &access_key,
                    &secret_key,
                    &region,
                )
                .await?;
            }
        },

        #[cfg(feature = "iscsi")]
        Commands::Iscsi { action } => match action {
            IscsiAction::Serve {
                image,
                size_gib,
                bind,
                target_iqn,
            } => {
                commands::iscsi::serve(&image, size_gib, &bind, &target_iqn).await?;
            }
        },

        #[cfg(feature = "dev")]
        Commands::Dev { action } => match action {
            DevAction::Create {
                name,
                size_gib,
                segment_mib,
                dir,
                password_file,
                group_name,
                group_description,
            } => {
                commands::dev::create(
                    &name,
                    size_gib,
                    segment_mib,
                    dir.as_deref(),
                    password_file.as_deref(),
                    group_name.as_deref(),
                    group_description.as_deref(),
                )
                .await?;
            }
            DevAction::List => {
                commands::dev::list().await?;
            }
            DevAction::Status {
                name,
                password_file,
            } => {
                commands::dev::status(&name, password_file.as_deref()).await?;
            }
            DevAction::Serve { action } => match action {
                DevServeAction::Nbd {
                    name,
                    bind,
                    password_file,
                } => {
                    commands::dev::serve_nbd(&name, &bind, password_file.as_deref()).await?;
                }
            },
            DevAction::Gc {
                name,
                password_file,
            } => {
                commands::dev::gc(&name, password_file.as_deref()).await?;
            }
            DevAction::Resize {
                name,
                size_gib,
                password_file,
            } => {
                commands::dev::resize(&name, size_gib, password_file.as_deref()).await?;
            }
            DevAction::Recover {
                name,
                head_msg_id,
                password_file,
            } => {
                commands::dev::recover(&name, head_msg_id, password_file.as_deref()).await?;
            }
            DevAction::Delete {
                name,
                password_file,
                force,
                local_only,
            } => {
                commands::dev::delete(&name, password_file.as_deref(), force, local_only).await?;
            }
        },

        // --- Restored commands (restore/api-services) ---------------------------
        #[cfg(feature = "deadman")]
        Commands::Deadman { action } => match action {
            DeadmanAction::Arm { volumes, all } => {
                commands::deadman::arm(&volumes, all).await?;
            }
            DeadmanAction::Disarm => {
                commands::deadman::disarm().await?;
            }
            DeadmanAction::Configure { config } => {
                commands::deadman::configure(&config).await?;
            }
            DeadmanAction::Status => {
                commands::deadman::status().await?;
            }
            DeadmanAction::Checkin => {
                commands::deadman::checkin().await?;
            }
            DeadmanAction::Audit => {
                commands::deadman::audit().await?;
            }
            DeadmanAction::TestFire => {
                commands::deadman::test_fire().await?;
            }
        },

        #[cfg(feature = "serve")]
        Commands::Serve {
            bind,
            unix_socket,
            token_file,
            api_token,
        } => {
            commands::serve::run(commands::serve::ServeOptions {
                bind,
                unix_socket,
                token_file,
                api_token,
            })
            .await?;
        }

        #[cfg(feature = "metrics")]
        Commands::Metrics { action } => match action {
            MetricsAction::Serve { bind } => {
                commands::metrics::serve(&bind).await?;
            }
        },
        // --- end of restored commands --------------------------------------------
        Commands::Completions { shell, install } => {
            if install {
                install_completions(shell)?;
            } else {
                clap_complete::generate(
                    shell,
                    &mut Cli::command(),
                    "teagarden",
                    &mut std::io::stdout(),
                );
            }
        }

        Commands::Decrypt {
            input,
            out,
            password_file,
            recovery_file,
            file_id,
            owner_public_key,
            include_unverified,
            volume,
        } => {
            commands::decrypt::run_with_volume(
                &input,
                out.as_deref(),
                password_file.as_deref(),
                recovery_file.as_deref(),
                file_id,
                owner_public_key.as_deref(),
                include_unverified,
                volume.as_deref(),
            )?;
        }

        Commands::Man => {
            print_man()?;
        }

        Commands::Key { action } => match action {
            KeyAction::Rotate {
                volume,
                password_file,
                recovery_file,
                #[cfg(feature = "key-rotation")]
                new_password_file,
                allow_visible_sizes,
            } => {
                #[cfg(not(feature = "key-rotation"))]
                let new_password_file: Option<String> = None;
                commands::key::rotate(
                    &volume,
                    password_file.as_deref(),
                    recovery_file.as_deref(),
                    new_password_file.as_deref(),
                    allow_visible_sizes,
                )
                .await?;
            }
            KeyAction::Export {
                volume,
                password_file,
                recovery_file,
            } => {
                commands::key::export(&volume, password_file.as_deref(), recovery_file.as_deref())
                    .await?;
            }
            KeyAction::Import { recovery_file } => {
                let sentence = commands::utils::read_recovery_sentence(Some(&recovery_file))?
                    .ok_or_else(|| anyhow::anyhow!("recovery sentence input is required"))?;
                commands::key::import(sentence.as_str()).await?;
            }
        },
    }

    Ok(())
}

/// Install shell completions to the user-local directory for the given shell.
fn install_completions(shell: clap_complete::Shell) -> anyhow::Result<()> {
    use clap_complete::Shell;

    let (dir, filename): (std::path::PathBuf, String) = match shell {
        Shell::Bash => (
            dirs::data_local_dir()
                .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".local/share"))
                .join("bash-completion")
                .join("completions"),
            "teagarden".to_string(),
        ),
        Shell::Zsh => (
            dirs::data_local_dir()
                .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".local/share"))
                .join("zsh")
                .join("site-functions"),
            "_teagarden".to_string(),
        ),
        Shell::Fish => (
            dirs::config_dir()
                .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".config"))
                .join("fish")
                .join("completions"),
            "teagarden.fish".to_string(),
        ),
        Shell::Elvish => (
            dirs::data_local_dir()
                .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".local/share"))
                .join("elvish")
                .join("lib"),
            "teagarden.elv".to_string(),
        ),
        Shell::PowerShell => (
            dirs::data_local_dir()
                .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".local/share"))
                .join("powershell")
                .join("completions"),
            "teagarden.ps1".to_string(),
        ),
        _ => anyhow::bail!("Unsupported shell for --install: {shell:?}"),
    };

    std::fs::create_dir_all(&dir)?;
    let dest = dir.join(&filename);

    let mut buf = Vec::new();
    clap_complete::generate(shell, &mut Cli::command(), "teagarden", &mut buf);

    std::fs::write(&dest, &buf)?;
    println!("Installed {} completions → {}", shell, dest.display());

    match shell {
        Shell::Bash => {
            println!();
            println!("Reload with:  source {}", dest.display());
            println!("Or restart your shell.");
        }
        Shell::Zsh => {
            println!();
            println!(
                "If {} is not on your fpath, add to ~/.zshrc:",
                dir.display()
            );
            println!("  fpath=({} $fpath)", dir.display());
            println!("  autoload -Uz compinit && compinit");
        }
        Shell::Fish => {
            println!("Completions will be available in new fish sessions.");
        }
        _ => {}
    }

    Ok(())
}

/// Render the man page in roff format to stdout.
fn print_man() -> anyhow::Result<()> {
    let cmd = Cli::command().version(env!("CARGO_PKG_VERSION"));
    let mut buf = Vec::new();

    clap_mangen::Man::new(cmd)
        .title("TeaGarden")
        .section("1")
        .date("2026")
        .source(format!("teagarden {}", env!("CARGO_PKG_VERSION")))
        .manual("TeaGarden Manual")
        .render(&mut buf)?;

    // Append hand-written sections after the auto-generated OPTIONS block.
    buf.extend_from_slice(ROFF_EXTRA.as_bytes());

    std::io::stdout().write_all(&buf)?;
    Ok(())
}

/// Extra roff sections appended after the clap-generated content.
const ROFF_EXTRA: &str = r#"
.SH TEAGARDEN.FSTAB
The file
.I ~/.config/teagarden/teagarden.fstab
is a TOML table describing volume mount points, analogous to
.BR fstab (5).
Each entry is a
.B [[mount]]
table with the following keys:
.TP
.B volume
Volume display name or UUID (required).
.TP
.B mountpoint
Path to the mount directory.
.B ~
is expanded to the home directory (required).
.TP
.B auto
Boolean.  When true the entry is a candidate for
.B fstab mount-all
and the systemd service installer (default: true).
.TP
.B allow_other
Boolean.  Passes the FUSE
.B allow_other
option.  Requires
.I user_allow_other
in
.I /etc/fuse.conf
(default: false).
.TP
.B password_file
Path to a file containing the volume password.  Required for non-interactive
mounts via
.B fstab mount-all
or the systemd service.

.PP
Example:
.PP
.RS
.nf
[[mount]]
volume = "ember pulses swiftly"
mountpoint = "~/vault"
auto = true
allow_other = false
password_file = "~/.config/teagarden/passwords/vault"
.fi
.RE

.SH ENVIRONMENT
.TP
.B TG_API_ID
Telegram application API ID obtained from
.IR https://my.telegram.org .
Can be set in
.I ~/.config/teagarden/.env
instead of the shell environment.
.TP
.B TG_API_HASH
Telegram application API hash from
.IR https://my.telegram.org .
Same loading rules as
.BR TG_API_ID .
.TP
.B TEAGARDEN_VOLUMES_DIR
Override the default volume storage directory.
Default:
.IR ~/.local/share/teagarden/volumes/ .

.SH FILES
.TP
.I ~/.config/teagarden/.env
Telegram API credentials (
.B TG_API_ID
and
.BR TG_API_HASH ).
Mode 600.  Created by
.B teagarden configure
or
.BR setup.sh .
.TP
.I ~/.config/teagarden/teagarden.session
Telegram session file.  Keep secret — anyone with this file can authenticate
as you.  Mode 600.
.TP
.I ~/.config/teagarden/teagarden.fstab
Volume mount table (TOML).  See the
.B TEAGARDEN.FSTAB
section above.
.TP
.I ~/.local/share/teagarden/volumes/<uuid>/
Per-volume directory named by UUID.
.TP
.I ~/.local/share/teagarden/volumes/<uuid>/volume.json
Volume configuration: display name, Telegram channel reference, KDF parameters,
and metadata snapshot message ID.  Does not contain keys.
.TP
.I ~/.local/share/teagarden/volumes/<uuid>/meta.db
Encrypted SQLite database storing the directory tree, file manifests, and block
pointers.  Encrypted with the volume meta key derived from the password.
.TP
.I /etc/fuse.conf
System FUSE configuration.  Uncomment
.B user_allow_other
to allow the
.B --allow-other
mount option.

.SH EXAMPLES
.PP
Initial setup:
.PP
.RS
.nf
./setup.sh
.fi
.RE
.PP
Create a volume and mount it interactively:
.PP
.RS
.nf
teagarden volume create
teagarden volume mount "ember pulses swiftly" ~/vault
.fi
.RE
.PP
Add to teagarden.fstab and set up a systemd user service for automatic mounting:
.PP
.RS
.nf
teagarden fstab add --volume "ember pulses swiftly" \\
    --mountpoint ~/vault \\
    --password-file ~/.config/teagarden/passwords/vault
./scripts/service-install.sh "ember pulses swiftly" ~/vault
.fi
.RE
.PP
Mount using the teagarden.fstab default mountpoint:
.PP
.RS
.nf
teagarden volume mount "ember pulses swiftly"
.fi
.RE
.PP
Install shell completions:
.PP
.RS
.nf
teagarden completions bash --install
teagarden completions zsh --install
teagarden completions fish --install
.fi
.RE
.PP
Install the man page:
.PP
.RS
.nf
teagarden man | gzip | sudo tee /usr/local/share/man/man1/teagarden.1.gz >/dev/null
sudo mandb
.fi
.RE

.SH SECURITY
All file data is split into fixed-size blocks, each encrypted individually
with ChaCha20-Poly1305 using a block key derived from the volume root key via
BLAKE3-HKDF.  Block filenames uploaded to Telegram are random hex strings with
common file extensions; the channel is private and contains no metadata that
reveals the filesystem structure.

The volume root key is never stored to disk.  It is derived on every mount from
the user password using Argon2id with memory-hard parameters.  The password
cannot be recovered from the stored volume configuration.

Telegram channel access is controlled by the Telegram account session.
The session file (
.IR ~/.config/teagarden/teagarden.session )
must be protected against unauthorized access.

.SH SEE ALSO
.BR fuse (8),
.BR fusermount3 (1),
.BR systemctl (1),
.BR secret-tool (1),
.BR fstab (5)

.SH BUGS
Report issues at:
.I https://github.com/arf-io/teagarden-fs/issues
"#;

#[cfg(test)]
mod offline_dispatch_tests {
    use super::{is_offline_decrypt_invocation, Cli};

    #[test]
    fn only_top_level_decrypt_skips_config_discovery() {
        assert!(is_offline_decrypt_invocation(&[
            "teagarden".into(),
            "decrypt".into(),
            "objects".into(),
        ]));
        assert!(is_offline_decrypt_invocation(&[
            "teagarden".into(),
            "--verbose".into(),
            "decrypt".into(),
            "objects".into(),
        ]));
        assert!(!is_offline_decrypt_invocation(&[
            "teagarden".into(),
            "volume".into(),
            "mount".into(),
        ]));
    }

    #[test]
    fn release_1_0_revoke_has_no_replacement_or_force_flags() {
        use clap::Parser;
        for flag in ["--new-password-file", "--force"] {
            let mut args = vec![
                "teagarden",
                "device",
                "revoke",
                "vault",
                "11111111-1111-1111-1111-111111111111",
                "--log-out-all-other-telegram-sessions",
                flag,
            ];
            if flag == "--new-password-file" {
                args.push("replacement");
            }
            assert!(
                Cli::try_parse_from(args).is_err(),
                "1.0 revoke must not expose {flag}"
            );
        }
        #[cfg(not(feature = "key-rotation"))]
        assert!(Cli::try_parse_from([
            "teagarden",
            "key",
            "rotate",
            "vault",
            "--new-password-file",
            "replacement"
        ])
        .is_err());
    }

    #[test]
    fn volume_create_takes_zero_to_three_extra_topics() {
        use crate::{Commands, VolumeAction};
        use clap::Parser;
        let extra = |args: &[&str]| -> Option<Option<u8>> {
            let mut argv = vec!["teagarden", "volume", "create"];
            argv.extend_from_slice(args);
            match Cli::try_parse_from(argv).ok()?.command? {
                Commands::Volume {
                    action: VolumeAction::Create { extra_topics, .. },
                } => Some(extra_topics),
                _ => None,
            }
        };
        assert_eq!(extra(&[]), Some(None), "omitted: a random one to three");
        for n in 0..=3u8 {
            assert_eq!(extra(&["--extra-topics", &n.to_string()]), Some(Some(n)));
        }
        assert_eq!(extra(&["--extra-topics", "4"]), None);
        assert_eq!(extra(&["--extra-topics", "-1"]), None);
        assert_eq!(extra(&["--extra-topics", "many"]), None);
    }

    /// `volume add-topic` takes one to three, `volume create` hides unless
    /// `--no-hide`, and `volume hide`, `unhide` and `repair` take a volume.
    #[test]
    fn the_topic_resilience_commands_parse_their_arguments() {
        use crate::{Commands, VolumeAction};
        use clap::Parser;
        let action = |args: &[&str]| -> Option<VolumeAction> {
            let mut argv = vec!["teagarden", "volume"];
            argv.extend_from_slice(args);
            match Cli::try_parse_from(argv).ok()?.command? {
                Commands::Volume { action } => Some(action),
                _ => None,
            }
        };
        let count = |args: &[&str]| match action(args) {
            Some(VolumeAction::AddTopic { count, volume, .. }) => Some((volume, count)),
            _ => None,
        };
        assert_eq!(count(&["add-topic", "v"]), Some(("v".into(), 1)));
        for n in 1..=3u8 {
            assert_eq!(
                count(&["add-topic", "v", "--count", &n.to_string()]),
                Some(("v".into(), n))
            );
        }
        for bad in ["0", "4", "-1", "many"] {
            assert_eq!(count(&["add-topic", "v", "--count", bad]), None, "{bad}");
        }
        let no_hide = |args: &[&str]| match action(args) {
            Some(VolumeAction::Create { no_hide, .. }) => Some(no_hide),
            _ => None,
        };
        assert_eq!(no_hide(&["create"]), Some(false));
        assert_eq!(no_hide(&["create", "--no-hide"]), Some(true));
        assert!(matches!(
            action(&["hide", "v"]),
            Some(VolumeAction::Hide { .. })
        ));
        assert!(matches!(
            action(&["unhide", "v"]),
            Some(VolumeAction::Unhide { .. })
        ));
        assert!(matches!(
            action(&["repair", "v"]),
            Some(VolumeAction::Repair { .. })
        ));
        assert!(action(&["repair"]).is_none(), "a volume is required");
    }

    #[test]
    fn a2_n2_decrypt_exposes_explicit_include_unverified_flag() {
        use crate::Commands;
        use clap::Parser;
        let cli = Cli::try_parse_from(["teagarden", "decrypt", "objects", "--include-unverified"])
            .unwrap();
        assert!(matches!(
            cli.command.unwrap(),
            Commands::Decrypt {
                include_unverified: true,
                ..
            }
        ));
        let cli = Cli::try_parse_from(["teagarden", "decrypt", "objects"]).unwrap();
        assert!(matches!(
            cli.command.unwrap(),
            Commands::Decrypt {
                include_unverified: false,
                ..
            }
        ));
    }

    #[test]
    fn a2_n4_upgrade_owner_command_is_removed() {
        use clap::{CommandFactory, Parser};
        assert!(Cli::try_parse_from(["teagarden", "volume", "upgrade-owner", "vault"]).is_err());
        let command = Cli::command();
        assert!(command
            .find_subcommand("volume")
            .unwrap()
            .find_subcommand("upgrade-owner")
            .is_none());
    }

    #[test]
    fn share_commands_follow_the_share_feature() {
        use clap::CommandFactory;

        let command = Cli::command();
        let share = command.find_subcommand("share");
        assert_eq!(share.is_some(), cfg!(feature = "share"), "share group");
        let Some(share) = share else {
            return;
        };
        for verb in ["grant", "import", "key"] {
            assert!(share.find_subcommand(verb).is_some(), "share {verb}");
        }
        // The roster verbs exist only in a `share-roster` build.
        for verb in ["create", "list", "revoke", "invite", "accept"] {
            assert_eq!(
                share.find_subcommand(verb).is_some(),
                cfg!(feature = "share-roster"),
                "share {verb}"
            );
        }
    }

    #[test]
    fn volume_history_accepts_an_optional_file_path() {
        use clap::Parser;

        assert!(
            Cli::try_parse_from(["teagarden", "volume", "history", "vault", "/docs/a.txt"]).is_ok()
        );
    }

    #[test]
    fn volume_restore_version_accepts_a_path_and_uuid_prefix() {
        use clap::Parser;

        assert!(Cli::try_parse_from([
            "teagarden",
            "volume",
            "restore-version",
            "vault",
            "/docs/a.txt",
            "abcd1234"
        ])
        .is_ok());
    }
}
