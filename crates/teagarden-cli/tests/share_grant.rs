#![cfg(feature = "share")]
//! sharing-M1 through the shipped binary: `share grant` warns for a
//! password-rooted volume, the grant file carries neither config anchor, and
//! `share import` on a separate "machine" (isolated HOME + volumes dir)
//! materializes a volume.json identical to the owner's.
//!
//! Each side gets its own HOME / XDG_CONFIG_HOME and no Telegram credentials.

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use tempfile::TempDir;

struct Side {
    volumes: TempDir,
    home: TempDir,
}

impl Side {
    fn new() -> Self {
        Self {
            volumes: TempDir::new().unwrap(),
            home: TempDir::new().unwrap(),
        }
    }

    fn cli(&self) -> Command {
        Command::from_std(self.std_cli())
    }

    fn std_cli(&self) -> StdCommand {
        #[allow(deprecated)]
        let mut c = StdCommand::new(assert_cmd::cargo::cargo_bin("teagarden"));
        c.env("TEAGARDEN_VOLUMES_DIR", self.volumes.path())
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join(".config"))
            .env(
                "TEAGARDEN_CONFIG_DIR",
                self.home.path().join(".config").join("teagarden"),
            )
            .env("XDG_DATA_HOME", self.home.path().join(".local/share"))
            .env(
                "TEAGARDEN_SESSION_PATH",
                self.home.path().join("none.session"),
            )
            .env_remove("TG_API_ID")
            .env_remove("TG_API_HASH");
        c
    }

    fn file(&self, name: &str, contents: &str) -> PathBuf {
        let p = self.home.path().join(name);
        std::fs::write(&p, contents).unwrap();
        p
    }
}

fn stdout_of(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "command failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `share grant` refuses a volume that never published a metadata snapshot.
/// The snapshot id is excluded from the config HMAC (it changes on every
/// unmount), so a test can set it without a Telegram round-trip.
fn pretend_snapshot_published(volume_json: &Path) {
    let mut v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(volume_json).unwrap()).unwrap();
    v["metadata_snapshot_id"] = serde_json::json!(4242);
    std::fs::write(volume_json, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

fn recipient_key(recipient: &Side) -> String {
    recipient
        .cli()
        .args(["share", "key", "generate"])
        .assert()
        .success();
    let shown = stdout_of(recipient.cli().args(["share", "key", "show"]));
    shown
        .lines()
        .map(str::trim)
        .find(|l| l.len() > 64 && l.chars().all(|c| c.is_ascii_hexdigit()))
        .expect("encapsulation key in `share key show` output")
        .to_string()
}

fn grant_and_import(owner: &Side, id: &str, unlock: &[&str]) -> (String, serde_json::Value) {
    let (granted, imported, _recipient) = grant_and_import_keep(owner, id, unlock);
    (granted, imported)
}

/// [`grant_and_import`], also returning the recipient side (its directories
/// live as long as it does).
fn grant_and_import_keep(
    owner: &Side,
    id: &str,
    unlock: &[&str],
) -> (String, serde_json::Value, Side) {
    let recipient = Side::new();
    let ek = recipient_key(&recipient);
    let grant_path = owner.home.path().join("grant.tgci");
    let mut args = vec![
        "share",
        "grant",
        "--volume",
        id,
        "--access",
        "read-only",
        "--recipient-key",
        &ek,
        "--out",
        grant_path.to_str().unwrap(),
    ];
    args.extend_from_slice(unlock);
    let granted = stdout_of(owner.cli().args(&args));

    // The artifact anyone in transit can read carries neither anchor.
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&grant_path).unwrap()).unwrap();
    assert_eq!(artifact["version"], 3, "new grants are v3");
    assert!(artifact["config"]["password_verification_hash"].is_null());
    assert!(artifact["config"]["config_integrity"].is_null());

    let fingerprint = granted
        .split_whitespace()
        .find(|w| w.starts_with("b3:"))
        .expect("fingerprint in grant output")
        .to_string();
    let pass = recipient.file("local-pass.txt", "recipient-local-passphrase");
    recipient
        .cli()
        .args(["share", "import"])
        .arg(&grant_path)
        .args(["--expected-fingerprint", &fingerprint, "--passphrase-file"])
        .arg(&pass)
        .assert()
        .success();
    let imported: serde_json::Value = serde_json::from_slice(
        &std::fs::read(recipient.volumes.path().join(id).join("volume.json")).unwrap(),
    )
    .unwrap();
    (granted, imported, recipient)
}

/// `volume history` on an imported share never refuses it as "changed on disk"
/// and never creates a metadata database for it. Since the history rewrite,
/// history asks for Telegram credentials before it unlocks or rebuilds, so on
/// this offline "machine" it stops there; the pre-rewrite form of this test
/// expected the later "rebuilt from Telegram" message, which needs a network.
#[test]
fn history_on_an_imported_share_unlocks_then_asks_for_the_first_mount() {
    let owner = Side::new();
    let created = teagarden_core::volume::manager::create_volume(
        Some("shared-history"),
        b"owner-password-1",
        owner.volumes.path(),
        7,
        0,
        11,
        None,
    )
    .unwrap();
    let id = created.config.volume_id.to_string();
    pretend_snapshot_published(&created.paths.config_path);
    let pw = owner.file("pw.txt", "owner-password-1");
    let (_, _, recipient) =
        grant_and_import_keep(&owner, &id, &["--password-file", pw.to_str().unwrap()]);
    let local = recipient.home.path().join("local-pass.txt");
    let out = recipient
        .cli()
        .args(["volume", "history", &id, "--password-file"])
        .arg(&local)
        .output()
        .expect("run history");
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("history on the imported share: {}", stderr.trim());
    assert!(!out.status.success());
    assert!(!stderr.contains("changed on disk"), "{stderr}");
    assert!(
        stderr.contains("Telegram credentials are required"),
        "{stderr}"
    );
    assert!(!recipient
        .volumes
        .path()
        .join(&id)
        .join("metadata.db")
        .exists());
}

#[test]
fn password_rooted_grant_warns_and_v3_imports_identically() {
    let owner = Side::new();
    let created = teagarden_core::volume::manager::create_volume(
        Some("shared-legacy"),
        b"owner-password-1",
        owner.volumes.path(),
        7,
        0,
        11,
        None,
    )
    .unwrap();
    let id = created.config.volume_id.to_string();
    pretend_snapshot_published(&created.paths.config_path);
    let pw = owner.file("pw.txt", "owner-password-1");

    let (granted, imported) =
        grant_and_import(&owner, &id, &["--password-file", pw.to_str().unwrap()]);
    assert!(
        granted.contains("this volume is password-rooted"),
        "no password-rooted warning:\n{granted}"
    );
    assert!(granted.contains("offline"), "{granted}");

    let owners: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&created.paths.config_path).unwrap()).unwrap();
    assert_eq!(
        imported, owners,
        "the recipient's volume.json must equal the owner's (anchors recomputed exactly)"
    );
}

#[test]
fn key_protected_grant_does_not_warn() {
    let owner = Side::new();
    let pc = teagarden_mfa::unlock::create_protected_volume(
        Some("shared-k0b"),
        b"owner-passphrase-1",
        owner.volumes.path(),
        7,
        0,
        12,
        None,
    )
    .unwrap();
    let id = pc.created.config.volume_id.to_string();
    pretend_snapshot_published(&pc.created.paths.config_path);
    let rec = owner.file("rec.txt", pc.recovery_sentence.as_str());

    let (granted, imported) =
        grant_and_import(&owner, &id, &["--recovery-file", rec.to_str().unwrap()]);
    assert!(
        !granted.contains("password-rooted"),
        "a key-protected volume's root is random; no password warning:\n{granted}"
    );
    let owners: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&pc.created.paths.config_path).unwrap()).unwrap();
    assert_eq!(imported, owners);
}

/// The finished program hashes a new password with 256 MiB, four passes and four lanes.
/// Read from the key slot that it wrote. cargo builds the program here together with the
/// tests, and so with the switch for cheap hashes, which only a test can turn. To check a
/// build without it, start this test program directly, not through cargo, with
/// `CARGO_BIN_EXE_teagarden=PATH`.
#[test]
fn an_imported_share_has_a_password_hash_of_full_strength() {
    let owner = Side::new();
    let id = published_owner_volume(&owner, "full-strength");
    let pw = owner.file("pw.txt", "owner-password-1");
    let (_, _, recipient) =
        grant_and_import_keep(&owner, &id, &["--password-file", pw.to_str().unwrap()]);
    let vault = recipient
        .volumes
        .path()
        .join(&id)
        .join(teagarden_mfa::unlock::SLOT_VAULT_FILENAME);
    let vault: serde_json::Value = serde_json::from_slice(&std::fs::read(vault).unwrap()).unwrap();
    let slots = vault["slots"].as_array().unwrap();
    let slot = slots.iter().find(|s| s["label"] == "passphrase").unwrap();
    let mut left = vec![slot];
    let mut costs = Vec::new();
    while let Some(value) = left.pop() {
        costs.extend(value.get("argon2"));
        match value {
            serde_json::Value::Object(members) => left.extend(members.values()),
            serde_json::Value::Array(items) => left.extend(items),
            _ => {}
        }
    }
    println!("password slot written by the program: {costs:?}");
    assert_eq!(
        costs,
        [&serde_json::json!({"m_kib": 262_144, "t": 4, "p": 4})]
    );
}

/// A password-rooted owner volume with a (pretended) published snapshot.
fn published_owner_volume(owner: &Side, name: &str) -> String {
    let created = teagarden_core::volume::manager::create_volume(
        Some(name),
        b"owner-password-1",
        owner.volumes.path(),
        7,
        0,
        11,
        None,
    )
    .unwrap();
    pretend_snapshot_published(&created.paths.config_path);
    created.config.volume_id.to_string()
}

/// Round 12 (B3): every share is read-only in 1.0. `share grant` refuses
/// `--access read-write` and `--access admin` (writing nothing), and grants
/// read-only when no `--access` is given.
#[test]
fn share_grant_refuses_write_access_and_defaults_to_read_only() {
    let owner = Side::new();
    let id = published_owner_volume(&owner, "shared-ro");
    let pw = owner.file("pw.txt", "owner-password-1");
    let recipient = Side::new();
    let ek = recipient_key(&recipient);
    for level in ["read-write", "admin"] {
        let out_path = owner.home.path().join(format!("grant-{level}.tgci"));
        let out = owner
            .cli()
            .args(["share", "grant", "--volume", &id, "--access", level])
            .args(["--recipient-key", &ek, "--out"])
            .arg(&out_path)
            .arg("--password-file")
            .arg(&pw)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        eprintln!("share grant --access {level}: {}", stderr.trim());
        assert!(!out.status.success(), "--access {level} was granted");
        assert!(stderr.contains("read-only"), "{stderr}");
        assert!(!out_path.exists(), "--access {level} wrote a grant");
    }
    let out_path = owner.home.path().join("grant-default.tgci");
    let granted = stdout_of(
        owner
            .cli()
            .args(["share", "grant", "--volume", &id, "--recipient-key", &ek])
            .arg("--out")
            .arg(&out_path)
            .arg("--password-file")
            .arg(&pw),
    );
    assert!(granted.contains("Access:  read-only"), "{granted}");
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&out_path).unwrap()).unwrap();
    assert_eq!(artifact["access_level"], "ReadOnly", "{artifact}");
}

/// Round 12 (B3): a grant that says read-write (sealed by an earlier build)
/// is imported read-only, and the import says so.
#[test]
fn share_import_of_a_read_write_grant_imports_it_read_only() {
    use teagarden_core::crypto::mlkem::MlKemEncapsulationKey;
    use teagarden_core::volume::shared::SharedDerivation;
    use teagarden_sharing::access::AccessLevel;
    use teagarden_sharing::grant::{grant_artifact_fingerprint, SharedVolumeGrant};
    let owner = Side::new();
    let id = published_owner_volume(&owner, "shared-rw");
    let opened = teagarden_core::volume::manager::open_volume(
        &id,
        b"owner-password-1",
        owner.volumes.path(),
    )
    .unwrap();
    let recipient = Side::new();
    let ek = hex::decode(recipient_key(&recipient)).unwrap();
    let grant = SharedVolumeGrant::seal(
        &opened.config,
        &opened.hierarchy.root,
        AccessLevel::ReadWrite,
        SharedDerivation::HierarchyRootV1,
        "owner",
        &MlKemEncapsulationKey(ek),
    )
    .unwrap();
    let bytes = grant.to_bytes().unwrap();
    let grant_path = owner.home.path().join("rw.tgci");
    std::fs::write(&grant_path, &bytes).unwrap();
    let pass = recipient.file("local-pass.txt", "recipient-local-passphrase");
    let fingerprint = grant_artifact_fingerprint(&bytes);
    let out = stdout_of(
        recipient
            .cli()
            .args(["share", "import"])
            .arg(&grant_path)
            .args(["--expected-fingerprint", &fingerprint, "--passphrase-file"])
            .arg(&pass),
    );
    eprintln!("import of a read-write grant:\n{out}");
    assert!(out.contains("Access:  read-only"), "{out}");
    assert!(out.contains("imported read-only"), "{out}");
    let origin: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            recipient
                .volumes
                .path()
                .join(&id)
                .join("shared_origin.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(origin["access_level"], "read-only", "{origin}");
}

/// Round 12 (N3): the re-import procedure a share's refusals name works:
/// `share import` refuses a volume that exists and names it, `volume delete
/// --local-only` removes the share's local copy (no Telegram), and the
/// grant then imports again.
#[test]
fn a_share_is_re_imported_after_volume_delete_local_only() {
    let owner = Side::new();
    let id = published_owner_volume(&owner, "shared-again");
    let pw = owner.file("pw.txt", "owner-password-1");
    let (granted, _, recipient) =
        grant_and_import_keep(&owner, &id, &["--password-file", pw.to_str().unwrap()]);
    let fingerprint = granted
        .split_whitespace()
        .find(|w| w.starts_with("b3:"))
        .unwrap()
        .to_string();
    let grant_path = owner.home.path().join("grant.tgci");
    let pass = recipient.home.path().join("local-pass.txt");
    let import = |r: &Side| {
        r.cli()
            .args(["share", "import"])
            .arg(&grant_path)
            .args(["--expected-fingerprint", &fingerprint, "--passphrase-file"])
            .arg(&pass)
            .output()
            .unwrap()
    };
    let again = import(&recipient);
    assert!(!again.status.success(), "an existing share was overwritten");
    let stderr = String::from_utf8_lossy(&again.stderr);
    eprintln!("import over an existing share: {}", stderr.trim());
    assert!(stderr.contains("volume delete"), "{stderr}");
    assert!(stderr.contains("--local-only"), "{stderr}");
    stdout_of(
        recipient
            .cli()
            .args(["volume", "delete", &id, "--local-only", "--force"])
            .arg("--password-file")
            .arg(&pass),
    );
    assert!(!recipient.volumes.path().join(&id).exists());
    let out = import(&recipient);
    assert!(
        out.status.success(),
        "re-import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(recipient
        .volumes
        .path()
        .join(&id)
        .join("volume.json")
        .exists());
}

/// A read-only grant of the owner's volume `id` for a new recipient: the
/// recipient, the grant file and its fingerprint.
fn a_grant(owner: &Side, id: &str) -> (Side, PathBuf, String) {
    let recipient = Side::new();
    let ek = recipient_key(&recipient);
    let grant_path = owner.home.path().join("grant.tgci");
    let pw = owner.file("owner-pass.txt", "owner-password-1");
    let granted = stdout_of(owner.cli().args([
        "share",
        "grant",
        "--volume",
        id,
        "--recipient-key",
        &ek,
        "--out",
        grant_path.to_str().unwrap(),
        "--password-file",
        pw.to_str().unwrap(),
    ]));
    let fingerprint = granted
        .split_whitespace()
        .find(|w| w.starts_with("b3:"))
        .expect("fingerprint in grant output")
        .to_string();
    (recipient, grant_path, fingerprint)
}

/// Round 13 (A3): `share import` killed while it waits for the new local
/// passphrase leaves no volume without its read-only guard: whenever
/// volume.json is in the volume directory, shared_origin.json is too. (A
/// volume.json alone is a writable volume that publishes into the owner's
/// topic.)
#[test]
fn a_share_import_killed_at_the_passphrase_never_leaves_a_volume_without_its_guard() {
    let owner = Side::new();
    let id = published_owner_volume(&owner, "shared-kill");
    let (recipient, grant_path, fingerprint) = a_grant(&owner, &id);
    let base = recipient.volumes.path().join(&id);
    // The passphrase comes from stdin, which stays open and empty: the import
    // blocks reading it.
    let mut child = recipient
        .std_cli()
        .args(["share", "import"])
        .arg(&grant_path)
        .args([
            "--expected-fingerprint",
            &fingerprint,
            "--passphrase-file",
            "-",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !base.join("volume.json").exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "the import ended before writing volume.json"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "no volume.json in 60 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // Give it time to reach the blocking read, then kill it there.
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the import did not wait"
    );
    child.kill().unwrap();
    child.wait().unwrap();
    let mut left: Vec<String> = std::fs::read_dir(&base)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    eprintln!("share import killed at the passphrase left {left:?}");
    assert!(
        base.join("shared_origin.json").exists(),
        "volume.json without shared_origin.json: {left:?}"
    );
}

/// Round 13 (A3): a `share import` that fails after it created the volume
/// directory (here: the passphrase file cannot be read) removes the partial
/// directory, and exits non-zero.
#[test]
fn a_failed_share_import_removes_the_partial_volume() {
    let owner = Side::new();
    let id = published_owner_volume(&owner, "shared-fail");
    let (recipient, grant_path, fingerprint) = a_grant(&owner, &id);
    let missing = recipient.home.path().join("no-such-passphrase-file");
    let out = recipient
        .cli()
        .args(["share", "import"])
        .arg(&grant_path)
        .args(["--expected-fingerprint", &fingerprint, "--passphrase-file"])
        .arg(&missing)
        .output()
        .unwrap();
    eprintln!(
        "failed import: exit {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    assert!(!out.status.success());
    let base = recipient.volumes.path().join(&id);
    assert!(
        !base.exists(),
        "the partial volume directory was left: {:?}",
        std::fs::read_dir(&base).map(|d| d.map(|e| e.unwrap().file_name()).collect::<Vec<_>>())
    );
}
