use anyhow::{Context, Result};
use std::io::Write;
use std::path::PathBuf;

use teagarden_core::crypto::mlkem::{MlKemDecapsulationKey, MlKemEncapsulationKey};
use teagarden_core::volume::manager;
use teagarden_core::volume::shared::{SharedDerivation, SharedOrigin};
use teagarden_sharing::access::AccessLevel;
use teagarden_sharing::grant::{grant_artifact_fingerprint, SharedVolumeGrant};
use teagarden_sharing::key_exchange::UserKeyPair;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::utils;

/// Path to the user's identity keypair file.
fn identity_keypair_path() -> Result<PathBuf> {
    Ok(utils::config_dir()?.join("identity.keypair"))
}

/// Serialized identity keypair (DK bytes + EK bytes as hex in a JSON object).
#[derive(serde::Serialize, serde::Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredKeypair {
    dk: String,
    ek: String,
}

/// Generate and persist a new ML-KEM identity keypair.
pub async fn key_generate() -> Result<()> {
    let path = identity_keypair_path()?;

    if path.exists() {
        eprint!(
            "Identity keypair already exists at {}. Overwrite? [y/N] ",
            path.display()
        );
        std::io::stderr().flush()?;
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            println!("Cancelled.");
            return Ok(());
        }
    }

    let kp =
        UserKeyPair::generate().map_err(|e| anyhow::anyhow!("keypair generation failed: {e}"))?;

    let stored = StoredKeypair {
        dk: hex::encode(&kp.decapsulation_key.0),
        ek: hex::encode(&kp.encapsulation_key.0),
    };
    let json = Zeroizing::new(serde_json::to_string_pretty(&stored)?);

    if let Some(parent) = path.parent() {
        teagarden_core::fsutil::ensure_private_dir(parent)?;
    }

    // Write with restricted permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?
            .write_all(json.as_bytes())?;
    }
    #[cfg(not(unix))]
    std::fs::write(&path, json.as_bytes())?;

    println!("Identity keypair generated.");
    println!("  Path:       {}", path.display());
    println!();
    println!("Public encapsulation key (share this with volume owners):");
    println!("  {}", hex::encode(&kp.encapsulation_key.0));

    Ok(())
}

/// Load the local identity keypair from disk.
pub(super) fn load_identity_keypair() -> Result<(MlKemDecapsulationKey, MlKemEncapsulationKey)> {
    let path = identity_keypair_path()?;
    let json = Zeroizing::new(std::fs::read_to_string(&path).with_context(|| {
        format!(
            "identity keypair not found at {}; run `teagarden share key generate`",
            path.display()
        )
    })?);
    let stored: StoredKeypair =
        serde_json::from_str(json.as_str()).context("invalid identity keypair file")?;
    let dk_bytes = hex::decode(&stored.dk).context("invalid dk hex")?;
    let ek_bytes = hex::decode(&stored.ek).context("invalid ek hex")?;
    Ok((
        MlKemDecapsulationKey(dk_bytes),
        MlKemEncapsulationKey(ek_bytes),
    ))
}

/// Show the user's public encapsulation key.
pub async fn key_show() -> Result<()> {
    let (_, ek) = load_identity_keypair()?;
    println!("Public encapsulation key:");
    println!("  {}", hex::encode(&ek.0));
    println!();
    println!("Share this key with volume owners so they can wrap access keys for you.");
    Ok(())
}

pub fn parse_access_level(s: &str) -> Result<AccessLevel> {
    match s.to_lowercase().as_str() {
        "read-only" | "readonly" | "ro" => Ok(AccessLevel::ReadOnly),
        "read-write" | "readwrite" | "rw" => Ok(AccessLevel::ReadWrite),
        "admin" => Ok(AccessLevel::Admin),
        _ => anyhow::bail!("invalid access level '{s}'. Use: read-only, read-write, or admin"),
    }
}

/// The access level `share grant --access <ACCESS>` grants. Every share is
/// read-only in 1.0: TeaGarden has no design for two writers on one volume (a
/// writing share would publish into the owner's topic over the owner's
/// snapshots, and its `key rotate` would delete the owner's blocks), so any
/// other level is refused.
pub fn grant_access_level(access: &str) -> Result<AccessLevel> {
    match parse_access_level(access)? {
        AccessLevel::ReadOnly => Ok(AccessLevel::ReadOnly),
        other => anyhow::bail!(
            "refusing to grant '{}' access: every share is read-only in teagarden 1.0 (there is \
             no multi-writer design; a writing share would publish into your volume's Telegram \
             topic over your snapshots). Use `--access read-only` (the default). Nothing was \
             written.",
            other.as_str()
        ),
    }
}

/// The access level a share imported from a grant that names `granted` gets:
/// read-only, always, in 1.0; and the note `share import` prints when the
/// grant asked for more.
pub fn imported_access_level(granted: AccessLevel) -> (AccessLevel, Option<String>) {
    let note = (granted != AccessLevel::ReadOnly).then(|| {
        format!(
            "This grant says '{}' access; teagarden 1.0 has no multi-writer design, so the share \
             is imported read-only: it never writes into the owner's volume.",
            granted.as_str()
        )
    });
    (AccessLevel::ReadOnly, note)
}

/// Resolve a volume name-or-UUID to its UUID string.
fn resolve_volume_id(volume: &str, volumes_dir: &std::path::Path) -> Result<String> {
    let volumes = manager::list_volumes(volumes_dir).map_err(utils::core_err)?;
    volumes
        .into_iter()
        .find(|v| v.volume_id.to_string() == volume || v.display_name == volume)
        .map(|v| v.volume_id.to_string())
        .ok_or_else(|| anyhow::anyhow!("Volume '{volume}' not found"))
}

/// `share grant` — produce the real recipient-encrypted access capability.
///
/// Opens the volume with the OWNER's factor (so this needs the owner's
/// passphrase/recovery), then wraps the volume's hierarchy root to the
/// recipient's ML-KEM key and writes a grant artifact. The recipient opens it
/// with `share import` and their own identity key — no owner password crosses.
pub async fn create_grant(
    volume: &str,
    access: &str,
    recipient_key_hex: &str,
    out_path: &str,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<()> {
    let access_level = grant_access_level(access)?;
    let volumes_dir = manager::default_volumes_dir();
    let volume_id = resolve_volume_id(volume, &volumes_dir)?;

    let result = utils::open_volume_any(&volume_id, password_file, recovery_file, &volumes_dir)?;

    // Bootstrap precondition: the recipient rebuilds the filesystem from the
    // metadata snapshot on the channel. Without one, they would mount an empty
    // volume. A snapshot is published on unmount, so require the owner has
    // mounted+unmounted at least once.
    if result.config.metadata_snapshot_id.is_none() {
        anyhow::bail!(
            "This volume has no metadata snapshot on the channel yet, so a recipient would see an \
             empty filesystem.\n  Mount and then unmount it once (which publishes a snapshot), \
             then re-run `share grant`."
        );
    }

    let ek_bytes = hex::decode(recipient_key_hex.trim())
        .context("invalid recipient key: expected a hex-encoded ML-KEM encapsulation key")?;
    let recipient_ek = MlKemEncapsulationKey(ek_bytes);

    let grant = SharedVolumeGrant::seal(
        &result.config,
        &result.hierarchy.root,
        access_level,
        SharedDerivation::HierarchyRootV1,
        &current_username(),
        &recipient_ek,
    )
    .map_err(|e| anyhow::anyhow!("failed to seal grant: {e}"))?;

    let bytes = grant
        .to_bytes()
        .map_err(|e| anyhow::anyhow!("failed to serialize grant: {e}"))?;
    let fingerprint = grant_artifact_fingerprint(&bytes);
    write_private_file(std::path::Path::new(out_path), &bytes)?;

    println!("Grant written to {out_path}");
    println!(
        "  Volume:  {} ({})",
        result.config.display_name, result.config.volume_id
    );
    println!("  Access:  {}", access_level.as_str());
    println!("  Fingerprint: {fingerprint}");
    println!();
    println!(
        "Give this file to the recipient. They run:  teagarden share import {out_path} \\\n+         --expected-fingerprint {fingerprint}"
    );
    println!(
        "Give them the fingerprint over a separate authenticated channel; import requires it."
    );
    println!();
    println!("NOTE: this grant is a bearer capability for the volume's key. Anyone who holds it");
    println!("gains full cryptographic access; read-only is client-enforced, not a cryptographic");
    println!("barrier. The share shows this snapshot; it does not follow your newer ones until");
    println!("you grant again and the recipient re-imports.");
    println!("It CANNOT be revoked — `key rotate` does not evict a holder (the new epoch keys");
    println!("derive from the same root they hold). To cut someone off, move the data to a new");
    println!("volume they have no grant for.");
    if let Some(w) = password_rooted_grant_warning(&result.config) {
        println!();
        println!("{w}");
    }
    Ok(())
}

/// sharing-M1: the warning `share grant` prints for a password-rooted volume.
///
/// For such a volume the hierarchy root IS Argon2id(password, salt), and the
/// grant hands the recipient that root together with the salt and KDF params.
/// The recipient can therefore test password guesses offline at Argon2 speed —
/// a reused password is exposed. (Since grant v3 a third party holding only the
/// file cannot: the config's verification hash and HMAC are no longer shipped.)
/// A key-protected volume's root comes from a random master key, so this does
/// not apply to it.
fn password_rooted_grant_warning(
    config: &teagarden_core::volume::config::VolumeConfig,
) -> Option<&'static str> {
    config.key_protection.is_none().then_some(
        "WARNING: this volume is password-rooted. Its root is derived directly from your\n\
         password (Argon2id over the salt in this grant), so the RECIPIENT can try password\n\
         guesses offline against it. If this password is used anywhere else, it is at risk:\n\
         use a unique password, or share a key-protected volume (`volume create\n\
         --key-protection`), whose root comes from a random master key instead.",
    )
}

/// Removes a partly imported volume directory when dropped while armed.
struct RemovePartialVolume<'a>(Option<&'a std::path::Path>);

impl Drop for RemovePartialVolume<'_> {
    fn drop(&mut self) {
        if let Some(dir) = self.0 {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// `share import` — accept a grant and materialize the volume locally.
///
/// Unwraps the volume root with the recipient's identity key (no owner password),
/// after requiring the exact artifact fingerprint received through an
/// authenticated channel. Writes the owner's config verbatim, builds the
/// recipient's own factor vault around the root, and marks the volume shared —
/// so `volume mount` opens it.
pub async fn import_grant(
    grant_path: &str,
    expected_fingerprint: &str,
    passphrase_file: Option<&str>,
) -> Result<()> {
    let metadata = std::fs::metadata(grant_path)
        .with_context(|| format!("cannot inspect grant file '{grant_path}'"))?;
    if !metadata.is_file() {
        anyhow::bail!("grant path is not a regular file: {grant_path}");
    }
    const MAX_GRANT_BYTES: u64 = 1024 * 1024;
    if metadata.len() > MAX_GRANT_BYTES {
        anyhow::bail!(
            "grant file is {} bytes; refusing anything larger than {MAX_GRANT_BYTES} bytes",
            metadata.len()
        );
    }
    let bytes = std::fs::read(grant_path)
        .with_context(|| format!("cannot read grant file '{grant_path}'"))?;
    if bytes.len() as u64 > MAX_GRANT_BYTES {
        anyhow::bail!(
            "grant file changed while being read and exceeds {MAX_GRANT_BYTES} bytes; refusing it"
        );
    }
    let fingerprint = verify_grant_fingerprint(&bytes, expected_fingerprint)?;
    let grant = SharedVolumeGrant::from_bytes(&bytes)
        .map_err(|e| anyhow::anyhow!("invalid grant file: {e}"))?;

    let (dk, _ek) = load_identity_keypair()?;
    let root = grant.open_root(&dk).map_err(|e| {
        anyhow::anyhow!(
            "could not unwrap this grant with your identity key ({e}).\n  It may be addressed to a \
             different key — run `teagarden share key show` and ask the owner to re-issue it."
        )
    })?;

    let volumes_dir = manager::default_volumes_dir();
    let vol_id = grant.config.volume_id.to_string();
    let base_dir = volumes_dir.join(&vol_id);
    if base_dir.join("volume.json").exists() {
        anyhow::bail!(
            "a volume with id {vol_id} already exists locally; refusing to overwrite it. To \
             re-import a share (for example a new grant of the same volume), first remove your \
             local copy with `teagarden volume delete {vol_id} --local-only` (nothing on \
             Telegram is touched), then run `teagarden share import` again."
        );
    }
    teagarden_core::fsutil::ensure_private_dir(&volumes_dir)
        .with_context(|| format!("create volumes dir {}", volumes_dir.display()))?;
    std::fs::create_dir_all(&base_dir)
        .with_context(|| format!("create volume dir {}", base_dir.display()))?;
    // Every failure from here on (an early return, a `?`) removes the partial
    // volume directory; disarmed once the import succeeded.
    let mut partial = RemovePartialVolume(Some(&base_dir));

    // The read-only guard FIRST, before volume.json: a volume.json without it
    // is a writable volume that publishes into the owner's topic. Every share
    // is read-only in 1.0, whatever the grant says.
    let (access_level, access_note) = imported_access_level(grant.access_level);
    SharedOrigin {
        derivation: grant.derivation,
        access_level: access_level.as_str().into(),
        granted_by: grant.granted_by.clone(),
        volume_id: vol_id.clone(),
    }
    .save(&base_dir)
    .map_err(utils::core_err)?;

    // The owner's config: verbatim for a v2 grant; for v3 with the verification
    // hash and integrity HMAC recomputed from the unwrapped root (sharing-M1 —
    // they are not shipped, being offline password oracles).
    let config = match grant.recipient_config(&root) {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&base_dir);
            return Err(anyhow::anyhow!("invalid grant: {e}"));
        }
    };
    manager::write_shared_config(&config, &base_dir.join("volume.json"))
        .map_err(utils::core_err)?;

    // The recipient's NEW local passphrase protects their copy.
    let passphrase = match passphrase_file {
        Some(p) => utils::read_password_input(Some(p))?,
        None => {
            let p1 = utils::prompt_password("New local passphrase for your copy of this volume: ")?;
            let p2 = utils::prompt_password("Confirm passphrase: ")?;
            if p1.as_str() != p2.as_str() {
                // Clean up the partial materialization before bailing.
                let _ = std::fs::remove_dir_all(&base_dir);
                anyhow::bail!("passphrases did not match");
            }
            p1
        }
    };

    let setup = match teagarden_mfa::unlock::setup_shared_recipient(
        &base_dir,
        &root,
        passphrase.as_bytes(),
    ) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&base_dir);
            return Err(anyhow::anyhow!("failed to set up local vault: {e}"));
        }
    };

    // Self-check: prove the root actually opens this volume before declaring
    // success. If it fails, tear down rather than leave a broken volume.
    if let Err(e) = manager::open_volume_shared(&vol_id, &root, grant.derivation, &volumes_dir) {
        return Err(anyhow::anyhow!(
            "the shared root failed this volume's integrity self-check ({e}); nothing was installed"
        ));
    }
    partial.0 = None;

    println!(
        "Imported volume '{}' ({}).",
        grant.config.display_name, vol_id
    );
    println!("  Access:  {}", access_level.as_str());
    if let Some(note) = &access_note {
        println!("  {note}");
    }
    println!("  Fingerprint: {fingerprint} (verified)");
    println!("  Claimed grant creator: {}", grant.granted_by);
    println!("  Creator identity is trusted only through the authenticated fingerprint channel.");
    println!();
    println!("Write down this LOCAL recovery sentence — it (or your passphrase) opens your copy:");
    println!();
    println!("  {}", setup.recovery_sentence.as_str());
    println!();
    println!("Mount it with:  teagarden volume mount {vol_id} <mountpoint>");
    println!("(This is a read-only share; the mount will refuse writes. It shows the owner's");
    println!("snapshot this grant names, and does not follow the owner's newer ones: for those,");
    println!(
        "ask for a new grant, `teagarden volume delete {vol_id} --local-only`, and import it.)"
    );
    Ok(())
}

/// Write `data` to `path` at 0600.
fn write_private_file(path: &std::path::Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(path)
        .with_context(|| format!("cannot write '{}'", path.display()))?;
    f.write_all(data)
        .with_context(|| format!("cannot write '{}'", path.display()))?;
    Ok(())
}

fn verify_grant_fingerprint(bytes: &[u8], expected: &str) -> Result<String> {
    let expected = expected.trim();
    let valid_shape = expected.len() == 67
        && expected
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("b3:"))
        && expected[3..].bytes().all(|byte| byte.is_ascii_hexdigit());
    if !valid_shape {
        anyhow::bail!(
            "invalid grant fingerprint; expected b3: followed by exactly 64 hexadecimal digits"
        );
    }

    let actual = grant_artifact_fingerprint(bytes);
    if !actual.eq_ignore_ascii_case(expected) {
        anyhow::bail!(
            "grant fingerprint mismatch (expected {expected}, actual {actual}); refusing import"
        );
    }
    Ok(actual)
}

/// Return the current user's login name via the OS, not environment variables.
///
/// On Unix the passwd database is queried by real UID, which cannot be forged
/// by manipulating `$USER` or `$LOGNAME`.  On non-Unix platforms we fall back
/// to environment variables as a best-effort.
pub(super) fn current_username() -> String {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::getuid() };
        unsafe {
            let pw = libc::getpwuid(uid);
            if !pw.is_null() {
                let name = std::ffi::CStr::from_ptr((*pw).pw_name);
                if let Ok(s) = name.to_str() {
                    return s.to_string();
                }
            }
        }
        // Fallback: numeric UID string. This is only a local display claim; the
        // recipient authenticates the complete artifact via its out-of-band
        // fingerprint, not by trusting this string.
        format!("uid:{uid}")
    }
    #[cfg(not(unix))]
    {
        std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "unknown".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_access_level_read_only() {
        assert_eq!(
            parse_access_level("read-only").unwrap(),
            AccessLevel::ReadOnly
        );
        assert_eq!(
            parse_access_level("readonly").unwrap(),
            AccessLevel::ReadOnly
        );
        assert_eq!(parse_access_level("ro").unwrap(), AccessLevel::ReadOnly);
        assert_eq!(parse_access_level("RO").unwrap(), AccessLevel::ReadOnly);
    }

    #[test]
    fn parse_access_level_read_write() {
        assert_eq!(
            parse_access_level("read-write").unwrap(),
            AccessLevel::ReadWrite
        );
        assert_eq!(
            parse_access_level("readwrite").unwrap(),
            AccessLevel::ReadWrite
        );
        assert_eq!(parse_access_level("rw").unwrap(), AccessLevel::ReadWrite);
    }

    #[test]
    fn parse_access_level_admin() {
        assert_eq!(parse_access_level("admin").unwrap(), AccessLevel::Admin);
        assert_eq!(parse_access_level("ADMIN").unwrap(), AccessLevel::Admin);
    }

    /// Round 12: every share is read-only in 1.0. `share grant` grants only
    /// read-only; an imported grant that says more is imported read-only,
    /// with a note.
    #[test]
    fn every_share_is_read_only() {
        assert_eq!(
            grant_access_level("read-only").unwrap(),
            AccessLevel::ReadOnly
        );
        assert_eq!(grant_access_level("ro").unwrap(), AccessLevel::ReadOnly);
        for level in ["read-write", "rw", "admin"] {
            let e = grant_access_level(level).expect_err(level);
            assert!(format!("{e:#}").contains("read-only"), "{e:#}");
        }
        assert!(grant_access_level("owner").is_err());
        assert_eq!(
            imported_access_level(AccessLevel::ReadOnly),
            (AccessLevel::ReadOnly, None)
        );
        for level in [AccessLevel::ReadWrite, AccessLevel::Admin] {
            let (got, note) = imported_access_level(level);
            assert_eq!(got, AccessLevel::ReadOnly);
            assert!(note.unwrap().contains("imported read-only"));
        }
    }

    #[test]
    fn parse_access_level_invalid() {
        assert!(parse_access_level("owner").is_err());
        assert!(parse_access_level("").is_err());
        assert!(parse_access_level("r").is_err());
    }

    #[test]
    #[cfg(unix)]
    fn current_username_is_not_unknown() {
        let name = current_username();
        assert!(!name.is_empty());
        // Must be either a real name from the passwd database or "uid:N" — never
        // the generic "unknown" string that the old env-var fallback could return.
        assert_ne!(name, "unknown");
    }

    #[test]
    fn grant_fingerprint_verification_accepts_exact_artifact() {
        let bytes = b"exact grant bytes";
        let fingerprint = grant_artifact_fingerprint(bytes);
        assert_eq!(
            verify_grant_fingerprint(bytes, &fingerprint).unwrap(),
            fingerprint
        );
    }

    #[test]
    fn grant_fingerprint_verification_rejects_wrong_or_unlabelled_digest() {
        let bytes = b"exact grant bytes";
        let fingerprint = grant_artifact_fingerprint(bytes);
        assert!(verify_grant_fingerprint(b"different bytes", &fingerprint).is_err());
        assert!(verify_grant_fingerprint(bytes, &fingerprint[3..]).is_err());
    }
}
