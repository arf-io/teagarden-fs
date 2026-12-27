//! Roster verbs of `teagarden share`: `create`, `list`, `revoke`, `invite`,
//! `accept`. Compiled only with the `share-roster` cargo feature (off by default).
//!
//! These verbs keep records in the volume's local roster tables (the
//! `teagarden-store` sharing store). They are bookkeeping: they do not grant or
//! revoke cryptographic access. Real access is `share grant`, `share import`
//! and `share key` (see `sharing.rs`). Every command here says so when it runs.

use anyhow::{Context, Result};

use teagarden_core::crypto::mlkem::MlKemEncapsulationKey;
use teagarden_core::volume::manager;
use teagarden_sharing::access::ShareRecord;
use teagarden_sharing::invite::{derive_invite_hmac_key, Invite, InviteCode};
use teagarden_sharing::key_exchange::{unwrap_key, wrap_key_for_user, WrappedKey};
use teagarden_store::migrations::initialize_database;
use teagarden_store::opaque_schema::OpaqueSchema;
use teagarden_store::schema::logical_tables;
use teagarden_store::sharing_store::SharingStore;

use super::sharing::{current_username, load_identity_keypair, parse_access_level};
use super::utils;

/// Result of opening a volume for CLI sharing operations.
struct OpenVolumeDb {
    conn: rusqlite::Connection,
    schema: OpaqueSchema,
    meta_key: teagarden_core::crypto::keys::SymmetricKey,
    data_key: teagarden_core::crypto::keys::SymmetricKey,
    vol_id: String,
}

fn open_volume_db(
    volume: &str,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<OpenVolumeDb> {
    let volumes_dir = manager::default_volumes_dir();
    let volumes = manager::list_volumes(&volumes_dir).map_err(utils::core_err)?;

    let config = volumes
        .into_iter()
        .find(|v| v.volume_id.to_string() == volume || v.display_name == volume)
        .ok_or_else(|| anyhow::anyhow!("Volume '{volume}' not found"))?;

    // Key-protection aware (see utils::open_volume_any): sharing must work on
    // `--key-protection` volumes, not just legacy password ones.
    let result = utils::open_volume_any(
        &config.volume_id.to_string(),
        password_file,
        recovery_file,
        &volumes_dir,
    )?;

    let conn = rusqlite::Connection::open(&result.paths.db_path)
        .map_err(|e| anyhow::anyhow!("Failed to open database: {e}"))?;

    let schema = OpaqueSchema::new(result.hierarchy.schema.clone(), &logical_tables());
    initialize_database(&conn, &schema)
        .map_err(|e| anyhow::anyhow!("Failed to initialize database: {e}"))?;

    Ok(OpenVolumeDb {
        conn,
        schema,
        meta_key: result.hierarchy.meta.clone(),
        data_key: result.hierarchy.data.clone(),
        vol_id: config.volume_id.to_string(),
    })
}

/// Create a share for `user`, optionally wrapping the volume data key for them.
///
/// `recipient_key_hex` is the hex-encoded ML-KEM encapsulation key exported by
/// the recipient via `teagarden share key show`.  When provided, the volume data
/// key is wrapped with ML-KEM + XChaCha20-Poly1305 and stored in the share record
/// so the recipient can unwrap it with their decapsulation key.
pub async fn create_share(
    volume: &str,
    user: &str,
    access: &str,
    recipient_key_hex: Option<&str>,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<()> {
    let access_level = parse_access_level(access)?;
    let db = open_volume_db(volume, password_file, recovery_file)?;
    let store = SharingStore::new(&db.conn, &db.schema, &db.meta_key);

    // Wrap the data key if the recipient's public key was provided.
    let wrapped_key_bytes = match recipient_key_hex {
        None => Vec::new(),
        Some(hex_str) => {
            let ek_bytes = hex::decode(hex_str)
                .context("invalid recipient key: expected hex-encoded encapsulation key")?;
            let ek = MlKemEncapsulationKey(ek_bytes);
            let aad = format!("volume:{}", db.vol_id);
            let wrapped = wrap_key_for_user(&db.data_key, &ek, aad.as_bytes())
                .map_err(|e| anyhow::anyhow!("key wrapping failed: {e}"))?;
            wrapped
                .to_bytes()
                .map_err(|e| anyhow::anyhow!("failed to serialize wrapped key: {e}"))?
        }
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("System clock error: {e}"))?
        .as_secs() as i64;

    let share = ShareRecord {
        user_id: user.to_string(),
        telegram_user_id: 0,
        display_name: user.to_string(),
        access_level,
        wrapped_key: wrapped_key_bytes,
        granted_at: now,
        active: true,
    };

    store
        .insert_share(&db.vol_id, &share)
        .map_err(|e| anyhow::anyhow!("Failed to create share: {e}"))?;

    println!("Share created.");
    println!("  Volume:  {}", db.vol_id);
    println!("  User:    {user}");
    println!("  Access:  {access}");
    if recipient_key_hex.is_some() {
        println!("  Key:     wrapped with ML-KEM for recipient");
    } else {
        println!("  Key:     not wrapped (provide --recipient-key to enable key exchange)");
    }

    Ok(())
}

pub async fn list_shares(
    volume: &str,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<()> {
    let db = open_volume_db(volume, password_file, recovery_file)?;
    let store = SharingStore::new(&db.conn, &db.schema, &db.meta_key);

    let shares = store
        .list_shares(&db.vol_id)
        .map_err(|e| anyhow::anyhow!("Failed to list shares: {e}"))?;

    if shares.is_empty() {
        println!("No active shares for this volume.");
        return Ok(());
    }

    println!("{:<20}  {:<12}  {:<20}", "USER", "ACCESS", "GRANTED");
    println!("{}", "-".repeat(55));
    for s in &shares {
        let access = format!("{:?}", s.access_level);
        println!("{:<20}  {:<12}  {}", s.user_id, access, s.granted_at);
    }
    println!();
    println!("{} share(s) total.", shares.len());

    Ok(())
}

pub async fn revoke_share(
    volume: &str,
    user: &str,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<()> {
    let db = open_volume_db(volume, password_file, recovery_file)?;
    let store = SharingStore::new(&db.conn, &db.schema, &db.meta_key);

    store
        .revoke_share(user)
        .map_err(|e| anyhow::anyhow!("Failed to revoke share: {e}"))?;

    // Say what happened, not what a reader might hope happened. This marks a
    // local roster row inactive; it removes nobody's ability to decrypt. Printing
    // "access revoked" here would be a false safety statement.
    println!("Share record for '{user}' marked inactive in this volume's local roster.");
    println!();
    println!("This is bookkeeping only — it does NOT revoke access:");
    println!("  - anyone who already has the volume password or recovery file keeps full access");
    println!("  - any key material already shared with them still decrypts this volume's data");
    println!();
    println!("To actually cut off someone who already holds the volume key (password, recovery");
    println!("sentence, or a share grant), you must move the data to a NEW volume with a new root");
    println!("— `key rotate` does NOT evict them (its new epoch keys derive from the same root).");
    println!("If they used a separate Telegram account, also remove that account from the group.");

    Ok(())
}

pub async fn create_invite(
    volume: &str,
    access: &str,
    max_uses: Option<u32>,
    expires_hours: Option<u64>,
    recipient_key_hex: Option<&str>,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<()> {
    let access_level = parse_access_level(access)?;
    let db = open_volume_db(volume, password_file, recovery_file)?;
    let store = SharingStore::new(&db.conn, &db.schema, &db.meta_key);

    let expires_at = match expires_hours {
        Some(h) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| anyhow::anyhow!("System clock error: {e}"))?
                .as_secs() as i64;
            now + (h as i64 * 3600)
        }
        None => 0,
    };

    // Wrap the data key for the recipient if their public key was provided.
    let wrapped_key_bytes: Option<Vec<u8>> = match recipient_key_hex {
        None => None,
        Some(hex_str) => {
            let ek_bytes = hex::decode(hex_str)
                .context("invalid recipient key: expected hex-encoded encapsulation key")?;
            let ek = MlKemEncapsulationKey(ek_bytes);
            let aad = format!("volume:{}", db.vol_id);
            let wrapped = wrap_key_for_user(&db.data_key, &ek, aad.as_bytes())
                .map_err(|e| anyhow::anyhow!("key wrapping failed: {e}"))?;
            Some(
                wrapped
                    .to_bytes()
                    .map_err(|e| anyhow::anyhow!("failed to serialize wrapped key: {e}"))?,
            )
        }
    };

    let mut invite = Invite::new(
        db.vol_id.clone(),
        "owner".into(),
        access_level,
        expires_at,
        max_uses.unwrap_or(0),
    );
    invite.wrapped_key = wrapped_key_bytes;

    let invite_id = invite.invite_id.clone();
    store
        .insert_invite(&invite)
        .map_err(|e| anyhow::anyhow!("Failed to create invite: {e}"))?;

    // Build a signed invite code so the recipient cannot forge a code pointing
    // to an arbitrary volume_id.  The HMAC key is derived from the volume's
    // metadata key so it is volume-scoped and never travels with the invite.
    let hmac_key = derive_invite_hmac_key(db.meta_key.as_bytes());
    let code = InviteCode {
        invite_id: invite_id.clone(),
        volume_id: db.vol_id.clone(),
        hmac: Vec::new(),
    };
    let signed_code = code
        .sign(&hmac_key)
        .map_err(|e| anyhow::anyhow!("Failed to sign invite code: {e}"))?;
    let encoded = signed_code
        .encode()
        .map_err(|e| anyhow::anyhow!("Failed to encode invite code: {e}"))?;

    println!("Invite created.");
    println!("  Invite ID:   {invite_id}");
    println!("  Invite Code: {encoded}");
    println!("  Access:      {access}");
    if let Some(n) = max_uses {
        println!("  Max uses:  {n}");
    } else {
        println!("  Max uses:  unlimited");
    }
    if let Some(h) = expires_hours {
        println!("  Expires:   in {h} hours");
    } else {
        println!("  Expires:   never");
    }

    Ok(())
}

pub async fn accept_invite(
    invite_code: &str,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<()> {
    // Decode the invite code to get the volume_id and invite_id.
    // NOTE: at this point only the base64/JSON structure has been validated;
    // the volume_id and invite_id are UNTRUSTED until verify() succeeds below.
    let code =
        InviteCode::decode(invite_code).map_err(|e| anyhow::anyhow!("Invalid invite code: {e}"))?;

    // Open the target volume's DB — requires the password to derive the meta key.
    // We must open the volume before we can derive the HMAC key, but we have not
    // yet verified the code.  This ordering is unavoidable because the HMAC key
    // is volume-scoped.  If the volume_id is forged we will simply fail to find
    // the volume (or the user's password will be wrong), so the risk is bounded.
    let db = open_volume_db(&code.volume_id, password_file, recovery_file)?;

    // Verify the HMAC now that we have the volume's meta key.  This is the
    // integrity check that prevents an attacker from forging an invite code
    // pointing to an arbitrary volume_id or substituting a different invite_id.
    let hmac_key = derive_invite_hmac_key(db.meta_key.as_bytes());
    code.verify(&hmac_key)
        .map_err(|e| anyhow::anyhow!("Invite code integrity check failed: {e}"))?;
    let store = SharingStore::new(&db.conn, &db.schema, &db.meta_key);

    // Look the invite up WITHOUT consuming it yet. If it carries a wrapped
    // key, we must confirm we can actually unwrap it before burning a
    // (possibly single-use) redemption on an invite this identity can't use —
    // otherwise a wrong-key recipient permanently exhausts the invite while
    // gaining nothing, and the legitimate recipient has no way to retry.
    let peeked = store
        .get_invite(&code.invite_id)
        .map_err(|e| anyhow::anyhow!("Failed to look up invite: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("Invite not found."))?;

    let verified_key = match peeked.wrapped_key.as_ref().filter(|wk| !wk.is_empty()) {
        Some(wk_bytes) => {
            let (dk, _ek) = load_identity_keypair().map_err(|e| {
                anyhow::anyhow!(
                    "This invite carries a wrapped access key, but no local identity keypair \
                     exists ({e}).\n  Run `teagarden share key generate`, then ask the owner to \
                     re-create the invite for your public key (`teagarden share key show`)."
                )
            })?;
            let wrapped = WrappedKey::from_bytes(wk_bytes)
                .map_err(|e| anyhow::anyhow!("invalid wrapped key in invite: {e}"))?;
            let aad = format!("volume:{}", peeked.volume_id);
            unwrap_key(&wrapped, &dk, aad.as_bytes()).map_err(|e| {
                anyhow::anyhow!(
                    "This invite's wrapped access key cannot be decrypted with your local \
                     identity ({e}).\n  It was likely issued for a different public key. The \
                     invite has NOT been consumed — run `teagarden share key show` and ask the \
                     owner to re-create it for your key."
                )
            })?;
            true
        }
        None => false,
    };

    // Only now — after any wrapped key is confirmed to actually open — redeem
    // the invite (validates expiry, max_uses, revocation, and consumes it).
    let invite = store
        .use_invite(&code.invite_id)
        .map_err(|e| anyhow::anyhow!("Failed to redeem invite: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("Invite not found or already fully used."))?;

    let user = current_username();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("System clock error: {e}"))?
        .as_secs() as i64;

    let share = ShareRecord {
        user_id: user.clone(),
        telegram_user_id: 0,
        display_name: user.clone(),
        access_level: invite.access_level,
        wrapped_key: invite.wrapped_key.unwrap_or_default(),
        granted_at: now,
        active: true,
    };

    store
        .insert_share(&invite.volume_id, &share)
        .map_err(|e| anyhow::anyhow!("Failed to record share: {e}"))?;

    println!("Invite accepted — recorded in this volume's local roster.");
    println!("  Volume:  {}", invite.volume_id);
    println!("  User:    {user}");
    println!("  Access:  {:?}", invite.access_level);
    if verified_key {
        println!("  Key:     access key unwrapped and verified");
    } else {
        println!(
            "  Key:     none — this is bookkeeping only, it does NOT grant cryptographic access."
        );
        println!("           Use `teagarden share grant`/`share import` for real access.");
    }

    Ok(())
}
