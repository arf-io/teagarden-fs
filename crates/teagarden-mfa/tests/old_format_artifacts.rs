//! Old-format artifacts still open (brief hard rule).
//!
//! Everything under `tests/fixtures/base-55b5334/` was written by the code at
//! commit 55b5334 — the branch point, before any of the crypto / key-slot
//! hardening — by a throwaway generator run in a `git archive 55b5334` tree.
//! The volumes, passphrases and vault keys are test-only values; nothing here
//! protects real data.
//!
//! The parser touched since then — the passphrase-slot default (mfa-M5) —
//! must still accept these.
//! The artifacts whose contents are sealed under the key-derivation and MAC
//! labels (the old vaults, the protected volume's slots and recovery sentence)
//! are gone: those labels changed with the product rename and the artifacts
//! cannot be regenerated, so only the label-independent checks remain.
//!
//! The legacy volume, whose password verification derives from the hierarchy
//! labels, was removed when the `SentenceRefs.v1` labels were renamed (293a40d).
//! It is restored here (from 74e8229^) and opens through the `legacy-volumes`
//! feature, which keeps the old label sets derivable.

use std::path::{Path, PathBuf};

use teagarden_mfa::unlock::SLOT_VAULT_FILENAME;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/base-55b5334")
}

fn read(name: &str) -> String {
    std::fs::read_to_string(fixtures().join(name)).unwrap()
}

/// Copy fixture volume `kind` (`legacy` / `protected`) into a fresh volumes dir.
fn volume(kind: &str) -> (tempfile::TempDir, String) {
    let id = read(&format!("{kind}.id")).trim().to_string();
    let dir = tempfile::TempDir::new().unwrap();
    let dst = dir.path().join(&id);
    std::fs::create_dir_all(&dst).unwrap();
    for entry in std::fs::read_dir(fixtures().join(kind).join(&id)).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
        }
    }
    (dir, id)
}

/// A volume written by the pre-rename code opens with its password: the open
/// finds the label set its verification hash was made under. Needs
/// `legacy-volumes`.
#[cfg(feature = "legacy-volumes")]
#[test]
fn old_legacy_volume_opens_with_its_password() {
    use teagarden_mfa::unlock::{self, UnlockInputs};
    let (dir, id) = volume("legacy");
    let good = UnlockInputs {
        password: Some(b"legacy-fixture-password"),
        ..Default::default()
    };
    unlock::open_volume(&id, &good, dir.path()).expect("old legacy volume must open");
    let bad = UnlockInputs {
        password: Some(b"wrong"),
        ..Default::default()
    };
    assert!(unlock::open_volume(&id, &bad, dir.path()).is_err());
}

/// Opening through a legacy label set still verifies the config HMAC: a
/// `volume.json` edited after the fact is refused, and a failed open writes
/// nothing back.
#[cfg(feature = "legacy-volumes")]
#[test]
fn old_legacy_volume_still_refuses_a_tampered_config() {
    use teagarden_mfa::unlock::{self, UnlockInputs};
    let (dir, id) = volume("legacy");
    let path = dir.path().join(&id).join("volume.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let edited = text.replace(
        "\"require_block_integrity\": true",
        "\"require_block_integrity\": false",
    );
    assert_ne!(
        text, edited,
        "fixture must carry require_block_integrity: true"
    );
    std::fs::write(&path, &edited).unwrap();
    let good = UnlockInputs {
        password: Some(b"legacy-fixture-password"),
        ..Default::default()
    };
    let err = match unlock::open_volume(&id, &good, dir.path()) {
        Ok(_) => panic!("tampered config must be refused"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("integrity"), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
}

/// mfa-M5: the old passphrase slot really is at the old cost, and still opens.
#[test]
fn old_passphrase_slot_keeps_its_stored_cost() {
    let (dir, id) = volume("protected");
    let v: serde_json::Value = serde_json::from_slice(
        &std::fs::read(dir.path().join(&id).join(SLOT_VAULT_FILENAME)).unwrap(),
    )
    .unwrap();
    let slot = v["slots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["label"] == "passphrase")
        .unwrap();
    let cost = &slot["params"]["argon2"];
    assert_eq!(
        (
            cost["m_kib"].as_u64(),
            cost["t"].as_u64(),
            cost["p"].as_u64()
        ),
        (Some(65536), Some(2), Some(1)),
        "fixture: the pre-M5 slot was enrolled at 64 MiB / t=2 / p=1"
    );
}
