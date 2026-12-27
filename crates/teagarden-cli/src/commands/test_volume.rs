//! Password hashes that cost next to nothing, for volumes that the tests of this
//! crate set up for themselves.
//!
//! A volume keeps the strength of its password hash in its config, a key slot in
//! the slot, and every open runs a hash of that strength. The product always takes
//! 256 MiB and four passes, so a test that opens a volume a hundred times did
//! little else but hash. This module is compiled into the unit tests only, and the
//! switch for key slots only into builds with `test-util`, which no dependency of
//! the product asks for (`the_product_has_no_switch_for_cheap_hashes`).
//!
//! Full strength stays in the tests below, in the rotation with a crash in
//! `key.rs`, and in `volume.rs` for opening (`create_command_defaults_to_...`) and
//! for a new password (`key_rotate_command_rotates_root_...`).

use std::cell::Cell;
use std::path::Path;

use teagarden_core::crypto::{kdf, keys::Argon2Params};
use teagarden_core::volume::config::VolumeConfig;
use teagarden_core::volume::manager::{self, CreateVolumeResult};
use teagarden_mfa::kslot::Argon2Cost;

thread_local! {
    static CHEAP: Cell<bool> = const { Cell::new(false) };
}

/// Volumes and key slots that this thread creates from now on have a cheap hash.
pub(crate) fn cheap_hashes() {
    CHEAP.with(|cheap| cheap.set(true));
    Argon2Cost::cheap_slots_in_this_thread(true);
}

/// They have the hash of the product, whatever ran on this thread before.
pub(crate) fn full_hashes() {
    CHEAP.with(|cheap| cheap.set(false));
    Argon2Cost::cheap_slots_in_this_thread(false);
}

pub(crate) fn hashes_are_cheap() -> bool {
    CHEAP.with(Cell::get)
}

/// Fails unless the password of this volume is hashed as the product does it.
pub(crate) fn assert_full_strength(config: &VolumeConfig, base_dir: &Path) {
    if config.key_protection.is_none() {
        let cost = &config.kdf_params;
        let cost = (cost.memory_kib, cost.iterations, cost.parallelism);
        assert_eq!(cost, (262_144, 4, 4));
        assert_eq!(config.kdf_params.output_len, 32);
        return;
    }
    let vault = base_dir.join(teagarden_mfa::unlock::SLOT_VAULT_FILENAME);
    let vault = std::fs::read_to_string(vault).unwrap();
    let mut left = vec![serde_json::from_str::<serde_json::Value>(&vault).unwrap()];
    let mut slots = 0;
    while let Some(value) = left.pop() {
        if let Some(cost) = value.get("argon2") {
            let full = serde_json::json!({"m_kib": 262_144, "t": 4, "p": 4});
            assert_eq!(cost, &full);
            slots += 1;
        }
        match value {
            serde_json::Value::Object(members) => left.extend(members.into_values()),
            serde_json::Value::Array(items) => left.extend(items),
            _ => {}
        }
    }
    assert!(slots > 0, "no password slot in the vault");
}

/// Like [`manager::create_volume`] with the default block size, with a cheap hash.
pub(crate) fn create(
    name: &str,
    password: &[u8],
    volumes_dir: &Path,
    group_id: i64,
    group_access_hash: i64,
    topic_id: i64,
) -> CreateVolumeResult {
    let place = [group_id, group_access_hash, topic_id];
    create_at(Some(name), password, volumes_dir, place, None)
}

/// What `VolumeService::create` answers, for a volume with a cheap hash.
pub(crate) fn create_with_response(
    name: Option<&str>,
    password: &str,
    volumes_dir: &Path,
    place: [i64; 3],
    block_size: Option<u64>,
) -> teagarden_api::types::CreateVolumeResponse {
    let volume = create_at(name, password.as_bytes(), volumes_dir, place, block_size);
    teagarden_api::types::CreateVolumeResponse {
        volume_id: volume.config.volume_id.to_string(),
        display_name: volume.config.display_name,
    }
}

fn create_at(
    name: Option<&str>,
    password: &[u8],
    volumes_dir: &Path,
    [group_id, group_access_hash, topic_id]: [i64; 3],
    block_size: Option<u64>,
) -> CreateVolumeResult {
    // The master key and the anchor of its vault are replaced below.
    let mut volume = manager::prepare_volume_mk_rooted(
        name,
        &[0; 32],
        1,
        &[0; 32],
        volumes_dir,
        group_id,
        group_access_hash,
        topic_id,
        block_size,
    )
    .unwrap();
    volume.config.key_protection = None;
    volume.config.kdf_params = Argon2Params {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
        output_len: 32,
    };
    let root =
        kdf::derive_root_key(password, &volume.config.salt, &volume.config.kdf_params).unwrap();
    volume.hierarchy =
        kdf::derive_hierarchy_v1(root, &volume.config.salt, group_id, topic_id).unwrap();
    manager::restore_config_anchors(&mut volume.config, &volume.hierarchy);
    manager::commit_prepared_volume(volume).unwrap()
}

/// Nothing the product is built from turns on the switch for key slots, with any of
/// its own features. Only `[dev-dependencies]` do, and cargo leaves those out of a
/// build of the product.
#[test]
fn the_product_has_no_switch_for_cheap_hashes() {
    // Without the dependencies' own manifests, so that it needs no download of the
    // optional ones. Only a crate of this workspace can depend on teagarden-mfa.
    let out = std::process::Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .arg("--manifest-path")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let found: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let (mut in_tests, mut in_the_product) = (0, Vec::new());
    for package in found["packages"].as_array().unwrap() {
        let name = package["name"].as_str().unwrap();
        for dependency in package["dependencies"].as_array().unwrap() {
            let asks = |feature: &str| {
                let features = dependency["features"].as_array().unwrap();
                features.iter().any(|f| f == feature)
            };
            if dependency["name"] != "teagarden-mfa" || !asks("test-util") {
                continue;
            }
            if dependency["kind"] == "dev" {
                in_tests += 1;
            } else {
                in_the_product.push(format!("{name}: a dependency"));
            }
        }
        for (feature, enables) in package["features"].as_object().unwrap() {
            for enabled in enables.as_array().unwrap() {
                let enabled = enabled.as_str().unwrap();
                let own = name == "teagarden-mfa" && enabled == "test-util";
                let other = ["teagarden-mfa/test-util", "teagarden-mfa?/test-util"];
                if own || other.contains(&enabled) {
                    in_the_product.push(format!("{name}: feature {feature}"));
                }
            }
        }
    }
    assert!(in_the_product.is_empty(), "{in_the_product:?}");
    assert!(in_tests > 0, "looks at the wrong thing");
}

/// The tests that use [`create`] speak for real volumes only if nothing but the
/// hash is different, so a new field of the config has to show up here.
#[test]
fn a_test_volume_differs_from_a_real_one_only_in_its_hash() {
    let dir = tempfile::tempdir().unwrap();
    let real =
        manager::create_volume(Some("same"), b"pass-word-1", dir.path(), 9, 8, 7, None).unwrap();
    let cheap = create("same", b"pass-word-1", dir.path(), 9, 8, 7);

    assert_full_strength(&real.config, &real.paths.base_dir);

    let shape = |volume: &CreateVolumeResult| {
        let mut config = serde_json::to_value(&volume.config).unwrap();
        // Random or derived in every volume.
        for own in [
            "volume_id",
            "salt",
            "group_name",
            "sdo_author_device_id",
            "created_at",
            "password_verification_hash",
            "config_integrity",
        ] {
            let value = config.get_mut(own).unwrap_or_else(|| panic!("no {own}"));
            assert!(!value.is_null(), "{own} is set");
            *value = serde_json::Value::Null;
        }
        assert!(config["kdf_params"].take().is_object());
        config
    };
    assert_eq!(shape(&cheap), shape(&real));

    for volume in [&real, &cheap] {
        let id = volume.config.volume_id.to_string();
        let opened = manager::open_volume(&id, b"pass-word-1", dir.path()).unwrap();
        assert_eq!(
            opened.hierarchy.data.as_bytes(),
            volume.hierarchy.data.as_bytes()
        );
        assert!(manager::open_volume(&id, b"another-word", dir.path()).is_err());
    }
}
