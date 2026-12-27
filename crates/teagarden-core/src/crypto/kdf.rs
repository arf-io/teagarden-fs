use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

use crate::crypto::keys::{Argon2Params, EpochKey, KeyHierarchy, LabelSet, SymmetricKey, CURRENT};
use crate::error::{CoreError, Result};

/// Derive the root key from a password and salt using Argon2id.
pub fn derive_root_key(
    password: &[u8],
    salt: &[u8; 32],
    params: &Argon2Params,
) -> Result<SymmetricKey> {
    use argon2::{Algorithm, Argon2, Version};

    // core-L1: bounds-check before argon2 allocates anything or `output[..32]`.
    params.validate()?;

    let argon2 = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        argon2::Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Some(params.output_len),
        )
        .map_err(|e| CoreError::KeyDerivation(format!("argon2 params: {e}")))?,
    );

    let mut output = vec![0u8; params.output_len];
    argon2
        .hash_password_into(password, salt, &mut output)
        .map_err(|e| CoreError::KeyDerivation(format!("argon2: {e}")))?;

    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&output[..32]);
    output.zeroize();
    let key = SymmetricKey::from_bytes(key_bytes);
    key_bytes.zeroize();
    Ok(key)
}

/// Derive a child key from a parent key using HKDF-SHA256.
///
/// An optional salt provides additional domain separation between volumes
/// that might share a password. When `None`, HKDF uses a zero-filled salt
/// per RFC 5869, which is safe when IKM is already uniform.
pub fn hkdf_derive(parent: &SymmetricKey, info: &[u8]) -> Result<SymmetricKey> {
    hkdf_derive_with_salt(parent, info, None)
}

/// Derive a child key with an explicit salt (e.g., the volume salt).
pub fn hkdf_derive_with_salt(
    parent: &SymmetricKey,
    info: &[u8],
    salt: Option<&[u8]>,
) -> Result<SymmetricKey> {
    let hk = Hkdf::<Sha256>::new(salt, parent.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|e| CoreError::KeyDerivation(format!("hkdf: {e}")))?;
    let key = SymmetricKey::from_bytes(okm);
    okm.zeroize();
    Ok(key)
}

/// Derive the complete key hierarchy from a root key and volume salt.
///
/// The salt is passed to HKDF's extract step, providing additional
/// defense-in-depth against related-key scenarios across volumes.
/// Used for legacy (v0) volumes that were created before channel binding.
pub fn derive_hierarchy(root: SymmetricKey, salt: &[u8; 32]) -> Result<KeyHierarchy> {
    derive_hierarchy_raw(root, salt, &CURRENT)
}

/// Derive the complete key hierarchy, cryptographically bound to a specific
/// Telegram forum group **and** the volume's topic within it.
///
/// Both the shared `group_id` and the per-volume `topic_id` are appended to the
/// salt before the HKDF extract step, producing a completely distinct key
/// hierarchy for each (group, topic) pair even when the same password and random
/// salt are used. Because every volume lives in its own forum topic, binding the
/// topic id gives each volume a unique key hierarchy and prevents keys derived
/// for one volume's topic from decrypting another volume's data in the same
/// shared group (the T7 anti-substitution property).
pub fn derive_hierarchy_v1(
    root: SymmetricKey,
    salt: &[u8; 32],
    group_id: i64,
    topic_id: i64,
) -> Result<KeyHierarchy> {
    derive_hierarchy_v1_with(root, salt, group_id, topic_id, &CURRENT)
}

/// [`derive_hierarchy_v1`] under an explicit label set. New volumes use
/// [`CURRENT`]; the open path tries the legacy sets (`legacy-volumes`) to open
/// volumes written before the labels were renamed.
pub fn derive_hierarchy_v1_with(
    root: SymmetricKey,
    salt: &[u8; 32],
    group_id: i64,
    topic_id: i64,
    labels: &LabelSet,
) -> Result<KeyHierarchy> {
    let mut bound_salt = [0u8; 48];
    bound_salt[..32].copy_from_slice(salt);
    bound_salt[32..40].copy_from_slice(&group_id.to_le_bytes());
    bound_salt[40..48].copy_from_slice(&topic_id.to_le_bytes());
    derive_hierarchy_raw(root, &bound_salt, labels)
}

/// Derive the key hierarchy for a **MK-rooted** volume (K0b): the slot vault's
/// *random* 32-byte master key replaces the `Argon2id(password)` root of a legacy
/// volume, so the data/meta/integrity keys can only be reconstructed by unlocking
/// a factor that recovers the MK.
///
/// The MK is already uniform, so no Argon2 stretch is needed. It is first
/// domain-separated through one HKDF-Extract/Expand with a dedicated context —
/// so the master-key material is never used *verbatim* as HKDF IKM shared with
/// any other derivation — and the resulting root is then run through the exact
/// same `(group, topic)`-bound HKDF as [`derive_hierarchy_v1`]. Every
/// sub-key therefore binds to the volume's `(salt, group, topic)` identity
/// identically to a password-rooted volume; only the root differs.
///
/// **This derivation is frozen:** it defines the on-disk keys of every MK-rooted
/// volume ever created, so its context string and structure must never change.
pub fn derive_hierarchy_from_master_key(
    mk: &[u8; 32],
    salt: &[u8; 32],
    group_id: i64,
    topic_id: i64,
) -> Result<KeyHierarchy> {
    derive_hierarchy_from_master_key_with(mk, salt, group_id, topic_id, &CURRENT)
}

/// [`derive_hierarchy_from_master_key`] under an explicit label set (see
/// [`derive_hierarchy_v1_with`]).
pub fn derive_hierarchy_from_master_key_with(
    mk: &[u8; 32],
    salt: &[u8; 32],
    group_id: i64,
    topic_id: i64,
    labels: &LabelSet,
) -> Result<KeyHierarchy> {
    let mk_key = SymmetricKey::from_bytes(*mk);
    let root = hkdf_derive(&mk_key, labels.mk_root)?;
    derive_hierarchy_v1_with(root, salt, group_id, topic_id, labels)
}

fn derive_hierarchy_raw(
    root: SymmetricKey,
    salt: &[u8],
    labels: &LabelSet,
) -> Result<KeyHierarchy> {
    let data = hkdf_derive_with_salt(&root, labels.data, Some(salt))?;
    let meta = hkdf_derive_with_salt(&root, labels.meta, Some(salt))?;
    let schema = hkdf_derive_with_salt(&root, labels.schema, Some(salt))?;
    let integrity = hkdf_derive_with_salt(&root, labels.integrity, Some(salt))?;
    let wrapping = hkdf_derive_with_salt(&root, labels.wrapping, Some(salt))?;
    let block_id = hkdf_derive_with_salt(&root, labels.block_id, Some(salt))?;
    let filename = hkdf_derive_with_salt(&root, labels.filename, Some(salt))?;
    let manifest = hkdf_derive_with_salt(&root, labels.manifest, Some(salt))?;

    Ok(KeyHierarchy {
        root,
        data,
        meta,
        schema,
        integrity,
        wrapping,
        block_id,
        filename,
        manifest,
    })
}

/// Derive an epoch-scoped key from a parent key.
pub fn derive_epoch_key(parent: &SymmetricKey, epoch: u32) -> Result<EpochKey> {
    let info = format!("epoch:{epoch}");
    let key = hkdf_derive(parent, info.as_bytes())?;
    Ok(EpochKey { epoch, key })
}

#[cfg(test)]
mod tests {
    use super::*;

    // core-L1: `kdf_params` come from volume.json and are read BEFORE any
    // authentication, so they are attacker-controlled. They must be refused with
    // an Err — never a panic, never an allocation abort.

    fn params(
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        output_len: usize,
    ) -> Argon2Params {
        Argon2Params {
            memory_kib,
            iterations,
            parallelism,
            output_len,
        }
    }

    #[test]
    fn short_output_len_is_an_error_not_a_panic() {
        // output_len < 32 passes argon2's own check (min 4) and then panicked
        // slicing `&output[..32]`.
        let r = derive_root_key(b"pw", &[0x01; 32], &params(1024, 1, 1, 16));
        assert!(r.is_err(), "output_len 16 must be refused");
    }

    #[test]
    fn huge_memory_cost_is_an_error_not_an_abort() {
        // u32::MAX KiB = 4 TiB: argon2 accepts it and the allocation aborts the
        // whole process. It must be refused before any allocation.
        let r = derive_root_key(b"pw", &[0x01; 32], &params(u32::MAX, 1, 1, 32));
        assert!(r.is_err(), "4 TiB memory cost must be refused");
    }

    #[test]
    fn excessive_time_and_lane_costs_are_refused() {
        // A refusal is immediate; acceptance would run for hours, which is the bug.
        let t = derive_root_key(b"pw", &[0x01; 32], &params(1024, u32::MAX, 1, 32));
        assert!(t.is_err(), "iterations u32::MAX must be refused");
        let p = derive_root_key(b"pw", &[0x01; 32], &params(1024, 1, 0x00FF_FFFF, 32));
        assert!(p.is_err(), "parallelism 2^24-1 must be refused");
    }

    #[test]
    fn default_and_historic_params_still_validate() {
        // Every existing volume was created with Argon2Params::default(); it must
        // keep opening. 64 MiB/t=2/p=1 is the old passphrase-slot default, and the
        // low-cost params are what the test suites use.
        Argon2Params::default().validate().unwrap();
        params(65536, 2, 1, 32).validate().unwrap();
        params(65536, 3, 4, 32).validate().unwrap();
        params(1024, 1, 1, 32).validate().unwrap();
    }

    #[test]
    fn derive_root_key_deterministic() {
        let salt = [0x01; 32];
        let params = Argon2Params {
            memory_kib: 1024, // Low for tests
            iterations: 1,
            parallelism: 1,
            output_len: 32,
        };
        let k1 = derive_root_key(b"password", &salt, &params).unwrap();
        let k2 = derive_root_key(b"password", &salt, &params).unwrap();
        assert_eq!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn different_passwords_produce_different_keys() {
        let salt = [0x01; 32];
        let params = Argon2Params {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
            output_len: 32,
        };
        let k1 = derive_root_key(b"password1", &salt, &params).unwrap();
        let k2 = derive_root_key(b"password2", &salt, &params).unwrap();
        assert_ne!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn different_salts_produce_different_keys() {
        let params = Argon2Params {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
            output_len: 32,
        };
        let k1 = derive_root_key(b"password", &[0x01; 32], &params).unwrap();
        let k2 = derive_root_key(b"password", &[0x02; 32], &params).unwrap();
        assert_ne!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn hkdf_derive_deterministic() {
        let parent = SymmetricKey::from_bytes([0x42; 32]);
        let k1 = hkdf_derive(&parent, b"test-info").unwrap();
        let k2 = hkdf_derive(&parent, b"test-info").unwrap();
        assert_eq!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn hkdf_different_info_produces_different_keys() {
        let parent = SymmetricKey::from_bytes([0x42; 32]);
        let k1 = hkdf_derive(&parent, b"info-a").unwrap();
        let k2 = hkdf_derive(&parent, b"info-b").unwrap();
        assert_ne!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn derive_hierarchy_all_keys_distinct() {
        let root = SymmetricKey::from_bytes([0x42; 32]);
        let h = derive_hierarchy(root, &[0x01; 32]).unwrap();

        let keys: Vec<&[u8; 32]> = vec![
            h.root.as_bytes(),
            h.data.as_bytes(),
            h.meta.as_bytes(),
            h.schema.as_bytes(),
            h.integrity.as_bytes(),
            h.wrapping.as_bytes(),
            h.block_id.as_bytes(),
            h.filename.as_bytes(),
            h.manifest.as_bytes(),
        ];

        // Verify all keys are distinct
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                assert_ne!(keys[i], keys[j], "keys {i} and {j} should differ");
            }
        }
    }

    #[test]
    fn derive_hierarchy_v1_is_deterministic_and_topic_bound() {
        let salt = [0x07; 32];
        let group = 1_000_000_000_i64;

        // Same (group, topic) + same root → identical hierarchy.
        let a = derive_hierarchy_v1(SymmetricKey::from_bytes([0x42; 32]), &salt, group, 5).unwrap();
        let b = derive_hierarchy_v1(SymmetricKey::from_bytes([0x42; 32]), &salt, group, 5).unwrap();
        assert_eq!(a.data.as_bytes(), b.data.as_bytes());

        // Different TOPIC in the same group → completely distinct data key (this is
        // the per-volume anti-substitution property: one volume's keys can't read
        // another volume's topic).
        let c = derive_hierarchy_v1(SymmetricKey::from_bytes([0x42; 32]), &salt, group, 6).unwrap();
        assert_ne!(a.data.as_bytes(), c.data.as_bytes());
        assert_ne!(a.integrity.as_bytes(), c.integrity.as_bytes());

        // Different GROUP → also distinct.
        let d =
            derive_hierarchy_v1(SymmetricKey::from_bytes([0x42; 32]), &salt, group + 1, 5).unwrap();
        assert_ne!(a.data.as_bytes(), d.data.as_bytes());
    }

    #[test]
    fn derive_epoch_keys_distinct() {
        let parent = SymmetricKey::from_bytes([0x42; 32]);
        let e0 = derive_epoch_key(&parent, 0).unwrap();
        let e1 = derive_epoch_key(&parent, 1).unwrap();
        assert_ne!(e0.key.as_bytes(), e1.key.as_bytes());
        assert_eq!(e0.epoch, 0);
        assert_eq!(e1.epoch, 1);
    }

    #[test]
    fn epoch_key_derivation_deterministic() {
        let parent = SymmetricKey::from_bytes([0x42; 32]);
        let e0a = derive_epoch_key(&parent, 0).unwrap();
        let e0b = derive_epoch_key(&parent, 0).unwrap();
        assert_eq!(e0a.key.as_bytes(), e0b.key.as_bytes());
    }

    /// Known-answer test for every hierarchy subkey that 1.0 derives, under
    /// the `teagarden.v1:*` labels. Every expected value was computed with an
    /// independent HKDF-SHA256 implementation (Python `hmac`/`hashlib`, checked
    /// against RFC 5869 test case 1), which first reproduced the values this
    /// test held under the earlier labels. If this test fails, existing volumes
    /// no longer decrypt.
    #[test]
    fn hierarchy_kat() {
        fn check(tag: &str, h: &KeyHierarchy, expect: [(&str, &str); 9]) {
            let got = [
                ("root", h.root.as_bytes()),
                ("data", h.data.as_bytes()),
                ("meta", h.meta.as_bytes()),
                ("schema", h.schema.as_bytes()),
                ("integrity", h.integrity.as_bytes()),
                ("wrapping", h.wrapping.as_bytes()),
                ("block_id", h.block_id.as_bytes()),
                ("filename", h.filename.as_bytes()),
                ("manifest", h.manifest.as_bytes()),
            ];
            for ((name, bytes), (ename, ehex)) in got.iter().zip(expect.iter()) {
                assert_eq!(name, ename, "{tag}: KAT table out of order");
                assert_eq!(hex::encode(bytes), *ehex, "{tag}: {name} key changed");
            }
        }

        let v0 = derive_hierarchy(SymmetricKey::from_bytes([0x42; 32]), &[0x01; 32]).unwrap();
        check(
            "derive_hierarchy",
            &v0,
            [
                (
                    "root",
                    "4242424242424242424242424242424242424242424242424242424242424242",
                ),
                (
                    "data",
                    "d9ecab6e9ec5767531e71f3a5412003aedb90d3f0478d3d1b4cec7d0a2200bb1",
                ),
                (
                    "meta",
                    "dd6df5ae57f5ee71aecb91d6006b136f3342c451a88878e8b299ea98a917e263",
                ),
                (
                    "schema",
                    "b6577fc1353c03cd569204d5ac3256c14fecfdb4d02a72689823036b697244f3",
                ),
                (
                    "integrity",
                    "84870cb06eb9c749742573d5458fc0112db81a6363f42a52ec670b5151631e2f",
                ),
                (
                    "wrapping",
                    "866f05acef5da38c31ee1e101238a34df974650f9cc7a43565d3d64956caac5d",
                ),
                (
                    "block_id",
                    "43b0c18af94e5681929423e420460b8efac0d6f76a169c1e5ef5310f8f6f0495",
                ),
                (
                    "filename",
                    "a952541a79eec2f3ced6f66d836b70f12ebbf44af66f8c2a5562850662e5d10d",
                ),
                (
                    "manifest",
                    "c41a4e88a5d8ba42ac48f9a712bff89cee46b5b26d27e1a96af2daf7a6cf9f43",
                ),
            ],
        );

        let v1 = derive_hierarchy_v1(
            SymmetricKey::from_bytes([0x42; 32]),
            &[0x07; 32],
            1_000_000_000,
            5,
        )
        .unwrap();
        check(
            "derive_hierarchy_v1",
            &v1,
            [
                (
                    "root",
                    "4242424242424242424242424242424242424242424242424242424242424242",
                ),
                (
                    "data",
                    "2a2c7b01284ddea749f2e5553d93c05f400d7d6af6b029aa13c9500d5c0db54a",
                ),
                (
                    "meta",
                    "44b946e21d4e6c19bcd8e365cba89d5adcc892d0e9973884137d9a7106fbcb3f",
                ),
                (
                    "schema",
                    "9c7f602b3d8085917d87c90fc5113fb698a51d5df8676465464870ca20d81043",
                ),
                (
                    "integrity",
                    "55b63da67013a590f9c9ca3d8d79e116842eff83ae8590e851932b3c2932ecd1",
                ),
                (
                    "wrapping",
                    "741dfa2d6ded8cb23c13f63fcfcb1903301c76d8e3dc63fbb23ccd5f2b132789",
                ),
                (
                    "block_id",
                    "2b5c1c2c3270b9a87b97775a6d226d81a5de88d3e34ebe5f10d06c979b76d783",
                ),
                (
                    "filename",
                    "396521016cd4d686bfeec3a284b55abc43ece21ccde4b48ef1e42739dbd626b1",
                ),
                (
                    "manifest",
                    "d485fc50b05fa3092802719241cbbbbf1f1667bcb6f5cdcb67879896e981b748",
                ),
            ],
        );

        let mk = derive_hierarchy_from_master_key(&[0x5a; 32], &[0x07; 32], -1_001_234_567_890, 42)
            .unwrap();
        check(
            "derive_hierarchy_from_master_key",
            &mk,
            [
                (
                    "root",
                    "03197d063b7eab33dd695c5b94d9c91ca7d89ba6220b70ac9489b5ad06fefca9",
                ),
                (
                    "data",
                    "60062fd33175a52c389b81cb6899554f6e7c952ec8cfe621330c77ef2c9f9a7f",
                ),
                (
                    "meta",
                    "7fbb35b3f704cf7bfa647a31094a0245cda14fb1fe724fb7142ba21c2d1fd08e",
                ),
                (
                    "schema",
                    "4c38f997c90ff1019723d7f0255f29d2e4b921fc562f936e6acf5570ae82a7cc",
                ),
                (
                    "integrity",
                    "0ce770fcf0c2fda705ddef618e96d8ad7db5bde140d990b8d1de40ae543103c8",
                ),
                (
                    "wrapping",
                    "4e418c195e7d3da6cb122d29bb9966ea22cef99ff3b44f5d48e77afd915f1482",
                ),
                (
                    "block_id",
                    "1b3cee9b13600238fc6140d60d57c819d905c0be4a944ec54e0d5589fb0a2525",
                ),
                (
                    "filename",
                    "4df112469b09f8c8822ec05aadb4be059419df8277f7020a2537c2251ee5164f",
                ),
                (
                    "manifest",
                    "e68512177f51132ca5481def91fdff4e52ad9d58edb95ac1f18abcfb47c3ce03",
                ),
            ],
        );
    }

    /// Known-answer tests for the legacy label sets (`legacy-volumes`).
    ///
    /// `TGCRYPTFS` values are the 27 keys the tgcryptfs-era test pinned at
    /// 8af4a97^ (taken verbatim from there). `SENTENCE_REFS_RENAMED` values were
    /// computed with an independent HKDF-SHA256 script (Python `hmac`/`hashlib`)
    /// that first reproduced those 27 values. Order per case: root, data, meta,
    /// schema, integrity, wrapping, block_id, filename, manifest.
    #[cfg(feature = "legacy-volumes")]
    #[test]
    fn legacy_hierarchy_kat() {
        use crate::crypto::keys::legacy_labels::{SENTENCE_REFS_RENAMED, TGCRYPTFS};

        fn check(tag: &str, h: &KeyHierarchy, expect: [&str; 9]) {
            let got = [
                ("root", h.root.as_bytes()),
                ("data", h.data.as_bytes()),
                ("meta", h.meta.as_bytes()),
                ("schema", h.schema.as_bytes()),
                ("integrity", h.integrity.as_bytes()),
                ("wrapping", h.wrapping.as_bytes()),
                ("block_id", h.block_id.as_bytes()),
                ("filename", h.filename.as_bytes()),
                ("manifest", h.manifest.as_bytes()),
            ];
            for ((name, bytes), ehex) in got.iter().zip(expect.iter()) {
                assert_eq!(hex::encode(bytes), *ehex, "{tag}: {name} key changed");
            }
        }
        let root = || SymmetricKey::from_bytes([0x42; 32]);
        let cases: [(&LabelSet, [[&str; 9]; 3]); 2] = [
            (
                &TGCRYPTFS,
                [
                    [
                        "4242424242424242424242424242424242424242424242424242424242424242",
                        "032fbe13d4ec556a3279df9b7fec3b588558ea081b036fe7c20b989b0a67ea1a",
                        "a3b7afc96d71d25558d30feb4c6657dc27927303a4d7afa5486f26c9b46c6724",
                        "d1998e162ad1c328a2996e49fe38b2561d7c644db4d874148fb3e714cacb3eeb",
                        "f42aac8335f7669b0d20c224730e61eeffb5af2b5e7aed7e8044968cfb6ff203",
                        "08032cf0d3777b7e3ad6f760b4b6acd7a4f169a5f971ec83bc19c29c91133576",
                        "4953ba677f836067d7de10f2473f1a37cbb67053b37198aa8e5f9bf57e3539f1",
                        "65bf28d331c4ce91995c0020db5c422298dde7d206bf249a810d899981acb1f0",
                        "fbbef71f6756713bcf8793ce73a6b88ce048852395bb6f80b9dec2b712fa2667",
                    ],
                    [
                        "4242424242424242424242424242424242424242424242424242424242424242",
                        "230130d63b92a3ac18bf38b06b5d9ebebdfd8ce3891d37fdb6b9d4bcf1b72589",
                        "567df278fedccd2d481215a4b229274154f3fc164dcec150c1c544327b5cb77d",
                        "11cb144ea37cfd3526c92a8195b7fff1ee0f02df4e299b1cd0358fb6862ed406",
                        "e4b94944a6fbefb906346154f40420ef9226ede086294c2d31b0d6a3ce993620",
                        "91d0f83b0fb1e3eba4f2ad3da89f501318fcc25370954c16e69698889603c5ff",
                        "60504fabd981985ba18b05576c31f90e2f8ac3158283e18ba535ea6e22df3409",
                        "36c54d5b8a0a5c01fd5ca3110b17bdbdb5f41bfe8718be4ffb8662d348c037c4",
                        "6abd00275ff904fea9cce241f0a127a0183d9e21e4094706321af8a43ba4e9ad",
                    ],
                    [
                        "25a20718894c690dd33fb919e99437a9d38a6a0f2a37a050e1bdba4190f61066",
                        "20ef117485cc60f34b892512287ad612eaa59c52d47ec8970b23feeb4fecbfaa",
                        "b6dfdac47054abe4140876b2ffe5aec993e1cb898168b1a291e1e2ed4158f9ad",
                        "f54ae5d0bfc7e14c64394191c4ce17c1f38672561d1e339955c50af3c71df3ba",
                        "3f2e806e98c438aeae4028631c5d93067c35bcc52fba47e417c01d89161b08ff",
                        "3e79096d36cd5bdc542681478c7952ba41b543d327d31bb21cd11f541d922e33",
                        "c277d99877a017c765cfda360b08b76d5fd9a5057ce8e63ecfebd5a1fdf381eb",
                        "506c47f270af89c401874879e5f7aa9f1724859acd7a9a6394eadbdc5a066dea",
                        "e4dfbdccbfeeefdd486446c55a88e622ce15bb89309ee619518a71f02d6ac76d",
                    ],
                ],
            ),
            (
                &SENTENCE_REFS_RENAMED,
                [
                    [
                        "4242424242424242424242424242424242424242424242424242424242424242",
                        "032fbe13d4ec556a3279df9b7fec3b588558ea081b036fe7c20b989b0a67ea1a",
                        "a3b7afc96d71d25558d30feb4c6657dc27927303a4d7afa5486f26c9b46c6724",
                        "d1998e162ad1c328a2996e49fe38b2561d7c644db4d874148fb3e714cacb3eeb",
                        "f42aac8335f7669b0d20c224730e61eeffb5af2b5e7aed7e8044968cfb6ff203",
                        "08032cf0d3777b7e3ad6f760b4b6acd7a4f169a5f971ec83bc19c29c91133576",
                        "43b0c18af94e5681929423e420460b8efac0d6f76a169c1e5ef5310f8f6f0495",
                        "a952541a79eec2f3ced6f66d836b70f12ebbf44af66f8c2a5562850662e5d10d",
                        "c41a4e88a5d8ba42ac48f9a712bff89cee46b5b26d27e1a96af2daf7a6cf9f43",
                    ],
                    [
                        "4242424242424242424242424242424242424242424242424242424242424242",
                        "230130d63b92a3ac18bf38b06b5d9ebebdfd8ce3891d37fdb6b9d4bcf1b72589",
                        "567df278fedccd2d481215a4b229274154f3fc164dcec150c1c544327b5cb77d",
                        "11cb144ea37cfd3526c92a8195b7fff1ee0f02df4e299b1cd0358fb6862ed406",
                        "e4b94944a6fbefb906346154f40420ef9226ede086294c2d31b0d6a3ce993620",
                        "91d0f83b0fb1e3eba4f2ad3da89f501318fcc25370954c16e69698889603c5ff",
                        "2b5c1c2c3270b9a87b97775a6d226d81a5de88d3e34ebe5f10d06c979b76d783",
                        "396521016cd4d686bfeec3a284b55abc43ece21ccde4b48ef1e42739dbd626b1",
                        "d485fc50b05fa3092802719241cbbbbf1f1667bcb6f5cdcb67879896e981b748",
                    ],
                    [
                        "03197d063b7eab33dd695c5b94d9c91ca7d89ba6220b70ac9489b5ad06fefca9",
                        "975231a106897c5d375621b16ef7a461cf33b0b3f66aab3dde9e0ffbadb51b56",
                        "d005dd331b9d661c7e7a3ef39c872cc9fd2067a29065dbf8d5e72bdf34483b64",
                        "0472c07cf328b9f44a7fd537073c18f157955f988210c843e14f531506326ac5",
                        "5a3ffe9b7c34a5c337a04602211ad9c548653b525b4549901405e455f4981362",
                        "0421da57e0e9de60848949d27b5542f16e02328eaf4d3548984be6b46294801e",
                        "1b3cee9b13600238fc6140d60d57c819d905c0be4a944ec54e0d5589fb0a2525",
                        "4df112469b09f8c8822ec05aadb4be059419df8277f7020a2537c2251ee5164f",
                        "e68512177f51132ca5481def91fdff4e52ad9d58edb95ac1f18abcfb47c3ce03",
                    ],
                ],
            ),
        ];
        for (labels, [v0, v1, mk]) in cases {
            let tag = labels.name;
            check(
                tag,
                &derive_hierarchy_raw(root(), &[0x01; 32], labels).unwrap(),
                v0,
            );
            let salt = [0x07; 32];
            check(
                tag,
                &derive_hierarchy_v1_with(root(), &salt, 1_000_000_000, 5, labels).unwrap(),
                v1,
            );
            check(
                tag,
                &derive_hierarchy_from_master_key_with(
                    &[0x5a; 32],
                    &salt,
                    -1_001_234_567_890,
                    42,
                    labels,
                )
                .unwrap(),
                mk,
            );
        }
    }

    /// The legacy sets must really differ from the current one, or a "fallback"
    /// would be the same derivation tried twice. The two legacy sets share the
    /// five `SentenceRefs.v1` labels and differ in the block-id, filename and
    /// manifest labels; both differ from the current set in the five hierarchy keys.
    #[cfg(feature = "legacy-volumes")]
    #[test]
    fn legacy_label_sets_derive_different_hierarchies() {
        let salt = [0x07; 32];
        let sets = crate::crypto::keys::label_sets();
        assert_eq!(sets.len(), 3);
        let h: Vec<KeyHierarchy> = sets
            .iter()
            .map(|l| {
                derive_hierarchy_v1_with(SymmetricKey::from_bytes([0x42; 32]), &salt, 1, 2, l)
                    .unwrap()
            })
            .collect();
        for legacy in &h[1..] {
            assert_ne!(h[0].data.as_bytes(), legacy.data.as_bytes());
            assert_ne!(h[0].integrity.as_bytes(), legacy.integrity.as_bytes());
        }
        // The renamed-project set already used the current block-id label.
        assert_eq!(h[0].block_id.as_bytes(), h[1].block_id.as_bytes());
        assert_ne!(h[0].block_id.as_bytes(), h[2].block_id.as_bytes());
        assert_eq!(h[1].data.as_bytes(), h[2].data.as_bytes());
    }
}
