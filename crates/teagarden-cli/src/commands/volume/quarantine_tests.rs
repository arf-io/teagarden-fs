//! `volume quarantine` on saves in the format a mount leaves behind, made here
//! byte by byte: what 1.0.0 set aside has to stay readable.

use super::super::super::history::{COMMAND_OUTPUT, TEST_VOLUMES_DIR};
use super::super::multi_topic_tests::PASSWORD;
use super::super::topic_resilience_tests::{empty_fixture, Fixture};
use super::*;
use teagarden_core::crypto::{aead, keys::SymmetricKey};

const BLOCK: usize = 64 * 1024;

struct Volume {
    f: Fixture,
    out: tempfile::TempDir,
}

impl Drop for Volume {
    fn drop(&mut self) {
        TEST_VOLUMES_DIR.with(|dir| *dir.borrow_mut() = None);
        COMMAND_OUTPUT.with(|output| *output.borrow_mut() = None);
    }
}

impl Volume {
    async fn new() -> Self {
        let f = empty_fixture(0).await;
        TEST_VOLUMES_DIR.with(|dir| *dir.borrow_mut() = Some(f.volumes.path().to_path_buf()));
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("password"), PASSWORD).unwrap();
        Self { f, out }
    }

    /// Set aside a save of `content` for `path`, and return its id and folder.
    fn set_aside(&self, path: &str, content: &[u8]) -> (uuid::Uuid, PathBuf) {
        let key = sdo_outbox_key(&self.f.owner).unwrap();
        let (id, version) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let outbox = sdo_outbox_path(&self.f.owner);
        let spools = outbox.parent().unwrap().join("write-spools");
        let dir = spools.join("quarantine").join(id.to_string());
        std::fs::create_dir_all(&dir).unwrap();

        let mut material = key.as_bytes().to_vec();
        material.extend_from_slice(version.as_bytes());
        let label = "teagarden encrypted write spool payload v1";
        let payload = SymmetricKey::from_bytes(blake3::derive_key(label, &material));
        let mut wire = Vec::new();
        for (index, block) in content.chunks(BLOCK).enumerate() {
            let mut aad = b"teagarden.spool.block.v1".to_vec();
            aad.extend_from_slice(version.as_bytes());
            aad.extend_from_slice(&(index as u64).to_le_bytes());
            wire.extend(aead::encrypt(&payload, block, &aad).unwrap());
        }
        std::fs::write(dir.join(format!("{version}.spool")), wire).unwrap();

        let mut metadata =
            legacy_v2_logical_metadata(&teagarden_core::sdo::SdoObjectMetadata::test_fixture());
        metadata.path = Some(path.into());
        metadata.version_id = version;
        let no_hash = [0u8; 32];
        let intent = serde_json::json!({
            "payload_format": 1, "initialized": true, "inode": 2, "handle": 1,
            "spool": spools.join(format!("{version}.spool")), "metadata": metadata,
            "plan": null, "upload_id": 1, "publication_id": 2, "acknowledged": [],
            "confirmed": null, "file_hash": no_hash,
        });
        let aad = b"teagarden.write-spool.intent.v1";
        let intent = aead::encrypt(&key, &serde_json::to_vec(&intent).unwrap(), aad).unwrap();
        std::fs::write(dir.join(format!("{version}.intent")), intent).unwrap();
        std::fs::write(dir.join("reason.txt"), "no durability point reached").unwrap();
        (id, dir)
    }

    fn command(&self, choice: Choice<'_>) -> Result<String> {
        COMMAND_OUTPUT.with(|output| *output.borrow_mut() = None);
        let password = self.out.path().join("password");
        // Whoever is asked says no.
        quarantine_asking("multi", choice, password.to_str(), None, &|| Ok(false))?;
        Ok(COMMAND_OUTPUT.with(|output| output.borrow_mut().take().unwrap_or_default()))
    }

    fn count(&self) -> usize {
        set_aside_saves(&self.f.owner.paths.base_dir).unwrap().len()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_saves_are_listed_written_out_and_deleted_by_name_only() {
    let v = Volume::new().await;
    // As while the volume is mounted.
    let _mounted = manager::VolumeLock::acquire_exclusive(&v.f.owner.paths.base_dir).unwrap();
    let nothing = v.command(Choice::default()).unwrap();
    let base_dir = &v.f.owner.paths.base_dir;
    assert_eq!(
        status_line("multi", base_dir, std::time::SystemTime::now()),
        None
    );
    assert_eq!(nothing, "No interrupted saves are set aside.\n");

    let text: Vec<u8> = (0..150_000u32).map(|n| n as u8).collect();
    let (plan, plan_dir) = v.set_aside("work/plan.txt", &text);
    let (other, other_dir) = v.set_aside("work/plan.txt", b"another try");
    // The record of one is damaged. Its content is not.
    let intent = std::fs::read_dir(&other_dir)
        .unwrap()
        .map(|file| file.unwrap().path())
        .find(|file| file.extension().is_some_and(|e| e == "intent"))
        .unwrap();
    std::fs::write(intent, b"damaged").unwrap();
    assert_eq!(v.count(), 2);
    let in_three_days = std::time::SystemTime::now() + std::time::Duration::from_secs(73 * 3600);
    let status = status_line("multi", &v.f.owner.paths.base_dir, in_three_days).unwrap();
    assert!(
        status.contains("2 refused or interrupted saves in volume 'multi', ")
            && status.contains("KiB, the oldest 3 days old"),
        "{status}"
    );

    let list = v.command(Choice::default()).unwrap();
    let line = |id| list.lines().find(|line| line.contains(&short(id))).unwrap();
    assert!(line(&plan).contains("work/plan.txt"), "{list}");
    assert!(
        line(&plan).contains("no durability point reached"),
        "{list}"
    );
    assert!(line(&other).contains("name unreadable"), "{list}");

    let folder = v.out.path().join("rescued");
    let save_to = Choice {
        save_to: Some(&folder),
        ..Default::default()
    };
    let output = v.command(save_to).unwrap();
    assert!(output.contains("as far as it had been written"), "{output}");
    let rescued = folder.join(short(&plan)).join("plan.txt");
    assert_eq!(std::fs::read(&rescued).unwrap(), text);
    let content = folder.join(short(&other)).join("content");
    assert_eq!(std::fs::read(content).unwrap(), b"another try");
    // Once more: what is there is not written over.
    std::fs::write(&rescued, b"edited since").unwrap();
    let save_to = Choice {
        save_to: Some(&folder),
        ..Default::default()
    };
    let output = v.command(save_to).unwrap();
    assert_eq!(output.matches("not written").count(), 2, "{output}");
    assert_eq!(std::fs::read(&rescued).unwrap(), b"edited since");
    assert_eq!(v.count(), 2);

    // Deleting takes a name, and a yes.
    for (delete, yes) in [
        (vec!["ffffffffffff".into()], true),
        (vec![short(&plan)], false),
    ] {
        let choice = Choice {
            delete: &delete,
            yes,
            ..Default::default()
        };
        v.command(choice).unwrap_err();
        assert_eq!(v.count(), 2);
    }
    let choice = Choice {
        delete: &[short(&plan)],
        yes: true,
        ..Default::default()
    };
    v.command(choice).unwrap();
    assert!(!plan_dir.exists() && other_dir.exists());
}

/// Saves as 1.0.0 left them, with no word on whether they had been refused: ten are
/// named, the rest counted, and no name steers the terminal.
#[tokio::test(flavor = "multi_thread")]
async fn a_mount_names_ten_of_what_is_set_aside_and_no_name_steers_the_terminal() {
    let v = Volume::new().await;
    let base_dir = &v.f.owner.paths.base_dir;
    let key = sdo_outbox_key(&v.f.owner).unwrap();
    assert_eq!(at_mount("multi", base_dir, &key), None);

    let (odd, odd_dir) = v.set_aside("work/\u{1b}[2J\nodd\r.txt", b"odd");
    let text = at_mount("multi", base_dir, &key).unwrap();
    assert!(text.contains("1 save is set aside"), "{text}");
    assert!(text.contains(r"work/\u{1b}[2J\nodd\r.txt, "), "{text}");
    assert!(!text.contains(['\u{1b}', '\r']), "{text:?}");
    assert_eq!(text.lines().count(), 3, "{text}");
    let list = v.command(Choice::default()).unwrap();
    assert!(!list.contains(['\u{1b}', '\r']), "{list:?}");

    // Its content is gone, its record still names it.
    let content = std::fs::read_dir(&odd_dir)
        .unwrap()
        .map(|file| file.unwrap().path())
        .find(|file| file.extension().is_some_and(|e| e == "spool"))
        .unwrap();
    std::fs::remove_file(content).unwrap();
    let text = at_mount("multi", base_dir, &key).unwrap();
    let line = text
        .lines()
        .find(|line| line.contains(&short(&odd)))
        .unwrap();
    assert!(
        line.contains(r"odd\r.txt (its content is not in its folder)"),
        "{text}"
    );

    for n in 0..11 {
        v.set_aside(&format!("work/{n}.txt"), b"more");
    }
    let text = at_mount("multi", base_dir, &key).unwrap();
    assert!(text.contains("12 saves are set aside"), "{text}");
    let named = text.lines().filter(|line| line.contains(" on disk: "));
    assert_eq!(named.count(), 10, "{text}");
    assert!(text.contains("  and 2 more, see "), "{text}");
}
