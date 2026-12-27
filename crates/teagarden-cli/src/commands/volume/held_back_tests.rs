//! A volume that a computer with 1.0.0 still writes to, over `MockTransport`:
//! what a mount shows and says, `volume held-back`, and an export.

use super::super::super::history::{COMMAND_OUTPUT, TEST_TRANSPORT, TEST_VOLUMES_DIR};
use super::super::multi_topic_tests::{mount_builder, PASSWORD};
use super::super::topic_resilience_tests::{empty_fixture, Fixture};
use super::*;
use teagarden_core::sdo::{SdoFileObjectV3, SdoKind};
use teagarden_telegram::mock::MockTransport;

/// The owner's computer, and the one that still runs 1.0.0.
pub(in crate::commands::volume) struct Volume {
    pub(in crate::commands::volume) f: Fixture,
    old: MockTransport,
    old_id: uuid::Uuid,
    clock: std::cell::Cell<u64>,
}

/// The commands under test ask these for the transport and the volume.
impl Drop for Volume {
    fn drop(&mut self) {
        TEST_TRANSPORT.with(|transport| *transport.borrow_mut() = None);
        TEST_VOLUMES_DIR.with(|dir| *dir.borrow_mut() = None);
        COMMAND_OUTPUT.with(|output| *output.borrow_mut() = None);
    }
}

#[derive(Clone, Copy)]
pub(in crate::commands::volume) enum Do<'a> {
    Save(&'a str),
    Folder,
    Delete,
}

impl Volume {
    pub(in crate::commands::volume) async fn new() -> Self {
        let f = empty_fixture(0).await;
        let old = f.mock.fork_session();
        let (group, access_hash, topic) = f.mock.channel_ref().unwrap();
        old.select_topic(group, access_hash, topic).unwrap();
        old.allow_plaintext_uploads(true);
        TEST_TRANSPORT.with(|transport| *transport.borrow_mut() = Some(f.mock.clone()));
        TEST_VOLUMES_DIR.with(|dir| *dir.borrow_mut() = Some(f.volumes.path().to_path_buf()));
        Self {
            f,
            old,
            old_id: uuid::Uuid::from_u128(0x0100),
            clock: std::cell::Cell::new(1_797_938_460_000),
        }
    }

    /// The other computer that is up to date.
    pub(in crate::commands::volume) async fn new_one(
        &self,
        path: &str,
        what: Do<'_>,
    ) -> uuid::Uuid {
        let author = uuid::Uuid::from_u128(0x0200);
        self.send(self.f.mock.as_ref(), author, path, what).await
    }

    async fn old_one(&self, path: &str, what: Do<'_>) -> uuid::Uuid {
        self.send(&self.old, self.old_id, path, what).await
    }

    /// Each save is newer than all before it, by its clock.
    pub(in crate::commands::volume) async fn send(
        &self,
        transport: &MockTransport,
        author: uuid::Uuid,
        path: &str,
        what: Do<'_>,
    ) -> uuid::Uuid {
        self.clock.set(self.clock.get() + 60_000);
        let mut metadata =
            legacy_v2_logical_metadata(&teagarden_core::sdo::SdoObjectMetadata::test_fixture());
        let (kind, content) = match what {
            Do::Save(content) => (SdoKind::File, content),
            Do::Folder => (SdoKind::Directory, ""),
            Do::Delete => (SdoKind::File, ""),
        };
        metadata.path = Some(path.into());
        metadata.kind = kind;
        metadata.deleted = matches!(what, Do::Delete);
        metadata.size = content.len() as u64;
        metadata.version_id = uuid::Uuid::new_v4();
        metadata.previous_version_id = None;
        metadata.file_id = uuid::Uuid::new_v4();
        metadata.author_device_id = author;
        metadata.clock_ms = self.clock.get();
        let id = metadata.version_id;
        let wire = SdoFileObjectV3::encode(
            self.f.owner.config.volume_id,
            0,
            &self.f.owner.hierarchy.meta,
            metadata,
            content.as_bytes(),
        )
        .unwrap();
        transport
            .upload_file_object(&wire, "teagarden-file-v3.tgf")
            .await
            .unwrap();
        id
    }

    /// Mount as the owner. The paths of `paths` that are there, with the content
    /// of the version that is current.
    pub(in crate::commands::volume) async fn mounted(
        &mut self,
        paths: &[&str],
    ) -> Vec<(String, String)> {
        let conn = open_sdo_mount_db(&mut self.f.owner).unwrap();
        let fs = mount_builder(&self.f.owner, conn);
        let (fs, _) = prepare_sdo_mount(self.f.mock.clone(), &self.f.owner, fs, None)
            .await
            .unwrap();
        let mut seen = Vec::new();
        for path in paths {
            let mut ino = Some(1);
            for name in path.split('/') {
                ino = ino
                    .and_then(|parent| fs.store().lookup(parent, name).unwrap())
                    .map(|inode| inode.ino);
            }
            if ino.is_some() {
                seen.push((path.to_string(), self.current_content(path).await));
            }
        }
        seen
    }

    async fn scan(&self) -> (HeaderDocument, SdoScanSummary) {
        let config = &self.f.owner.config;
        let (_, header, _) = discover_latest_header(
            self.f.mock.as_ref(),
            config.telegram_group_id,
            config.telegram_topic_id,
            &self.f.owner.hierarchy.integrity,
            config.sdo_owner_public_key.as_deref(),
        )
        .await
        .unwrap()
        .unwrap();
        let scan = scan_topic_sdo_objects(
            self.f.mock.as_ref(),
            header.group_id,
            header.topic_id,
            &header,
            &self.f.owner.hierarchy,
        )
        .await
        .unwrap();
        (header, scan)
    }

    async fn current_content(&self, path: &str) -> String {
        let (header, scan) = self.scan().await;
        let winner = scan.view.winner(path).unwrap();
        if winner.kind == SdoKind::Directory {
            return "(folder)".into();
        }
        let version = scan
            .records
            .iter()
            .find(|version| version.record.version_id == winner.version_id)
            .unwrap();
        let wire = self
            .f
            .mock
            .download_block(version.message_id)
            .await
            .unwrap();
        let key = &self.f.owner.hierarchy.meta;
        let object = SdoFileObjectV3::decode(&wire.data, header.volume_id, 0, key).unwrap();
        String::from_utf8(object.content).unwrap()
    }

    /// `teagarden volume held-back multi …`, and what it prints.
    async fn command(&self, choice: Choice<'_>) -> Result<String> {
        let password = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(password.path(), PASSWORD).unwrap();
        COMMAND_OUTPUT.with(|output| *output.borrow_mut() = None);
        let done = held_back("multi", choice, password.path().to_str(), None).await;
        done.map(|()| self.printed())
    }

    fn printed(&self) -> String {
        COMMAND_OUTPUT.with(|output| output.borrow_mut().take().unwrap_or_default())
    }

    fn waiting(&self) -> usize {
        waiting_count(&self.f.owner.paths.base_dir)
    }
}

pub(in crate::commands::volume) fn pairs(seen: &[(String, String)]) -> Vec<(&str, &str)> {
    seen.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn what_1_0_0_sends_is_kept_listed_and_can_be_taken_over() {
    let mut v = Volume::new().await;
    v.new_one("plan", Do::Save("plan, by the new one")).await;
    v.new_one("list", Do::Save("list, by the new one")).await;
    v.new_one("same", Do::Save("same")).await;
    let plan = v.old_one("plan", Do::Save("plan, by 1.0.0")).await;
    v.old_one("theirs", Do::Folder).await;
    v.old_one("theirs/deep", Do::Folder).await;
    let first = v.old_one("theirs/deep/file", Do::Save("first")).await;
    let file = v.old_one("theirs/deep/file", Do::Save("second")).await;
    let gone = v.old_one("list", Do::Delete).await;
    // These two change nothing, so nobody is asked about them.
    v.old_one("same", Do::Save("same")).await;
    v.old_one("never/there", Do::Delete).await;

    let paths = ["plan", "list", "same", "theirs", "theirs/deep/file"];
    let before = [
        ("plan", "plan, by the new one"),
        ("list", "list, by the new one"),
        ("same", "same"),
    ];
    assert_eq!(pairs(&v.mounted(&paths).await), before);
    // The plan, two folders, the file and the deletion.
    assert_eq!(v.waiting(), 5);

    let documents = v.f.mock.message_ids().len();
    let list = v.command(Choice::default()).await.unwrap();
    assert_eq!(list.matches("\n  ").count(), 5, "{list}");
    for (id, what, path) in [
        (plan, "saved", "plan, 14 bytes"),
        (file, "saved", "theirs/deep/file, 6 bytes"),
        (gone, "deleted", "list"),
    ] {
        let line = list.lines().find(|line| line.contains(&short(&id)));
        let line = line.unwrap_or_else(|| panic!("{path} is not in\n{list}"));
        assert!(line.contains(what) && line.contains(path), "{line}");
        assert!(line.contains(&short(&v.old_id)), "{line}");
        assert!(line.contains("2026-12-22 "), "{line}");
    }
    assert!(!list.contains(&short(&first)), "only the newest\n{list}");
    assert_eq!(
        v.f.mock.message_ids().len(),
        documents,
        "a list sends nothing"
    );

    // Taking over a deletion, or an id that is not there, does nothing.
    for id in [short(&gone), short(&first), String::new()] {
        let take = [id];
        let choice = Choice {
            take: &take,
            ..Default::default()
        };
        v.command(choice).await.unwrap_err();
    }
    assert_eq!(v.f.mock.message_ids().len(), documents);

    // One file: the folders above it come with it.
    let take = [short(&file)];
    let choice = Choice {
        take: &take,
        ..Default::default()
    };
    let output = v.command(choice).await.unwrap();
    assert!(output.contains("Took over 'theirs/deep/file'"), "{output}");
    assert_eq!(v.f.mock.message_ids().len(), documents + 3);
    assert_eq!(v.waiting(), 2);
    let after = [
        ("plan", "plan, by the new one"),
        ("list", "list, by the new one"),
        ("same", "same"),
        ("theirs", "(folder)"),
        ("theirs/deep/file", "second"),
    ];
    assert_eq!(pairs(&v.mounted(&paths).await), after);
    assert_eq!(v.waiting(), 2, "the plan and the deletion");

    // The rest, and the deletion set aside.
    let set_aside = [gone.to_string()];
    let choice = Choice {
        take_all: true,
        set_aside: &set_aside,
        ..Default::default()
    };
    let output = v.command(choice).await.unwrap();
    assert!(output.contains("Took over 'plan'"), "{output}");
    assert!(output.contains("Nothing is held back"), "{output}");
    let seen = v.mounted(&paths).await;
    assert_eq!(pairs(&seen)[..2], [("plan", "plan, by 1.0.0"), before[1]]);
    assert_eq!(v.waiting(), 0);
    let output = v.command(Choice::default()).await.unwrap();
    assert_eq!(output, "Nothing is held back.\n");

    // 1.0.0 goes on, and what it saves next is news again.
    v.old_one("plan", Do::Save("plan, once more")).await;
    let seen = v.mounted(&paths).await;
    assert_eq!(pairs(&seen)[0], ("plan", "plan, by 1.0.0"));
    assert_eq!(v.waiting(), 1);
}

/// Taking over must not hide what is there: a file does not replace a folder,
/// nor the other way round. The others are still taken over.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_is_not_put_over_a_folder_nor_a_folder_over_a_file() {
    let mut v = Volume::new().await;
    v.new_one("a", Do::Folder).await;
    v.new_one("a/inside", Do::Save("inside")).await;
    v.new_one("b", Do::Save("b")).await;
    v.old_one("a", Do::Save("a file")).await;
    v.old_one("b", Do::Folder).await;
    v.old_one("b/inside", Do::Save("inside b")).await;
    v.old_one("c", Do::Save("c")).await;
    let choice = Choice {
        take_all: true,
        ..Default::default()
    };
    let output = v.command(choice).await.unwrap();
    assert_eq!(output.matches("Not taken over").count(), 3, "{output}");
    assert!(
        output.contains("'b' is a file in the volume now"),
        "{output}"
    );
    assert_eq!(v.waiting(), 3);
    assert_eq!(
        pairs(&v.mounted(&["a", "a/inside", "b", "b/inside", "c"]).await),
        [
            ("a", "(folder)"),
            ("a/inside", "inside"),
            ("b", "b"),
            ("c", "c")
        ]
    );
}

/// Without the folder records of 1.0.0, the folders above a file are made.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_that_was_deleted_comes_back_with_the_file_taken_over() {
    let mut v = Volume::new().await;
    v.new_one("work", Do::Folder).await;
    v.new_one("work/plan", Do::Save("plan")).await;
    v.new_one("work/plan", Do::Delete).await;
    v.new_one("work", Do::Delete).await;
    v.old_one("work/plan", Do::Save("plan, by 1.0.0")).await;
    assert!(v.mounted(&["work", "work/plan"]).await.is_empty());
    assert_eq!(v.waiting(), 1);
    let choice = Choice {
        take_all: true,
        ..Default::default()
    };
    v.command(choice).await.unwrap();
    assert_eq!(
        pairs(&v.mounted(&["work", "work/plan"]).await),
        [("work", "(folder)"), ("work/plan", "plan, by 1.0.0")]
    );
}

/// `restore-version` had the same gap: a file restored into a folder that is gone was
/// published and shown nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_restored_from_a_deleted_folder_brings_the_folder_back() {
    let mut v = Volume::new().await;
    v.new_one("work", Do::Folder).await;
    v.new_one("work/deep", Do::Folder).await;
    let plan = v.new_one("work/deep/plan", Do::Save("plan")).await;
    for path in ["work/deep/plan", "work/deep", "work"] {
        v.new_one(path, Do::Delete).await;
    }
    v.new_one("file", Do::Save("file")).await;
    let paths = ["work", "work/deep", "work/deep/plan", "file"];
    assert_eq!(pairs(&v.mounted(&paths).await), [("file", "file")]);
    let password = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(password.path(), PASSWORD).unwrap();
    let restore = |path: &'static str| {
        let (password, plan) = (password.path().to_str().unwrap(), plan.to_string());
        async move {
            let password = Some(password);
            super::super::super::history::restore_version("multi", path, &plan, password, None)
                .await
        }
    };
    restore("/work/deep/plan").await.unwrap();
    let shown = [
        ("work", "(folder)"),
        ("work/deep", "(folder)"),
        ("work/deep/plan", "plan"),
        ("file", "file"),
    ];
    assert_eq!(pairs(&v.mounted(&paths).await), shown);
    // Not below a file, and not over a folder: either would hide something. And no
    // folder for a path that is refused.
    let documents = v.f.mock.message_ids().len();
    for path in ["file/plan", "work/deep", "new/../plan"] {
        restore(path).await.unwrap_err();
    }
    assert_eq!(v.f.mock.message_ids().len(), documents);
    assert_eq!(pairs(&v.mounted(&paths).await), shown);
}

/// What comes while the volume is mounted is noted for `status` as well.
#[tokio::test(flavor = "multi_thread")]
async fn news_during_a_mount_are_noted() {
    let v = Volume::new().await;
    v.new_one("plan", Do::Save("plan")).await;
    let (header, scan) = v.scan().await;
    let tell = tell_at_mount(&v.f.owner, &header, &scan).unwrap();
    assert_eq!(v.waiting(), 0);
    let held = |path: &str, matters| HeldBack {
        version_id: uuid::Uuid::new_v4(),
        path: path.into(),
        kind: SdoKind::File,
        deleted: false,
        size: 1,
        saved_at_ms: 0,
        author_device_id: v.old_id,
        matters,
    };
    tell(vec![held("plan", true), held("list", true)]);
    assert_eq!(v.waiting(), 2);
    tell(vec![held("plan", true)]);
    assert_eq!(v.waiting(), 2, "the newest of a path stands for it");
    tell(vec![held("plan", false)]);
    assert_eq!(v.waiting(), 1, "and may say what the volume says");
    // A note that cannot be read is no reason to refuse a mount.
    std::fs::write(Noted::path(&v.f.owner.paths.base_dir), b"{").unwrap();
    assert_eq!(v.waiting(), 0);
    drop(tell_at_mount(&v.f.owner, &header, &scan).unwrap());
}

/// An export says which objects are held back, and `decrypt` leaves them out.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_decrypts_to_what_the_volume_shows() {
    let v = Volume::new().await;
    v.new_one("plan", Do::Save("plan, by the new one")).await;
    v.old_one("plan", Do::Save("plan, by 1.0.0")).await;
    v.old_one("theirs", Do::Save("by 1.0.0")).await;
    let out = tempfile::tempdir().unwrap();
    let export = out.path().join("export");
    export_objects_command(v.f.mock.as_ref(), &v.f.owner, &export)
        .await
        .unwrap();
    let password = out.path().join("password");
    std::fs::write(&password, PASSWORD).unwrap();
    let restored = out.path().join("restored");
    let owner_key = v.f.owner.config.sdo_owner_public_key.as_deref();
    super::super::super::decrypt::run(
        &export,
        Some(&restored),
        password.to_str(),
        None,
        None,
        owner_key,
        false,
    )
    .unwrap();
    let read = |name: &str| std::fs::read_to_string(restored.join(name));
    assert_eq!(read("plan").unwrap(), "plan, by the new one");
    assert!(read("theirs").is_err());
}

#[test]
fn a_time_is_shown_as_a_date_in_utc() {
    for (ms, shown) in [
        (0, "1970-01-01 00:00 UTC"),
        (951_782_400_000, "2000-02-29 00:00 UTC"),
        (951_868_800_000, "2000-03-01 00:00 UTC"),
        (1_798_761_599_999, "2026-12-31 23:59 UTC"),
        (4_107_542_400_000, "2100-03-01 00:00 UTC"),
    ] {
        assert_eq!(utc(ms), shown);
    }
}

/// Paths and computer names come from other computers.
#[test]
fn no_name_of_a_held_back_change_steers_the_terminal() {
    let author = uuid::Uuid::new_v4();
    let names = Computers::from([(author, "old\u{1b}]0;pc".to_string())]);
    let entry = Entry {
        computer: computer(&names, &author),
        held: HeldBack {
            version_id: uuid::Uuid::new_v4(),
            path: "work/plan\u{1b}[2J\r.txt".into(),
            kind: SdoKind::File,
            deleted: false,
            size: 4,
            saved_at_ms: 0,
            author_device_id: author,
            matters: true,
        },
    };
    let text = message("home", &[entry]);
    assert!(!text.contains(['\u{1b}', '\r']), "{text:?}");
    assert!(text.contains(r"work/plan\u{1b}[2J\r.txt"), "{text}");
    assert!(text.contains(r"(old\u{1b}]0;pc, "), "{text}");
}
