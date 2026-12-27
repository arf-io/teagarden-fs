//! What an attached computer's own index says, and what the volume says when it
//! is mounted later: the index is written at the attach and each mount begins
//! with a copy of it.

use super::multi_topic_tests::{mount_builder, PASSWORD};
use super::repair_tests::publish_object;
use super::topic_resilience_tests::empty_fixture;
use super::*;
use teagarden_core::sdo::SdoKind;

/// After this computer attached, another one deletes a file and a folder, renames a
/// file, makes a deleted one again, saves one as editors do, through a file beside
/// it, and puts a folder where a file was. This one still mounts, and shows it.
#[tokio::test(flavor = "multi_thread")]
async fn an_attached_computer_mounts_after_others_deleted_what_was_there() {
    let f = empty_fixture(0).await;
    for (clock, path, kind) in [
        (1, "stays", SdoKind::File),
        (2, "goes", SdoKind::File),
        (3, "folder", SdoKind::Directory),
        (4, "folder/inside", SdoKind::File),
        (5, "turns", SdoKind::File),
        (6, "old name", SdoKind::File),
        (7, "again", SdoKind::File),
        (8, "edited", SdoKind::File),
    ] {
        publish_object(&f, path, kind, b"before", false, clock).await;
    }
    let base = tempfile::tempdir().unwrap();
    let computer = Arc::new(f.mock.fork_session());
    let attach = || async {
        attach_command(
            computer.as_ref(),
            f.owner.config.telegram_group_id,
            f.owner.config.telegram_topic_id,
            PASSWORD.as_bytes(),
            false,
            base.path(),
            f.owner.config.sdo_owner_public_key.as_deref(),
        )
        .await
        .unwrap()
    };
    let attached = attach().await;
    let own_index = attached.paths.db_path.clone();
    for (clock, path, kind, deleted) in [
        (11, "goes", SdoKind::File, true),
        (12, "folder/inside", SdoKind::File, true),
        (13, "folder", SdoKind::Directory, true),
        (14, "turns", SdoKind::File, true),
        (15, "turns", SdoKind::Directory, false),
        (16, "new name", SdoKind::File, false),
        (17, "old name", SdoKind::File, true),
        (18, "again", SdoKind::File, true),
        (19, "again", SdoKind::File, false),
        (20, ".edited.swp", SdoKind::File, false),
        (21, "edited", SdoKind::File, false),
        (22, ".edited.swp", SdoKind::File, true),
    ] {
        publish_object(&f, path, kind, b"after", deleted, clock).await;
    }
    // Twice: a mount leaves the index of the attach as it was.
    for _ in 0..2 {
        let mut opened = manager::OpenVolumeResult {
            config: attached.config.clone(),
            paths: manager::VolumePaths::new(attached.paths.base_dir.clone()),
            hierarchy: attached.hierarchy.clone(),
        };
        assert_eq!(opened.paths.db_path, own_index);
        let conn = open_sdo_mount_db(&mut opened).unwrap();
        let sent = f.mock.message_ids().len();
        let fs = mount_builder(&opened, conn);
        let (fs, _) = prepare_sdo_mount(computer.clone(), &opened, fs, None)
            .await
            .unwrap_or_else(|error| panic!("the mount is refused: {error:#}"));
        let mut shown = std::collections::BTreeMap::new();
        for ino in fs.store().get(1).unwrap().unwrap().children {
            let inode = fs.store().get(ino).unwrap().unwrap();
            shown.insert(inode.name.clone(), (inode.is_dir(), inode.size));
        }
        let expected = [
            ("again", (false, 5)),
            ("edited", (false, 5)),
            ("new name", (false, 5)),
            ("stays", (false, 6)),
            ("turns", (true, 0)),
        ];
        assert_eq!(shown, expected.map(|(name, is)| (name.into(), is)).into());
        // This computer announces itself, and sends nothing that is gone again.
        assert_eq!(f.mock.message_ids().len(), sent + 1);
    }
}
