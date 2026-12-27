//! A file saved here in a folder that another computer deletes, over `MockTransport`:
//! what a mount notes, what `status` says, and the way back.

use super::super::held_back::tests::{pairs, Do, Volume};
use super::super::multi_topic_tests::PASSWORD;
use super::*;
use std::time::Duration;

fn save(path: &str, folder: &str) -> HiddenSave {
    HiddenSave {
        version_id: uuid::Uuid::from_u128(0x1a2b_3c4d << 96),
        path: path.into(),
        size: 12,
        saved_at_ms: 1_797_938_460_000,
        folder: folder.into(),
        folder_gone_by: uuid::Uuid::from_u128(0x5e6f_7a8b << 96),
        folder_gone_at_ms: 1_797_938_520_000,
    }
}

#[test]
fn the_message_names_the_file_the_computer_and_the_way_back() {
    let names = BTreeMap::from([(save("", "").folder_gone_by, "laptop".to_string())]);
    let one = save("work/deep/plan.txt", "work");
    assert_eq!(
        message("home", &[&one], &names),
        "Warning: 1 file saved on this computer is not shown in volume 'home', because another \
         computer has deleted, renamed or replaced the folder:\n\
         \x20 1a2b3c4d  2026-12-22 11:21 UTC  work/deep/plan.txt, 12 bytes  (folder 'work': \
         laptop, 5e6f7a8b)\n\
         Nothing is lost. To get a file back, unmount the volume and run `teagarden volume \
         restore-version 'home' PATH ID` with its path and the id in front of it. That makes the \
         folder again. With another path the file is put there.\n"
    );
    let many = message("home", &[&one; 12], &names);
    assert_eq!(many.matches("plan.txt").count(), NAMED);
    assert!(many.contains("12 files saved on this computer are not shown"));
    assert!(many.contains("and 2 more, see `teagarden volume history 'home'`"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_save_is_noted_until_it_is_back() {
    let mut v = Volume::new().await;
    let here = v.f.owner.config.sdo_author_device_id.unwrap();
    let base_dir = v.f.owner.paths.base_dir.clone();
    let status = |later: Duration| {
        let now = SystemTime::now() + later;
        hidden_saves_line("multi", &base_dir, now)
    };
    let mock = v.f.mock.clone();
    v.new_one("work", Do::Folder).await;
    let plan = v.send(&mock, here, "work/plan", Do::Save("plan")).await;
    v.send(&mock, here, "other", Do::Save("other")).await;
    let paths = ["work", "work/plan", "other"];
    assert_eq!(v.mounted(&paths).await.len(), 3);
    assert_eq!(status(Duration::ZERO), None);
    assert!(!note_path(&base_dir).exists(), "nothing to note");

    v.new_one("work", Do::Delete).await;
    assert_eq!(pairs(&v.mounted(&paths).await), [("other", "other")]);
    assert_eq!(
        status(Duration::ZERO).unwrap(),
        "Hidden:     1 file saved on this computer is not shown in volume 'multi', because a \
         folder was deleted or renamed elsewhere (mount the volume to see which)"
    );
    let note = std::fs::read_to_string(note_path(&base_dir)).unwrap();
    assert!(note.contains(&plan.to_string()));
    assert!(!note.contains("work"), "no names: {note}");
    assert_eq!(status(Duration::from_secs(31 * 24 * 60 * 60)), None);

    let password = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(password.path(), PASSWORD).unwrap();
    super::super::super::history::restore_version(
        "multi",
        "work/plan",
        &short(&plan),
        password.path().to_str(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        pairs(&v.mounted(&paths).await),
        [
            ("work", "(folder)"),
            ("work/plan", "plan"),
            ("other", "other")
        ]
    );
    assert_eq!(status(Duration::ZERO), None);
}

/// While it is mounted: each is told once, and a note that cannot be read or written
/// does not disturb the mount.
#[tokio::test(flavor = "multi_thread")]
async fn a_note_that_is_damaged_is_written_anew() {
    let v = Volume::new().await;
    let base_dir = &v.f.owner.paths.base_dir;
    let count = || noted(base_dir).len();
    let tell = teller(&v.f.owner, &Default::default());
    let now = ms(SystemTime::now());
    let hidden = |saved_at_ms, folder_gone_at_ms| HiddenSave {
        version_id: uuid::Uuid::new_v4(),
        saved_at_ms,
        folder_gone_at_ms,
        ..save("work/plan", "work")
    };
    // Long ago; long ago but hidden just now; and hidden by a clock that is ahead.
    let saves = [
        hidden(1, 2),
        hidden(1, now),
        hidden(now, now + MENTIONED_MS),
    ];
    tell(&saves);
    assert_eq!(count(), 2);
    assert!(noted(base_dir)
        .values()
        .all(|since| *since <= ms(SystemTime::now())));
    std::fs::write(note_path(base_dir), b"{").unwrap();
    assert_eq!(count(), 0);
    tell(&saves);
    assert_eq!(count(), 2);
    tell(&[]);
    assert_eq!(count(), 0);
}

/// Paths and computer names come from other computers.
#[test]
fn no_name_in_the_message_steers_the_terminal() {
    let one = save("work\u{1b}[2J/plan\r.txt", "work\u{1b}[2J");
    let registry = teagarden_core::sdo::DeviceRegistry::default();
    let mut names = computers(&registry);
    names.insert(one.folder_gone_by, "lap\u{1b}]0;top".to_string());
    let text = message("home", &[&one], &names);
    assert!(!text.contains(['\u{1b}', '\r']), "{text:?}");
    assert!(text.contains(r"work\u{1b}[2J/plan\r.txt"), "{text}");
    assert!(
        text.contains(r"(folder 'work\u{1b}[2J': lap\u{1b}]0;top"),
        "{text}"
    );
}
