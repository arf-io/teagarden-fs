//! Does anything a user could read leave for Telegram when a default build's
//! commands run?
//!
//! The commands run over the **real** Telegram client, which talks to a local
//! fake server (`teagarden_telegram::fake_telegram`; no account, no network).
//! What is searched is every request the client sent, decrypted and unpacked: the
//! bytes Telegram would have, whichever field they stand in, the greeting that
//! names the computer included. Work on a mounted volume (edits, renames,
//! deletions) is searched the same way in `teagarden-fuse`,
//! `fs::readable_data_tests`. Sizes, names and types over many documents are in
//! `conformance_tests`.

use super::multi_topic_tests::mount_builder;
use super::*;
use crate::commands::group::{description_command, GroupOptions};
use teagarden_telegram::fake_telegram::FakeTelegram;

const PASSWORD: &str = "Marked-Password-7718-xk";
const VOLUME: &str = "Marked-Volume-Tax-Papers-2291";
const NOTE: &str = "Marked note 63";
const OTHER_NOTE: &str = "Marked note 85";
const FOLDER: &str = "Marked-Folder-Divorce-4408";
const FILE: &str = "Marked-File-Diagnosis-9035.pdf";

/// Give `owner` a folder with one file in it and send both as a mount does.
async fn mount_and_send(client: &Arc<TelegramClient>, owner: &mut manager::OpenVolumeResult) {
    let conn = open_sdo_mount_db(owner).unwrap();
    let fs = mount_builder(owner, conn);
    let (fs, _) = prepare_sdo_mount(client.clone(), owner, fs, None)
        .await
        .unwrap();
    let store = fs.store();
    let folder = store.next_ino().unwrap();
    let mut inode = Inode::new_dir(folder, 1, FOLDER.into(), 0o755, 1000, 1000);
    store.insert(&inode).unwrap();
    let file = store.next_ino().unwrap();
    let mut child = Inode::new_file(file, folder, FILE.into(), 0o644, 1000, 1000);
    child.size = 4321;
    store.insert(&child).unwrap();
    inode.children.push(file);
    store.update(&inode).unwrap();
    let mut root = store.get(1).unwrap().unwrap();
    root.children.push(folder);
    root.nlink += 1;
    store.update(&root).unwrap();
    let sent = tokio::task::spawn_blocking(move || fs.backfill_sdo_versions()).await;
    assert_eq!(sent.unwrap(), Ok(2), "the folder and the file");
}

/// What this computer and its user are called, where that is long enough not to
/// occur by chance.
fn names_of_this_computer() -> Vec<String> {
    let host = std::process::Command::new("hostname").output();
    let host = host.map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string());
    let of = |name: &str| std::env::var(name).unwrap_or_default();
    [host.unwrap_or_default(), of("HOME"), of("USER")]
        .into_iter()
        .filter(|name| name.len() >= 8)
        .collect()
}

/// Create, first upload, a new description, more topics, a second computer and
/// deletion: no name, path, password, note or recovery sentence is in any
/// request.
#[tokio::test(flavor = "multi_thread")]
async fn the_commands_of_a_volume_send_nothing_readable() {
    crate::commands::test_volume::cheap_hashes();
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let group_file = cfg.path().join("group.json");
    let server = FakeTelegram::start().await.unwrap();
    let client = Arc::new(server.client(&cfg.path().join("session")).await.unwrap());

    let options = GroupOptions {
        name: None,
        description: Some(NOTE),
    };
    let (id, home) = create_command(
        client.as_ref(),
        &group_file,
        volumes.path(),
        VOLUME,
        PASSWORD,
        None,
        true,
        options,
    )
    .await
    .unwrap();
    let sentence = tests::CREATED_RECOVERY_SENTENCE
        .with(|slot| slot.borrow_mut().take())
        .expect("a protected create records its recovery sentence for tests");
    let inputs = teagarden_mfa::unlock::UnlockInputs {
        password: Some(PASSWORD.as_bytes()),
        ..Default::default()
    };
    let mut owner = teagarden_mfa::unlock::open_volume(&id, &inputs, volumes.path()).unwrap();
    mount_and_send(&client, &mut owner).await;

    description_command(client.as_ref(), &group_file, Some(OTHER_NOTE))
        .await
        .unwrap();
    let note = description_command(client.as_ref(), &group_file, None).await;
    assert_eq!(note.unwrap(), OTHER_NOTE, "the note is there, but hidden");
    add_topic::add_topics_command(client.as_ref(), &mut owner, 1)
        .await
        .unwrap();

    // Another computer, with a login and an empty disk.
    let other_volumes = tempfile::tempdir().unwrap();
    let other = server.client(&cfg.path().join("session-2")).await.unwrap();
    attach_command(
        &other,
        owner.config.telegram_group_id,
        home,
        PASSWORD.as_bytes(),
        false,
        other_volumes.path(),
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap();

    let documents = server.documents();
    assert!(documents.len() >= 5, "only {} documents", documents.len());
    let topics = server.topics();
    let password_file = cfg.path().join("password");
    std::fs::write(&password_file, PASSWORD).unwrap();
    delete_in(
        volumes.path(),
        VOLUME,
        true,
        password_file.to_str(),
        None,
        false,
        Box::new({
            let client = client.clone();
            move |_| Box::pin(async move { Ok(client as Arc<dyn VolumeRemote>) })
        }),
    )
    .await
    .unwrap();
    assert_eq!(server.unanswered(), Vec::<String>::new());
    assert!(server.documents().is_empty(), "the volume was deleted");

    let word_run = |words: usize| {
        let words: Vec<&str> = sentence.split_whitespace().take(words).collect();
        words.join(" ")
    };
    let mut texts: Vec<String> = [
        VOLUME,
        PASSWORD,
        NOTE,
        OTHER_NOTE,
        FOLDER,
        FILE,
        "Marked",
        "teagarden",
        "\"volume_id\"",
        "\"topic_id\"",
        "\"path\"",
    ]
    .map(String::from)
    .into();
    texts.push(format!("{FOLDER}/{FILE}"));
    texts.push(id.clone());
    texts.push(id.replace('-', ""));
    texts.push(word_run(3));
    texts.push(volumes.path().to_string_lossy().into_owned());
    texts.extend(names_of_this_computer());
    for text in &texts {
        let holding = server.requests_holding(text);
        assert!(holding.is_empty(), "{text:?} left in {holding:?}");
    }

    // What Telegram does see in clear: names drawn at random, and no text.
    for document in &documents {
        assert!(uuid::Uuid::parse_str(&document.file_name).is_ok());
        assert_eq!(document.mime_type, "application/octet-stream");
        assert_eq!(document.caption, "");
        assert!(document.bytes.len() >= 64 * 1024);
    }
    for title in topics.values() {
        assert_eq!(title.split_whitespace().count(), 3, "{title:?}");
    }
}

/// The one text a user gives that is sent as it is: the group's title, when
/// `--group-name` names it. It is in the request that creates the group and in
/// no other. It also shows that the search finds what is there.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_group_name_the_user_chose_is_sent_as_it_is() {
    crate::commands::test_volume::cheap_hashes();
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let server = FakeTelegram::start().await.unwrap();
    let client = server.client(&cfg.path().join("session")).await.unwrap();
    create_command(
        &client,
        &cfg.path().join("group.json"),
        volumes.path(),
        VOLUME,
        PASSWORD,
        None,
        false,
        GroupOptions::named(Some("Marked group title")),
    )
    .await
    .unwrap();
    assert_eq!(
        server.requests_holding("Marked group title"),
        ["channels.createChannel (Text)"]
    );
    assert_eq!(server.requests_holding(VOLUME), Vec::<String>::new());
}

/// A block device's data, its name for itself and its content.
#[cfg(feature = "dev")]
#[tokio::test(flavor = "multi_thread")]
async fn a_block_device_sends_nothing_readable() {
    use teagarden_core::crypto::keys::SymmetricKey;
    use teagarden_dev::device::{DeviceConfig, DeviceKeys, TeaGardenDevice};

    let dir = tempfile::tempdir().unwrap();
    let server = FakeTelegram::start().await.unwrap();
    let client = server.client(&dir.path().join("session")).await.unwrap();
    let allocated = crate::commands::group::allocate_topic(
        &client,
        &dir.path().join("group.json"),
        GroupOptions::named(None),
    )
    .await
    .unwrap();
    client
        .select_topic(
            allocated.group_id,
            allocated.group_access_hash,
            allocated.topic_id,
        )
        .unwrap();
    client
        .install_wire_keys(teagarden_core::wire::device_keys(&[9u8; 32]))
        .unwrap();
    let mut device = TeaGardenDevice::create(
        Arc::new(client),
        DeviceKeys {
            data_key: SymmetricKey::from_bytes([1u8; 32]),
            meta_key: SymmetricKey::from_bytes([2u8; 32]),
            integrity_key: SymmetricKey::from_bytes([3u8; 32]),
        },
        [7u8; 16],
        1024,
        dir.path(),
        DeviceConfig {
            segment_target: 256 * 1024,
            record_max: 8 * 1024,
            ..DeviceConfig::default()
        },
    )
    .unwrap();
    let content = "MARKED DISK CONTENT 2204 ".repeat(32 * 1024);
    let whole_blocks = content.len() / 4096 * 4096;
    let content = &content.as_bytes()[..whole_blocks];
    device.write_at(0, content).await.unwrap();
    device.close().await.unwrap();
    device.checkpoint().await.unwrap();
    drop(device);

    let documents = server.documents();
    assert!(documents.len() >= 3, "{} documents", documents.len());
    let keys = teagarden_core::wire::device_keys(&[9u8; 32]);
    for document in &documents {
        assert!(
            teagarden_core::wire::open(&keys, &document.bytes).is_some(),
            "document {} was sent without the seal",
            document.message_id
        );
        assert!(uuid::Uuid::parse_str(&document.file_name).is_ok());
        assert_eq!(document.mime_type, "application/octet-stream");
        assert_eq!(document.caption, "");
    }
    for text in ["MARKED DISK CONTENT", "teagarden", "superblock"] {
        let holding = server.requests_holding(text);
        assert!(holding.is_empty(), "{text:?} left in {holding:?}");
    }
    assert_eq!(server.unanswered(), Vec::<String>::new());
}
