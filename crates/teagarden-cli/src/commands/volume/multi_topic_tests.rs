//! A volume spread over several topics, end to end over `MockTransport`:
//! creation, publishing, mounting, and a fresh computer attaching from nothing.

use super::*;
use teagarden_telegram::mock::MockTransport;

const PASSWORD: &str = "original-password";

fn open(id: &str, volumes: &std::path::Path) -> manager::OpenVolumeResult {
    manager::open_volume(id, PASSWORD.as_bytes(), volumes).unwrap()
}

async fn create(
    mock: &MockTransport,
    cfg: &std::path::Path,
    volumes: &std::path::Path,
    extra_topics: usize,
) -> manager::OpenVolumeResult {
    let (id, _) = create_with_extra_topics(
        mock,
        &cfg.join("group.json"),
        volumes,
        "multi",
        PASSWORD,
        None,
        false,
        super::super::group::GroupOptions::named(None),
        extra_topics,
    )
    .await
    .unwrap();
    open(&id, volumes)
}

fn mount_builder(opened: &manager::OpenVolumeResult, conn: Connection) -> CryptFs {
    let schema = OpaqueSchema::new(opened.hierarchy.schema.clone(), &logical_tables());
    CryptFs::new(
        conn,
        schema,
        opened.hierarchy.meta.clone(),
        opened.hierarchy.data.clone(),
        unsafe { libc::getuid() },
        unsafe { libc::getgid() },
    )
    .with_sdo(
        opened.config.volume_id,
        opened.config.sdo_author_device_id.unwrap(),
    )
    .with_manifest_key(opened.hierarchy.manifest.clone())
    .with_runtime(tokio::runtime::Handle::current())
}

/// One file object, as another computer saves it: a sealed TGFV in the volume.
async fn publish_file(
    mock: &MockTransport,
    opened: &manager::OpenVolumeResult,
    path: &str,
    content: &[u8],
    clock: u64,
) -> i64 {
    let mut metadata =
        legacy_v2_logical_metadata(&teagarden_core::sdo::SdoObjectMetadata::test_fixture());
    metadata.path = Some(path.into());
    metadata.size = content.len() as u64;
    metadata.version_id = uuid::Uuid::new_v4();
    metadata.file_id = uuid::Uuid::new_v4();
    metadata.clock_ms = clock;
    let wire = teagarden_core::sdo::SdoFileObjectV3::encode(
        opened.config.volume_id,
        0,
        &opened.hierarchy.meta,
        metadata,
        content,
    )
    .unwrap();
    mock.upload_file_object(&wire, "teagarden-file-v3.tgf")
        .await
        .unwrap()
        .message_id
}

fn count_by_topic(mock: &MockTransport, ids: &[i64]) -> std::collections::BTreeMap<i64, usize> {
    let mut counts = std::collections::BTreeMap::new();
    for id in ids {
        *counts
            .entry(mock.upload_topic_of(*id).expect("upload recorded"))
            .or_insert(0) += 1;
    }
    counts
}

#[tokio::test]
async fn create_makes_one_to_three_extra_topics_and_records_them_everywhere() {
    for _ in 0..4 {
        let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mock = MockTransport::new_unbound();
        let (id, home) = create_command(
            &mock,
            &cfg.path().join("group.json"),
            volumes.path(),
            "multi",
            PASSWORD,
            None,
            false,
            super::super::group::GroupOptions::named(None),
        )
        .await
        .unwrap();
        let opened = open(&id, volumes.path());
        let extra = &opened.config.extra_topic_ids;
        assert!(
            (EXTRA_TOPICS_MIN..=EXTRA_TOPICS_MAX).contains(&extra.len()),
            "{extra:?}"
        );
        assert_eq!(opened.config.telegram_topic_id, home);
        assert!(!extra.contains(&home));
        // One topic creation for home and one for each extra, all titled the
        // same way (three random words).
        let titles: Vec<String> = mock
            .forum_calls()
            .into_iter()
            .filter_map(|call| match call {
                teagarden_telegram::mock::ForumCall::CreateTopic { title, .. } => Some(title),
                _ => None,
            })
            .collect();
        assert_eq!(titles.len(), 1 + extra.len());
        assert!(
            titles.iter().all(|t| t.split_whitespace().count() == 3),
            "{titles:?}"
        );
        // The first header already carries the set; the config and the header agree.
        let (_, header, _) = discover_latest_header(
            &mock,
            opened.config.telegram_group_id,
            home,
            &opened.hierarchy.integrity,
            opened.config.sdo_owner_public_key.as_deref(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&header.extra_topics, extra);
        assert_eq!(
            header.topic_set().unwrap(),
            opened.config.topic_set().unwrap()
        );
        // The header is in the home topic, whatever the volume's other topics.
        assert_eq!(
            mock.upload_topic_of(mock.message_ids()[0]),
            Some(home),
            "the first header is a home-topic document"
        );
    }
}

/// A volume made with no extra topics is a volume made before this change: no
/// member in its header or config, everything in its one topic, and it mounts,
/// writes and attaches as before.
#[tokio::test]
async fn a_volume_with_no_extra_topics_works_as_before() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let mut opened = create(&mock, cfg.path(), volumes.path(), 0).await;
    let home = opened.config.telegram_topic_id;
    let on_disk = std::fs::read_to_string(&opened.paths.config_path).unwrap();
    assert!(!on_disk.contains("extra_topic_ids"), "{on_disk}");
    let (_, header, header_wire) = discover_latest_header(
        mock.as_ref(),
        opened.config.telegram_group_id,
        home,
        &opened.hierarchy.integrity,
        opened.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(header.extra_topics.is_empty());
    assert!(!String::from_utf8_lossy(&header_wire).contains("extra_topics"));

    let conn = open_sdo_mount_db(&mut opened).unwrap();
    let fs = mount_builder(&opened, conn);
    let (fs, _) = prepare_sdo_mount(mock.clone(), &opened, fs, None)
        .await
        .unwrap();
    let mut ids = Vec::new();
    for i in 0..10 {
        ids.push(publish_file(&mock, &opened, &format!("old-{i}.txt"), b"data", 1_000 + i).await);
    }
    assert_eq!(count_by_topic(&mock, &ids), [(home, 10)].into());
    drop(fs);

    let fresh = tempfile::tempdir().unwrap();
    let computer = Arc::new(mock.fork_session());
    let mut attached = attach_command(
        computer.as_ref(),
        opened.config.telegram_group_id,
        home,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        opened.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap();
    assert!(attached.config.extra_topic_ids.is_empty());
    let conn = open_sdo_mount_db(&mut attached).unwrap();
    let fs = mount_builder(&attached, conn);
    let (fs, _) = prepare_sdo_mount(computer.clone(), &attached, fs, None)
        .await
        .unwrap();
    for i in 0..10 {
        assert!(fs
            .store()
            .lookup(1, &format!("old-{i}.txt"))
            .unwrap()
            .is_some());
    }
}

fn create_calls(mock: &MockTransport) -> usize {
    mock.forum_calls()
        .into_iter()
        .filter(|call| {
            matches!(
                call,
                teagarden_telegram::mock::ForumCall::CreateTopic { .. }
            )
        })
        .count()
}

/// `--extra-topics 0` makes one topic and nothing a build before several
/// topics could not read; more than three is refused before Telegram is asked.
#[tokio::test]
async fn zero_extra_topics_makes_one_topic_and_more_than_three_is_refused_up_front() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = MockTransport::new_unbound();
    let opened = create(&mock, cfg.path(), volumes.path(), 0).await;
    assert_eq!(create_calls(&mock), 1, "the home topic only");
    assert_eq!(opened.config.topic_set().unwrap().len(), 1);

    let refused = MockTransport::new_unbound();
    let error = create_with_extra_topics(
        &refused,
        &cfg.path().join("group2.json"),
        volumes.path(),
        "too-many",
        PASSWORD,
        None,
        false,
        super::super::group::GroupOptions::named(None),
        EXTRA_TOPICS_MAX + 1,
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("--extra-topics"), "{error:#}");
    assert!(
        refused.forum_calls().is_empty(),
        "nothing was asked of Telegram"
    );
}

/// A create that fails after some topics exist deletes them again, so a failed
/// create leaves no empty topics in the group, and nothing local.
#[tokio::test]
async fn a_create_that_fails_part_way_deletes_the_topics_it_made() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = MockTransport::new_unbound();
    // Calls: 1 the home topic, 2 and 3 the first two extras, 4 fails.
    mock.fail_create_topic_call(4);
    let error = create_with_extra_topics(
        &mock,
        &cfg.path().join("group.json"),
        volumes.path(),
        "fails",
        PASSWORD,
        None,
        false,
        super::super::group::GroupOptions::named(None),
        3,
    )
    .await
    .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("3 topic(s) this command had created were deleted"),
        "{message}"
    );
    let made: Vec<i64> = (100..103).collect();
    for topic in &made {
        assert!(mock.topic_deleted(*topic), "topic {topic}: {message}");
    }
    assert!(!mock.topic_deleted(103));
    assert_eq!(
        std::fs::read_dir(volumes.path()).unwrap().count(),
        0,
        "no local volume"
    );
}

/// The local volume is the next step after the topics. When it cannot be
/// written (a read-only volumes directory), nothing local exists, so the
/// topics are deleted again, for both kinds of volume.
#[tokio::test]
async fn a_create_that_cannot_write_the_volume_deletes_its_topics() {
    use std::os::unix::fs::PermissionsExt;
    for key_protection in [false, true] {
        let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let dir = volumes.path().join("read-only");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let mock = MockTransport::new_unbound();
        let result = create_with_extra_topics(
            &mock,
            &cfg.path().join("group.json"),
            &dir,
            "read-only",
            PASSWORD,
            None,
            key_protection,
            super::super::group::GroupOptions::named(None),
            2,
        )
        .await;
        let entries = std::fs::read_dir(&dir).unwrap().count();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let message = format!("{:#}", result.unwrap_err());
        // The home topic and two extras were made, and every one is gone.
        for topic in 100..103 {
            assert!(
                mock.topic_deleted(topic),
                "key_protection {key_protection}: topic {topic}: {message}"
            );
        }
        assert!(
            message.contains("3 topic(s) this command had created were deleted"),
            "{message}"
        );
        assert_eq!(entries, 0, "nothing was written to the volumes directory");
    }
}

/// Once the volume exists locally the topics stay (its pending header record
/// points at them), and the error says how to remove both.
#[tokio::test]
async fn a_create_that_fails_after_the_volume_exists_says_how_to_remove_it() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = MockTransport::new_unbound();
    // The first header cannot be published.
    *mock.fail_uploads.lock().unwrap() = Some("disk full".into());
    let message = format!(
        "{:#}",
        create_with_extra_topics(
            &mock,
            &cfg.path().join("group.json"),
            volumes.path(),
            "half",
            PASSWORD,
            None,
            false,
            super::super::group::GroupOptions::named(None),
            1,
        )
        .await
        .unwrap_err()
    );
    let local: Vec<_> = std::fs::read_dir(volumes.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().join("volume.json").exists())
        .collect();
    assert_eq!(local.len(), 1, "the volume was written locally");
    let id = local[0].file_name().to_string_lossy().into_owned();
    assert!(
        message.contains(&format!("teagarden volume delete {id}")),
        "{message}"
    );
    assert!(!mock.topic_deleted(100) && !mock.topic_deleted(101));
}

/// A topic the cleanup cannot delete is named in the error, not hidden.
#[tokio::test]
async fn a_failed_cleanup_names_the_topics_left_in_the_group() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = MockTransport::new_unbound();
    mock.fail_create_topic_call(3);
    // The cleanup deletes newest first: topic 101 (call 1), then 100 (call 2).
    mock.fail_delete_topic_call(1);
    let error = create_with_extra_topics(
        &mock,
        &cfg.path().join("group.json"),
        volumes.path(),
        "fails",
        PASSWORD,
        None,
        false,
        super::super::group::GroupOptions::named(None),
        3,
    )
    .await
    .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("could not be deleted and are still in the group: 101"),
        "{message}"
    );
    assert!(
        !mock.topic_deleted(101) && mock.topic_deleted(100),
        "{message}"
    );
}

/// The operator's case: three topics, documents spread over all of them, then a
/// computer with nothing but the group, the home topic and the password
/// rebuilds the volume and reads every file back.
#[tokio::test]
async fn a_fresh_computer_rebuilds_a_volume_spread_over_three_topics() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let mut owner = create(&mock, cfg.path(), volumes.path(), 2).await;
    let set = owner.config.topic_set().unwrap();
    assert_eq!(set.len(), 3);
    let home = set.home();
    let group = owner.config.telegram_group_id;

    // The owner's mount installs the set from the authenticated header. Files
    // written by the production path (the mount's own backfill) and files saved
    // by another computer share the topics.
    let conn = open_sdo_mount_db(&mut owner).unwrap();
    let fs = mount_builder(&owner, conn);
    let (fs, _) = prepare_sdo_mount(mock.clone(), &owner, fs, None)
        .await
        .unwrap();
    let mut uploaded = Vec::new();
    let mut crafted = Vec::new();
    for i in 0..60 {
        let id = publish_file(
            &mock,
            &owner,
            &format!("file-{i:02}.txt"),
            format!("content of file {i:02}").as_bytes(),
            5_000 + i,
        )
        .await;
        crafted.push((i, id));
        uploaded.push(id);
    }
    for i in 0..30u64 {
        let name = format!("local-{i:02}.txt");
        fs.store()
            .insert(&teagarden_core::metadata::inode::Inode::new_file(
                100 + i,
                1,
                name,
                0o600,
                1000,
                1000,
            ))
            .unwrap();
    }
    let published = tokio::task::spawn_blocking({
        let before = mock.message_ids();
        move || (fs.backfill_sdo_versions(), before, fs)
    })
    .await
    .unwrap();
    assert_eq!(published.0, Ok(30));
    let after = mock.message_ids();
    uploaded.extend(after.iter().filter(|id| !published.1.contains(id)));
    drop(published.2);

    let counts = count_by_topic(&mock, &uploaded);
    assert_eq!(
        counts.keys().copied().collect::<Vec<_>>(),
        set.all()
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>(),
        "every topic of the set holds documents and none holds a stranger: {counts:?}"
    );
    // Seen from the group: each topic's own listing is non-empty and they are disjoint.
    let mut seen = std::collections::BTreeSet::new();
    for topic in set.all() {
        let page = mock
            .list_topic_page(group, topic, None, None, None, 100)
            .await
            .unwrap();
        assert!(!page.documents.is_empty(), "topic {topic} is empty");
        for id in page.raw_message_ids {
            assert!(seen.insert(id), "message {id} is in two topics");
        }
    }

    // A fresh computer: no session state, no local files, only the group id, the
    // home topic id, the password and the owner key.
    let fresh = tempfile::tempdir().unwrap();
    let computer = Arc::new(mock.fork_session());
    let mut attached = attach_command(
        computer.as_ref(),
        group,
        home,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap();
    assert_eq!(
        attached.config.topic_set().unwrap(),
        set,
        "the attached volume learns its topics from the authenticated header"
    );
    let conn = open_sdo_mount_db(&mut attached).unwrap();
    let fs = mount_builder(&attached, conn);
    let (fs, cursor) = prepare_sdo_mount(computer.clone(), &attached, fs, None)
        .await
        .unwrap();
    assert!(cursor >= *uploaded.iter().max().unwrap());
    for i in 0..60 {
        let file = fs
            .store()
            .lookup(1, &format!("file-{i:02}.txt"))
            .unwrap()
            .unwrap_or_else(|| panic!("file-{i:02}.txt was not rebuilt"));
        assert_eq!(file.size, format!("content of file {i:02}").len() as u64);
    }
    // Read the bytes back, through the fresh computer's own session and keys:
    // every crafted file, from whichever topic it was posted to.
    let mut read_from = std::collections::BTreeSet::new();
    for (i, id) in &crafted {
        let sealed = computer.download_block(*id).await.unwrap().data;
        let object = teagarden_core::sdo::SdoFileObjectV3::decode(
            &sealed,
            attached.config.volume_id,
            0,
            &attached.hierarchy.meta,
        )
        .unwrap();
        assert_eq!(
            object.metadata.path.as_deref(),
            Some(format!("file-{i:02}.txt").as_str())
        );
        assert_eq!(
            object.content,
            format!("content of file {i:02}").into_bytes()
        );
        read_from.insert(mock.upload_topic_of(*id).unwrap());
    }
    assert_eq!(
        read_from,
        set.all().into_iter().collect(),
        "files were read back from every topic"
    );
    for i in 0..30 {
        assert!(
            fs.store()
                .lookup(1, &format!("local-{i:02}.txt"))
                .unwrap()
                .is_some(),
            "local-{i:02}.txt was not rebuilt"
        );
    }
    // The attached computer writes into the same topics: its writes spread too.
    let mut later = Vec::new();
    for i in 0..60 {
        later.push(
            publish_file(
                &computer,
                &attached,
                &format!("later-{i}.txt"),
                b"data",
                9_000 + i,
            )
            .await,
        );
    }
    let later_counts = count_by_topic(&computer, &later);
    assert_eq!(later_counts.len(), 3, "{later_counts:?}");
}

/// A watcher over the set reads a message that lands in any of its topics when
/// that topic is pushed, though the home topic is quiet.
#[tokio::test(start_paused = true)]
async fn the_watcher_reads_and_wakes_on_every_topic_of_the_set() {
    let transport = Arc::new(MockTransport::new());
    let (group, topics) = (-100i64, vec![10i64, 11, 12]);
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    let handle = start_sdo_topic_poller(
        transport.clone(),
        group,
        10,
        topics.clone(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        None,
        0,
        None,
        teagarden_core::crypto::keys::SymmetricKey::from_bytes([0x45; 32]),
        std::collections::BTreeMap::from([(
            0,
            teagarden_core::crypto::keys::SymmetricKey::from_bytes([0x46; 32]),
        )]),
        Arc::new(std::sync::atomic::AtomicI64::new(0)),
        Arc::new(std::sync::atomic::AtomicU64::new(0)),
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(Mutex::new(None)),
        sender,
        None,
        None,
        None,
    );
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let first_reads = transport.topic_page_requests();
    assert!(
        first_reads >= 3,
        "the first read looks at every topic: {first_reads}"
    );
    let mut id = 0;
    for topic in &topics {
        id += 10;
        transport.put_text_message(id, group, *topic);
        let reads = transport.topic_page_requests();
        transport.push_topic_message(group, *topic);
        let batch = tokio::time::timeout(std::time::Duration::from_secs(60), receiver.recv())
            .await
            .unwrap_or_else(|_| panic!("a push in topic {topic} did not wake the watcher"))
            .expect("batch");
        assert!(transport.topic_page_requests() > reads);
        assert_eq!(batch.high_water_id, id, "topic {topic}");
        batch.ack.send(Ok(())).unwrap();
    }
    // A topic outside the set is not watched.
    let reads = transport.topic_page_requests();
    transport.put_text_message(99, group, 77);
    transport.push_topic_message(group, 77);
    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
    assert_eq!(transport.topic_page_requests(), reads);
    handle.abort();
}

/// `volume delete` removes every topic of the set, extras first and home last.
#[tokio::test]
async fn delete_removes_every_topic_of_the_set() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let opened = create(&mock, cfg.path(), volumes.path(), 2).await;
    let set = opened.config.topic_set().unwrap();
    let remote = mock.clone();
    let password = cfg.path().join("password");
    std::fs::write(&password, PASSWORD).unwrap();
    delete_in(
        volumes.path(),
        &opened.config.volume_id.to_string(),
        true,
        Some(password.to_str().unwrap()),
        None,
        false,
        Box::new(move |_| Box::pin(async move { Ok(remote as Arc<dyn VolumeRemote>) })),
    )
    .await
    .unwrap();
    let deleted: Vec<i64> = mock
        .forum_calls()
        .into_iter()
        .filter_map(|call| match call {
            teagarden_telegram::mock::ForumCall::DeleteTopic { topic_id, .. } => Some(topic_id),
            _ => None,
        })
        .collect();
    let mut expected = set.extra().to_vec();
    expected.push(set.home());
    assert_eq!(deleted, expected);
}

async fn delete_with(
    mock: &Arc<MockTransport>,
    volumes: &std::path::Path,
    cfg: &std::path::Path,
    volume_id: &str,
) -> Result<()> {
    let password = cfg.join("password");
    std::fs::write(&password, PASSWORD).unwrap();
    let remote = mock.clone();
    delete_in(
        volumes,
        volume_id,
        true,
        Some(password.to_str().unwrap()),
        None,
        false,
        Box::new(move |_| Box::pin(async move { Ok(remote as Arc<dyn VolumeRemote>) })),
    )
    .await
}

fn delete_topic_calls(mock: &MockTransport) -> Vec<i64> {
    mock.forum_calls()
        .into_iter()
        .filter_map(|call| match call {
            teagarden_telegram::mock::ForumCall::DeleteTopic { topic_id, .. } => Some(topic_id),
            _ => None,
        })
        .collect()
}

/// A deletion that fails part way records the extra topics it deleted in the
/// volume's config, keeps the local volume, and a retry deletes only what is
/// left.
#[tokio::test]
async fn delete_resumes_after_a_partial_failure_without_deleting_a_topic_twice() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let opened = create(&mock, cfg.path(), volumes.path(), 3).await;
    let id = opened.config.volume_id.to_string();
    let set = opened.config.topic_set().unwrap();
    let extra = set.extra().to_vec();
    // The first extra is deleted; the second deletion fails.
    mock.fail_delete_topic_call(2);
    let failed = delete_with(&mock, volumes.path(), cfg.path(), &id)
        .await
        .unwrap_err();
    assert!(format!("{failed:#}").contains("INTACT"), "{failed:#}");
    let reopened = open(&id, volumes.path());
    assert_eq!(
        reopened.config.deleted_extra_topic_ids,
        vec![extra[0]],
        "the topic that was deleted is recorded, the one that failed is not"
    );
    assert_eq!(
        reopened.config.extra_topic_ids, extra,
        "the set is unchanged"
    );
    assert!(mock.topic_deleted(extra[0]) && !mock.topic_deleted(extra[1]));

    // The retry skips the recorded topic and finishes the rest.
    delete_with(&mock, volumes.path(), cfg.path(), &id)
        .await
        .unwrap();
    let calls = delete_topic_calls(&mock);
    assert_eq!(
        calls,
        vec![extra[0], extra[1], extra[1], extra[2], set.home()],
        "the first extra is deleted once, in the first run only"
    );
    for topic in set.all() {
        assert!(mock.topic_deleted(topic), "topic {topic}");
    }
    assert!(!volumes.path().join(&id).exists());
}

/// A topic that is already gone when `volume delete` reaches it (deleted by an
/// administrator, or by a run whose answer was lost before it was recorded)
/// counts as deleted, so the command finishes instead of failing for good.
#[tokio::test]
async fn delete_treats_a_topic_that_is_already_gone_as_deleted() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let opened = create(&mock, cfg.path(), volumes.path(), 2).await;
    let id = opened.config.volume_id.to_string();
    let set = opened.config.topic_set().unwrap();
    // Deleted on Telegram, never recorded locally.
    mock.delete_topic(opened.config.telegram_group_id, 0, set.extra()[0])
        .await
        .unwrap();
    delete_with(&mock, volumes.path(), cfg.path(), &id)
        .await
        .unwrap();
    for topic in set.all() {
        assert!(mock.topic_deleted(topic), "topic {topic}");
    }
    assert!(!volumes.path().join(&id).exists());
}

/// A volume whose extra topic is gone cannot be read: the error names the
/// topic and the volume instead of the transport's own words.
#[tokio::test]
async fn a_read_of_a_volume_with_a_missing_topic_names_the_topic_and_the_volume() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let owner = create(&mock, cfg.path(), volumes.path(), 2).await;
    let set = owner.config.topic_set().unwrap();
    let group = owner.config.telegram_group_id;
    mock.delete_topic(group, 0, set.extra()[1]).await.unwrap();
    let fresh = tempfile::tempdir().unwrap();
    let computer = Arc::new(mock.fork_session());
    let error = attach_command(
        computer.as_ref(),
        group,
        set.home(),
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .map(|_| ())
    .expect_err("a volume with a deleted topic does not attach");
    let message = format!("{error:#}");
    assert!(
        message.contains(&format!("topic {}", set.extra()[1]))
            && message.contains(&owner.config.volume_id.to_string()),
        "{message}"
    );
}

/// A header as a newer build could write it: the same bytes with one more
/// member in the JSON. Its signature and MAC no longer cover what is there, but
/// the scan that picks the newest header only parses.
fn with_unknown_member(wire: &[u8]) -> Vec<u8> {
    let len = u32::from_le_bytes(wire[6..10].try_into().unwrap()) as usize;
    let mut json = wire[10..10 + len].to_vec();
    while json.last().is_some_and(|b| b.is_ascii_whitespace()) {
        json.pop();
    }
    assert_eq!(json.pop(), Some(b'}'));
    json.extend_from_slice(br#","from_a_newer_build":1}"#);
    let mut out = wire[..6].to_vec();
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&json);
    out.extend_from_slice(&wire[10 + len..]);
    out
}

/// A header sealed under the volume's keys that this build cannot parse comes
/// from a newer build: attach says so instead of attaching an older revision.
#[tokio::test]
async fn a_sealed_header_with_an_unknown_member_stops_attach_with_an_upgrade_message() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = MockTransport::new_unbound();
    let owner = create(&mock, cfg.path(), volumes.path(), 2).await;
    let group = owner.config.telegram_group_id;
    let home = owner.config.telegram_topic_id;
    let (_, header, wire) = discover_latest_header(
        &mock,
        group,
        home,
        &owner.hierarchy.integrity,
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap();
    // The creating session has the keys installed, so this goes up sealed.
    mock.upload_home(&with_unknown_member(&wire), "h")
        .await
        .unwrap();

    let fresh = tempfile::tempdir().unwrap();
    let computer = mock.fork_session();
    let error = attach_command(
        &computer,
        group,
        home,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .map(|_| ())
    .expect_err("attach must not pick an older revision");
    assert_eq!(
        format!("{error:#}"),
        format!(
            "header revision {} uses a newer format; upgrade teagarden",
            header.revision
        )
    );
}

/// The same bytes posted without the seal can come from any member of the
/// group, so they are skipped as before: they must not stop every command.
#[tokio::test]
async fn an_unsealed_header_with_an_unknown_member_is_skipped() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = MockTransport::new_unbound();
    let owner = create(&mock, cfg.path(), volumes.path(), 2).await;
    let group = owner.config.telegram_group_id;
    let home = owner.config.telegram_topic_id;
    let (_, _, wire) = discover_latest_header(
        &mock,
        group,
        home,
        &owner.hierarchy.integrity,
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap();
    // A member with no keys posts it into the home topic.
    let stranger = mock.fork_session();
    stranger.allow_plaintext_uploads(true);
    stranger.select_topic(group, 0, home).unwrap();
    let posted = stranger
        .upload_block(&with_unknown_member(&wire), "h")
        .await
        .unwrap();
    assert!(posted.message_id > 0);

    let fresh = tempfile::tempdir().unwrap();
    let computer = mock.fork_session();
    let attached = attach_command(
        &computer,
        group,
        home,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .expect("a stranger's junk does not stop attach");
    assert_eq!(attached.config.volume_id, owner.config.volume_id);
}

/// Standalone headers are the documents discovery and attach look for in the
/// home topic. However many topics the volume has, every revision lands there.
#[tokio::test]
async fn every_header_revision_goes_to_the_home_topic() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = MockTransport::new_unbound();
    let opened = create(&mock, cfg.path(), volumes.path(), 3).await;
    let home = opened.config.telegram_topic_id;
    assert_eq!(opened.config.topic_set().unwrap().len(), 4);
    for _ in 0..12 {
        let config: VolumeConfig =
            serde_json::from_slice(&std::fs::read(&opened.paths.config_path).unwrap()).unwrap();
        let (_, header, _) = discover_latest_header(
            &mock,
            config.telegram_group_id,
            home,
            &opened.hierarchy.integrity,
            config.sdo_owner_public_key.as_deref(),
        )
        .await
        .unwrap()
        .unwrap();
        let expected = header.revision;
        let message_id = publish_signed_header_update(
            &mock,
            &config,
            &opened.hierarchy,
            &opened.paths.config_path,
            expected,
            header,
        )
        .await
        .unwrap();
        assert_eq!(mock.upload_topic_of(message_id), Some(home));
    }
    // Discovery, which reads only the home topic, finds the newest of them.
    let (_, newest, _) = discover_latest_header(
        &mock,
        opened.config.telegram_group_id,
        home,
        &opened.hierarchy.integrity,
        opened.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(newest.revision, 13);
    assert_eq!(
        newest.topic_set().unwrap(),
        opened.config.topic_set().unwrap()
    );
}
