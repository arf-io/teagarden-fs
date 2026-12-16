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
        assert_eq!(header.topic_set(), opened.config.topic_set().unwrap());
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
    assert_eq!(newest.topic_set(), opened.config.topic_set().unwrap());
}
