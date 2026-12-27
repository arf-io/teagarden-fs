//! A volume whose extra topic was deleted from Telegram, and the commands that
//! cope with it, end to end over `MockTransport`.

use super::multi_topic_tests::{create, mount_builder, open, publish_file, PASSWORD};
use super::*;
use teagarden_telegram::mock::MockTransport;

/// What the process logged, so a test can count warnings.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
    fn count(&self, needle: &str) -> usize {
        self.text().matches(needle).count()
    }
}

/// Capture this thread's log until the guard drops.
fn capture_logs() -> (LogBuf, tracing::subscriber::DefaultGuard) {
    let buf = LogBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    (buf, tracing::subscriber::set_default(subscriber))
}

const WARNING: &str = "was deleted from Telegram";

/// A volume with `extras` extra topics and `files` files spread over them,
/// each recorded in the owner's local index by a first mount. Returns the
/// owner's volume, the mock, the paths and every file's name and message id.
pub(super) struct Fixture {
    pub(super) volumes: tempfile::TempDir,
    _cfg: tempfile::TempDir,
    pub(super) mock: Arc<MockTransport>,
    pub(super) owner: manager::OpenVolumeResult,
    pub(super) files: Vec<(String, i64)>,
}

pub(super) async fn fixture(extras: usize, files: usize) -> Fixture {
    let mut f = empty_fixture(extras).await;
    for i in 0..files {
        let name = format!("file-{i:02}.txt");
        let id = publish_file(
            &f.mock,
            &f.owner,
            &name,
            format!("content {i}").as_bytes(),
            5_000 + i as u64,
        )
        .await;
        f.files.push((name, id));
    }
    f.first_mount().await;
    f
}

/// A volume with `extras` extra topics and nothing in it.
pub(super) async fn empty_fixture(extras: usize) -> Fixture {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let owner = create(&mock, cfg.path(), volumes.path(), extras).await;
    Fixture {
        volumes,
        _cfg: cfg,
        mock,
        owner,
        files: Vec::new(),
    }
}

impl Fixture {
    /// A first mount takes every version into the owner's local index.
    pub(super) async fn first_mount(&mut self) {
        let conn = open_sdo_mount_db(&mut self.owner).unwrap();
        let fs = mount_builder(&self.owner, conn);
        let (fs, _) = prepare_sdo_mount(self.mock.clone(), &self.owner, fs, None)
            .await
            .unwrap();
        drop(fs);
    }

    pub(super) fn group(&self) -> i64 {
        self.owner.config.telegram_group_id
    }

    /// The extra topic that holds the most files, and the files in it.
    pub(super) fn busiest_extra(&self) -> (i64, Vec<String>) {
        let extras = self.owner.config.topic_set().unwrap().extra();
        extras
            .into_iter()
            .map(|topic| {
                let names: Vec<String> = self
                    .files
                    .iter()
                    .filter(|(_, id)| self.mock.upload_topic_of(*id) == Some(topic))
                    .map(|(name, _)| name.clone())
                    .collect();
                (topic, names)
            })
            .max_by_key(|(_, names)| names.len())
            .unwrap()
    }

    pub(super) async fn delete_topic(&self, topic: i64) {
        self.mock
            .delete_topic(self.group(), 0, topic)
            .await
            .unwrap();
    }

    /// A mount of the owner's volume on `self.mock`, as the CLI does it.
    pub(super) async fn mount_owner(&self) -> CryptFs {
        let mut opened = open(
            &self.owner.config.volume_id.to_string(),
            self.volumes.path(),
        );
        let conn = open_sdo_mount_db(&mut opened).unwrap();
        let fs = mount_builder(&opened, conn);
        prepare_sdo_mount(self.mock.clone(), &opened, fs, None)
            .await
            .unwrap()
            .0
    }
}

/// An extra topic an administrator deleted no longer stops anything: a fresh
/// computer attaches, mounts and reads what is in the other topics, the topic
/// is recorded as retired on that computer, and the warning is given once for
/// the whole attach and mount.
#[tokio::test]
async fn a_deleted_extra_topic_does_not_stop_attach_or_mount_and_warns_once() {
    let (log, _guard) = capture_logs();
    let f = fixture(2, 40).await;
    let (dead, lost) = f.busiest_extra();
    assert!(!lost.is_empty() && lost.len() < f.files.len());
    f.delete_topic(dead).await;

    let fresh = tempfile::tempdir().unwrap();
    let computer = Arc::new(f.mock.fork_session());
    let mut attached = attach_command(
        computer.as_ref(),
        f.group(),
        f.owner.config.telegram_topic_id,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        f.owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .expect("a volume with a deleted extra topic still attaches");
    assert_eq!(attached.config.retired_topic_ids, vec![dead]);
    let on_disk = open(&attached.config.volume_id.to_string(), fresh.path());
    assert_eq!(on_disk.config.retired_topic_ids, vec![dead]);

    let conn = open_sdo_mount_db(&mut attached).unwrap();
    let fs = mount_builder(&attached, conn);
    let (fs, _) = prepare_sdo_mount(computer.clone(), &attached, fs, None)
        .await
        .expect("and mounts");
    for (name, id) in &f.files {
        let found = fs.store().lookup(1, name).unwrap().is_some();
        assert_eq!(
            found,
            f.mock.upload_topic_of(*id) != Some(dead),
            "{name} (message {id})"
        );
    }
    assert_eq!(
        log.count(WARNING),
        1,
        "one warning for the attach and the mount together:\n{}",
        log.text()
    );
    assert!(
        log.text().contains(&dead.to_string())
            && log.text().contains(&f.owner.config.volume_id.to_string()),
        "the warning names the topic and the volume:\n{}",
        log.text()
    );
}

/// The owner's mount finds the topic gone, publishes a header revision that
/// retires it (never the home topic), records it in the config, and then writes
/// only to live topics.
#[tokio::test]
async fn the_owner_mount_retires_the_topic_in_the_header_and_stops_writing_to_it() {
    let _logs = capture_logs();
    let f = fixture(2, 30).await;
    let (dead, _) = f.busiest_extra();
    let before = f.owner.config.sdo_header_revision_published;
    f.delete_topic(dead).await;

    let fs = f.mount_owner().await;
    // The set the mount installed for uploads has no dead topic in it, before
    // any upload has found out the hard way.
    let installed = f
        .mock
        .installed_upload_topics()
        .expect("a set is installed");
    assert!(!installed.all().contains(&dead), "{:?}", installed.all());
    assert_eq!(installed.declared_extra().len(), 2, "still declared");
    drop(fs);
    let after = open(&f.owner.config.volume_id.to_string(), f.volumes.path());
    assert_eq!(after.config.retired_topic_ids, vec![dead]);
    assert_eq!(after.config.sdo_header_revision_published, before + 1);
    let (_, header, _) = discover_latest_header(
        f.mock.as_ref(),
        f.group(),
        after.config.telegram_topic_id,
        &after.hierarchy.integrity,
        after.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(header.retired_topics, vec![dead]);
    assert!(
        header.extra_topics.contains(&dead),
        "a header never drops a topic"
    );
    assert_eq!(header.revision, before + 1);
    // Writes after the mount went to live topics only.
    let mut written = Vec::new();
    for i in 0..60 {
        written.push(publish_file(&f.mock, &after, &format!("new-{i}.txt"), b"x", 9_000 + i).await);
    }
    for id in written {
        let topic = f.mock.upload_topic_of(id).unwrap();
        assert_ne!(topic, dead);
    }
    // A second mount has nothing new to say: no further revision, no warning.
    let (log, _guard) = capture_logs();
    drop(f.mount_owner().await);
    let again = open(&f.owner.config.volume_id.to_string(), f.volumes.path());
    assert_eq!(again.config.sdo_header_revision_published, before + 1);
    assert_eq!(log.count(WARNING), 0, "{}", log.text());
}

/// A computer that is not the owner records the topic locally and mounts, but
/// cannot publish a header.
#[tokio::test]
async fn a_computer_that_is_not_the_owner_cannot_publish_a_retirement() {
    let _logs = capture_logs();
    let f = fixture(2, 20).await;
    let (dead, _) = f.busiest_extra();
    f.delete_topic(dead).await;
    let fresh = tempfile::tempdir().unwrap();
    let computer = Arc::new(f.mock.fork_session());
    let mut attached = attach_command(
        computer.as_ref(),
        f.group(),
        f.owner.config.telegram_topic_id,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        f.owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap();
    let conn = open_sdo_mount_db(&mut attached).unwrap();
    let fs = mount_builder(&attached, conn);
    prepare_sdo_mount(computer.clone(), &attached, fs, None)
        .await
        .unwrap();
    assert!(
        !topics::publish_retired(computer.as_ref(), &attached, &[dead])
            .await
            .unwrap()
    );
    let (_, header, _) = discover_latest_header(
        computer.as_ref(),
        f.group(),
        attached.config.telegram_topic_id,
        &attached.hierarchy.integrity,
        attached.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(header.retired_topics.is_empty());
}

/// The mount names the files whose latest version was only in the deleted
/// topic, from the owner's local index, and not the files that survive.
#[tokio::test]
async fn the_mount_log_names_the_files_whose_latest_version_was_only_in_the_topic() {
    let f = fixture(2, 40).await;
    let (dead, lost) = f.busiest_extra();
    f.delete_topic(dead).await;
    let (log, _guard) = capture_logs();
    drop(f.mount_owner().await);
    let text = log.text();
    assert!(
        text.contains(&format!(
            "{} file(s) had their latest version only in a deleted topic",
            lost.len()
        )),
        "{text}"
    );
    for (name, _) in &f.files {
        assert_eq!(
            text.contains(name.as_str()),
            lost.contains(name),
            "{name}\n{text}"
        );
    }
}

/// The pure part of that report: a file whose latest version is not on
/// Telegram is lost; an older version that survives is said so; a deleted file
/// is not lost, and neither is one that has a newer live version this
/// computer never saw.
#[test]
fn lost_latest_names_files_whose_newest_version_is_not_on_telegram() {
    use teagarden_core::sdo::{SdoKind, SdoRecord};
    let record = |path: &str, clock: u64, deleted: bool| SdoRecord {
        path: path.into(),
        kind: SdoKind::File,
        clock_ms: clock,
        clock_counter: 0,
        author_device_id: uuid::Uuid::from_bytes([1; 16]),
        version_id: uuid::Uuid::new_v4(),
        deleted,
        legacy: false,
        implicit: false,
    };
    let newer_elsewhere = record("e.txt", 2, false);
    let known: Vec<topics::KnownVersion> = [
        record("a.txt", 1, false), // only version, on Telegram
        record("b.txt", 1, false), // older, on Telegram
        record("b.txt", 2, false), // newer, gone
        record("c.txt", 1, false), // only version, gone
        record("d.txt", 1, false), // gone, then deleted
        record("d.txt", 2, true),
        record("e.txt", 1, false), // gone, but a newer one exists that this computer never saw
    ]
    .into_iter()
    .map(|record| topics::KnownVersion {
        record,
        wire: Vec::new(),
        complete: false,
    })
    .collect();
    // What the scan of the live topics found: a, and b's older version.
    let live = vec![
        known[0].record.clone(),
        known[1].record.clone(),
        newer_elsewhere,
    ];
    let lost = topics::lost_latest(&known, &live, &Default::default()).unwrap();
    assert_eq!(
        lost.iter()
            .map(|file| (file.path.as_str(), file.older_version_survives))
            .collect::<Vec<_>>(),
        vec![("b.txt", true), ("c.txt", false)]
    );
    assert!(topics::describe_lost(&lost).contains("c.txt"));
}

/// The home topic holds the headers. Without it nothing can be attached,
/// mounted or read, and the error says why.
#[tokio::test]
async fn a_deleted_home_topic_is_fatal_with_a_clear_message() {
    let _logs = capture_logs();
    let f = fixture(2, 10).await;
    let home = f.owner.config.telegram_topic_id;
    f.delete_topic(home).await;

    // Attach.
    let fresh = tempfile::tempdir().unwrap();
    let computer = f.mock.fork_session();
    let error = attach_command(
        &computer,
        f.group(),
        home,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        f.owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .map(|_| ())
    .expect_err("no headers, no attach");
    let message = format!("{error:#}");
    assert!(
        message.contains(&format!("home topic {home}"))
            && message.contains("does not exist on Telegram")
            && message.contains("headers"),
        "{message}"
    );

    // Mount.
    let mut opened = open(&f.owner.config.volume_id.to_string(), f.volumes.path());
    let conn = open_sdo_mount_db(&mut opened).unwrap();
    let fs = mount_builder(&opened, conn);
    let error = prepare_sdo_mount(f.mock.clone(), &opened, fs, None)
        .await
        .map(|_| ())
        .expect_err("no headers, no mount");
    let message = format!("{error:#}");
    assert!(
        message.contains(&format!("home topic {home}"))
            && message.contains("does not exist on Telegram"),
        "{message}"
    );
    assert!(
        !open(&f.owner.config.volume_id.to_string(), f.volumes.path())
            .config
            .retired_topic_ids
            .contains(&home),
        "the home topic is never retired"
    );
}

/// The watcher: a topic deleted while the volume is mounted is dropped after
/// the first failed read, warned of once however many rounds follow, and left
/// out of the set uploads choose from.
#[tokio::test(start_paused = true)]
async fn the_watcher_drops_a_topic_deleted_during_the_mount_and_warns_once() {
    let (log, _guard) = capture_logs();
    let transport = Arc::new(MockTransport::new());
    let (group, topics) = (-100i64, vec![10i64, 11, 12]);
    transport
        .set_upload_topics(teagarden_core::topics::TopicSet::new(10, &[11, 12]).unwrap())
        .unwrap();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    let volume = uuid::Uuid::new_v4();
    let handle = start_sdo_topic_poller(
        transport.clone(),
        group,
        10,
        topics.clone(),
        volume,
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
        sender,
        None,
        None,
        None,
    );
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    transport.delete_topic(group, 0, 11).await.unwrap();
    // Two pushes in a topic that still exists: two more rounds.
    for (id, topic) in [(10, 12), (20, 10)] {
        transport.put_text_message(id, group, topic);
        transport.push_topic_message(group, topic);
        let batch = tokio::time::timeout(std::time::Duration::from_secs(60), receiver.recv())
            .await
            .expect("the watcher still delivers")
            .expect("batch");
        assert_eq!(batch.high_water_id, id);
        batch.ack.send(Ok(())).unwrap();
    }
    assert_eq!(log.count(WARNING), 1, "{}", log.text());
    assert!(log.text().contains(&volume.to_string()), "{}", log.text());
    // Uploads no longer choose the dead topic.
    let mut chosen = std::collections::BTreeSet::new();
    for i in 0..60u8 {
        let result = transport.upload_block(&[i; 64], "x").await;
        if let Ok(result) = result {
            chosen.insert(transport.upload_topic_of(result.message_id).unwrap());
        }
    }
    assert!(!chosen.contains(&11), "{chosen:?}");
    assert!(chosen.contains(&12));
    handle.abort();
}
