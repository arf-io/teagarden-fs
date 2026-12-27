//! `volume add-topic` over `MockTransport`: the new topics reach the header,
//! the config and the uploads, and a run that stops part-way can be repeated.

use super::add_topic::{add_topics_command, AddTopicReport};
use super::multi_topic_tests::{
    create, delete_topic_calls, delete_with, mount_builder, open, publish_file, PASSWORD,
};
use super::topic_resilience_tests::fixture;
use super::*;
use teagarden_telegram::mock::{ForumCall, MockTransport};

fn create_calls(mock: &MockTransport) -> usize {
    mock.forum_calls()
        .into_iter()
        .filter(|call| matches!(call, ForumCall::CreateTopic { .. }))
        .count()
}

async fn latest_header(
    mock: &MockTransport,
    opened: &manager::OpenVolumeResult,
) -> teagarden_core::sdo::HeaderDocument {
    discover_latest_header(
        mock,
        opened.config.telegram_group_id,
        opened.config.telegram_topic_id,
        &opened.hierarchy.integrity,
        opened.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap()
    .1
}

fn on_disk(opened: &manager::OpenVolumeResult, volumes: &std::path::Path) -> VolumeConfig {
    open(&opened.config.volume_id.to_string(), volumes).config
}

/// Adding topics publishes a header revision with them, records them in the
/// config, leaves nothing pending, and lets a fresh computer and the owner's
/// next mount use them: new uploads spread over the old and the new topics.
#[tokio::test]
async fn add_topic_publishes_them_and_new_uploads_spread_over_them() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let mut owner = create(&mock, cfg.path(), volumes.path(), 1).await;
    let creates_before = create_calls(&mock);
    let revision = latest_header(&mock, &owner).await.revision;
    let old = owner.config.topic_set().unwrap();
    assert_eq!(old.len(), 2);

    let report = add_topics_command(mock.as_ref(), &mut owner, 2)
        .await
        .unwrap();
    assert_eq!(create_calls(&mock) - creates_before, 2);
    assert_eq!(report.created.len(), 2);
    assert!(report.resumed.is_empty() && report.possible_orphans.is_empty());
    assert_eq!(report.extra_topics.len(), 3);

    let header = latest_header(&mock, &owner).await;
    assert_eq!(header.revision, revision + 1);
    assert_eq!(header.extra_topics, report.extra_topics);
    assert_eq!(
        header.topic_id,
        old.home(),
        "the home topic does not change"
    );
    let saved = on_disk(&owner, volumes.path());
    assert_eq!(saved.extra_topic_ids, report.extra_topics);
    assert!(saved.pending_topics.is_empty());
    assert_eq!(saved.sdo_header_revision_published, revision + 1);

    // A fresh computer learns the larger set from the header.
    let fresh = tempfile::tempdir().unwrap();
    let computer = mock.fork_session();
    let attached = attach_command(
        &computer,
        owner.config.telegram_group_id,
        owner.config.telegram_topic_id,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap();
    assert_eq!(attached.config.extra_topic_ids, report.extra_topics);

    // The owner's next mount installs it, and files spread over all four.
    let conn = open_sdo_mount_db(&mut owner).unwrap();
    let fs = mount_builder(&owner, conn);
    let (fs, _) = prepare_sdo_mount(mock.clone(), &owner, fs, None)
        .await
        .unwrap();
    drop(fs);
    let mut ids = Vec::new();
    for i in 0..120 {
        ids.push(publish_file(&mock, &owner, &format!("n-{i}.txt"), b"x", 7_000 + i).await);
    }
    let mut counts = std::collections::BTreeMap::new();
    for id in ids {
        *counts
            .entry(mock.upload_topic_of(id).unwrap())
            .or_insert(0usize) += 1;
    }
    let mut every = vec![header.topic_id];
    every.extend(&report.extra_topics);
    for topic in &every {
        assert!(
            counts.get(topic).copied().unwrap_or(0) > 0,
            "topic {topic} got no files: {counts:?}"
        );
    }
}

/// The header upload fails after the topics exist. The next run finds them in
/// the config, publishes them, and creates none a second time.
#[tokio::test]
async fn a_run_that_dies_before_the_header_is_finished_by_the_next_run() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let mut owner = create(&mock, cfg.path(), volumes.path(), 1).await;
    let creates_before = create_calls(&mock);
    let revision = latest_header(&mock, &owner).await.revision;

    mock.set_fail_uploads_after(0);
    let error = add_topics_command(mock.as_ref(), &mut owner, 2)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("upload failed"), "{error:#}");
    mock.set_fail_uploads_after(usize::MAX);
    assert_eq!(create_calls(&mock) - creates_before, 2, "both were created");
    // Recorded locally, not yet in the header.
    let saved = on_disk(&owner, volumes.path());
    assert_eq!(saved.pending_topics.len(), 2);
    assert!(saved.pending_topics.iter().all(|p| p.topic_id.is_some()));
    assert_eq!(latest_header(&mock, &owner).await.revision, revision);

    let mut owner = open(&owner.config.volume_id.to_string(), volumes.path());
    let report = add_topics_command(mock.as_ref(), &mut owner, 2)
        .await
        .unwrap();
    assert_eq!(
        create_calls(&mock) - creates_before,
        2,
        "the second run made no topic"
    );
    assert_eq!(report.resumed.len(), 2);
    assert!(report.created.is_empty());
    let header = latest_header(&mock, &owner).await;
    assert_eq!(header.revision, revision + 1, "one revision, not two");
    assert_eq!(header.extra_topics.len(), 3);
    let saved = on_disk(&owner, volumes.path());
    assert!(saved.pending_topics.is_empty());
    assert_eq!(saved.extra_topic_ids, header.extra_topics);

    // Running it again with the same count finds nothing pending and adds two
    // more, as a new command should.
    let again = add_topics_command(mock.as_ref(), &mut owner, 1)
        .await
        .unwrap();
    assert_eq!(again.created.len(), 1);
    assert_eq!(again.extra_topics.len(), 4);
}

/// The run dies while Telegram is creating a topic, so no id was recorded. The
/// next run says so, and finishes the topic that was recorded.
#[tokio::test]
async fn a_run_that_dies_while_creating_names_the_topic_that_may_exist() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let mut owner = create(&mock, cfg.path(), volumes.path(), 1).await;
    let before = create_calls(&mock);
    // The first new topic is made; the second create fails.
    mock.fail_create_topic_call(before + 2);
    add_topics_command(mock.as_ref(), &mut owner, 2)
        .await
        .unwrap_err();
    let saved = on_disk(&owner, volumes.path());
    assert_eq!(saved.pending_topics.len(), 2);
    assert!(saved.pending_topics[0].topic_id.is_some());
    assert!(saved.pending_topics[1].topic_id.is_none());
    let lost_title = saved.pending_topics[1].title.clone();
    assert_eq!(
        latest_header(&mock, &owner).await.extra_topics.len(),
        1,
        "nothing was published"
    );

    let mut owner = open(&owner.config.volume_id.to_string(), volumes.path());
    let report: AddTopicReport = add_topics_command(mock.as_ref(), &mut owner, 2)
        .await
        .unwrap();
    assert_eq!(report.possible_orphans, vec![lost_title.clone()]);
    assert_eq!(report.resumed.len(), 1);
    assert_eq!(report.created.len(), 1);
    assert_eq!(report.extra_topics.len(), 3);
    assert_eq!(create_calls(&mock) - before, 3);
    assert!(
        super::add_topic::describe("v", &report).contains(&lost_title),
        "the output names the title"
    );
    assert!(on_disk(&owner, volumes.path()).pending_topics.is_empty());
}

/// At most 16 extra topics, retired ones included, refused before Telegram is
/// asked to make any.
#[tokio::test]
async fn the_sixteen_topic_limit_is_checked_before_a_topic_is_made() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let mut owner = create(&mock, cfg.path(), volumes.path(), 3).await;
    for _ in 0..4 {
        add_topics_command(mock.as_ref(), &mut owner, 3)
            .await
            .unwrap();
    }
    assert_eq!(owner.config.extra_topic_ids.len(), 15);
    let before = create_calls(&mock);
    let error = add_topics_command(mock.as_ref(), &mut owner, 2)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("at most 16 extra topics"),
        "{error:#}"
    );
    assert_eq!(create_calls(&mock), before, "no topic was made");
    assert!(on_disk(&owner, volumes.path()).pending_topics.is_empty());
    let last = add_topics_command(mock.as_ref(), &mut owner, 1)
        .await
        .unwrap();
    assert_eq!(last.extra_topics.len(), 16);
}

/// The count is 1 to 3.
#[tokio::test]
async fn the_count_is_one_to_three() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let mut owner = create(&mock, cfg.path(), volumes.path(), 1).await;
    let before = create_calls(&mock);
    for count in [0, 4] {
        let error = add_topics_command(mock.as_ref(), &mut owner, count)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("--count must be between 1 and 3"),
            "{error:#}"
        );
    }
    assert_eq!(create_calls(&mock), before);
}

/// Only the owner signs the header that names the topics. A computer that
/// attached has no owner key, and nothing is created.
#[tokio::test]
async fn a_computer_that_is_not_the_owner_cannot_add_topics() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let owner = create(&mock, cfg.path(), volumes.path(), 1).await;
    let fresh = tempfile::tempdir().unwrap();
    let computer = mock.fork_session();
    let mut attached = attach_command(
        &computer,
        owner.config.telegram_group_id,
        owner.config.telegram_topic_id,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap();
    let before = create_calls(&mock);
    let error = add_topics_command(&computer, &mut attached, 1)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("only the owner's computer can add topics"),
        "{error:#}"
    );
    assert_eq!(create_calls(&mock), before);
}

/// A retired topic stays in the header, so adding topics keeps it there and
/// counts it against the limit; the new topic is live.
#[tokio::test]
async fn adding_a_topic_keeps_a_retired_one_in_the_header() {
    let f = fixture(2, 20).await;
    let (dead, _) = f.busiest_extra();
    f.delete_topic(dead).await;
    drop(f.mount_owner().await);
    let mut owner = open(&f.owner.config.volume_id.to_string(), f.volumes.path());
    let report = add_topics_command(f.mock.as_ref(), &mut owner, 1)
        .await
        .unwrap();
    let header = latest_header(&f.mock, &owner).await;
    assert_eq!(header.retired_topics, vec![dead]);
    assert_eq!(header.extra_topics.len(), 3);
    assert!(header.extra_topics.contains(&dead));
    let set = header.topic_set().unwrap();
    assert!(!set.all().contains(&dead));
    assert!(set.all().contains(&report.created[0]));
    assert_eq!(set.len(), 3, "home, one old extra, the new one");
}

/// `volume delete` after a `volume add-topic` that stopped before its header
/// was published deletes the topics that run made too, not only the ones the
/// header names.
#[tokio::test]
async fn delete_removes_a_topic_an_unfinished_add_topic_made() {
    let (volumes, cfg) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mock = Arc::new(MockTransport::new_unbound());
    let mut owner = create(&mock, cfg.path(), volumes.path(), 1).await;
    mock.set_fail_uploads_after(0);
    add_topics_command(mock.as_ref(), &mut owner, 1)
        .await
        .unwrap_err();
    mock.set_fail_uploads_after(usize::MAX);
    let pending = on_disk(&owner, volumes.path()).pending_topics[0]
        .topic_id
        .unwrap();
    let id = owner.config.volume_id.to_string();
    delete_with(&mock, volumes.path(), cfg.path(), &id)
        .await
        .unwrap();
    assert!(mock.topic_deleted(pending), "the unpublished topic is gone");
    let mut every = owner.config.topic_set().unwrap().all();
    every.push(pending);
    let mut deleted = delete_topic_calls(&mock);
    deleted.sort_unstable();
    every.sort_unstable();
    assert_eq!(deleted, every);
}
