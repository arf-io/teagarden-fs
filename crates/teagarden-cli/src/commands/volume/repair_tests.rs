//! `volume repair` over `MockTransport`, from a real local index: a volume is
//! written, mounted once (which fills the owner's index), a topic is deleted,
//! and the repair is checked against what a fresh computer then sees.

use super::multi_topic_tests::{mount_builder, open, PASSWORD};
use super::repair::{describe, repair_command};
use super::topic_resilience_tests::{empty_fixture, Fixture};
use super::*;
use std::sync::atomic::AtomicBool;
use teagarden_core::sdo::SdoKind;
use teagarden_telegram::mock::{ForumCall, MockTransport};

/// One object written to the volume, and where it went.
#[derive(Clone, Debug)]
pub(super) struct Written {
    pub(super) path: String,
    pub(super) kind: SdoKind,
    pub(super) deleted: bool,
    pub(super) size: usize,
    pub(super) clock: u64,
    pub(super) message_id: i64,
}

pub(super) async fn publish_object(
    f: &Fixture,
    path: &str,
    kind: SdoKind,
    content: &[u8],
    deleted: bool,
    clock: u64,
) -> Written {
    let mut metadata =
        legacy_v2_logical_metadata(&teagarden_core::sdo::SdoObjectMetadata::test_fixture());
    metadata.path = Some(path.into());
    metadata.kind = kind;
    metadata.deleted = deleted;
    let content: &[u8] = if deleted || kind == SdoKind::Directory {
        &[]
    } else {
        content
    };
    metadata.size = content.len() as u64;
    metadata.version_id = uuid::Uuid::new_v4();
    metadata.file_id = uuid::Uuid::new_v4();
    metadata.clock_ms = clock;
    let wire = teagarden_core::sdo::SdoFileObjectV3::encode(
        f.owner.config.volume_id,
        0,
        &f.owner.hierarchy.meta,
        metadata,
        content,
    )
    .unwrap();
    let message_id = f
        .mock
        .upload_file_object(&wire, "teagarden-file-v3.tgf")
        .await
        .unwrap()
        .message_id;
    Written {
        path: path.into(),
        kind,
        deleted,
        size: content.len(),
        clock,
        message_id,
    }
}

/// Content files, empty files, directories, and files that were written and
/// then deleted, all at the top of the tree.
async fn populate(f: &Fixture) -> Vec<Written> {
    let mut all = Vec::new();
    for i in 0..24 {
        all.push(
            publish_object(
                f,
                &format!("c-{i:02}"),
                SdoKind::File,
                format!("content {i}").as_bytes(),
                false,
                1_000 + i,
            )
            .await,
        );
        all.push(
            publish_object(
                f,
                &format!("e-{i:02}"),
                SdoKind::File,
                b"",
                false,
                2_000 + i,
            )
            .await,
        );
        all.push(
            publish_object(
                f,
                &format!("d-{i:02}"),
                SdoKind::Directory,
                b"",
                false,
                3_000 + i,
            )
            .await,
        );
        all.push(
            publish_object(
                f,
                &format!("x-{i:02}"),
                SdoKind::File,
                b"was here",
                false,
                4_000 + i,
            )
            .await,
        );
        all.push(
            publish_object(f, &format!("x-{i:02}"), SdoKind::File, b"", true, 5_000 + i).await,
        );
    }
    all
}

/// The newest object of each path, by clock.
fn winners(all: &[Written]) -> Vec<&Written> {
    let mut by_path: std::collections::BTreeMap<&str, &Written> = Default::default();
    for object in all {
        let slot = by_path.entry(object.path.as_str()).or_insert(object);
        if object.clock > slot.clock {
            *slot = object;
        }
    }
    by_path.into_values().collect()
}

/// What a computer that attaches now sees at the top of the tree.
async fn visible_to_a_fresh_computer(f: &Fixture) -> std::collections::BTreeSet<String> {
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
    let (fs, _) = prepare_sdo_mount(computer.clone(), &attached, fs, None)
        .await
        .unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for prefix in ["c-", "e-", "d-", "x-"] {
        for i in 0..24 {
            let name = format!("{prefix}{i:02}");
            if fs.store().lookup(1, &name).unwrap().is_some() {
                seen.insert(name);
            }
        }
    }
    seen
}

fn create_calls(mock: &MockTransport) -> usize {
    mock.forum_calls()
        .into_iter()
        .filter(|call| matches!(call, ForumCall::CreateTopic { .. }))
        .count()
}

/// The topic that holds the most winning objects without being the home topic.
fn busiest(f: &Fixture, all: &[Written]) -> i64 {
    let mut counts = std::collections::BTreeMap::<i64, usize>::new();
    for object in winners(all) {
        *counts
            .entry(f.mock.upload_topic_of(object.message_id).unwrap())
            .or_default() += 1;
    }
    f.owner
        .config
        .topic_set()
        .unwrap()
        .extra()
        .into_iter()
        .max_by_key(|topic| counts.get(topic).copied().unwrap_or(0))
        .unwrap()
}

/// The core scenario. What a topic held that has no content comes back from
/// this computer's index (empty files, directories, the deletion that keeps a
/// deleted file deleted); what had content is named as lost; what lived in the
/// other topics is untouched. A fresh computer sees exactly that.
#[tokio::test]
async fn repair_uploads_again_what_has_no_content_and_names_what_it_lost() {
    let mut f = empty_fixture(2).await;
    let all = populate(&f).await;
    f.first_mount().await;
    let dead = busiest(&f, &all);
    f.delete_topic(dead).await;
    let in_dead = |object: &Written| f.mock.upload_topic_of(object.message_id) == Some(dead);

    let mut expected_again: Vec<String> = Vec::new();
    let mut expected_lost: Vec<String> = Vec::new();
    for object in winners(&all) {
        if !in_dead(object) {
            continue;
        }
        if object.kind == SdoKind::File && !object.deleted && object.size > 0 {
            expected_lost.push(object.path.clone());
        } else {
            expected_again.push(object.path.clone());
        }
    }
    assert!(
        expected_again.len() >= 3 && expected_lost.len() >= 3,
        "the fixture should lose both kinds: {expected_again:?} {expected_lost:?}"
    );

    let mut owner = open(&f.owner.config.volume_id.to_string(), f.volumes.path());
    let creates = create_calls(&f.mock);
    let report = repair_command(f.mock.as_ref(), &mut owner).await.unwrap();
    assert_eq!(report.retired, vec![dead]);
    assert!(report.published);
    assert_eq!(report.replacement, None, "one live extra topic is left");
    assert_eq!(create_calls(&f.mock), creates);
    let mut again = report.reuploaded.clone();
    again.sort();
    expected_again.sort();
    assert_eq!(again, expected_again);
    let mut lost: Vec<String> = report.lost.iter().map(|file| file.path.clone()).collect();
    lost.sort();
    expected_lost.sort();
    assert_eq!(lost, expected_lost);
    assert!(report.known_versions > 0);
    let set = owner.config.topic_set().unwrap();
    assert_eq!(set.retired(), &[dead]);

    // What a fresh computer sees: every winner that is not lost and not a
    // deletion; the files that lost their content are gone.
    let seen = visible_to_a_fresh_computer(&f).await;
    let mut expected_seen = std::collections::BTreeSet::new();
    for object in winners(&all) {
        if object.deleted || expected_lost.contains(&object.path) {
            continue;
        }
        expected_seen.insert(object.path.clone());
    }
    // A deleted file whose deletion lived in the dead topic stays deleted
    // because the deletion was uploaded again.
    assert_eq!(seen, expected_seen);

    let text = describe("vol", &report);
    assert!(text.contains("Could not recover"), "{text}");
    for path in &expected_lost {
        assert!(text.contains(path.as_str()), "{path} in:\n{text}");
    }

    // A second repair finds nothing to publish or upload again, and says the
    // same about the lost files.
    let uploads = f.mock.message_ids().len();
    let second = repair_command(f.mock.as_ref(), &mut owner).await.unwrap();
    assert!(!second.published && second.reuploaded.is_empty());
    assert_eq!(f.mock.message_ids().len(), uploads, "nothing was uploaded");
    assert_eq!(second.lost.len(), expected_lost.len());
}

/// The index copies of the mounts are merged into one. Repair then knows the same
/// from that one alone as it knew from the copies.
#[tokio::test]
async fn repair_works_from_the_merged_index_without_the_copies() {
    let mut f = empty_fixture(2).await;
    let all = populate(&f).await;
    f.first_mount().await;
    f.first_mount().await;
    f.delete_topic(busiest(&f, &all)).await;
    let mut owner = open(&f.owner.config.volume_id.to_string(), f.volumes.path());
    let header = discover_latest_header(
        f.mock.as_ref(),
        f.group(),
        owner.config.telegram_topic_id,
        &owner.hierarchy.integrity,
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap()
    .1;
    let known = |owner: &manager::OpenVolumeResult| -> Vec<_> {
        let versions = topics::known_versions(owner, &header).unwrap().into_iter();
        versions
            .map(|v| (v.record.version_id, v.wire, v.complete))
            .collect()
    };
    let from_copies = known(&owner);
    assert!(from_copies.len() > 10);

    let base_dir = owner.paths.base_dir.clone();
    let schema = OpaqueSchema::new(owner.hierarchy.schema.clone(), &logical_tables());
    let running = AtomicBool::new(false);
    let merged = known_versions::merge_copies(&base_dir, &schema, "".as_ref(), &running);
    assert_eq!(merged.unwrap(), 2);
    let copies = base_dir.join("mount-instances");
    std::fs::rename(&copies, base_dir.join("elsewhere")).unwrap();
    assert!(known(&owner) == from_copies);
    std::fs::remove_file(base_dir.join("known-versions.db")).unwrap();
    assert!(known(&owner).is_empty(), "nothing else is read");

    std::fs::rename(base_dir.join("elsewhere"), &copies).unwrap();
    known_versions::merge_copies(&base_dir, &schema, "".as_ref(), &running).unwrap();
    std::fs::remove_dir_all(&copies).unwrap();
    let report = repair_command(f.mock.as_ref(), &mut owner).await.unwrap();
    assert!(report.reuploaded.len() >= 3 && report.lost.len() >= 3);
}

/// A volume whose only extra topic is deleted gets a new one, and uploads go
/// to it, not to the home topic alone.
#[tokio::test]
async fn repair_makes_a_replacement_topic_when_no_live_extra_topic_is_left() {
    let mut f = empty_fixture(1).await;
    populate(&f).await;
    f.first_mount().await;
    let dead = f.owner.config.topic_set().unwrap().extra()[0];
    f.delete_topic(dead).await;
    let creates = create_calls(&f.mock);

    let mut owner = open(&f.owner.config.volume_id.to_string(), f.volumes.path());
    let report = repair_command(f.mock.as_ref(), &mut owner).await.unwrap();
    let replacement = report.replacement.expect("a replacement was made");
    assert_eq!(create_calls(&f.mock) - creates, 1);
    assert_ne!(replacement, dead);
    let header = discover_latest_header(
        f.mock.as_ref(),
        f.group(),
        owner.config.telegram_topic_id,
        &owner.hierarchy.integrity,
        owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap()
    .1;
    assert_eq!(header.retired_topics, vec![dead]);
    assert_eq!(
        header.extra_topics,
        vec![dead.min(replacement), dead.max(replacement)]
    );
    assert_eq!(header.topic_set().unwrap().extra(), vec![replacement]);
    // What was in the dead topic that has no content is back, in the home
    // topic or the replacement.
    assert!(!report.reuploaded.is_empty());
    let installed = f.mock.installed_upload_topics().unwrap();
    assert_eq!(installed.extra(), vec![replacement]);
}

/// A volume with no deleted topic: nothing is published, made or uploaded.
#[tokio::test]
async fn repair_of_a_healthy_volume_changes_nothing() {
    let mut f = empty_fixture(2).await;
    populate(&f).await;
    f.first_mount().await;
    let mut owner = open(&f.owner.config.volume_id.to_string(), f.volumes.path());
    let (messages, creates) = (f.mock.message_ids().len(), create_calls(&f.mock));
    let report = repair_command(f.mock.as_ref(), &mut owner).await.unwrap();
    assert!(report.retired.is_empty() && !report.published);
    assert!(report.reuploaded.is_empty() && report.lost.is_empty());
    assert_eq!(f.mock.message_ids().len(), messages);
    assert_eq!(create_calls(&f.mock), creates);
    assert!(describe("vol", &report).contains("Nothing to repair"));
}

/// A computer that never mounted the volume knows no versions. It still
/// retires the topic, and says it could upload nothing.
#[tokio::test]
async fn repair_on_a_computer_that_never_mounted_says_it_knows_nothing() {
    let f = empty_fixture(2).await;
    let all = populate(&f).await;
    let dead = busiest(&f, &all);
    f.delete_topic(dead).await;
    let mut owner = open(&f.owner.config.volume_id.to_string(), f.volumes.path());
    let report = repair_command(f.mock.as_ref(), &mut owner).await.unwrap();
    assert!(report.published);
    assert_eq!(report.known_versions, 0);
    assert!(report.reuploaded.is_empty() && report.lost.is_empty());
    assert!(describe("vol", &report).contains("never mounted the volume"));
}

/// Only the owner's computer signs the header that retires the topic.
#[tokio::test]
async fn repair_is_for_the_owner_computer() {
    let f = empty_fixture(1).await;
    populate(&f).await;
    let fresh = tempfile::tempdir().unwrap();
    let computer = f.mock.fork_session();
    let mut attached = attach_command(
        &computer,
        f.group(),
        f.owner.config.telegram_topic_id,
        PASSWORD.as_bytes(),
        false,
        fresh.path(),
        f.owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap();
    let error = repair_command(&computer, &mut attached).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("only the owner's computer can repair"),
        "{error:#}"
    );
}
