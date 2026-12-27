//! `teagarden volume add-topic`: give an existing volume more extra topics.
//!
//! The order is what makes it safe to interrupt. The title of a topic is saved
//! in the config (`pending_topics`) before Telegram is asked to create it, and
//! its id right after Telegram answers, so a run that dies at any point leaves
//! a record of what it may have made. The next run finishes the topics it
//! knows, and names a topic whose creation was in flight: it may exist in the
//! group, and `teagarden` cannot tell which one it is.

use super::*;
use teagarden_core::topics::{canonical_extra, MAX_EXTRA_TOPICS};
use teagarden_core::volume::config::PendingTopic;

/// Most topics one run adds (as `volume create --extra-topics` does).
pub(crate) const ADD_TOPIC_MAX_COUNT: usize = EXTRA_TOPICS_MAX;

/// What a run did, for the command to print and for tests.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct AddTopicReport {
    /// Topics created by this run.
    pub created: Vec<i64>,
    /// Topics an earlier, interrupted run had created that this run finished.
    pub resumed: Vec<i64>,
    /// Titles of topics an earlier run may have created without learning their
    /// ids. They may exist in the group.
    pub possible_orphans: Vec<String>,
    /// The volume's extra topics after the run, retired ones included.
    pub extra_topics: Vec<i64>,
}

/// `count` is 1 to [`ADD_TOPIC_MAX_COUNT`]. Checked before Telegram is asked.
pub(crate) fn validate_count(count: usize) -> Result<()> {
    anyhow::ensure!(
        (1..=ADD_TOPIC_MAX_COUNT).contains(&count),
        "--count must be between 1 and {ADD_TOPIC_MAX_COUNT}; got {count}"
    );
    Ok(())
}

/// `teagarden volume add-topic VOLUME [--count N]`.
pub async fn add_topic(
    volume: &str,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
    count: usize,
) -> Result<()> {
    validate_count(count)?;
    let volumes_dir = manager::default_volumes_dir();
    let id = resolve_volume_id(volume, &volumes_dir)?;
    if let Some(mountpoint) = active_fuse_mounts().get(&id) {
        anyhow::bail!(
            "volume '{volume}' is mounted at {mountpoint}; unmount it first \
             (`teagarden volume unmount {mountpoint}`), then run `teagarden volume add-topic` \
             again. A mounted volume reads the topics its header named when it was mounted, so \
             it would not see files written to a new topic."
        );
    }
    let _volume_lock = manager::VolumeLock::acquire_exclusive(&volumes_dir.join(&id))
        .map_err(|e| anyhow::anyhow!("cannot change volume '{volume}' now: {e}"))?;
    let mut opened = utils::open_volume_any(&id, password_file, recovery_file, &volumes_dir)?;
    let client = connect_user_session().await?;
    let report = add_topics_command(&client, &mut opened, count).await?;
    print!("{}", describe(volume, &report));
    Ok(())
}

/// What the command prints.
pub(crate) fn describe(volume: &str, report: &AddTopicReport) -> String {
    let mut text = String::new();
    for title in &report.possible_orphans {
        text.push_str(&format!(
            "An earlier `volume add-topic` stopped while creating a topic titled \"{title}\"; \
             it may exist in the group without being part of the volume. Look for it in \
             Telegram and delete it if it is there.\n"
        ));
    }
    if !report.resumed.is_empty() {
        text.push_str(&format!(
            "Finished the topics an earlier run had created: {:?}\n",
            report.resumed
        ));
    }
    text.push_str(&format!(
        "Added {} topic(s) to volume '{volume}': {:?}. It now has {} extra topic(s).\n\
         A computer that has this volume mounted keeps reading the topics it had; unmount and \
         mount it again there.\n",
        report.created.len() + report.resumed.len(),
        [report.resumed.as_slice(), report.created.as_slice()].concat(),
        report.extra_topics.len()
    ));
    text
}

fn save(
    config: &mut VolumeConfig,
    opened: &manager::OpenVolumeResult,
    admin: &manager::OwnerAdminLock,
) -> Result<()> {
    manager::save_config_resealed_in_transaction(
        config,
        &opened.hierarchy,
        &opened.paths.config_path,
        admin,
    )
    .context("record the new topics in the volume's config")
}

/// Add topics to the volume, or finish an earlier run that was interrupted.
/// Owner only: the header that names the topics is signed by the owner.
pub(crate) async fn add_topics_command(
    forum: &dyn ForumAdmin,
    opened: &mut manager::OpenVolumeResult,
    count: usize,
) -> Result<AddTopicReport> {
    validate_count(count)?;
    anyhow::ensure!(
        load_owner_capability(&opened.paths.config_path).is_ok(),
        "only the owner's computer can add topics: the header that names them is signed with \
         the owner key, and this computer does not have it"
    );
    let access_hash = bind_opened_topic_to_publish(forum, opened).await?;
    // A header an interrupted run had reserved goes out first.
    repair_pending_header_before_mount(forum, opened).await?;

    let admin = manager::OwnerAdminLock::acquire(&opened.paths.base_dir)?;
    let mut config: VolumeConfig =
        serde_json::from_slice(&std::fs::read(&opened.paths.config_path)?)?;
    manager::verify_config_anchors(&config, &opened.hierarchy)?;
    let (_, mut header, _) = discover_latest_header(
        forum,
        config.telegram_group_id,
        config.telegram_topic_id,
        &opened.hierarchy.integrity,
        config.sdo_owner_public_key.as_deref(),
    )
    .await?
    .context("volume has no authenticated current header")?;
    policy::observe(&opened.paths.config_path, &header)?;
    anyhow::ensure!(
        header.revision == config.sdo_header_revision_published,
        "Telegram's newest header (revision {}) is not the one this computer last published \
         (revision {}); mount the volume once to refresh it, then run this again",
        header.revision,
        config.sdo_header_revision_published
    );
    let home = header.topic_id;

    // What an earlier run left: topics with ids (made, maybe not yet in the
    // header) and titles without ids (possibly made).
    let mut report = AddTopicReport::default();
    let known: Vec<PendingTopic> = std::mem::take(&mut config.pending_topics);
    let mut to_publish: Vec<i64> = Vec::new();
    for pending in &known {
        match pending.topic_id {
            // Published, but the run died before the config followed.
            Some(topic) if header.extra_topics.contains(&topic) => report.resumed.push(topic),
            Some(topic) => {
                report.resumed.push(topic);
                to_publish.push(topic);
            }
            None => report.possible_orphans.push(pending.title.clone()),
        }
    }
    // What an interrupted run had made counts toward `count`: running the same
    // command again finishes it and does not add the topics a second time.
    let needed = count.saturating_sub(report.resumed.len());
    anyhow::ensure!(
        header.extra_topics.len() + to_publish.len() + needed <= MAX_EXTRA_TOPICS,
        "a volume may have at most {MAX_EXTRA_TOPICS} extra topics, retired ones included (a \
         retired topic stays in the header for good); this one has {} and would get {}. Nothing \
         was created.",
        header.extra_topics.len(),
        to_publish.len() + needed
    );
    for title in &report.possible_orphans {
        eprintln!(
            "An earlier run stopped while creating a topic titled \"{title}\"; it may exist in \
             the group without being part of the volume."
        );
    }
    // The ids the earlier run recorded stay recorded until the header has them.
    config.pending_topics = to_publish
        .iter()
        .map(|&topic| PendingTopic {
            title: known
                .iter()
                .find(|pending| pending.topic_id == Some(topic))
                .map(|pending| pending.title.clone())
                .unwrap_or_default(),
            topic_id: Some(topic),
        })
        .collect();
    if !known.is_empty() {
        save(&mut config, opened, &admin)?;
    }

    for _ in 0..needed {
        // The same generator `volume create` titles its topics with.
        let title = teagarden_core::volume::names::generate_three_word_name();
        config.pending_topics.push(PendingTopic {
            title: title.clone(),
            topic_id: None,
        });
        save(&mut config, opened, &admin)?;
        let topic = forum
            .create_topic(config.telegram_group_id, access_hash, &title)
            .await
            .map_err(utils::telegram_err)
            .context(
                "create a topic (the run can be repeated: it finishes what it made and names \
                 any topic that may have been created without being recorded)",
            )?;
        let slot = config
            .pending_topics
            .iter_mut()
            .rev()
            .find(|pending| pending.topic_id.is_none())
            .context("the topic being created is not in the pending list")?;
        slot.topic_id = Some(topic);
        save(&mut config, opened, &admin)?;
        report.created.push(topic);
        to_publish.push(topic);
    }

    // The header names the topics; only after it does can anything use them.
    let mut extras = header.extra_topics.clone();
    extras.extend(to_publish.iter().copied());
    let extras = canonical_extra(home, extras);
    teagarden_core::topics::validate_extra(home, &extras)
        .context("Telegram returned unusable topic ids")?;
    if !to_publish.is_empty() {
        header.extra_topics = extras.clone();
        publish_signed_header_update_in_transaction(
            forum,
            &config,
            &opened.hierarchy,
            &opened.paths.config_path,
            config.sdo_header_revision_published,
            header,
            &admin,
        )
        .await?;
    }

    // Published: the config follows the header and the intent is done.
    let mut config: VolumeConfig =
        serde_json::from_slice(&std::fs::read(&opened.paths.config_path)?)?;
    manager::verify_config_anchors(&config, &opened.hierarchy)?;
    config.extra_topic_ids = extras.clone();
    config.pending_topics.clear();
    save(&mut config, opened, &admin)?;
    opened.config = config;
    report.extra_topics = extras;
    Ok(report)
}
