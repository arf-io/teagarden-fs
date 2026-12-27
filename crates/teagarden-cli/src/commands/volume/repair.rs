//! `teagarden volume repair`: after an extra topic was deleted from Telegram,
//! make the volume whole again as far as this computer can.
//!
//! What it can do, and what it cannot, follows from what a computer keeps. The
//! local index of a volume holds, for every file version this computer has
//! seen, the version's header and where it was uploaded; it does not hold file
//! content (the spool is emptied once Telegram acknowledges an upload, and the
//! read cache is memory). So the objects that can be uploaded again from here
//! are those that have no content: directories, deletions and empty files. A
//! file whose latest version had content and lived only in the deleted topic is
//! lost, and the command lists it by name.

use super::topics::{self, KnownVersion, LostFile};
use super::*;

/// What a repair did.
#[derive(Debug, Default)]
pub(crate) struct RepairReport {
    /// The volume's retired extra topics after the run.
    pub retired: Vec<i64>,
    /// True when this run published the header revision that retires them.
    pub published: bool,
    /// The topic made because the volume would have had no live extra topic.
    pub replacement: Option<i64>,
    /// Paths of objects uploaded again from this computer's index.
    pub reuploaded: Vec<String>,
    /// Files whose latest version had content and was only in a retired topic.
    pub lost: Vec<LostFile>,
    /// Objects that were only in a retired topic and could not be uploaded
    /// again for another reason (an older object format).
    pub unrecoverable_other: Vec<String>,
    /// How many file versions this computer knew of. Zero for a computer that
    /// never mounted the volume.
    pub known_versions: usize,
}

/// `teagarden volume repair VOLUME`.
pub async fn repair(
    volume: &str,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<()> {
    let volumes_dir = manager::default_volumes_dir();
    let id = resolve_volume_id(volume, &volumes_dir)?;
    if let Some(mountpoint) = active_fuse_mounts().get(&id) {
        anyhow::bail!(
            "volume '{volume}' is mounted at {mountpoint}; unmount it first \
             (`teagarden volume unmount {mountpoint}`), then run `teagarden volume repair` again"
        );
    }
    let _volume_lock = manager::VolumeLock::acquire_exclusive(&volumes_dir.join(&id))
        .map_err(|e| anyhow::anyhow!("cannot repair volume '{volume}' now: {e}"))?;
    let mut opened = utils::open_volume_any(&id, password_file, recovery_file, &volumes_dir)?;
    let client = connect_user_session().await?;
    let report = repair_command(&client, &mut opened).await?;
    print!("{}", describe(volume, &report));
    Ok(())
}

/// What the command prints.
pub(crate) fn describe(volume: &str, report: &RepairReport) -> String {
    if report.retired.is_empty() {
        return format!(
            "Volume '{volume}' has no deleted topic: every topic its header names exists on \
             Telegram. Nothing to repair.\n"
        );
    }
    let mut text = format!(
        "Volume '{volume}': topic(s) {:?} were deleted from Telegram and are retired for good \
         (a header never takes a retired topic back).\n",
        report.retired
    );
    if report.published {
        text.push_str("Published the header revision that retires them.\n");
    }
    if let Some(topic) = report.replacement {
        text.push_str(&format!(
            "The volume would have had no extra topic left, so topic {topic} was created and \
             now takes the uploads.\n"
        ));
    }
    if report.known_versions == 0 {
        text.push_str(
            "This computer has never mounted the volume, so it knows no file versions and could \
             upload nothing again. Run this on the computer that used the volume.\n",
        );
    } else {
        text.push_str(&format!(
            "Uploaded again from this computer's index: {} object(s) that were only in a \
             deleted topic{}\n",
            report.reuploaded.len(),
            if report.reuploaded.is_empty() {
                "."
            } else {
                " (directories, deletions and empty files):"
            }
        ));
        for path in &report.reuploaded {
            text.push_str(&format!("  {path}\n"));
        }
    }
    if !report.lost.is_empty() {
        text.push_str(&format!(
            "Could not recover {} file(s): their latest version was only in a deleted topic, \
             and this computer keeps no copy of file content once Telegram has it. Restore them \
             from a backup or another copy:\n",
            report.lost.len()
        ));
        for file in &report.lost {
            text.push_str(&format!(
                "  {}{}\n",
                file.path,
                if file.older_version_survives {
                    " (an older version is still on Telegram and shows instead)"
                } else {
                    ""
                }
            ));
        }
    }
    for path in &report.unrecoverable_other {
        text.push_str(&format!(
            "Could not recover {path}: it was written in an older object format.\n"
        ));
    }
    if report.known_versions != 0 {
        text.push_str(
            "Only what this computer has seen is listed; a file another computer wrote and this \
             one never read is not.\n",
        );
    }
    text.push_str(
        "Other computers that mount the volume pick the change up at their next mount.\n",
    );
    text
}

/// Repair the volume. Owner only: it publishes a signed header.
pub(crate) async fn repair_command(
    forum: &dyn ForumAdmin,
    opened: &mut manager::OpenVolumeResult,
) -> Result<RepairReport> {
    use teagarden_core::sdo::SdoKind;
    anyhow::ensure!(
        load_owner_capability(&opened.paths.config_path).is_ok(),
        "only the owner's computer can repair a volume: the header that retires a topic is signed \
         with the owner key, and this computer does not have it"
    );
    bind_opened_topic_to_publish(forum, opened).await?;
    repair_pending_header_before_mount(forum, opened).await?;
    let mut report = RepairReport::default();

    let header = latest_header(forum, opened).await?;
    let scan = scan_topic_sdo_objects(
        forum,
        header.group_id,
        header.topic_id,
        &header,
        &opened.hierarchy,
    )
    .await
    .context("read the volume's live topics")?;
    let mut retired = header.retired_topics.clone();
    retired.extend(scan.gone_topics.iter().copied());
    retired.sort_unstable();
    retired.dedup();
    if retired.is_empty() {
        return Ok(report);
    }
    topics::record_retired_locally(&opened.paths.config_path, &opened.hierarchy, &retired)?;
    report.published = topics::publish_retired(forum, opened, &retired).await?;
    report.retired = retired;
    // The config on disk now records the retirement; so does this copy.
    opened.config = serde_json::from_slice(&std::fs::read(&opened.paths.config_path)?)?;

    // The volume needs a live topic besides the home topic to spread over.
    let mut header = latest_header(forum, opened).await?;
    if header.topic_set()?.extra().is_empty() {
        let added = add_topic::add_topics_command(forum, opened, 1).await?;
        report.replacement = added.created.first().copied();
        header = latest_header(forum, opened).await?;
    }
    forum
        .set_upload_topics(header.topic_set()?)
        .map_err(|e| anyhow::anyhow!("install the volume's live topics: {e}"))?;

    let known = topics::known_versions(opened, &header)?;
    report.known_versions = known.len();
    let live: Vec<teagarden_core::sdo::SdoRecord> =
        scan.records.iter().map(|v| v.record.clone()).collect();
    for (version, older_version_survives) in topics::lost_winners(&known, &live, &scan.held_back)? {
        let KnownVersion {
            record, complete, ..
        } = version;
        if *complete {
            forum
                .upload_block(&version.wire, &format!("{}.tgv", uuid::Uuid::new_v4()))
                .await
                .with_context(|| format!("upload {} again", record.path))?;
            report.reuploaded.push(record.path.clone());
        } else if record.kind == SdoKind::File && !record.deleted {
            report.lost.push(LostFile {
                path: record.path.clone(),
                version_id: record.version_id,
                older_version_survives,
            });
        } else {
            report.unrecoverable_other.push(record.path.clone());
        }
    }
    Ok(report)
}

async fn latest_header(
    forum: &dyn ForumAdmin,
    opened: &manager::OpenVolumeResult,
) -> Result<HeaderDocument> {
    let config: VolumeConfig = serde_json::from_slice(&std::fs::read(&opened.paths.config_path)?)?;
    Ok(discover_latest_header(
        forum,
        config.telegram_group_id,
        config.telegram_topic_id,
        &opened.hierarchy.integrity,
        config.sdo_owner_public_key.as_deref(),
    )
    .await?
    .context("volume has no authenticated current header")?
    .1)
}
