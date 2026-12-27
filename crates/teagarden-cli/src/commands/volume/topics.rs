//! A volume's topics once the set can change: retiring a topic that is gone,
//! reporting what that cost, adding topics, repairing, and hiding the group.
//!
//! See `docs/design/TDD-traffic-shape.md`, "Topic resilience". The code that
//! reads and mounts a volume stays in the parent module; this file is what it
//! calls when a topic turns out to be gone, and the commands built on it.

use super::*;

use std::collections::{BTreeSet, HashSet};
use teagarden_telegram::error::TelegramError;

/// Warnings already given in this process, so a topic that stays gone is
/// reported once however many times it is read (the watcher reads it every
/// round).
fn warned() -> &'static Mutex<HashSet<(uuid::Uuid, i64)>> {
    static WARNED: std::sync::OnceLock<Mutex<HashSet<(uuid::Uuid, i64)>>> =
        std::sync::OnceLock::new();
    WARNED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// The one warning for an extra topic that is gone. True the first time for
/// this volume and topic in this process.
pub(super) fn warn_gone_once(volume_id: uuid::Uuid, topic: i64) -> bool {
    let first = warned()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((volume_id, topic));
    if first {
        tracing::warn!(
            topic,
            %volume_id,
            "topic {topic} of volume {volume_id} was deleted from Telegram (a group \
             administrator can do that from any Telegram app); the volume skips it. Files \
             whose only copy was in it cannot be read; `teagarden volume repair` \
             re-uploads what this computer still has and lists what it cannot"
        );
    }
    first
}

/// Ask Telegram once more about topics a read found missing, before anything
/// irreversible is recorded: Telegram's name for "no such topic" on a read
/// (`MSG_ID_INVALID` among them) is not specific, and a retirement is never
/// undone. Returns the topics confirmed gone. A topic that answers now was a
/// passing error, and the read that skipped it was incomplete, so this fails
/// and the caller does not use that read.
pub(super) async fn confirm_gone(
    transport: &dyn BlockTransport,
    group_id: i64,
    volume_id: uuid::Uuid,
    reported: &[i64],
) -> Result<Vec<i64>> {
    let mut confirmed = Vec::new();
    for &topic in reported {
        match transport
            .list_topic_page(group_id, topic, None, None, None, 1)
            .await
        {
            Err(TelegramError::TopicNotFound(_)) => confirmed.push(topic),
            Ok(_) => anyhow::bail!(
                "topic {topic} of volume {volume_id} was reported missing and then answered; \
                 that read skipped it, so it was incomplete and was not used. Nothing was \
                 recorded. Run the command again."
            ),
            Err(other) => return Err(utils::telegram_err(other)),
        }
    }
    Ok(confirmed)
}

/// The error for a home topic that Telegram says does not exist. Fatal: the
/// home topic holds every header, and the keys are bound to it.
pub(super) fn home_gone_error(volume: impl std::fmt::Display, topic: i64) -> anyhow::Error {
    anyhow::anyhow!(
        "the home topic {topic} of {volume} does not exist on Telegram. It holds the \
         volume's headers and the keys are bound to it, so the volume can be neither attached \
         nor mounted nor read, and teagarden cannot replace it. If a group administrator \
         deleted it, the volume's data in the other topics cannot be opened either: the \
         headers are gone with it. Nothing was changed on this computer."
    )
}

/// Turn a `TopicNotFound` for `home` anywhere in `error`'s chain into the home
/// topic message; any other error is returned unchanged.
pub(super) fn explain_home_gone(
    volume: impl std::fmt::Display,
    home: i64,
    error: anyhow::Error,
) -> anyhow::Error {
    let gone = error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<TelegramError>(),
            Some(TelegramError::TopicNotFound(topic)) if *topic == home
        )
    });
    if gone {
        home_gone_error(volume, home)
    } else {
        error
    }
}

/// Record topics as retired in this computer's config (reloaded from disk, so
/// only this field changes): the reads that follow skip them even before the
/// owner has published the header. Topics that are not extra topics of the
/// volume are ignored.
pub(super) fn record_retired_locally(
    config_path: &std::path::Path,
    hierarchy: &KeyHierarchy,
    topics: &[i64],
) -> Result<Vec<i64>> {
    if topics.is_empty() {
        return Ok(Vec::new());
    }
    let mut config: VolumeConfig = serde_json::from_slice(&std::fs::read(config_path)?)
        .context("read the volume config to record a retired topic")?;
    manager::verify_config_anchors(&config, hierarchy)?;
    let mut retired = config.retired_topic_ids.clone();
    let mut added = Vec::new();
    for &topic in topics {
        if config.extra_topic_ids.contains(&topic) && !retired.contains(&topic) {
            retired.push(topic);
            added.push(topic);
        }
    }
    if added.is_empty() {
        return Ok(added);
    }
    retired.sort_unstable();
    config.retired_topic_ids = retired;
    manager::save_config_resealed(&mut config, hierarchy, config_path)
        .context("record the retired topic in the volume config")?;
    Ok(added)
}

/// A file whose latest known version is not in any live topic of the volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LostFile {
    /// The file's path in the volume.
    pub path: String,
    /// Its latest version, which Telegram no longer has.
    pub version_id: uuid::Uuid,
    /// Whether an older version of the same path is still on Telegram.
    pub older_version_survives: bool,
}

/// One file version this computer remembers, from the header of its object.
#[derive(Debug, Clone)]
pub(crate) struct KnownVersion {
    /// The version's logical record.
    pub record: teagarden_core::sdo::SdoRecord,
    /// What the index keeps of the object: its header, exactly as uploaded.
    pub wire: Vec<u8>,
    /// True when `wire` is the whole object, which it is for a version with no
    /// content (a directory, a deletion, an empty file), and can be uploaded
    /// again as it is. False when the content is not kept here.
    pub complete: bool,
}

/// The private mount indexes of this computer: a mount works on a copy of the
/// volume's index in `mount-instances/<id>/metadata.db` and does not merge it
/// back, so these copies, each as of its mount, are what the computer keeps of
/// the versions it has seen. Later mounts merge them into one (`known_versions`),
/// which comes last here.
fn local_index_paths(opened: &manager::OpenVolumeResult) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if opened.paths.db_path.is_file() {
        paths.push(opened.paths.db_path.clone());
    }
    if let Ok(entries) = std::fs::read_dir(opened.paths.base_dir.join("mount-instances")) {
        let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        dirs.sort();
        for dir in dirs {
            let db = dir.join("metadata.db");
            if db.is_file() && !paths.contains(&db) {
                paths.push(db);
            }
        }
    }
    paths.extend(known_versions::merged_index_paths(&opened.paths.base_dir));
    paths
}

/// What this computer knows of a volume's file versions: one entry per version
/// in any of its local indexes (headers only; the indexes keep no file
/// content). A computer that has never mounted the volume knows nothing.
pub(super) fn known_versions(
    opened: &manager::OpenVolumeResult,
    header: &HeaderDocument,
) -> Result<Vec<KnownVersion>> {
    use teagarden_core::sdo::{SdoFileObject, SdoFileObjectV3};
    let keys = generation_meta_keys(header, &opened.hierarchy)?;
    let schema = OpaqueSchema::new(opened.hierarchy.schema.clone(), &logical_tables());
    let mut by_version: std::collections::BTreeMap<uuid::Uuid, KnownVersion> = Default::default();
    for path in local_index_paths(opened) {
        let Ok(conn) = local_db::open_read_only(&path) else {
            continue;
        };
        let Ok(rows) =
            teagarden_store::sdo_version_store::SdoVersionStore::new(&conn, &schema).list_all()
        else {
            continue;
        };
        for stored in rows {
            let (record, complete) = match stored.wire.get(4..6) {
                Some([2, 0]) => {
                    let Some(key) = keys.get(&0) else { continue };
                    let Ok(object) =
                        SdoFileObject::decode_header(&stored.wire, header.volume_id, key)
                    else {
                        continue;
                    };
                    (
                        teagarden_core::sdo::legacy_object_record(&object.metadata),
                        false,
                    )
                }
                Some([3, 0]) if stored.wire.len() >= 30 => {
                    let generation = u64::from_le_bytes(stored.wire[22..30].try_into().unwrap());
                    let Some(key) = keys.get(&generation) else {
                        continue;
                    };
                    let Ok(object) = SdoFileObjectV3::decode_header(
                        &stored.wire,
                        header.volume_id,
                        generation,
                        key,
                    ) else {
                        continue;
                    };
                    let metadata = object.metadata;
                    let complete =
                        SdoFileObjectV3::decode(&stored.wire, header.volume_id, generation, key)
                            .is_ok();
                    let path = match metadata.kind {
                        teagarden_core::sdo::SdoKind::Device => {
                            let Some(id) = metadata.installation_id else {
                                continue;
                            };
                            id.to_string()
                        }
                        _ => {
                            let Some(path) = metadata.path.clone() else {
                                continue;
                            };
                            path
                        }
                    };
                    (
                        teagarden_core::sdo::SdoRecord {
                            path,
                            kind: metadata.kind,
                            clock_ms: metadata.clock_ms,
                            clock_counter: metadata.clock_counter,
                            author_device_id: metadata.author_device_id,
                            version_id: metadata.version_id,
                            deleted: metadata.deleted,
                            legacy: false,
                            implicit: false,
                        },
                        complete,
                    )
                }
                _ => continue,
            };
            by_version
                .entry(record.version_id)
                .or_insert_with(|| KnownVersion {
                    record,
                    wire: stored.wire.clone(),
                    complete,
                });
        }
    }
    Ok(by_version.into_values().collect())
}

/// The paths whose newest version is one this computer knows and the live
/// topics no longer hold: the newest of everything known and everything live,
/// by the clock rule a reader uses. Each comes with whether an older version of
/// the path is still live. Device records are not paths of the tree and are
/// not included. Versions that are held back (`held_back`) stand for no path.
pub(super) fn lost_winners<'a>(
    known: &'a [KnownVersion],
    live: &[teagarden_core::sdo::SdoRecord],
    held_back: &BTreeSet<uuid::Uuid>,
) -> Result<Vec<(&'a KnownVersion, bool)>> {
    use teagarden_core::sdo::SdoKind;
    let live_ids: BTreeSet<uuid::Uuid> = live.iter().map(|record| record.version_id).collect();
    let mut all: std::collections::BTreeMap<uuid::Uuid, teagarden_core::sdo::SdoRecord> = known
        .iter()
        .map(|v| (v.record.version_id, v.record.clone()))
        .collect();
    for record in live {
        all.entry(record.version_id)
            .or_insert_with(|| record.clone());
    }
    all.retain(|version, _| !held_back.contains(version));
    let view = teagarden_core::sdo::reduce_records(all.values().cloned())?;
    let by_version: std::collections::HashMap<uuid::Uuid, &KnownVersion> =
        known.iter().map(|v| (v.record.version_id, v)).collect();
    let paths: BTreeSet<&str> = all
        .values()
        .filter(|record| matches!(record.kind, SdoKind::File | SdoKind::Directory))
        .map(|record| record.path.as_str())
        .collect();
    let mut lost = Vec::new();
    for path in paths {
        let Some(winner) = view.winner(path) else {
            continue;
        };
        if live_ids.contains(&winner.version_id) {
            continue;
        }
        let Some(known) = by_version.get(&winner.version_id) else {
            continue;
        };
        let older_survives = view
            .history(path)
            .iter()
            .any(|version| !version.deleted && live_ids.contains(&version.version_id));
        lost.push((*known, older_survives));
    }
    Ok(lost)
}

/// The files whose latest version this computer knows and the live topics
/// (`live`, what the scan found) do not hold. A deleted file is not lost.
pub(super) fn lost_latest(
    known: &[KnownVersion],
    live: &[teagarden_core::sdo::SdoRecord],
    held_back: &BTreeSet<uuid::Uuid>,
) -> Result<Vec<LostFile>> {
    Ok(lost_winners(known, live, held_back)?
        .into_iter()
        .filter(|(version, _)| {
            version.record.kind == teagarden_core::sdo::SdoKind::File && !version.record.deleted
        })
        .map(|(version, older_version_survives)| LostFile {
            path: version.record.path.clone(),
            version_id: version.record.version_id,
            older_version_survives,
        })
        .collect())
}

/// The log line (and `volume repair` heading) for files that lost their
/// latest version with a topic.
pub(crate) fn describe_lost(lost: &[LostFile]) -> String {
    let mut text = format!(
        "{} file(s) had their latest version only in a deleted topic:",
        lost.len()
    );
    for file in lost {
        text.push_str(&format!(
            "\n  {}{}",
            file.path,
            if file.older_version_survives {
                " (an older version is still on Telegram)"
            } else {
                ""
            }
        ));
    }
    text
}

/// The topics a mount reads and writes: the header's set, less the extra topics
/// this computer has found gone and recorded in its own config before the owner
/// published them.
pub(super) fn effective_set(
    header: &HeaderDocument,
    config: &VolumeConfig,
) -> Result<teagarden_core::topics::TopicSet> {
    let mut set = header.topic_set()?;
    for &topic in &config.retired_topic_ids {
        if set.declared_extra().contains(&topic) && !set.retired().contains(&topic) {
            set = set.retiring(topic)?;
        }
    }
    Ok(set)
}

/// Publish a header revision that adds `gone` to `retired_topics`, on the
/// owner's computer. `Ok(false)` when this computer is not the owner or the
/// header already says so. Retirement is move-in only, so this is the one
/// direction a header can go.
pub(super) async fn publish_retired(
    transport: &dyn BlockTransport,
    opened: &manager::OpenVolumeResult,
    gone: &[i64],
) -> Result<bool> {
    if load_owner_capability(&opened.paths.config_path).is_err() {
        return Ok(false);
    }
    let admin = manager::OwnerAdminLock::acquire(&opened.paths.base_dir)?;
    let config: VolumeConfig = serde_json::from_slice(&std::fs::read(&opened.paths.config_path)?)?;
    manager::verify_config_anchors(&config, &opened.hierarchy)?;
    anyhow::ensure!(
        !config.sdo_header_pending,
        "a header revision is pending publication; mount the volume to finish it first"
    );
    let (_, mut header, _) = discover_latest_header(
        transport,
        config.telegram_group_id,
        config.telegram_topic_id,
        &opened.hierarchy.integrity,
        config.sdo_owner_public_key.as_deref(),
    )
    .await?
    .context("volume has no authenticated current header")?;
    policy::observe(&opened.paths.config_path, &header)?;
    let mut retired = header.retired_topics.clone();
    for &topic in gone {
        if header.extra_topics.contains(&topic) && !retired.contains(&topic) {
            retired.push(topic);
        }
    }
    retired.sort_unstable();
    if retired == header.retired_topics {
        return Ok(false);
    }
    header.retired_topics = retired;
    publish_signed_header_update_in_transaction(
        transport,
        &config,
        &opened.hierarchy,
        &opened.paths.config_path,
        config.sdo_header_revision_published,
        header,
        &admin,
    )
    .await
    .context("publish the header revision that retires the topic")?;
    Ok(true)
}

/// What a mount does with the extra topics its initial scan found gone:
/// record them in this computer's config, stop uploading to them, tell the
/// owner's header about them, and say which files lost their latest version.
/// Best effort after the scan: the mount goes on with the topics skipped
/// whatever fails here, and the next mount or `volume repair` tries again.
pub(super) async fn handle_retired_at_mount(
    transport: &dyn BlockTransport,
    opened: &manager::OpenVolumeResult,
    header: &HeaderDocument,
    gone: &[i64],
    live: &[teagarden_core::sdo::SdoRecord],
    held_back: &BTreeSet<uuid::Uuid>,
) {
    if !gone.is_empty() {
        match record_retired_locally(&opened.paths.config_path, &opened.hierarchy, gone) {
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "could not record the retired topic locally")
            }
        }
        match publish_retired(transport, opened, gone).await {
            Ok(true) => tracing::info!(?gone, "published the header revision that retires them"),
            Ok(false) => {}
            Err(error) => tracing::warn!(
                error = %format!("{error:#}"),
                "could not publish the retired topic in the header; `teagarden volume repair` \
                 will"
            ),
        }
    }
    // Which files had their latest version only in a gone topic.
    let retired_before = !header.retired_topics.is_empty();
    if gone.is_empty() && !retired_before {
        return;
    }
    match known_versions(opened, header).and_then(|known| lost_latest(&known, live, held_back)) {
        Ok(lost) if !lost.is_empty() => tracing::warn!("{}", describe_lost(&lost)),
        Ok(_) => {}
        Err(error) => tracing::warn!(
            error = %format!("{error:#}"),
            "could not tell which files lost their latest version"
        ),
    }
}
