//! What a computer that still runs 1.0.0 sends after the volume was sealed, and
//! `teagarden volume held-back`, which lists it and takes it over.
//!
//! 1.0.0 cannot read a sealed document. It goes on without an error, does not
//! see what the others save, and sends its own saves without a seal. Its clock
//! would make them the newest version of their path everywhere. So a file or
//! directory record that came without a seal after the volume was sealed does
//! not become the current version by itself (TDD-wire-seal, "Saves without a
//! seal").
//!
//! "After" is a matter of message numbers, which Telegram gives out in one order
//! for all topics of the group. No clock has a part in it.

use super::quarantine::{printable, say};
use super::*;
use std::collections::BTreeSet;
use teagarden_fuse::fs::HeldBack;

/// Which documents of a volume are sealed, noted while they are read.
#[derive(Default)]
pub(super) struct Seals {
    /// The first message that opened under the volume's seal keys: the header
    /// that `volume seal` publishes, or that the volume was created with.
    first_sealed: Option<i64>,
    unsealed: BTreeSet<i64>,
}

impl Seals {
    /// Note whether the document that was read last opened under the seal.
    pub(super) async fn look(
        &mut self,
        transport: &dyn BlockTransport,
        message_id: i64,
    ) -> Result<()> {
        if transport.wire_keys().is_none() {
            return Ok(());
        }
        let mut sealed = transport.was_sealed(message_id);
        if sealed.is_none() {
            // The transport remembers only so many documents.
            transport
                .download_range(message_id, 0, 1)
                .await
                .with_context(|| format!("read document {message_id} again"))?;
            sealed = transport.was_sealed(message_id);
        }
        match sealed {
            Some(true) => {
                let first = self.first_sealed.unwrap_or(message_id);
                self.first_sealed = Some(first.min(message_id));
            }
            Some(false) => {
                self.unsealed.insert(message_id);
            }
            None => {}
        }
        Ok(())
    }

    /// Whether a version of this key generation came only without a seal after the
    /// volume was sealed: `message_ids` are all messages that hold it.
    pub(super) fn all_after(
        &self,
        header: &HeaderDocument,
        key_generation: u64,
        message_ids: &[i64],
    ) -> bool {
        let Some(first) = self.first_sealed else {
            return false;
        };
        // A finished root rotation has sent every version that counts again, under
        // the seal and the new generation, and has removed the header that tells
        // when the volume was sealed.
        let rotated = header.rotation_state.is_none()
            && key_generation < header.key_generation.unwrap_or_default();
        message_ids
            .iter()
            .all(|id| self.unsealed.contains(id) && (rotated || *id > first))
    }

    /// The files and directories among `versions` of which every copy came
    /// without a seal after the volume was sealed.
    pub(super) fn held_back(
        &self,
        header: &HeaderDocument,
        versions: &[ScannedSdoVersion],
    ) -> BTreeSet<uuid::Uuid> {
        versions
            .iter()
            .filter(|version| version.record.kind != teagarden_core::sdo::SdoKind::Device)
            .filter(|version| {
                self.all_after(
                    header,
                    version.key_generation,
                    &version.physical_message_ids,
                )
            })
            .map(|version| version.record.version_id)
            .collect()
    }
}

/// What this computer keeps about a volume's held-back versions, so that
/// `teagarden status` can tell without Telegram. Ids and a time, no names.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Noted {
    /// The versions the user may want to look at.
    waiting: BTreeSet<uuid::Uuid>,
    /// Versions the user does not want to be told of again on this computer.
    set_aside: BTreeSet<uuid::Uuid>,
}

impl Noted {
    fn path(base_dir: &std::path::Path) -> PathBuf {
        base_dir.join("held-back.json")
    }

    /// Nothing is noted until something is held back for the first time. A note
    /// that cannot be read costs a reminder too many, never a mount.
    fn load(base_dir: &std::path::Path) -> Self {
        let path = Self::path(base_dir);
        let noted = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(anyhow::Error::from),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        };
        noted.unwrap_or_else(|error| {
            tracing::warn!(path = %path.display(), %error, "note of held-back versions not readable");
            Self::default()
        })
    }

    fn store(&self, base_dir: &std::path::Path) -> Result<()> {
        if *self == Self::load(base_dir) {
            return Ok(());
        }
        teagarden_core::fsutil::write_file_atomic(
            &Self::path(base_dir),
            &serde_json::to_vec(self)?,
            "note of held-back versions",
        )?;
        Ok(())
    }
}

/// How many held-back versions of a volume wait for the user, as of the last
/// time this computer read the volume.
pub(crate) fn waiting_count(base_dir: &std::path::Path) -> usize {
    Noted::load(base_dir).waiting.len()
}

/// One held-back version, as the user sees it.
#[derive(Debug, Clone)]
struct Entry {
    held: HeldBack,
    /// Name and short id of the computer that saved it.
    computer: String,
}

impl Entry {
    fn what(&self) -> &'static str {
        match (self.held.deleted, self.held.kind) {
            (true, _) => "deleted",
            (false, teagarden_core::sdo::SdoKind::Directory) => "folder",
            (false, _) => "saved",
        }
    }

    fn line(&self) -> String {
        let size = match self.what() {
            "saved" => format!(", {} bytes", self.held.size),
            _ => String::new(),
        };
        format!(
            "{}  {}  {:<7}  {}{size}  ({})",
            short(&self.held.version_id),
            utc(self.held.saved_at_ms),
            self.what(),
            printable(&self.held.path),
            self.computer,
        )
    }
}

pub(super) fn short(id: &uuid::Uuid) -> String {
    id.simple().to_string()[..8].to_string()
}

/// `YYYY-MM-DD HH:MM UTC`.
pub(super) fn utc(ms: u64) -> String {
    let minutes = ms / 60_000;
    let (days, minute) = (minutes / 1440, minutes % 1440);
    // Days since 0000-03-01, so that a leap day ends its year.
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = era * 400 + year + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minute / 60,
        minute % 60
    )
}

/// The names of the volume's computers, by installation.
pub(super) type Computers = std::collections::BTreeMap<uuid::Uuid, String>;

pub(super) fn computers(registry: &teagarden_core::sdo::DeviceRegistry) -> Computers {
    registry
        .iter()
        .map(|(id, device)| (*id, device.label.clone()))
        .collect()
}

pub(super) fn computer(computers: &Computers, id: &uuid::Uuid) -> String {
    match computers.get(id) {
        Some(label) => format!("{}, {}", printable(label), short(id)),
        None => format!("computer {}", short(id)),
    }
}

/// What is held back in a volume and says something else than its tree: of each
/// computer and path the newest version, unless a later version took it over.
fn entries(
    scan: &SdoScanSummary,
    header: &HeaderDocument,
    hierarchy: &KeyHierarchy,
) -> Result<Vec<Entry>> {
    if scan.held_back.is_empty() {
        return Ok(Vec::new());
    }
    let keys = generation_meta_keys(header, hierarchy)?;
    let mut newest = std::collections::BTreeMap::new();
    let mut taken_over = BTreeSet::new();
    let mut content = std::collections::BTreeMap::new();
    for version in &scan.records {
        if version.record.kind == teagarden_core::sdo::SdoKind::Device {
            continue;
        }
        let metadata = version.metadata(header.volume_id, &keys)?;
        content.insert(version.record.version_id, metadata.content_sha256);
        if !scan.held_back.contains(&version.record.version_id) {
            taken_over.extend(metadata.previous_version_id);
            continue;
        }
        let of = (version.record.author_device_id, &version.record.path);
        let kept = newest.entry(of).or_insert(version);
        if version.message_id > kept.message_id {
            *kept = version;
        }
    }
    let computers = computers(&scan.all_registry);
    let mut entries: Vec<Entry> = newest
        .into_values()
        .filter(|version| !taken_over.contains(&version.record.version_id))
        .map(|version| {
            let record = &version.record;
            let matters = scan.view.is_contradicted_by(record, |shown| {
                content.get(&shown.version_id) == content.get(&record.version_id)
            });
            Entry {
                computer: computer(&computers, &record.author_device_id),
                held: HeldBack {
                    version_id: record.version_id,
                    path: record.path.clone(),
                    kind: record.kind,
                    deleted: record.deleted,
                    size: version.size,
                    saved_at_ms: record.clock_ms,
                    author_device_id: record.author_device_id,
                    matters,
                },
            }
        })
        .filter(|entry| entry.held.matters)
        .collect();
    entries.sort_by(|a, b| {
        (a.held.saved_at_ms, &a.held.path).cmp(&(b.held.saved_at_ms, &b.held.path))
    });
    Ok(entries)
}

/// How many are named in a message; the command lists them all.
const NAMED: usize = 10;

fn message(volume: &str, entries: &[Entry]) -> String {
    let mut text = format!(
        "Warning: {} from a computer that still runs 1.0.0 {} held back in volume '{volume}'. \
         That program does not see what has been saved since the volume was sealed, so what it \
         sends does not replace anything by itself:\n",
        if entries.len() == 1 {
            "1 change".into()
        } else {
            format!("{} changes", entries.len())
        },
        if entries.len() == 1 { "is" } else { "are" },
    );
    for entry in entries.iter().take(NAMED) {
        text.push_str(&format!("  {}\n", entry.line()));
    }
    if entries.len() > NAMED {
        text.push_str(&format!("  and {} more\n", entries.len() - NAMED));
    }
    text.push_str(&format!(
        "Nothing is lost. Update that computer, then run `teagarden volume seal` on it. To list \
         these changes or to take them over, unmount the volume and run `teagarden volume \
         held-back '{volume}'`.\n"
    ));
    text
}

/// Tell the user at a mount what is held back, and note it for `status`.
/// Returns what to call with the versions that come while the volume is mounted.
pub(super) fn tell_at_mount(
    opened: &manager::OpenVolumeResult,
    header: &HeaderDocument,
    scan: &SdoScanSummary,
) -> Result<impl Fn(Vec<HeldBack>) + Send + 'static> {
    let base_dir = opened.paths.base_dir.clone();
    let volume = opened.config.display_name.clone();
    let noted = Noted::load(&base_dir);
    let mut waiting = entries(scan, header, &opened.hierarchy)?;
    waiting.retain(|entry| !noted.set_aside.contains(&entry.held.version_id));
    if !waiting.is_empty() {
        say(&message(&volume, &waiting));
    }
    note_waiting(&base_dir, waiting.iter().map(|entry| entry.held.version_id));

    let computers = computers(&scan.all_registry);
    // Of each computer and path, the version that waits.
    let waiting = Mutex::new(
        waiting
            .into_iter()
            .map(|entry| {
                (
                    (entry.held.author_device_id, entry.held.path),
                    entry.held.version_id,
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>(),
    );
    Ok(move |news: Vec<HeldBack>| {
        let mut waiting = waiting.lock().unwrap_or_else(|e| e.into_inner());
        let mut told = std::collections::BTreeMap::new();
        for held in news {
            let of = (held.author_device_id, held.path.clone());
            if held.matters {
                waiting.insert(of.clone(), held.version_id);
                let computer = computer(&computers, &held.author_device_id);
                told.insert(of, Entry { held, computer });
            } else {
                waiting.remove(&of);
                told.remove(&of);
            }
        }
        let told: Vec<Entry> = told.into_values().collect();
        if !told.is_empty() {
            say(&message(&volume, &told));
        }
        note_waiting(&base_dir, waiting.values().copied());
    })
}

/// Note for `teagarden status` which versions wait. A mount goes on without it.
fn note_waiting(base_dir: &std::path::Path, waiting: impl Iterator<Item = uuid::Uuid>) {
    let mut noted = Noted::load(base_dir);
    noted.waiting = waiting.collect();
    if let Err(error) = noted.store(base_dir) {
        tracing::warn!(%error, "could not note the held-back versions for `teagarden status`");
    }
}

/// What `volume seal` says before it seals.
pub(super) fn before_sealing(
    opened: &manager::OpenVolumeResult,
    registry: &teagarden_core::sdo::DeviceRegistry,
) -> String {
    let mut text = format!(
        "Update Tea Garden on every computer that uses volume '{}' before you seal it.\n\
         A computer that still runs 1.0.0 does not see what is saved after that, without any \
         error, and what it saves itself is held back on the others. Sealing cannot be undone.\n",
        opened.config.display_name
    );
    let others: Vec<_> = registry
        .iter()
        .filter(|(id, _)| Some(**id) != opened.config.sdo_author_device_id)
        .collect();
    if others.is_empty() {
        text.push_str("No other computer has mounted this volume so far.\n");
    } else {
        text.push_str("Other computers that have mounted this volume:\n");
        for (id, device) in others {
            text.push_str(&format!(
                "  {}, {} (last on {})\n",
                device.label,
                short(id),
                utc(device.clock_ms)
            ));
        }
        text.push_str("Which version each of them runs cannot be told from here.\n");
    }
    text
}

/// What `teagarden volume held-back` is asked to do besides listing.
#[derive(Debug, Default)]
pub struct Choice<'a> {
    /// Ids (or prefixes) to make current versions.
    pub take: &'a [String],
    /// Take over every saved file and folder.
    pub take_all: bool,
    /// Ids (or prefixes) not to be mentioned again on this computer.
    pub set_aside: &'a [String],
}

/// `teagarden volume held-back VOLUME`.
pub async fn held_back(
    volume: &str,
    choice: Choice<'_>,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<()> {
    use super::super::history;
    let volumes_dir = history::history_volumes_dir();
    let id = resolve_volume_id(volume, &volumes_dir)?;
    if let Some(mountpoint) = active_fuse_mounts().get(&id) {
        anyhow::bail!(
            "volume '{volume}' is mounted at {mountpoint}; unmount it first \
             (`teagarden volume unmount {mountpoint}`), then run `teagarden volume held-back` again"
        );
    }
    let v = history::open_for_read(
        &volumes_dir,
        &id,
        "volume held-back",
        password_file,
        recovery_file,
    )?;
    anyhow::ensure!(v.is_tgfv, "volume held-back requires a TGFV volume");
    super::super::wire_seal::require_local(&v.base_dir, &v.hierarchy.wrapping, v.volume_id)?;
    let (transport, header, header_wire) = history::connect_to_topic(&v).await?;
    let scan = scan_topic_sdo_objects(
        transport.as_ref(),
        header.group_id,
        header.topic_id,
        &header,
        &v.hierarchy,
    )
    .await?;
    let mut noted = Noted::load(&v.base_dir);
    let mut waiting = entries(&scan, &header, &v.hierarchy)?;
    let mut output = String::new();

    let mut take: Vec<Entry> = Vec::new();
    if choice.take_all {
        let taken = |entry: &&Entry| {
            !entry.held.deleted && !noted.set_aside.contains(&entry.held.version_id)
        };
        take.extend(waiting.iter().filter(taken).cloned());
    }
    for id in choice.take {
        let entry = resolve(&waiting, id)?;
        anyhow::ensure!(
            !entry.held.deleted,
            "{id} is a deletion. If '{}' should go, delete it in the mounted volume",
            entry.held.path
        );
        if !take
            .iter()
            .any(|taken| taken.held.version_id == entry.held.version_id)
        {
            take.push(entry.clone());
        }
    }
    let set_aside = choice
        .set_aside
        .iter()
        .map(|id| resolve(&waiting, id).cloned())
        .collect::<Result<Vec<_>>>()?;

    let mut publisher = Publisher::new(&v, transport.as_ref(), &header, &header_wire, &scan)?;
    for entry in &take {
        if let Some(why) = publisher.obstacle(&entry.held.path, entry.held.kind) {
            output.push_str(&format!(
                "Not taken over: '{}', because {why}.\n",
                entry.held.path
            ));
            continue;
        }
        if let Err(error) = publisher.take(entry).await {
            // What was taken over before this one stays taken over: say so.
            history::emit_history_output(&output);
            return Err(error);
        }
        output.push_str(&format!(
            "Took over '{}' as {} left it on {}.\n",
            entry.held.path,
            entry.computer,
            utc(entry.held.saved_at_ms)
        ));
    }
    for entry in &set_aside {
        noted.set_aside.insert(entry.held.version_id);
        output.push_str(&format!(
            "'{}' ({}) stays as it is and is not mentioned on this computer again.\n",
            entry.held.path,
            short(&entry.held.version_id)
        ));
    }
    waiting.retain(|entry| {
        let id = &entry.held.version_id;
        !publisher.taken_over.contains(id) && !noted.set_aside.contains(id)
    });
    noted.waiting = waiting.iter().map(|entry| entry.held.version_id).collect();
    noted.store(&v.base_dir)?;

    if waiting.is_empty() {
        output.push_str("Nothing is held back.\n");
    } else {
        output.push_str(&format!(
            "Held back in volume '{}', from computers that still run 1.0.0:\n",
            v.display_name
        ));
        for entry in &waiting {
            output.push_str(&format!("  {}\n", entry.line()));
        }
        output.push_str(
            "`--take ID` makes a saved file or folder the current version; the version before \
             it stays in `teagarden volume history`. `--set-aside ID` leaves it and does not \
             mention it on this computer again; the history still shows it.\n",
        );
    }
    history::emit_history_output(&output);
    Ok(())
}

fn resolve<'a>(entries: &'a [Entry], id: &str) -> Result<&'a Entry> {
    let wanted = id.replace('-', "").to_lowercase();
    let mut found = entries.iter().filter(|entry| {
        !wanted.is_empty()
            && entry
                .held
                .version_id
                .simple()
                .to_string()
                .starts_with(&wanted)
    });
    let entry = found
        .next()
        .with_context(|| format!("nothing with the id '{id}' is held back"))?;
    anyhow::ensure!(
        found.next().is_none(),
        "'{id}' fits more than one; give more of the id"
    );
    Ok(entry)
}

/// Before a file is published at `path`: publish the folders above it that are gone,
/// since nothing in them would be shown. `source` gives them their owner. Refuses if
/// something else stands there. Returns the clock to go on from.
pub(crate) async fn make_room_for_file(
    v: &super::super::history::OpenedVolume,
    transport: &dyn BlockTransport,
    header: &HeaderDocument,
    header_wire: &[u8],
    path: &str,
    source: &teagarden_core::sdo::SdoObjectMetadataV3,
) -> Result<(u64, u64)> {
    teagarden_core::sdo::validate_sdo_path(path)?;
    let (group, topic) = (header.group_id, header.topic_id);
    let scan = scan_topic_sdo_objects(transport, group, topic, header, &v.hierarchy).await?;
    let mut publisher = Publisher::new(v, transport, header, header_wire, &scan)?;
    if let Some(why) = publisher.obstacle(path, teagarden_core::sdo::SdoKind::File) {
        anyhow::bail!("'{path}' cannot be put there: {why}");
    }
    publisher.make_folders(path, source).await?;
    Ok(publisher.clock)
}

/// Publishes versions of other computers, or of before, as new ones of this computer.
struct Publisher<'a> {
    v: &'a super::super::history::OpenedVolume,
    transport: &'a dyn BlockTransport,
    header: &'a HeaderDocument,
    header_wire: &'a [u8],
    keys: std::collections::BTreeMap<u64, teagarden_core::crypto::keys::SymmetricKey>,
    scan: &'a SdoScanSummary,
    /// What was published here, on top of what the scan found.
    published: std::collections::BTreeMap<String, teagarden_core::sdo::SdoKind>,
    /// The held-back versions that these followed.
    taken_over: BTreeSet<uuid::Uuid>,
    clock: (u64, u64),
}

impl<'a> Publisher<'a> {
    fn new(
        v: &'a super::super::history::OpenedVolume,
        transport: &'a dyn BlockTransport,
        header: &'a HeaderDocument,
        header_wire: &'a [u8],
        scan: &'a SdoScanSummary,
    ) -> Result<Self> {
        Ok(Self {
            v,
            transport,
            header,
            header_wire,
            keys: generation_meta_keys(header, &v.hierarchy)?,
            scan,
            published: Default::default(),
            taken_over: BTreeSet::new(),
            clock: scan.max_clock,
        })
    }

    /// What the volume holds at `path` now.
    fn now(&self, path: &str) -> Option<teagarden_core::sdo::SdoKind> {
        let found = self.scan.view.winner(path).filter(|record| !record.deleted);
        let published = self.published.get(path).copied();
        published.or(found.map(|record| record.kind))
    }

    /// Why nothing of this kind can be put at `path` without hiding something else.
    fn obstacle(&self, path: &str, kind: teagarden_core::sdo::SdoKind) -> Option<String> {
        use teagarden_core::sdo::SdoKind;
        let mut above = path.match_indices('/').map(|(end, _)| &path[..end]);
        if let Some(file) = above.find(|folder| self.now(folder) == Some(SdoKind::File)) {
            return Some(format!("'{file}' is a file in the volume now"));
        }
        match (self.now(path), kind) {
            (Some(SdoKind::Directory), SdoKind::File) => {
                Some("there is a folder of that name in the volume now".into())
            }
            (Some(SdoKind::File), SdoKind::Directory) => {
                Some("there is a file of that name in the volume now".into())
            }
            _ => None,
        }
    }

    async fn take(&mut self, entry: &Entry) -> Result<()> {
        use teagarden_core::sdo::{SdoFileObjectV3, SdoKind};
        let version = self.version(&entry.held.version_id)?;
        let mut metadata = version.metadata(self.header.volume_id, &self.keys)?;
        let mut content = Vec::new();
        if entry.held.kind == SdoKind::File {
            let wire = self
                .transport
                .download_block(version.message_id)
                .await?
                .data;
            anyhow::ensure!(
                wire.starts_with(&version.wire),
                "message {} changed since it was read",
                version.message_id
            );
            let key = self
                .keys
                .get(&version.key_generation)
                .context("missing TGFV generation key")?;
            let object =
                SdoFileObjectV3::decode(&wire, self.header.volume_id, version.key_generation, key)?;
            (metadata, content) = (object.metadata, object.content);
        }
        self.make_folders(&entry.held.path, &metadata).await?;
        let previous = Some(entry.held.version_id);
        self.publish(metadata, &content, &entry.held.path, previous)
            .await
    }

    fn version(&self, id: &uuid::Uuid) -> Result<&ScannedSdoVersion> {
        let mut versions = self.scan.records.iter();
        versions
            .find(|version| version.record.version_id == *id)
            .context("the version is not in the volume any more")
    }

    /// A file in a folder that the volume does not show would not be shown
    /// either, so the folders above `path` come first.
    async fn make_folders(
        &mut self,
        path: &str,
        source: &teagarden_core::sdo::SdoObjectMetadataV3,
    ) -> Result<()> {
        use teagarden_core::sdo::SdoKind;
        let above: Vec<String> = path
            .match_indices('/')
            .map(|(end, _)| path[..end].into())
            .collect();
        for folder in above {
            if self.now(&folder) == Some(SdoKind::Directory) {
                continue;
            }
            // The folder as the old computer has it, if it sent one.
            let held = self.scan.records.iter().rev().find(|version| {
                self.scan.held_back.contains(&version.record.version_id)
                    && version.record.kind == SdoKind::Directory
                    && version.record.path == folder
                    && !version.record.deleted
            });
            let metadata = match held {
                Some(version) => version.metadata(self.header.volume_id, &self.keys)?,
                None => {
                    let mut metadata = source.clone();
                    metadata.kind = SdoKind::Directory;
                    metadata.file_id = uuid::Uuid::new_v4();
                    metadata.origin_message_id = None;
                    metadata.mode = 0o755;
                    metadata.size = 0;
                    metadata.segment_count = 0;
                    metadata.content_sha256 = hex::encode(teagarden_core::block::srb2::sha256(&[]));
                    metadata
                }
            };
            let previous = held.map(|version| version.record.version_id);
            self.publish(metadata, &[], &folder, previous).await?;
        }
        Ok(())
    }

    async fn publish(
        &mut self,
        metadata: teagarden_core::sdo::SdoObjectMetadataV3,
        content: &[u8],
        path: &str,
        previous: Option<uuid::Uuid>,
    ) -> Result<()> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX);
        let published = super::super::history::publish_as_new_version(
            self.v,
            self.transport,
            self.header,
            self.header_wire,
            metadata,
            content,
            path,
            previous,
            self.clock,
            now_ms,
        )
        .await
        .with_context(|| format!("take over '{path}'"))?;
        self.clock = (published.clock_ms, published.clock_counter);
        self.published.insert(path.to_owned(), published.kind);
        self.taken_over.extend(previous);
        Ok(())
    }
}

#[cfg(test)]
#[path = "held_back_tests.rs"]
pub(super) mod tests;
