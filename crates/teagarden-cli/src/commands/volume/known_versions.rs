//! One index of every file version this computer has seen.
//!
//! Every mount works on a copy of the volume's index of its own and leaves it in
//! `mount-instances/<id>/`. `volume repair`, and the warning about lost files, read
//! all of them, because each knows the versions that its mount saw. A mount merges
//! the copies of the mounts before it into `known-versions.db`, in the background.
//!
//! That file is never changed in place. Its next version is built beside it, synced,
//! opened again and compared with every copy that went into it. Only then does it
//! take the name, and the version before it stays as `known-versions.previous.db`.
//! A damaged file is put aside, and the next run starts from the other one.
//!
//! Nothing here deletes a copy. What a later step may delete is what `merged_copies`
//! names in both files, except the newest three.

use super::*;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use teagarden_store::sdo_version_store::SdoVersionStore;

const MERGED: &str = "known-versions.db";
const PREVIOUS: &str = "known-versions.previous.db";
const NEXT: &str = "known-versions.next.db";

/// How many copies go into one version of the file. An unmount gives up at most the
/// version in hand.
const AT_ONCE: usize = 16;

/// The index copy of one mount.
struct MountCopy {
    /// The name of its folder.
    id: String,
    db: PathBuf,
}

/// The merged indexes in a volume's folder, also one that was put aside.
pub(super) fn merged_index_paths(base_dir: &Path) -> Vec<PathBuf> {
    let files = std::fs::read_dir(base_dir).into_iter().flatten().flatten();
    let mut paths: Vec<PathBuf> = files
        .filter(|file| {
            let name = file.file_name();
            let name = name.to_string_lossy();
            name.starts_with("known-versions.") && name.ends_with(".db")
        })
        .map(|file| file.path())
        .collect();
    paths.sort();
    paths
}

/// The merging beside a mount. It ends with the mount.
pub(super) struct Merging {
    stop: Arc<AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Merging {
    /// Start it for the mount that works on the copy in `opened`. The caller holds
    /// the volume's lock, so no other mount works on a copy.
    pub(super) fn start(opened: &manager::OpenVolumeResult) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let base_dir = opened.paths.base_dir.clone();
        let own = opened.paths.db_path.clone();
        let schema = OpaqueSchema::new(opened.hierarchy.schema.clone(), &logical_tables());
        let stopped = Arc::clone(&stop);
        let task = tokio::task::spawn_blocking(move || {
            match merge_copies(&base_dir, &schema, &own, &stopped) {
                Ok(0) => {}
                Ok(count) => tracing::info!(count, "merged the index copies of earlier mounts"),
                Err(error) => tracing::warn!(
                    error = %format!("{error:#}"),
                    "could not merge the index copies of earlier mounts; all of them are still there"
                ),
            }
        });
        Self {
            stop,
            task: Some(task),
        }
    }

    /// Stop after the copy in hand, and wait for that.
    pub(super) async fn finish(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Merging {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Merge the copies that are not in the merged index yet, newest first, except
/// `own`, which a mount works on. Returns how many went in.
pub(super) fn merge_copies(
    base_dir: &Path,
    schema: &OpaqueSchema,
    own: &Path,
    stop: &AtomicBool,
) -> Result<usize> {
    let mut count = 0;
    let mut unreadable = BTreeSet::new();
    loop {
        let last = last_good(base_dir, schema)?;
        let mut copies = mount_copies(base_dir)?;
        copies.retain(|copy| {
            let merged = last.as_ref().is_some_and(|(_, ids)| ids.contains(&copy.id));
            !merged && !unreadable.contains(&copy.id) && copy.db != own
        });
        copies.truncate(AT_ONCE);
        if copies.is_empty() || stop.load(Ordering::Relaxed) {
            return Ok(count);
        }
        let last = last.as_ref().map(|(path, _)| path.as_path());
        let Some(merged) = next_version(base_dir, schema, last, &copies, stop)? else {
            return Ok(count);
        };
        count += merged.len();
        let left = copies.into_iter().map(|copy| copy.id);
        unreadable.extend(left.filter(|id| !merged.contains(id)));
    }
}

/// The copies in `mount-instances`, newest first.
fn mount_copies(base_dir: &Path) -> Result<Vec<MountCopy>> {
    let folders = match std::fs::read_dir(base_dir.join("mount-instances")) {
        Ok(folders) => folders,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("read the folder mount-instances"),
    };
    let mut copies = Vec::new();
    for folder in folders {
        let folder = folder.context("read the folder mount-instances")?;
        let db = folder.path().join("metadata.db");
        if let Ok(file) = std::fs::metadata(&db) {
            let id = folder.file_name().to_string_lossy().into_owned();
            copies.push((file.modified()?, MountCopy { id, db }));
        }
    }
    copies.sort_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.id.cmp(&y.id)));
    Ok(copies.into_iter().map(|(_, copy)| copy).collect())
}

/// The newest merged index that is whole, and the copies it holds. One that is not
/// is put aside under another name.
fn last_good(
    base_dir: &Path,
    schema: &OpaqueSchema,
) -> Result<Option<(PathBuf, BTreeSet<String>)>> {
    for name in [MERGED, PREVIOUS] {
        let path = base_dir.join(name);
        if !path.try_exists()? {
            continue;
        }
        match copies_in(&path, schema) {
            Ok(ids) => return Ok(Some((path, ids))),
            Err(error) => {
                let aside = format!("known-versions.damaged-{}.db", uuid::Uuid::new_v4());
                std::fs::rename(&path, base_dir.join(&aside))
                    .with_context(|| format!("put the damaged {name} aside"))?;
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "{name} is damaged and was put aside as {aside}"
                );
            }
        }
    }
    Ok(None)
}

/// The ids of the copies in a merged index. An error if the file is not whole.
fn copies_in(path: &Path, schema: &OpaqueSchema) -> Result<BTreeSet<String>> {
    let conn = local_db::open_read_only(path)?;
    let state: String = conn.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    anyhow::ensure!(state == "ok", "{state}");
    // Fails if the file belongs to other keys.
    SdoVersionStore::new(&conn, schema).get(&[0; 16])?;
    let mut ids = conn.prepare("SELECT id FROM merged_copies")?;
    let ids = ids.query_map([], |row| row.get(0))?;
    Ok(ids.collect::<rusqlite::Result<_>>()?)
}

/// Build the next version of the merged index from the `last` one and `copies`, and
/// give it the name once it has been read back. Returns the ids of the copies that
/// went in; one that cannot be read is left out. `None` if it was stopped before.
fn next_version(
    base_dir: &Path,
    schema: &OpaqueSchema,
    last: Option<&Path>,
    copies: &[MountCopy],
    stop: &AtomicBool,
) -> Result<Option<BTreeSet<String>>> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let next = base_dir.join(NEXT);
    // What a run left behind that was cut off.
    for file in [next.clone(), base_dir.join(format!("{NEXT}-journal"))] {
        match std::fs::remove_file(&file) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error).with_context(|| format!("remove {}", file.display()));
            }
            _ => {}
        }
    }
    if let Some(last) = last {
        std::fs::copy(last, &next).context("copy the merged index")?;
    } else {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&next)
            .context("create the merged index")?;
    }

    let mut merged = Vec::new();
    {
        let conn = local_db::open_existing(&next)?;
        if last.is_none() {
            initialize_database(&conn, schema)?;
            conn.execute_batch("CREATE TABLE merged_copies (id TEXT PRIMARY KEY)")?;
        }
        // One file without a companion, so that a rename moves all of it.
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
        let into = SdoVersionStore::new(&conn, schema);
        for copy in copies {
            if stop.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let taken = local_db::open_existing(&copy.db).and_then(|from| {
                let transaction = conn.unchecked_transaction()?;
                into.merge_from(&SdoVersionStore::new(&from, schema))?;
                conn.execute("INSERT INTO merged_copies (id) VALUES (?1)", [&copy.id])?;
                transaction.commit()
            });
            match taken {
                Ok(()) => merged.push(copy),
                Err(error) => tracing::info!(
                    %error,
                    "the index copy {} could not be merged and stays as it is",
                    copy.db.display()
                ),
            }
        }
    }
    if merged.is_empty() {
        return Ok(Some(BTreeSet::new()));
    }
    std::fs::File::open(&next)?.sync_all()?;

    let ids = copies_in(&next, schema).context("read the merged index back")?;
    let conn = local_db::open_read_only(&next)?;
    for copy in &merged {
        if stop.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let from = local_db::open_existing(&copy.db)?;
        anyhow::ensure!(
            ids.contains(&copy.id)
                && SdoVersionStore::new(&conn, schema)
                    .covers(&SdoVersionStore::new(&from, schema))?,
            "the merged index does not hold everything of {}",
            copy.db.display()
        );
    }
    drop(conn);

    let current = base_dir.join(MERGED);
    if current.try_exists()? {
        std::fs::rename(&current, base_dir.join(PREVIOUS))?;
    }
    std::fs::rename(&next, &current)?;
    std::fs::File::open(base_dir)?.sync_all()?;
    Ok(Some(
        merged.into_iter().map(|copy| copy.id.clone()).collect(),
    ))
}

#[cfg(test)]
#[path = "known_versions_tests.rs"]
mod tests;
