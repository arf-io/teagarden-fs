//! Interrupted saves that a mount set aside.
//!
//! A mount first finishes the saves that a crash interrupted. One that it cannot
//! finish safely is moved to a folder of its own under `write-spools/quarantine`
//! (`WriteSpool::quarantine`), and the mount goes on. That folder can hold the only
//! copy of what somebody was writing, so nothing here deletes one unless its id is
//! given, and what can still be read of it can be written out.

use crate::spool::{Intent, SpoolFile};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use teagarden_core::crypto::keys::SymmetricKey;

/// One save that was set aside.
#[derive(Debug, Clone)]
pub struct SetAside {
    /// The name of its folder.
    pub id: uuid::Uuid,
    /// Its folder.
    pub dir: PathBuf,
    /// When it was set aside.
    pub since: std::time::SystemTime,
    /// What it takes on the disk.
    pub disk_bytes: u64,
    /// Why it was set aside.
    pub reason: String,
}

/// What a save that was set aside holds.
pub struct Content {
    /// The path in the volume it was meant for. `None` if the record of it is
    /// damaged; the content can be read all the same.
    pub path: Option<String>,
    /// The hash of the content, if the save had been prepared completely and only
    /// sending it was left.
    sha256: Option<String>,
    file: SpoolFile,
}

/// What came of writing one out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recovered {
    /// Bytes written.
    pub bytes: u64,
    /// Bytes that could not be read, because the computer stopped while they were
    /// being written. In the middle they are zero, at the end they are left out.
    pub unreadable_bytes: u64,
    /// The program that saved the file had finished, and this is all of it.
    pub complete: bool,
}

/// The saves set aside in the outbox directory `outbox` (the one that holds
/// `write-spools`), oldest first.
pub fn list(outbox: &Path) -> io::Result<Vec<SetAside>> {
    list_below(&outbox.join("write-spools"))
}

/// The same for the directory that holds the saves themselves.
pub(crate) fn list_below(spools: &Path) -> io::Result<Vec<SetAside>> {
    let folders = match std::fs::read_dir(spools.join("quarantine")) {
        Ok(folders) => folders,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut found = Vec::new();
    for folder in folders {
        let folder = folder?;
        let name = folder.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|name| uuid::Uuid::parse_str(name).ok())
        else {
            continue;
        };
        let dir = folder.path();
        let mut disk_bytes = 0;
        for file in std::fs::read_dir(&dir)? {
            disk_bytes += file?.metadata()?.len();
        }
        found.push(SetAside {
            id,
            // The folder is written once, when the save is set aside.
            since: folder.metadata()?.modified()?,
            disk_bytes,
            reason: std::fs::read_to_string(dir.join("reason.txt")).unwrap_or_default(),
            dir,
        });
    }
    found.sort_by_key(|save| (save.since, save.id));
    Ok(found)
}

impl SetAside {
    fn file(&self, extension: &str) -> io::Result<Option<PathBuf>> {
        for file in std::fs::read_dir(&self.dir)? {
            let path = file?.path();
            if path.extension().is_some_and(|found| found == extension) {
                return Ok(Some(path));
            }
        }
        Ok(None)
    }

    /// The path in the volume it was meant for, from its record alone. `None` if the
    /// record is missing or damaged.
    pub fn saved_path(&self, key: &SymmetricKey) -> Option<String> {
        let record = self.file("intent").ok()??;
        Intent::read(&record, key).ok()?.metadata.path
    }

    /// The version it was to become; its files are named after it.
    pub(crate) fn version(&self) -> Option<uuid::Uuid> {
        let intent = self.file("intent").ok()??;
        uuid::Uuid::parse_str(intent.file_stem()?.to_str()?).ok()
    }

    /// Open it with the key of the outbox. `None` if the content is
    /// not in its folder.
    pub fn open(&self, key: &SymmetricKey) -> io::Result<Option<Content>> {
        let Some(spool) = self.file("spool")? else {
            return Ok(None);
        };
        // The version it was to become names the file and is part of its key.
        let version = spool.file_stem().and_then(|stem| stem.to_str());
        let version = version
            .and_then(|stem| uuid::Uuid::parse_str(stem).ok())
            .ok_or_else(|| io::Error::other("unexpected file name in a quarantine folder"))?;
        let intent = match self.file("intent")? {
            Some(path) => Intent::read(&path, key).ok(),
            None => None,
        };
        if intent.as_ref().is_some_and(Intent::plain_content) {
            return Err(io::Error::other(format!(
                "saved by a version before 1.0.0, without encryption: {} is the content itself",
                spool.display()
            )));
        }
        let plan = intent.as_ref().and_then(|intent| intent.plan.as_ref());
        Ok(Some(Content {
            sha256: plan.map(|plan| plan.metadata.content_sha256.clone()),
            path: intent.and_then(|intent| intent.metadata.path),
            file: SpoolFile::new(
                std::fs::File::open(&spool)?,
                key,
                version,
                Default::default(),
            ),
        }))
    }

    /// Delete it for good.
    pub fn delete(&self) -> io::Result<()> {
        std::fs::remove_dir_all(&self.dir)?;
        let parent = self.dir.parent();
        parent.map_or(Ok(()), |parent| std::fs::File::open(parent)?.sync_all())
    }
}

impl Content {
    /// Write everything that can still be read to `out`.
    pub fn write_to(&self, out: &mut impl Write) -> io::Result<Recovered> {
        let mut bytes = 0;
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        let unreadable_bytes = self.file.salvage(|piece| {
            bytes += piece.len() as u64;
            hash.update(piece);
            out.write_all(piece)
        })?;
        let hash = hex::encode(hash.finish());
        Ok(Recovered {
            bytes,
            unreadable_bytes,
            complete: self.sha256.as_ref() == Some(&hash),
        })
    }
}
