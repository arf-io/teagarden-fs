//! Files that were saved on this computer and are not shown any more, because
//! another computer deleted, renamed or replaced a folder above them.
//!
//! The rule is on purpose: a folder that is deleted stays deleted, and what was saved
//! in it meanwhile stays in the history (TDD-multi-device, "Directories"). But the
//! save was reported as done, so the one who saved it is told: at the mount, while it
//! is mounted, and in `teagarden status`.

use super::held_back::{computer, computers, short, utc};
use super::quarantine::{printable, say};
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;
use teagarden_fuse::fs::{HiddenSave, Replaced};

/// So long they are mentioned. Nobody can tell a file that is missed from one that is
/// not, and the second kind must not be mentioned for ever.
const MENTIONED_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// How many are named in a message.
const NAMED: usize = 10;

fn ms(now: SystemTime) -> u64 {
    let since = now.duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |since| {
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    })
}

/// What `teagarden status` reads: the versions, and since when each is hidden. Ids and
/// a time, no names.
type Noted = BTreeMap<uuid::Uuid, u64>;

fn note_path(base_dir: &std::path::Path) -> PathBuf {
    base_dir.join("hidden-saves.json")
}

/// A note that is missing or cannot be read is an empty one: the next mount writes it.
fn noted(base_dir: &std::path::Path) -> Noted {
    let bytes = std::fs::read(note_path(base_dir)).unwrap_or_default();
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn note(base_dir: &std::path::Path, saves: &Noted) -> Result<()> {
    if *saves == noted(base_dir) {
        return Ok(());
    }
    teagarden_core::fsutil::write_file_atomic(
        &note_path(base_dir),
        &serde_json::to_vec(saves)?,
        "note of hidden saves",
    )?;
    Ok(())
}

/// The line of `teagarden status` for a volume, if there is something to say.
pub(crate) fn hidden_saves_line(
    volume: &str,
    base_dir: &std::path::Path,
    now: SystemTime,
) -> Option<String> {
    let now = ms(now);
    let count = noted(base_dir)
        .values()
        .filter(|since| now.saturating_sub(**since) < MENTIONED_MS)
        .count();
    let (files, are) = match count {
        0 => return None,
        1 => ("1 file".to_string(), "is"),
        _ => (format!("{count} files"), "are"),
    };
    Some(format!(
        "Hidden:     {files} saved on this computer {are} not shown in volume '{volume}', \
         because a folder was deleted or renamed elsewhere (mount the volume to see which)"
    ))
}

fn message(volume: &str, saves: &[&HiddenSave], names: &BTreeMap<uuid::Uuid, String>) -> String {
    let (files, are) = match saves.len() {
        1 => ("1 file".to_string(), "is"),
        count => (format!("{count} files"), "are"),
    };
    let mut text = format!(
        "Warning: {files} saved on this computer {are} not shown in volume '{volume}', because \
         another computer has deleted, renamed or replaced the folder:\n"
    );
    for save in saves.iter().take(NAMED) {
        text.push_str(&format!(
            "  {}  {}  {}, {} bytes  (folder '{}': {})\n",
            short(&save.version_id),
            utc(save.saved_at_ms),
            printable(&save.path),
            save.size,
            printable(&save.folder),
            computer(names, &save.folder_gone_by),
        ));
    }
    if saves.len() > NAMED {
        text.push_str(&format!(
            "  and {} more, see `teagarden volume history '{volume}'`\n",
            saves.len() - NAMED
        ));
    }
    text.push_str(&format!(
        "Nothing is lost. To get a file back, unmount the volume and run `teagarden volume \
         restore-version '{volume}' PATH ID` with its path and the id in front of it. That makes \
         the folder again. With another path the file is put there.\n"
    ));
    text
}

/// `text` as one word of a shell.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Say which versions of other computers were replaced by saves that this mount
/// finished, and how to get each one back.
pub(super) fn tell_replaced(
    volume: &str,
    names: &BTreeMap<uuid::Uuid, String>,
    saves: &[Replaced],
) {
    for save in saves {
        let command = format!(
            "teagarden volume restore-version {} {} {}",
            quoted(volume),
            quoted(&format!("/{}", save.path)),
            save.version_id
        );
        say(&format!(
            "Warning: a save that had been cut off is finished now. It replaced a version in \
             volume '{volume}' that this computer had not seen:\n  {}  (saved by {})\n\
             To bring that one back, unmount the volume and run `{}`\n",
            printable(&save.path),
            computer(names, &save.author_device_id),
            printable(&command),
        ));
    }
}

/// What to call with the hidden saves of a mount, at its start and whenever they change.
pub(super) fn teller(
    opened: &manager::OpenVolumeResult,
    registry: &teagarden_core::sdo::DeviceRegistry,
) -> impl Fn(&[HiddenSave]) + Send + 'static {
    let base_dir = opened.paths.base_dir.clone();
    let volume = opened.config.display_name.clone();
    let names = computers(registry);
    let told = Mutex::new(BTreeSet::new());
    move |saves| {
        let now = ms(SystemTime::now());
        // The clock of the other computer may be ahead.
        let since = |save: &HiddenSave| save.saved_at_ms.max(save.folder_gone_at_ms).min(now);
        let recent: Vec<_> = saves
            .iter()
            .filter(|save| now - since(save) < MENTIONED_MS)
            .collect();
        let mut told = told.lock().unwrap_or_else(|e| e.into_inner());
        let news: Vec<_> = recent
            .iter()
            .copied()
            .filter(|save| told.insert(save.version_id))
            .collect();
        if !news.is_empty() {
            say(&message(&volume, &news, &names));
        }
        let noted = recent.iter().map(|save| (save.version_id, since(save)));
        if let Err(error) = note(&base_dir, &noted.collect()) {
            tracing::warn!(%error, "could not note the hidden saves for `teagarden status`");
        }
    }
}

#[cfg(test)]
#[path = "hidden_saves_tests.rs"]
mod tests;
