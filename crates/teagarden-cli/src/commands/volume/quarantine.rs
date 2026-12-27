//! `teagarden volume quarantine`: the saves that a crash interrupted and a mount
//! set aside because it could not finish them safely. Each may be the only copy of
//! what somebody was writing, so they are listed and written out, and only what is
//! named is deleted, after asking.
//!
//! A save that lies there was not stored, so the one who saved is told: at every
//! mount, when one is set aside while mounted, and in `teagarden status`. Only the
//! first two name files: they have the key, and nothing notes a name in clear.

use super::super::status::human_bytes;
use super::held_back::{short, utc};
use super::*;
use teagarden_core::crypto::keys::SymmetricKey;
use teagarden_fuse::quarantine::{list, SetAside};

/// The saves that were set aside in a volume, by any installation of it on this
/// computer, oldest first. Needs no password.
pub(crate) fn set_aside_saves(base_dir: &std::path::Path) -> std::io::Result<Vec<SetAside>> {
    let outboxes = match std::fs::read_dir(base_dir.join("outbox")) {
        Ok(outboxes) => outboxes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut found = Vec::new();
    for outbox in outboxes {
        let outbox = outbox?;
        if outbox.file_type()?.is_dir() {
            found.extend(list(&outbox.path())?);
        }
    }
    found.sort_by_key(|save| (save.since, save.id));
    Ok(found)
}

/// How many are named in a message.
const NAMED: usize = 10;

/// `text` with its control characters written out. A name may come from another
/// computer, and must not steer the terminal.
pub(super) fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c.is_control() {
            true => c.escape_default().to_string(),
            false => c.to_string(),
        })
        .collect()
}

/// Put `text` on the error output. A mount can outlive its terminal, and `eprint!`
/// panics then, on whichever thread it is: the one that answers the kernel included.
pub(super) fn say(text: &str) {
    use std::io::Write as _;
    if let Err(error) = write!(std::io::stderr(), "{text}") {
        tracing::warn!(%error, "a message about a save could not be shown");
    }
}

/// One save that is set aside, as it is listed and told.
fn line(save: &SetAside, key: &SymmetricKey) -> String {
    let path = save.saved_path(key);
    let path = path.as_deref().unwrap_or("(name unreadable)");
    let content = match save.open(key) {
        Ok(Some(_)) => String::new(),
        Ok(None) => " (its content is not in its folder)".into(),
        Err(error) => format!(" ({error})"),
    };
    printable(&format!(
        "{}  {}  {path}{content}, {} on disk: {}",
        short(&save.id),
        since(save),
        human_bytes(save.disk_bytes),
        save.reason
    ))
}

fn message(volume: &str, saves: &[SetAside], key: &SymmetricKey) -> String {
    let count = match saves.len() {
        1 => "1 save is".to_string(),
        count => format!("{count} saves are"),
    };
    let mut text = format!(
        "Warning: {count} set aside in volume '{volume}', refused or interrupted, and not \
         sent:\n"
    );
    for save in saves.iter().take(NAMED) {
        text.push_str(&format!("  {}\n", line(save, key)));
    }
    if saves.len() > NAMED {
        text.push_str(&format!(
            "  and {} more, see `teagarden volume quarantine '{volume}'`\n",
            saves.len() - NAMED
        ));
    }
    text.push_str(&format!(
        "To get them back, run `teagarden volume quarantine '{volume}' --save-to FOLDER`. This \
         is said at every mount, until you delete them with `teagarden volume quarantine \
         '{volume}' --delete ID`.\n"
    ));
    text
}

/// What a mount says of everything that is set aside, if there is anything.
fn at_mount(volume: &str, base_dir: &std::path::Path, key: &SymmetricKey) -> Option<String> {
    match set_aside_saves(base_dir) {
        Ok(saves) if saves.is_empty() => None,
        Ok(saves) => Some(message(volume, &saves, key)),
        Err(error) => Some(format!(
            "Warning: what is set aside in volume '{volume}' cannot be listed ({error})\n"
        )),
    }
}

pub(super) fn tell_at_mount(opened: &manager::OpenVolumeResult) -> Result<()> {
    let key = sdo_outbox_key(opened)?;
    let volume = &opened.config.display_name;
    if let Some(text) = at_mount(volume, &opened.paths.base_dir, &key) {
        say(&text);
    }
    Ok(())
}

/// What to call with the folder of a save that is set aside while mounted.
pub(super) fn teller(
    opened: &manager::OpenVolumeResult,
) -> Result<impl Fn(&std::path::Path) + Send + 'static> {
    let key = sdo_outbox_key(opened)?;
    let base_dir = opened.paths.base_dir.clone();
    let volume = opened.config.display_name.clone();
    Ok(move |kept: &std::path::Path| {
        // By the folder's name: the two paths to it need not be spelled alike.
        let save = set_aside_saves(&base_dir).ok().and_then(|saves| {
            saves
                .into_iter()
                .find(|save| save.dir.file_name() == kept.file_name())
        });
        match save {
            Some(save) => say(&message(&volume, std::slice::from_ref(&save), &key)),
            None => say(&format!(
                "Warning: a save is set aside in volume '{volume}', see `teagarden volume \
                 quarantine '{volume}'`\n"
            )),
        }
    })
}

/// The line of `teagarden status`: how many, how large, how old. `None` if there
/// are none.
pub(crate) fn status_line(
    volume: &str,
    base_dir: &std::path::Path,
    now: std::time::SystemTime,
) -> Option<String> {
    let saves = match set_aside_saves(base_dir) {
        Ok(saves) => saves,
        Err(error) => {
            return Some(format!(
                "Quarantine: cannot be read in volume '{volume}' ({error})"
            ))
        }
    };
    let oldest = saves.first()?;
    let minutes = now
        .duration_since(oldest.since)
        .map_or(0, |age| age.as_secs() / 60);
    let (age, unit) = match minutes {
        0..=59 => (minutes, "minute"),
        60..=1439 => (minutes / 60, "hour"),
        _ => (minutes / 1440, "day"),
    };
    let plural = |n: u64| if n == 1 { "" } else { "s" };
    Some(format!(
        "Quarantine: {} refused or interrupted save{} in volume '{volume}', {}, the oldest {age} \
         {unit}{} old (`teagarden volume quarantine '{volume}'` shows their names)",
        saves.len(),
        plural(saves.len() as u64),
        human_bytes(saves.iter().map(|save| save.disk_bytes).sum()),
        plural(age),
    ))
}

/// What `teagarden volume quarantine` is asked to do besides listing.
#[derive(Debug, Default)]
pub struct Choice<'a> {
    /// Write them out to this folder.
    pub save_to: Option<&'a std::path::Path>,
    /// Only these ids (or prefixes); all if there are none.
    pub only: &'a [String],
    /// Ids (or prefixes) to delete for good.
    pub delete: &'a [String],
    /// Do not ask before deleting.
    pub yes: bool,
}

fn ask() -> Result<bool> {
    anyhow::ensure!(
        std::io::stdin().is_terminal(),
        "nothing was deleted: there is no terminal to ask on. Pass --yes to delete them"
    );
    let answer = utils::prompt("Delete them for good? [y/N]")?;
    Ok(matches!(answer.to_lowercase().as_str(), "y" | "yes"))
}

fn since(save: &SetAside) -> String {
    let since = save.since.duration_since(std::time::UNIX_EPOCH);
    utc(since.map_or(0, |since| since.as_millis() as u64))
}

/// `teagarden volume quarantine VOLUME`. Works while the volume is mounted: what
/// was set aside is not touched by a mount any more.
pub fn quarantine(
    volume: &str,
    choice: Choice<'_>,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
) -> Result<()> {
    quarantine_asking(volume, choice, password_file, recovery_file, &ask)
}

fn quarantine_asking(
    volume: &str,
    choice: Choice<'_>,
    password_file: Option<&str>,
    recovery_file: Option<&str>,
    ask: &dyn Fn() -> Result<bool>,
) -> Result<()> {
    use super::super::history;
    let volumes_dir = history::history_volumes_dir();
    let id = resolve_volume_id(volume, &volumes_dir)?;
    let base_dir = volumes_dir.join(&id);
    let saves = set_aside_saves(&base_dir)
        .with_context(|| format!("read the outbox in {}", base_dir.display()))?;
    if saves.is_empty() {
        history::emit_history_output("No interrupted saves are set aside.\n");
        return Ok(());
    }
    let opened = utils::open_volume_any(&id, password_file, recovery_file, &volumes_dir)?;
    let key = sdo_outbox_key(&opened)?;
    let mut lines = std::collections::BTreeMap::new();
    for save in &saves {
        lines.insert(save.id, line(save, &key));
    }
    let mut output = String::new();

    if let Some(folder) = choice.save_to {
        let chosen = if choice.only.is_empty() {
            saves.iter().collect()
        } else {
            resolve(&saves, choice.only)?
        };
        for save in chosen {
            match write_out(save, &key, folder) {
                Ok(written) => output.push_str(&written),
                Err(error) => {
                    output.push_str(&format!("{} not written: {error:#}\n", short(&save.id)));
                }
            }
        }
        output.push_str("What is set aside stays where it is.\n");
        history::emit_history_output(&output);
        return Ok(());
    }

    if !choice.delete.is_empty() {
        let chosen = resolve(&saves, choice.delete)?;
        println!("These interrupted saves may be the only copies of what was being written:");
        for save in &chosen {
            println!("  {}", lines[&save.id]);
        }
        anyhow::ensure!(choice.yes || ask()?, "nothing was deleted");
        for save in chosen {
            save.delete()
                .with_context(|| format!("delete {}", save.dir.display()))?;
            output.push_str(&format!("Deleted {}.\n", short(&save.id)));
        }
        history::emit_history_output(&output);
        return Ok(());
    }

    output.push_str("Interrupted saves that a mount could not finish, oldest first:\n");
    for save in &saves {
        output.push_str(&format!("  {}\n", lines[&save.id]));
    }
    output.push_str(
        "`--save-to FOLDER` writes out what can still be read of them. They stay here until you \
         delete them with `--delete ID`.\n",
    );
    history::emit_history_output(&output);
    Ok(())
}

fn resolve<'a>(saves: &'a [SetAside], ids: &[String]) -> Result<Vec<&'a SetAside>> {
    let mut chosen: Vec<&SetAside> = Vec::new();
    for id in ids {
        let wanted = id.replace('-', "").to_lowercase();
        let mut found = saves
            .iter()
            .filter(|save| !wanted.is_empty() && save.id.simple().to_string().starts_with(&wanted));
        let save = found
            .next()
            .with_context(|| format!("no interrupted save with the id '{id}' is set aside"))?;
        anyhow::ensure!(
            found.next().is_none(),
            "'{id}' fits more than one; give more of the id"
        );
        if !chosen.iter().any(|other| other.id == save.id) {
            chosen.push(save);
        }
    }
    Ok(chosen)
}

/// Write one out as `folder/<id>/<file name>`. Never over something.
fn write_out(
    save: &SetAside,
    key: &teagarden_core::crypto::keys::SymmetricKey,
    folder: &std::path::Path,
) -> Result<String> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let content = save
        .open(key)?
        .context("its content is not in its folder")?;
    let name = content
        .path
        .as_deref()
        .and_then(|path| path.rsplit('/').next());
    let name = name
        .filter(|name| !matches!(*name, "" | "." | ".."))
        .unwrap_or("content");
    let folder = folder.join(short(&save.id));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&folder)
        .with_context(|| format!("make {}", folder.display()))?;
    let target = folder.join(name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target)
        .with_context(|| format!("make {}", target.display()))?;
    let recovered = content
        .write_to(&mut file)
        .and_then(|recovered| file.sync_all().map(|()| recovered))
        .with_context(|| format!("write {}", target.display()))?;
    let state = match (recovered.complete, recovered.unreadable_bytes) {
        (true, _) => "complete".to_owned(),
        (false, 0) => "as far as it had been written".to_owned(),
        (false, missing) => format!(
            "as far as it had been written; {missing} bytes of it cannot be read (zero in the \
             middle, left out at the end)"
        ),
    };
    Ok(format!(
        "{}: {} bytes, {state}. In the volume it was '{}'.\n",
        printable(&target.display().to_string()),
        recovered.bytes,
        printable(content.path.as_deref().unwrap_or("(name unreadable)"))
    ))
}

#[cfg(test)]
#[path = "quarantine_tests.rs"]
mod tests;
