//! Opening sealed documents saved straight from Telegram, for offline
//! `teagarden decrypt`. Sealed inputs are opened into a private temporary
//! directory, and the usual recovery then runs on that directory.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use teagarden_core::wire::{self, WireKeys, SEAL_PREFIX_LEN};

/// Opened inputs. The directory and everything in it is removed on drop.
pub(crate) struct Staged {
    _dir: tempfile::TempDir,
    /// The staged counterpart of the input path.
    pub(crate) input: PathBuf,
    /// The documents in it that were not sealed.
    pub(crate) unsealed: std::collections::BTreeSet<PathBuf>,
}

enum Kind {
    /// Plaintext framing (an export, or a document sent before sealing).
    Plain,
    /// Possibly sealed: not plaintext framing and long enough for a seal.
    Candidate([u8; SEAL_PREFIX_LEN]),
    /// Anything else.
    Other,
}

fn classify(path: &Path) -> Result<Kind> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut prefix = [0u8; SEAL_PREFIX_LEN];
    let mut read = 0;
    while read < prefix.len() {
        match file.read(&mut prefix[read..])? {
            0 => break,
            n => read += n,
        }
    }
    if wire::is_plaintext_object(&prefix[..read]) {
        Ok(Kind::Plain)
    } else if read == SEAL_PREFIX_LEN {
        Ok(Kind::Candidate(prefix))
    } else {
        Ok(Kind::Other)
    }
}

/// Regular files to consider: the directory's files, or the input file and
/// its small siblings (headers another object may need).
fn candidate_files(input: &Path, is_dir: bool) -> Result<(PathBuf, Vec<PathBuf>)> {
    let directory = if is_dir {
        input.to_path_buf()
    } else {
        input
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    };
    let small = wire::max_sealed_len(teagarden_core::sdo::MAX_HEADER_SIZE as u64);
    let mut files = Vec::new();
    if !is_dir {
        files.push(input.to_path_buf());
    }
    for entry in
        fs::read_dir(&directory).with_context(|| format!("read {}", directory.display()))?
    {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() || !kind.is_file() {
            continue;
        }
        let path = entry.path();
        if !is_dir && (path == input || entry.metadata()?.len() > small) {
            continue;
        }
        files.push(path);
    }
    Ok((directory, files))
}

/// Opening keys to try, most specific first.
fn openers(credential: &[u8], recovery: bool, topic: Option<(i64, i64)>) -> Result<Vec<Opener>> {
    let mut list: Vec<Opener> = Vec::new();
    if recovery {
        let credential = zeroize::Zeroizing::new(credential.to_vec());
        list.push(Box::new(move || {
            super::wire_seal::credential_openers(&credential, true, 0, 0)
        }));
        return Ok(list);
    }
    let mut topics = Vec::new();
    match topic {
        Some(topic) => topics.push(topic),
        None => {
            let volumes = teagarden_core::volume::manager::list_volumes(
                &teagarden_core::volume::manager::default_volumes_dir(),
            )
            .unwrap_or_default();
            for volume in volumes {
                let topic = (volume.telegram_group_id, volume.telegram_topic_id);
                if topic.0 != 0 && topic.1 != 0 && !topics.contains(&topic) {
                    topics.push(topic);
                }
            }
        }
    }
    for (group, topic) in topics {
        let credential = zeroize::Zeroizing::new(credential.to_vec());
        list.push(Box::new(move || {
            super::wire_seal::credential_openers(&credential, false, group, topic)
        }));
    }
    Ok(list)
}

/// Write the opened inner document of `source` to `target`, streaming. The
/// padding around it is skipped.
fn open_into(keys: &WireKeys, source: &Path, target: &Path) -> Result<()> {
    use std::io::{Seek, SeekFrom};
    let mut input = fs::File::open(source)?;
    let mut head = [0u8; SEAL_PREFIX_LEN + wire::LENGTH_FIELD_LEN as usize];
    input
        .read_exact(&mut head)
        .context("the sealed document is truncated")?;
    let stream = keys
        .open_prefix(&head)
        .context("the document no longer opens with these keys")?;
    let inner_len = stream.inner_len(&head[SEAL_PREFIX_LEN..])?;
    let file_len = input.metadata()?.len();
    anyhow::ensure!(
        stream
            .inner_start()
            .checked_add(inner_len)
            .is_some_and(|end| end <= file_len),
        "the sealed document is truncated"
    );
    input.seek(SeekFrom::Start(stream.inner_start()))?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .with_context(|| format!("create {}", target.display()))?;
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut offset = 0u64;
    while offset < inner_len {
        let want = buffer.len().min((inner_len - offset) as usize);
        input.read_exact(&mut buffer[..want])?;
        stream
            .apply(offset, &mut buffer[..want])
            .context("document is larger than any sealed document can be")?;
        output.write_all(&buffer[..want])?;
        offset += want as u64;
    }
    output.sync_all()?;
    Ok(())
}

type Opener = Box<dyn Fn() -> Result<WireKeys>>;

/// Open any sealed inputs. Returns `None` when nothing is sealed, so exports
/// and documents sent before sealing take the usual path unchanged.
pub(crate) fn stage(
    input: &Path,
    is_dir: bool,
    credential: &[u8],
    recovery: bool,
    topic: Option<(i64, i64)>,
) -> Result<Option<Staged>> {
    let hint = !recovery && topic.is_none();
    stage_using(input, is_dir, || openers(credential, recovery, topic), hint)
}

fn stage_using(
    input: &Path,
    is_dir: bool,
    openers: impl FnOnce() -> Result<Vec<Opener>>,
    topic_hint: bool,
) -> Result<Option<Staged>> {
    if !is_dir && !fs::symlink_metadata(input)?.is_file() {
        return Ok(None);
    }
    let (directory, files) = candidate_files(input, is_dir)?;
    let mut plain = Vec::new();
    let mut sealed = Vec::new();
    for path in files {
        match classify(&path)? {
            Kind::Plain => plain.push(path),
            Kind::Candidate(prefix) => sealed.push((path, prefix)),
            Kind::Other => {}
        }
    }
    let input_is_sealed = !is_dir && sealed.iter().any(|(path, _)| path == input);
    if sealed.is_empty() || (!is_dir && !input_is_sealed) {
        return Ok(None);
    }
    let mut chosen = None;
    let mut tried = 0;
    for opener in openers()? {
        tried += 1;
        let keys = opener()?;
        if sealed
            .iter()
            .any(|(_, prefix)| keys.open_prefix(prefix).is_some())
        {
            chosen = Some(keys);
            break;
        }
    }
    let Some(keys) = chosen else {
        if is_dir && !plain.is_empty() {
            // A mixed directory: the plain documents go through unchanged.
            // Say what is left out rather than drop it silently.
            let unopened = sealed
                .iter()
                .filter(|(path, _)| path.extension().is_none_or(|ext| ext != "json"))
                .count();
            if unopened > 0 {
                eprintln!(
                    "warning: {unopened} file(s) in {} look sealed but did not open with this \
                     credential; they were left out",
                    input.display()
                );
            }
            return Ok(None);
        }
        if topic_hint && tried == 0 {
            bail!(
                "these documents are sealed. Opening them with a password needs the volume's \
                 Telegram group and topic: pass --volume GROUP_ID:TOPIC_ID, or use \
                 --recovery-file with a recovery or exported-root sentence"
            );
        }
        bail!(
            "these documents are sealed and this credential does not open them{}",
            if topic_hint {
                "; if they belong to a volume not attached here, pass --volume GROUP_ID:TOPIC_ID"
            } else {
                ""
            }
        );
    };
    let staging = tempfile::Builder::new()
        .prefix("teagarden-decrypt-")
        .tempdir()
        .context("create a private staging directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
    }
    let name = |path: &Path| -> Result<std::ffi::OsString> {
        Ok(path
            .file_name()
            .with_context(|| format!("{} has no file name", path.display()))?
            .to_os_string())
    };
    let mut opened = 0usize;
    for (path, prefix) in &sealed {
        if keys.open_prefix(prefix).is_none() {
            continue;
        }
        open_into(&keys, path, &staging.path().join(name(path)?))
            .with_context(|| format!("open sealed document {}", path.display()))?;
        opened += 1;
    }
    let mut unsealed = std::collections::BTreeSet::new();
    for path in &plain {
        let copy = staging.path().join(name(path)?);
        fs::copy(path, &copy).with_context(|| format!("stage {}", path.display()))?;
        unsealed.insert(copy);
    }
    let provenance = directory.join("export-provenance.json");
    if is_dir && fs::symlink_metadata(&provenance).is_ok_and(|m| m.is_file()) {
        fs::copy(&provenance, staging.path().join("export-provenance.json"))?;
    }
    if !is_dir && !staging.path().join(name(input)?).exists() {
        bail!("this credential does not open {}", input.display());
    }
    eprintln!("Opened {opened} sealed document(s) for recovery.");
    let staged_input = if is_dir {
        staging.path().to_path_buf()
    } else {
        staging.path().join(name(input)?)
    };
    Ok(Some(Staged {
        _dir: staging,
        input: staged_input,
        unsealed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> WireKeys {
        WireKeys::new(Some([9; 32]), Some([3; 32]), None, Some([4; 32]))
    }

    fn fixed(keys: fn() -> WireKeys) -> impl FnOnce() -> Result<Vec<Opener>> {
        move || Ok(vec![Box::new(move || Ok(keys())) as Opener])
    }

    fn inner() -> Vec<u8> {
        b"TGFV\x03\x00 an inner object of some length".repeat(40)
    }

    #[test]
    fn sealed_inputs_open_into_a_private_directory_that_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let name = uuid::Uuid::new_v4().to_string();
        fs::write(
            dir.path().join(&name),
            wire::seal(&keys(), &inner(), wire::MAX_DOCUMENT_LEN).unwrap(),
        )
        .unwrap();
        fs::write(dir.path().join("header-1.tgh"), b"TGHD plain header").unwrap();
        fs::write(dir.path().join("note.txt"), b"unrelated").unwrap();
        let staged = stage_using(dir.path(), true, fixed(keys), false)
            .unwrap()
            .unwrap();
        assert_eq!(fs::read(staged.input.join(&name)).unwrap(), inner());
        assert_eq!(
            fs::read(staged.input.join("header-1.tgh")).unwrap(),
            b"TGHD plain header"
        );
        assert!(!staged.input.join("note.txt").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&staged.input).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        let root = staged.input.clone();
        drop(staged);
        assert!(!root.exists());
    }

    #[test]
    fn a_single_sealed_file_brings_its_small_sealed_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let object = dir.path().join("teagarden-file-v3 (6).tgf");
        fs::write(
            &object,
            wire::seal(&keys(), &inner(), wire::MAX_DOCUMENT_LEN).unwrap(),
        )
        .unwrap();
        let header = b"TGHD\x02\x00 header".to_vec();
        fs::write(
            dir.path().join("h"),
            wire::seal(&keys(), &header, wire::MAX_DOCUMENT_LEN).unwrap(),
        )
        .unwrap();
        let staged = stage_using(&object, false, fixed(keys), false)
            .unwrap()
            .unwrap();
        assert_eq!(fs::read(&staged.input).unwrap(), inner());
        let sibling = staged.input.parent().unwrap().join("h");
        assert_eq!(fs::read(sibling).unwrap(), header);
    }

    #[test]
    fn plaintext_exports_take_the_usual_path() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("file-1.tgf"), inner()).unwrap();
        assert!(stage_using(dir.path(), true, fixed(keys), false)
            .unwrap()
            .is_none());
        assert!(
            stage_using(&dir.path().join("file-1.tgf"), false, fixed(keys), false)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_password_without_any_topic_is_told_what_to_pass() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("x"),
            wire::seal(&keys(), &[7u8; 300], wire::MAX_DOCUMENT_LEN).unwrap(),
        )
        .unwrap();
        let error = stage_using(dir.path(), true, || Ok(Vec::new()), true)
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("--volume GROUP_ID:TOPIC_ID"));
        let other = || WireKeys::new(None, Some([8; 32]), None, None);
        let error = stage_using(dir.path(), true, fixed(other), false)
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("does not open them"));
    }

    /// The real password opener (Argon2id at the volume default cost) opens
    /// what a volume sealed with the same password and topic.
    #[test]
    fn the_password_and_topic_open_a_sealed_download() {
        let dir = tempfile::tempdir().unwrap();
        let password = wire::password_key(b"correct horse", 5676181807, 4).unwrap();
        let writer = WireKeys::new(Some([1; 32]), Some(password), None, Some([2; 32]));
        let path = dir.path().join(uuid::Uuid::new_v4().to_string());
        fs::write(
            &path,
            wire::seal(&writer, &inner(), wire::MAX_DOCUMENT_LEN).unwrap(),
        )
        .unwrap();
        let staged = stage(&path, false, b"correct horse", false, Some((5676181807, 4)))
            .unwrap()
            .unwrap();
        assert_eq!(fs::read(&staged.input).unwrap(), inner());
        assert!(stage(&path, false, b"wrong", false, Some((5676181807, 4))).is_err());
    }
}
