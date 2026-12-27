//! Shared TeaGarden forum-group identity.
//!
//! All volumes for a given TeaGarden identity are stored as topics inside ONE
//! Telegram supergroup forum. That group's id and access hash live here, in
//! `~/.config/teagarden/group.json`, so every volume can find the shared group.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use teagarden_core::volume::description;
use teagarden_telegram::client::ForumAdmin;

/// Persisted identity of the shared TeaGarden forum supergroup.
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupConfig {
    /// Telegram supergroup (megagroup forum) id.
    pub group_id: i64,
    /// Group access hash captured at creation. Note it is session-scoped, so it is
    /// re-resolved at mount; this stored value is a hint / fallback.
    pub group_access_hash: i64,
    /// Human-readable group title.
    #[serde(default)]
    pub title: String,
    /// Hex of the 32-byte key that encrypts the description hidden in the
    /// group's "about" text (see `teagarden_core::volume::description`). Absent
    /// in files written before descriptions existed; generated on first need.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description_key: Option<String>,
    /// True once this computer has moved the group into the Archive folder
    /// and muted it (`volume create` does by default; `volume hide` and
    /// `volume unhide` change it). Absent when false, so a file written before
    /// this existed reads back unchanged. It records what teagarden did in the
    /// user's own Telegram account, which the user can change from any app.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
}

impl std::fmt::Debug for GroupConfig {
    // The description key is a secret: it never appears in debug output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupConfig")
            .field("group_id", &self.group_id)
            .field("group_access_hash", &self.group_access_hash)
            .field("title", &self.title)
            .field("hidden", &self.hidden)
            .field(
                "description_key",
                &self.description_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl GroupConfig {
    /// The description key, if the file has a valid one.
    pub fn description_key_bytes(&self) -> Option<[u8; description::KEY_LEN]> {
        let raw = hex::decode(self.description_key.as_deref()?).ok()?;
        raw.try_into().ok()
    }
}

/// What the user asked for the shared group when it is created.
#[derive(Debug, Clone, Copy, Default)]
pub struct GroupOptions<'a> {
    /// Title (`--group-name`); random when absent.
    pub name: Option<&'a str>,
    /// Description to hide in the group's about text
    /// (`--group-description`); random text when absent or empty.
    pub description: Option<&'a str>,
}

impl<'a> GroupOptions<'a> {
    /// Options that set only the title.
    #[cfg(test)]
    pub fn named(name: Option<&'a str>) -> Self {
        Self {
            name,
            description: None,
        }
    }

    /// The description to encode: an empty string means none.
    fn description_text(&self) -> Option<&'a str> {
        self.description.filter(|d| !d.is_empty())
    }

    /// Refuse a description that cannot fit, before any network call.
    pub fn check(&self) -> Result<()> {
        if let Some(d) = self.description_text() {
            description::check_description(d)?;
        }
        Ok(())
    }
}

/// Path to `group.json` in the config directory (see `utils::config_dir`).
pub fn group_config_path() -> Result<PathBuf> {
    Ok(super::utils::config_dir()?.join("group.json"))
}

/// Load the shared group config at `path` (normally [`group_config_path`]).
///
/// `Ok(None)` means the file does not exist yet. A file that exists but cannot
/// be read or does not parse is an error that names it: treating it as absent
/// would make the next volume create a second supergroup and overwrite the
/// first group's id and description key.
pub fn load_group_config_at(path: &Path) -> Result<Option<GroupConfig>> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let cfg = serde_json::from_str(&raw).with_context(|| {
        format!(
            "{} exists but is not a valid storage-group record (damaged or truncated?); \
             restore it from a copy (`auth export` writes one) or move it aside to start \
             a new storage group",
            path.display()
        )
    })?;
    Ok(Some(cfg))
}

/// Persist the shared group config to `path` (0600), creating the parent dir
/// if needed. The file is replaced atomically: a reader or a crash sees the
/// old file or the new one, never half of it.
pub fn save_group_config_at(path: &Path, cfg: &GroupConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        teagarden_core::fsutil::ensure_private_dir(parent).context("create config dir")?;
    }
    let json = serde_json::to_string_pretty(cfg).context("serialize group.json")?;
    teagarden_core::fsutil::write_file_atomic(path, json.as_bytes(), "group.json")
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Move the shared group into the Archive folder and mute it (`hidden`), or
/// put it back, in the user's own Telegram account, and record the state in
/// `group.json`. The record is written only after Telegram has done both.
pub async fn set_group_hidden_at(
    forum: &dyn ForumAdmin,
    group_path: &Path,
    hidden: bool,
) -> Result<GroupConfig> {
    let mut cfg = require_group_config(group_path)?;
    forum
        .set_group_hidden(cfg.group_id, cfg.group_access_hash, hidden)
        .await
        .map_err(super::utils::telegram_err)?;
    if cfg.hidden != hidden {
        cfg.hidden = hidden;
        save_group_config_at(group_path, &cfg)?;
    }
    Ok(cfg)
}

/// What `volume create` does about hiding, unless `--no-hide`: hide the group
/// unless this computer already has. A failure is a warning, not an error: the
/// volume exists and works, and `teagarden volume hide` tries again.
pub async fn hide_after_create(forum: &dyn ForumAdmin, group_path: &Path) -> bool {
    match load_group_config_at(group_path) {
        Ok(Some(cfg)) if cfg.hidden => return true,
        Ok(Some(_)) => {}
        Ok(None) | Err(_) => return false,
    }
    match set_group_hidden_at(forum, group_path, true).await {
        Ok(_) => {
            println!(
                "Moved the storage group to your Telegram Archive folder and muted it. \
                 `teagarden volume unhide <VOLUME>` undoes this; --no-hide skips it."
            );
            true
        }
        Err(error) => {
            eprintln!(
                "Warning: the volume was created, but the storage group could not be hidden \
                 in Telegram ({error:#}). Run `teagarden volume hide <VOLUME>` to try again."
            );
            false
        }
    }
}

/// `teagarden volume hide|unhide VOLUME`: do it for the group the volume lives
/// in. The volume's own record names the group; `group.json` is updated when
/// that is the shared group it describes. Needs no password: it changes only
/// how the group appears in this Telegram account.
pub async fn set_volume_group_hidden(
    forum: &dyn ForumAdmin,
    volume_config_path: &Path,
    group_path: &Path,
    hidden: bool,
) -> Result<String> {
    let raw: serde_json::Value = serde_json::from_slice(
        &std::fs::read(volume_config_path)
            .with_context(|| format!("read {}", volume_config_path.display()))?,
    )
    .with_context(|| format!("parse {}", volume_config_path.display()))?;
    let group_id = raw
        .get("telegram_group_id")
        .and_then(serde_json::Value::as_i64)
        .context("the volume's record names no Telegram group")?;
    let volume_hash = raw
        .get("telegram_channel_access_hash")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let shared = load_group_config_at(group_path)?.filter(|cfg| cfg.group_id == group_id);
    let access_hash = shared
        .as_ref()
        .map_or(volume_hash, |cfg| cfg.group_access_hash);
    forum
        .set_group_hidden(group_id, access_hash, hidden)
        .await
        .map_err(super::utils::telegram_err)?;
    if let Some(mut cfg) = shared {
        if cfg.hidden != hidden {
            cfg.hidden = hidden;
            save_group_config_at(group_path, &cfg)?;
        }
    }
    let note = "Hiding applies to the whole storage group, which holds every volume made on \
                this account, not to this volume alone.";
    Ok(if hidden {
        format!(
            "Moved storage group {group_id} to your Telegram Archive folder and muted it. {note}"
        )
    } else {
        format!(
            "Moved storage group {group_id} back to your main Telegram chat list and unmuted \
             it. {note}"
        )
    })
}

/// A storage location freshly allocated on Telegram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allocated {
    /// The shared group.
    pub group_id: i64,
    /// Its access hash.
    pub group_access_hash: i64,
    /// The new topic.
    pub topic_id: i64,
}

/// Reuse the shared storage group recorded at `group_path` (creating it on the
/// first volume or device, titled `group.name` or a random name, with the
/// description hidden in its about text), then create ONE new forum topic for a
/// volume or device.
///
/// The group's description key is made and saved in the same write as the
/// group's id. A `group.description` given for a group that already exists is
/// not applied; `teagarden group description --set` changes it.
///
/// The topic title is random words, never the volume's or device's name: a
/// topic title is visible to Telegram, and the user's name for their data is
/// kept local only. Nothing identifies a topic by its title — volumes and
/// devices record and use the topic id — so the title carries no meaning.
/// Deliberately takes no name parameter, so a caller cannot leak one.
pub async fn allocate_topic(
    forum: &dyn ForumAdmin,
    group_path: &Path,
    group: GroupOptions<'_>,
) -> Result<Allocated> {
    group.check()?;
    let (group_id, group_access_hash) = match load_group_config_at(group_path)? {
        Some(g) => {
            if group.description_text().is_some() {
                eprintln!(
                    "The storage group already exists, so --group-description was not applied; \
                     use `teagarden group description --set` to change it."
                );
            }
            (g.group_id, g.group_access_hash)
        }
        None => {
            let title = group
                .name
                .map(str::to_string)
                .unwrap_or_else(teagarden_core::volume::names::generate_group_name);
            let key = description::generate_key();
            let about = description::encode_description(&key, group.description_text())?;
            let (gid, ghash) = forum
                .create_forum_group(&title, &about)
                .await
                .map_err(super::utils::telegram_err)?;
            save_group_config_at(
                group_path,
                &GroupConfig {
                    group_id: gid,
                    group_access_hash: ghash,
                    title: title.clone(),
                    description_key: Some(hex::encode(key)),
                    hidden: false,
                },
            )?;
            println!("Created the shared storage group '{title}' (group {gid}).");
            (gid, ghash)
        }
    };
    let topic_title = teagarden_core::volume::names::generate_three_word_name();
    let topic_id = forum
        .create_topic(group_id, group_access_hash, &topic_title)
        .await
        .map_err(super::utils::telegram_err)?;
    Ok(Allocated {
        group_id,
        group_access_hash,
        topic_id,
    })
}

/// The group's description key, made and saved if `group.json` has none yet
/// (a file written before descriptions existed).
fn ensure_description_key(
    path: &Path,
    cfg: &mut GroupConfig,
) -> Result<[u8; description::KEY_LEN]> {
    if let Some(key) = cfg.description_key_bytes() {
        return Ok(key);
    }
    let key = description::generate_key();
    cfg.description_key = Some(hex::encode(key));
    save_group_config_at(path, cfg)?;
    Ok(key)
}

/// The group config at `path`, or the error that says to create a volume first.
fn require_group_config(path: &Path) -> Result<GroupConfig> {
    load_group_config_at(path)?.context(
        "there is no storage group yet: it is created with your first volume \
         (`teagarden volume create`)",
    )
}

/// `teagarden group description [--set TEXT]`: with `set`, replace the
/// description in the group's about text (an empty text clears it to random
/// text); without, read the about text and return the hidden description.
/// Returns the line to print.
pub async fn description_command(
    forum: &dyn ForumAdmin,
    group_path: &Path,
    set: Option<&str>,
) -> Result<String> {
    let mut cfg = require_group_config(group_path)?;
    match set {
        Some(text) => {
            let note = (!text.is_empty()).then_some(text);
            if let Some(n) = note {
                description::check_description(n)?;
            }
            let key = ensure_description_key(group_path, &mut cfg)?;
            let about = description::encode_description(&key, note)?;
            forum
                .set_group_about(cfg.group_id, cfg.group_access_hash, &about)
                .await
                .map_err(super::utils::telegram_err)?;
            Ok(match note {
                Some(_) => "The group description is set.".to_string(),
                None => "The group description is cleared.".to_string(),
            })
        }
        None => {
            let about = forum
                .group_about(cfg.group_id, cfg.group_access_hash)
                .await
                .map_err(super::utils::telegram_err)?;
            if about.trim().is_empty() {
                return Ok("No description is set (the group's about text is empty).".to_string());
            }
            let Some(key) = cfg.description_key_bytes() else {
                return Ok(
                    "The group has an about text, but this computer has no description \
                           key for it, so no description can be read."
                        .to_string(),
                );
            };
            match description::decode_description(&key, &about)? {
                Some(note) => Ok(note),
                None => Ok(
                    "No description is set (the group's about text carries none for \
                            this key)."
                        .to_string(),
                ),
            }
        }
    }
}

/// Run [`description_command`] on the user's own Telegram session.
pub async fn description(set: Option<&str>) -> Result<()> {
    let path = group_config_path()?;
    // Both refusals are local: nothing is sent to Telegram for them.
    require_group_config(&path)?;
    if let Some(text) = set {
        // Refuse a note that cannot fit before connecting.
        description::check_description(text)?;
    }
    let client = super::volume::connect_user_session().await?;
    println!("{}", description_command(&client, &path, set).await?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use teagarden_telegram::mock::{ForumCall, MockTransport};

    fn about_of(call: &ForumCall) -> &str {
        match call {
            ForumCall::CreateGroup { about, .. } => about,
            other => panic!("expected a group creation, got {other:?}"),
        }
    }

    /// Two allocations: the first creates the group (with the requested title)
    /// and a topic, the second reuses the group. Topic titles are fresh random
    /// three-word names; the group is created once.
    #[tokio::test]
    async fn allocate_topic_reuses_the_group_and_titles_topics_randomly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        let mock = MockTransport::new();
        let a = allocate_topic(&mock, &path, GroupOptions::named(Some("my group")))
            .await
            .unwrap();
        let b = allocate_topic(&mock, &path, GroupOptions::named(Some("ignored")))
            .await
            .unwrap();
        assert_eq!(a.group_id, b.group_id);
        assert_ne!(a.topic_id, b.topic_id);
        let calls = mock.forum_calls();
        assert_eq!(calls.len(), 3, "{calls:?}");
        let ForumCall::CreateGroup { title, about } = &calls[0] else {
            panic!("expected a group creation, got {:?}", calls[0]);
        };
        assert_eq!(title, "my group");
        assert!(!about.is_empty(), "every group gets a description");
        for call in &calls[1..] {
            let ForumCall::CreateTopic {
                title, group_id, ..
            } = call
            else {
                panic!("expected a topic creation, got {call:?}");
            };
            assert_eq!(*group_id, a.group_id);
            assert_eq!(title.split_whitespace().count(), 3, "{title}");
        }
        assert_eq!(
            load_group_config_at(&path).unwrap().unwrap().group_id,
            a.group_id
        );
    }

    /// The note is not sent in clear. The cover text is made of random words, and a
    /// note of words can stand in it by chance. So the note is made of digits, and the
    /// cover text has none: whatever of the note is sent in clear is seen.
    fn assert_hidden(note: &str, about: &str) {
        assert!(note.chars().all(|c| c.is_ascii_digit() || c == ' '));
        assert!(
            about
                .chars()
                .all(|c| c.is_ascii_alphabetic() || c == ' ' || c == '.'),
            "the note is not sent in clear: {about}"
        );
    }

    #[tokio::test]
    async fn the_mock_receives_the_encoded_about_and_group_json_holds_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        let mock = MockTransport::new();
        allocate_topic(
            &mock,
            &path,
            GroupOptions {
                name: Some("Weekend"),
                description: Some("4711 0815"),
            },
        )
        .await
        .unwrap();
        let calls = mock.forum_calls();
        let about = about_of(&calls[0]);
        assert!(about.len() <= description::ABOUT_LIMIT, "{about}");
        assert_hidden("4711 0815", about);
        let cfg = load_group_config_at(&path).unwrap().unwrap();
        let key = cfg.description_key_bytes().expect("a key was saved");
        assert_eq!(
            description::decode_description(&key, about)
                .unwrap()
                .as_deref(),
            Some("4711 0815")
        );
        // The command reads it back through the (mock) Telegram session.
        assert_eq!(
            description_command(&mock, &path, None).await.unwrap(),
            "4711 0815"
        );
    }

    #[tokio::test]
    async fn a_group_without_a_description_still_gets_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        let mock = MockTransport::new();
        allocate_topic(&mock, &path, GroupOptions::default())
            .await
            .unwrap();
        let calls = mock.forum_calls();
        let about = about_of(&calls[0]);
        assert!(about.ends_with('.') && about.contains(' '), "{about}");
        let line = description_command(&mock, &path, None).await.unwrap();
        assert!(line.starts_with("No description is set"), "{line}");
        // An empty description means none, too.
        let dir2 = tempfile::tempdir().unwrap();
        let mock2 = MockTransport::new();
        allocate_topic(
            &mock2,
            &dir2.path().join("group.json"),
            GroupOptions {
                name: None,
                description: Some(""),
            },
        )
        .await
        .unwrap();
        assert!(!about_of(&mock2.forum_calls()[0]).is_empty());
    }

    #[tokio::test]
    async fn an_over_long_description_is_refused_before_telegram_is_contacted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        let mock = MockTransport::new();
        let too_long = "x".repeat(description::plaintext_capacity() + 1);
        let err = allocate_topic(
            &mock,
            &path,
            GroupOptions {
                name: None,
                description: Some(&too_long),
            },
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("limit is 17 bytes"), "{msg}");
        assert!(mock.forum_calls().is_empty(), "{:?}", mock.forum_calls());
        assert!(!path.exists(), "no group.json is written");
        let long = description_command(&mock, &path, Some(&too_long)).await;
        assert!(long.is_err());
        assert!(mock.forum_calls().is_empty());
    }

    #[tokio::test]
    async fn a_description_for_an_existing_group_is_not_applied() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        let mock = MockTransport::new();
        allocate_topic(&mock, &path, GroupOptions::default())
            .await
            .unwrap();
        allocate_topic(
            &mock,
            &path,
            GroupOptions {
                name: None,
                description: Some("late"),
            },
        )
        .await
        .unwrap();
        let creates = mock
            .forum_calls()
            .iter()
            .filter(|c| matches!(c, ForumCall::CreateGroup { .. }))
            .count();
        assert_eq!(creates, 1);
    }

    #[test]
    fn group_json_without_a_key_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        std::fs::write(
            &path,
            r#"{"group_id": 5, "group_access_hash": 6, "title": "Old"}"#,
        )
        .unwrap();
        let cfg = load_group_config_at(&path)
            .unwrap()
            .expect("an old group.json loads");
        assert_eq!((cfg.group_id, cfg.group_access_hash), (5, 6));
        assert!(cfg.description_key.is_none());
        // Even the oldest shape, with no title.
        std::fs::write(&path, r#"{"group_id": 5, "group_access_hash": 6}"#).unwrap();
        assert!(load_group_config_at(&path).unwrap().is_some());
    }

    #[test]
    fn the_key_does_not_appear_in_debug_output() {
        let key = description::generate_key();
        let cfg = GroupConfig {
            group_id: 1,
            group_access_hash: 2,
            title: "t".into(),
            description_key: Some(hex::encode(key)),
            hidden: false,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&hex::encode(key)), "{dbg}");
        assert!(dbg.contains("redacted"));
    }

    #[tokio::test]
    async fn setting_a_description_on_an_old_group_makes_a_key_and_saves_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        std::fs::write(
            &path,
            r#"{"group_id": 999000000, "group_access_hash": 1234567890, "title": "Old"}"#,
        )
        .unwrap();
        let mock = MockTransport::new();
        // Before: an old group has no key, and an empty about text.
        let line = description_command(&mock, &path, None).await.unwrap();
        assert!(line.starts_with("No description is set"), "{line}");
        assert!(load_group_config_at(&path)
            .unwrap()
            .unwrap()
            .description_key
            .is_none());

        let line = description_command(&mock, &path, Some("4711 0815"))
            .await
            .unwrap();
        assert_eq!(line, "The group description is set.");
        let cfg = load_group_config_at(&path).unwrap().unwrap();
        assert!(cfg.description_key_bytes().is_some(), "a key was made");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let calls = mock.forum_calls();
        let Some(ForumCall::SetGroupAbout {
            about, group_id, ..
        }) = calls
            .iter()
            .find(|c| matches!(c, ForumCall::SetGroupAbout { .. }))
        else {
            panic!("no SetGroupAbout in {calls:?}");
        };
        assert_eq!(*group_id, 999_000_000);
        assert_hidden("4711 0815", about);
        assert_eq!(
            description_command(&mock, &path, None).await.unwrap(),
            "4711 0815"
        );

        // Clearing replaces it with random text that reads as no description.
        description_command(&mock, &path, Some("")).await.unwrap();
        let line = description_command(&mock, &path, None).await.unwrap();
        assert!(line.starts_with("No description is set"), "{line}");
    }

    #[tokio::test]
    async fn another_computers_key_cannot_read_the_description() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        let mock = MockTransport::new();
        allocate_topic(
            &mock,
            &path,
            GroupOptions {
                name: None,
                description: Some("private"),
            },
        )
        .await
        .unwrap();
        // A computer whose group.json has no key (or a different one).
        let mut cfg = load_group_config_at(&path).unwrap().unwrap();
        cfg.description_key = None;
        save_group_config_at(&path, &cfg).unwrap();
        let line = description_command(&mock, &path, None).await.unwrap();
        assert!(line.contains("no description key"), "{line}");
        cfg.description_key = Some(hex::encode(description::generate_key()));
        save_group_config_at(&path, &cfg).unwrap();
        let line = description_command(&mock, &path, None).await.unwrap();
        assert!(line.starts_with("No description is set"), "{line}");
        assert!(!line.contains("private"));
    }

    #[tokio::test]
    async fn the_command_needs_a_group() {
        let dir = tempfile::tempdir().unwrap();
        let mock = MockTransport::new();
        let err = description_command(&mock, &dir.path().join("group.json"), None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no storage group yet"), "{err}");
    }

    #[tokio::test]
    async fn a_damaged_group_json_is_an_error_and_creates_no_group() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        let mock = MockTransport::new();
        allocate_topic(&mock, &path, GroupOptions::default())
            .await
            .unwrap();
        let good = std::fs::read(&path).unwrap();
        let calls_before = mock.forum_calls().len();

        // Truncated in the middle, as a crashed non-atomic write would leave it.
        std::fs::write(&path, &good[..good.len() / 2]).unwrap();
        let err = allocate_topic(&mock, &path, GroupOptions::default())
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("group.json"), "{msg}");
        assert!(msg.contains("not a valid storage-group record"), "{msg}");
        assert_eq!(
            mock.forum_calls().len(),
            calls_before,
            "no group or topic was created: {:?}",
            mock.forum_calls()
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            &good[..good.len() / 2],
            "the damaged file is left as it was"
        );

        // The other readers refuse it too, rather than reporting "no group".
        let err = description_command(&mock, &path, None).await.unwrap_err();
        assert!(format!("{err:#}").contains("not a valid storage-group record"));
        std::fs::write(&path, "").unwrap();
        assert!(load_group_config_at(&path).is_err());
        std::fs::write(&path, "{}\n").unwrap();
        assert!(load_group_config_at(&path).is_err());
        // A missing file is still just "no group yet".
        std::fs::remove_file(&path).unwrap();
        assert!(load_group_config_at(&path).unwrap().is_none());
    }

    #[test]
    fn saving_replaces_the_file_atomically_at_mode_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        let cfg = GroupConfig {
            group_id: 1,
            group_access_hash: 2,
            title: "t".into(),
            description_key: Some(hex::encode(description::generate_key())),
            hidden: false,
        };
        save_group_config_at(&path, &cfg).unwrap();
        save_group_config_at(&path, &GroupConfig { group_id: 3, ..cfg }).unwrap();
        assert_eq!(load_group_config_at(&path).unwrap().unwrap().group_id, 3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "no temp file is left behind: {names:?}");
    }

    #[test]
    fn the_help_text_states_the_real_limit() {
        let main = include_str!("../main.rs");
        let phrase = format!("at most {} bytes", description::plaintext_capacity());
        assert_eq!(main.matches(&phrase).count(), 2, "{phrase}");
    }

    /// The calls a hide makes, in order, and what the mock then reports.
    fn hide_calls(mock: &MockTransport) -> Vec<ForumCall> {
        mock.forum_calls()
            .into_iter()
            .filter(|call| {
                matches!(
                    call,
                    ForumCall::EditPeerFolders { .. } | ForumCall::UpdateNotifySettings { .. }
                )
            })
            .collect()
    }

    async fn group_with_a_topic(dir: &Path) -> (PathBuf, MockTransport, Allocated) {
        let path = dir.join("group.json");
        let mock = MockTransport::new_unbound();
        let allocated = allocate_topic(&mock, &path, GroupOptions::named(None))
            .await
            .unwrap();
        (path, mock, allocated)
    }

    /// A new volume's group is moved to the Archive and muted forever through
    /// the user's session: folder 1 first, then the mute at its maximum, and
    /// `group.json` records it.
    #[tokio::test]
    async fn create_hides_the_group_by_archiving_and_muting_it() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mock, allocated) = group_with_a_topic(dir.path()).await;
        assert!(!load_group_config_at(&path).unwrap().unwrap().hidden);

        assert!(crate::commands::volume::finish_create(&mock, &path, false).await);
        let calls = hide_calls(&mock);
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert!(matches!(
            calls[0],
            ForumCall::EditPeerFolders { group_id, folder_id: 1, .. } if group_id == allocated.group_id
        ));
        assert!(matches!(
            calls[1],
            ForumCall::UpdateNotifySettings { group_id, mute_until: Some(i32::MAX), .. } if group_id == allocated.group_id
        ));
        assert_eq!(
            (mock.group_folder(), mock.group_mute_until()),
            (1, i32::MAX)
        );
        assert!(load_group_config_at(&path).unwrap().unwrap().hidden);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("\"hidden\": true"));

        // Already hidden: a second volume in the same group asks nothing.
        assert!(crate::commands::volume::finish_create(&mock, &path, false).await);
        assert_eq!(hide_calls(&mock).len(), 2);
    }

    /// `--no-hide` makes no call and records nothing.
    #[tokio::test]
    async fn no_hide_leaves_the_group_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mock, _) = group_with_a_topic(dir.path()).await;
        assert!(!crate::commands::volume::finish_create(&mock, &path, true).await);
        assert!(hide_calls(&mock).is_empty());
        assert_eq!((mock.group_folder(), mock.group_mute_until()), (0, 0));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("hidden"), "{text}");
    }

    /// A group that cannot be hidden is a warning: the call returns, nothing
    /// is recorded as hidden, and running it again hides it.
    #[tokio::test]
    async fn a_hide_that_fails_is_not_recorded_and_can_be_repeated() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mock, _) = group_with_a_topic(dir.path()).await;
        mock.fail_hide_call(2); // the mute fails after the archive worked
        assert!(!crate::commands::volume::finish_create(&mock, &path, false).await);
        assert!(!load_group_config_at(&path).unwrap().unwrap().hidden);
        mock.fail_hide_call(0);
        assert!(crate::commands::volume::finish_create(&mock, &path, false).await);
        assert!(load_group_config_at(&path).unwrap().unwrap().hidden);
        assert_eq!(
            (mock.group_folder(), mock.group_mute_until()),
            (1, i32::MAX)
        );
    }

    fn volume_record(dir: &Path, group_id: i64, hash: i64) -> PathBuf {
        let path = dir.join("volume.json");
        std::fs::write(
            &path,
            serde_json::json!({"telegram_group_id": group_id, "telegram_channel_access_hash": hash})
                .to_string(),
        )
        .unwrap();
        path
    }

    /// `volume hide` and `volume unhide` act on the volume's group without a
    /// password and keep `group.json` in step.
    #[tokio::test]
    async fn hide_and_unhide_a_volume_s_group_update_group_json() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mock, allocated) = group_with_a_topic(dir.path()).await;
        let volume = volume_record(dir.path(), allocated.group_id, 0);

        let text = set_volume_group_hidden(&mock, &volume, &path, true)
            .await
            .unwrap();
        assert!(text.contains("whole storage group"), "{text}");
        assert!(load_group_config_at(&path).unwrap().unwrap().hidden);
        assert_eq!(
            (mock.group_folder(), mock.group_mute_until()),
            (1, i32::MAX)
        );
        // The hash sent is the one group.json holds, not the volume's 0.
        assert!(matches!(
            hide_calls(&mock)[0],
            ForumCall::EditPeerFolders { access_hash, .. } if access_hash == allocated.group_access_hash
        ));

        set_volume_group_hidden(&mock, &volume, &path, false)
            .await
            .unwrap();
        let calls = hide_calls(&mock);
        assert_eq!(calls.len(), 4);
        assert!(matches!(
            calls[2],
            ForumCall::EditPeerFolders { folder_id: 0, .. }
        ));
        assert!(matches!(
            calls[3],
            ForumCall::UpdateNotifySettings {
                mute_until: Some(0) | None,
                ..
            }
        ));
        assert_eq!((mock.group_folder(), mock.group_mute_until()), (0, 0));
        assert!(!load_group_config_at(&path).unwrap().unwrap().hidden);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("hidden"));
    }

    /// A volume in some other group (attached from another account) is hidden
    /// with its own record's hash and leaves `group.json` alone.
    #[tokio::test]
    async fn a_volume_in_another_group_does_not_touch_group_json() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mock, allocated) = group_with_a_topic(dir.path()).await;
        let volume = volume_record(dir.path(), allocated.group_id + 1, 77);
        set_volume_group_hidden(&mock, &volume, &path, true)
            .await
            .unwrap();
        assert!(matches!(
            hide_calls(&mock)[0],
            ForumCall::EditPeerFolders { group_id, access_hash: 77, folder_id: 1 }
                if group_id == allocated.group_id + 1
        ));
        assert!(!load_group_config_at(&path).unwrap().unwrap().hidden);
    }

    /// A `group.json` written before hiding existed loads as not hidden, and
    /// the field is written only when true.
    #[test]
    fn group_json_without_a_hidden_field_loads_and_stays_without_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group.json");
        std::fs::write(&path, r#"{"group_id":5,"group_access_hash":6,"title":"t"}"#).unwrap();
        let cfg = load_group_config_at(&path).unwrap().unwrap();
        assert!(!cfg.hidden);
        save_group_config_at(&path, &cfg).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("hidden"));
        assert!(format!("{cfg:?}").contains("hidden: false"));
    }
}
