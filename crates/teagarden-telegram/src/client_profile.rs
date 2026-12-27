//! The client identity TeaGarden presents to Telegram in `initConnection`.
//!
//! grammers fills those fields with the library's own defaults (device model
//! `"<OS> <bitness>"`, app version `"0.10.0"`), which every TeaGarden user would
//! share. TeaGarden instead builds one profile per installation from the host,
//! stores it next to the session in `client-profile.json` (mode 0600) and reuses
//! it at every login: a profile that changed at each login would show up in the
//! account's session list as a new device each time.
//!
//! Configuration overrides ([`crate::client_profile::ClientProfileOverrides`]) are applied on top of
//! the stored profile each time it is loaded. They are not written to the file,
//! so removing an override returns to the stable generated profile.
//!
//! TeaGarden does not present itself as an official Telegram client: nothing
//! here says "Telegram Desktop", and no `lang_pack` is set.

use std::path::{Path, PathBuf};

use grammers_mtsender::ConnectionParams;
use serde::{Deserialize, Serialize};

use crate::error::{Result, TelegramError};

/// File name of the stored profile, next to the session file.
pub const PROFILE_FILE: &str = "client-profile.json";

/// Environment variables that override single profile fields.
pub const ENV_DEVICE_MODEL: &str = "TEAGARDEN_CLIENT_DEVICE_MODEL";
/// Overrides `system_version`.
pub const ENV_SYSTEM_VERSION: &str = "TEAGARDEN_CLIENT_SYSTEM_VERSION";
/// Overrides `app_version`.
pub const ENV_APP_VERSION: &str = "TEAGARDEN_CLIENT_APP_VERSION";
/// Overrides `system_lang_code`.
pub const ENV_SYSTEM_LANG_CODE: &str = "TEAGARDEN_CLIENT_SYSTEM_LANG_CODE";
/// Overrides `lang_code`.
pub const ENV_LANG_CODE: &str = "TEAGARDEN_CLIENT_LANG_CODE";

/// The `initConnection` fields TeaGarden sets itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientProfile {
    /// Hardware model family ("MacBook Pro", a DMI product name, or "Desktop").
    pub device_model: String,
    /// Operating system name and version ("macOS 15.2").
    pub system_version: String,
    /// TeaGarden's own version.
    pub app_version: String,
    /// Language of the operating system, ISO 639-1.
    pub system_lang_code: String,
    /// Language of the application, ISO 639-1.
    pub lang_code: String,
}

/// Per-field replacements from the configuration. An unset field keeps the
/// stored (or detected) value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientProfileOverrides {
    /// Replaces `device_model`.
    pub device_model: Option<String>,
    /// Replaces `system_version`.
    pub system_version: Option<String>,
    /// Replaces `app_version`.
    pub app_version: Option<String>,
    /// Replaces `system_lang_code`.
    pub system_lang_code: Option<String>,
    /// Replaces `lang_code`.
    pub lang_code: Option<String>,
}

impl ClientProfileOverrides {
    /// Read the overrides from the `TEAGARDEN_CLIENT_*` environment variables
    /// (the CLI loads its `.env` into the environment first).
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// As [`Self::from_env`], over any lookup. Empty values count as unset.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let field = |key: &str| {
            get(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self {
            device_model: field(ENV_DEVICE_MODEL),
            system_version: field(ENV_SYSTEM_VERSION),
            app_version: field(ENV_APP_VERSION),
            system_lang_code: field(ENV_SYSTEM_LANG_CODE),
            lang_code: field(ENV_LANG_CODE),
        }
    }
}

/// What the host reports, gathered once by [`HostFacts::probe`]. Keeping the
/// raw answers apart from the mapping lets the mapping be tested on known
/// inputs instead of on whatever machine runs the tests.
#[derive(Debug, Clone, Default)]
pub struct HostFacts {
    /// `LC_ALL`, if set.
    pub lc_all: Option<String>,
    /// `LANG`, if set.
    pub lang: Option<String>,
    /// macOS: `sysctl -n hw.model` ("MacBookPro18,3", "Mac13,1").
    pub mac_hw_model: Option<String>,
    /// macOS: the "Model Name" of `system_profiler SPHardwareDataType`.
    pub mac_model_name: Option<String>,
    /// macOS: `sw_vers -productVersion`.
    pub mac_version: Option<String>,
    /// Linux: `/sys/class/dmi/id/product_name`. Only a product family is ever
    /// sent (see `linux_family_from_product`).
    pub dmi_product_name: Option<String>,
    /// Linux: `/etc/os-release`.
    pub os_release: Option<String>,
    /// Linux: `/proc/sys/kernel/osrelease`.
    pub kernel_release: Option<String>,
}

impl HostFacts {
    /// Ask the host. Only the facts for the running OS are gathered.
    pub fn probe() -> Self {
        let mut facts = Self {
            lc_all: std::env::var("LC_ALL").ok(),
            lang: std::env::var("LANG").ok(),
            ..Self::default()
        };
        if cfg!(target_os = "macos") {
            facts.mac_hw_model = run_stdout("/usr/sbin/sysctl", &["-n", "hw.model"])
                .map(|text| sanitize(&text))
                .filter(|text| !text.is_empty());
            facts.mac_version = run_stdout("/usr/bin/sw_vers", &["-productVersion"])
                .map(|text| sanitize(&text))
                .filter(|text| !text.is_empty());
            // Slow (about a second), so only when the identifier is not one we
            // can map ourselves. The profile is stored, so it runs once.
            let known = facts
                .mac_hw_model
                .as_deref()
                .and_then(mac_family_from_identifier)
                .is_some();
            if !known {
                facts.mac_model_name =
                    run_stdout("/usr/sbin/system_profiler", &["SPHardwareDataType"])
                        .as_deref()
                        .and_then(model_name_from_system_profiler)
                        .map(sanitize)
                        .filter(|text| !text.is_empty());
            }
        }
        if cfg!(target_os = "linux") {
            facts.dmi_product_name = read_trimmed("/sys/class/dmi/id/product_name");
            facts.os_release = read_bounded("/etc/os-release", MAX_FILE_BYTES);
            facts.kernel_release = read_trimmed("/proc/sys/kernel/osrelease");
        }
        facts
    }
}

/// Longest value kept from anything the host reports. The profile is sent to
/// Telegram and stored, so a hostile or odd value cannot grow it.
const MAX_FIELD_CHARS: usize = 64;

/// Most bytes read from a system file or a command's output.
const MAX_FILE_BYTES: usize = 16 * 1024;

/// Drop control characters (including newlines and escapes), trim, and cap at
/// [`MAX_FIELD_CHARS`] characters.
fn sanitize(text: &str) -> String {
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    cleaned
        .trim()
        .chars()
        .take(MAX_FIELD_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Run a system tool by absolute path with an empty environment and the C
/// locale, so neither a planted `PATH` entry nor the user's locale changes what
/// it runs or says. Output is capped at [`MAX_FILE_BYTES`].
fn run_stdout(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let bytes = &out.stdout[..out.stdout.len().min(MAX_FILE_BYTES)];
    let text = String::from_utf8_lossy(bytes).into_owned();
    (!text.trim().is_empty()).then_some(text)
}

/// Read at most `limit` bytes of a file, lossily decoded.
fn read_bounded(path: &str, limit: usize) -> Option<String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(limit as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// A one-line system file, bounded, without control characters.
fn read_trimmed(path: &str) -> Option<String> {
    let text = sanitize(&read_bounded(path, MAX_FILE_BYTES)?);
    (!text.is_empty()).then_some(text)
}

/// Map a macOS model identifier to its marketing family.
///
/// Intel and first-generation Apple silicon identifiers carry the family in
/// their prefix ("MacBookPro18,3"). Later Apple silicon machines report
/// "MacNN,N"; those are looked up in a table of identifiers whose family is
/// known. An identifier in neither form returns `None`, and the caller falls
/// back to the model name that `system_profiler` reports.
pub fn mac_family_from_identifier(identifier: &str) -> Option<&'static str> {
    let id = identifier.trim();
    let prefixed = [
        ("MacBookPro", "MacBook Pro"),
        ("MacBookAir", "MacBook Air"),
        ("iMacPro", "iMac"),
        ("iMac", "iMac"),
        ("Macmini", "Mac mini"),
        ("MacPro", "Mac Pro"),
        ("MacStudio", "Mac Studio"),
    ];
    if let Some((_, family)) = prefixed.iter().find(|(prefix, _)| id.starts_with(prefix)) {
        return Some(family);
    }
    match id {
        // 2022 and 2023 Apple silicon.
        "Mac13,1" | "Mac13,2" | "Mac14,13" | "Mac14,14" => Some("Mac Studio"),
        "Mac14,2" | "Mac14,15" => Some("MacBook Air"),
        "Mac14,3" | "Mac14,12" => Some("Mac mini"),
        "Mac14,5" | "Mac14,6" | "Mac14,7" | "Mac14,9" | "Mac14,10" => Some("MacBook Pro"),
        "Mac14,8" => Some("Mac Pro"),
        _ => None,
    }
}

/// Map the marketing name that `system_profiler` reports ("MacBook Pro",
/// "Mac Studio") to a family, when it is one we recognise.
fn mac_family_from_name(name: &str) -> Option<&'static str> {
    [
        "MacBook Pro",
        "MacBook Air",
        "iMac",
        "Mac mini",
        "Mac Studio",
        "Mac Pro",
    ]
    .into_iter()
    .find(|family| name.trim().eq_ignore_ascii_case(family))
}

/// The "Model Name" line of `system_profiler SPHardwareDataType`.
fn model_name_from_system_profiler(output: &str) -> Option<&str> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Model Name:"))
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

/// Product lines that are a family, not a machine. A DMI product name is sent
/// only when it starts with one of these; everything else (virtual machine
/// strings such as "QEMU Standard PC" or "KVM", board names, SKUs such as
/// "20XW0055GE", firmware placeholders) would identify the host or the
/// hypervisor and becomes "Desktop".
const LINUX_PRODUCT_FAMILIES: &[&str] = &[
    "ThinkPad",
    "ThinkCentre",
    "ThinkStation",
    "IdeaPad",
    "Legion",
    "Yoga",
    "XPS",
    "Latitude",
    "Precision",
    "OptiPlex",
    "Inspiron",
    "Vostro",
    "EliteBook",
    "ProBook",
    "ZBook",
    "EliteDesk",
    "ProDesk",
    "Spectre",
    "Pavilion",
    "Envy",
    "Omen",
    "Surface",
    "ZenBook",
    "VivoBook",
    "Aspire",
    "Swift",
    "Nitro",
    "Predator",
    "Framework Laptop",
];

/// Vendor prefixes DMI product names carry before the product line.
const VENDOR_PREFIXES: &[&str] = &["hp ", "dell ", "lenovo ", "asus ", "acer ", "microsoft "];

/// Map a Linux DMI product name to a product family, or `None`.
fn linux_family_from_product(product: &str) -> Option<&'static str> {
    if let Some(family) = mac_family_from_identifier(product) {
        return Some(family); // Linux on Apple hardware reports "MacBookPro11,1".
    }
    let lower = product.trim().to_ascii_lowercase();
    let mut rest = lower.as_str();
    for prefix in VENDOR_PREFIXES {
        if let Some(stripped) = rest.strip_prefix(prefix) {
            rest = stripped.trim_start();
            break;
        }
    }
    LINUX_PRODUCT_FAMILIES.iter().copied().find(|family| {
        let family_lower = family.to_ascii_lowercase();
        rest.strip_prefix(family_lower.as_str())
            .is_some_and(|after| !after.starts_with(|c: char| c.is_ascii_alphanumeric()))
    })
}

fn device_model(facts: &HostFacts) -> String {
    if let Some(family) = facts
        .mac_hw_model
        .as_deref()
        .and_then(mac_family_from_identifier)
        .or_else(|| {
            facts
                .mac_model_name
                .as_deref()
                .and_then(mac_family_from_name)
        })
    {
        return family.to_string();
    }
    if let Some(family) = facts
        .dmi_product_name
        .as_deref()
        .and_then(linux_family_from_product)
    {
        return family.to_string();
    }
    "Desktop".to_string()
}

/// "27.2.1" becomes "27.2": the form official clients show ("macOS 15.2").
fn major_minor(version: &str) -> String {
    version
        .trim()
        .split('.')
        .take(2)
        .collect::<Vec<_>>()
        .join(".")
}

fn pretty_name_from_os_release(os_release: &str) -> Option<String> {
    os_release.lines().find_map(|line| {
        let value = line.trim().strip_prefix("PRETTY_NAME=")?;
        let value = sanitize(value.trim().trim_matches(|c| c == '"' || c == '\''));
        (!value.is_empty()).then_some(value)
    })
}

fn system_version(facts: &HostFacts) -> String {
    if let Some(version) = facts.mac_version.as_deref() {
        let version = major_minor(version);
        if !version.is_empty() {
            return format!("macOS {version}");
        }
    }
    if let Some(name) = facts
        .os_release
        .as_deref()
        .and_then(pretty_name_from_os_release)
    {
        return name;
    }
    if let Some(kernel) = facts.kernel_release.as_deref() {
        // "6.8.0-45-generic" becomes "Linux 6.8".
        let version = major_minor(kernel.split('-').next().unwrap_or(kernel));
        if !version.is_empty() {
            return format!("Linux {version}");
        }
    }
    match std::env::consts::OS {
        "macos" => "macOS".to_string(),
        "linux" => "Linux".to_string(),
        "windows" => "Windows".to_string(),
        other => other.to_string(),
    }
}

/// Language from a locale value: "de_DE.UTF-8" is "de". "C", "POSIX" and
/// anything that is not a 2 or 3 letter language return `None`.
fn lang_from_locale(value: &str) -> Option<String> {
    let lang = value
        .trim()
        .split(['_', '.', '@', '-'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let well_formed = (2..=3).contains(&lang.len()) && lang.bytes().all(|b| b.is_ascii_lowercase());
    (well_formed && lang != "c").then_some(lang)
}

fn lang_code(facts: &HostFacts) -> String {
    [facts.lc_all.as_deref(), facts.lang.as_deref()]
        .into_iter()
        .flatten()
        .find_map(lang_from_locale)
        .unwrap_or_else(|| "en".to_string())
}

impl ClientProfile {
    /// Build a profile from what the host reported.
    pub fn from_facts(facts: &HostFacts) -> Self {
        let lang = lang_code(facts);
        Self {
            device_model: device_model(facts),
            system_version: sanitize(&system_version(facts)),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            system_lang_code: lang.clone(),
            lang_code: lang,
        }
    }

    /// Detect the profile of this host.
    pub fn detect() -> Self {
        Self::from_facts(&HostFacts::probe())
    }

    /// The same profile with every set override applied.
    pub fn with_overrides(mut self, overrides: &ClientProfileOverrides) -> Self {
        let apply = |slot: &mut String, value: &Option<String>| {
            if let Some(value) = value {
                *slot = value.clone();
            }
        };
        apply(&mut self.device_model, &overrides.device_model);
        apply(&mut self.system_version, &overrides.system_version);
        apply(&mut self.app_version, &overrides.app_version);
        apply(&mut self.system_lang_code, &overrides.system_lang_code);
        apply(&mut self.lang_code, &overrides.lang_code);
        self
    }

    /// Where the profile for `session_path` is stored: beside the session.
    pub fn path_for_session(session_path: &str) -> PathBuf {
        match Path::new(session_path).parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join(PROFILE_FILE),
            _ => PathBuf::from(PROFILE_FILE),
        }
    }

    /// Load the stored profile beside `session_path`, creating it from the
    /// host on the first call, then apply `overrides`.
    pub fn load_or_create(session_path: &str, overrides: &ClientProfileOverrides) -> Result<Self> {
        Self::load_or_create_with(
            &Self::path_for_session(session_path),
            overrides,
            Self::detect,
        )
    }

    /// As [`Self::load_or_create`], with an explicit file and detector. The
    /// detector runs only when the file does not exist yet.
    pub fn load_or_create_with(
        path: &Path,
        overrides: &ClientProfileOverrides,
        detect: impl FnOnce() -> Self,
    ) -> Result<Self> {
        let stored = match read_profile(path)? {
            Some(profile) => profile,
            None => create_profile(path, detect())?,
        };
        Ok(stored.with_overrides(overrides))
    }

    /// The parameters grammers sends in `initConnection`.
    pub fn connection_params(&self) -> ConnectionParams {
        ConnectionParams {
            device_model: self.device_model.clone(),
            system_version: self.system_version.clone(),
            app_version: self.app_version.clone(),
            system_lang_code: self.system_lang_code.clone(),
            lang_code: self.lang_code.clone(),
            ..Default::default()
        }
    }
}

fn session_err(path: &Path, what: &str, e: impl std::fmt::Display) -> TelegramError {
    TelegramError::Session(format!("{what} {}: {e}", path.display()))
}

/// Read the stored profile. A missing file is `None`. A file that exists but
/// cannot be parsed is an error: replacing it would give the account a new
/// device, so the user decides (fix it, or delete it on purpose).
fn read_profile(path: &Path) -> Result<Option<ClientProfile>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(session_err(path, "read client profile", e)),
    };
    let profile: ClientProfile = serde_json::from_str(&text).map_err(|e| {
        session_err(
            path,
            "client profile is not valid (fix it, or delete it to create a new device identity)",
            e,
        )
    })?;
    Ok(Some(profile))
}

/// How long a second process waits for the first to finish storing a profile
/// before it gives up, and after which a lock file is treated as left behind.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
const LOCK_STALE: std::time::Duration = std::time::Duration::from_secs(30);

/// Store `profile` at `path` unless another process stored one first, and
/// return the profile that is on disk. The content is written to a private
/// temporary file and hard-linked into place, so the file appears complete, with
/// mode 0600, or not at all, and two first logins cannot both win. Where the
/// filesystem has no hard links (FAT, some SMB and NFS mounts),
/// [`rename_unless_present`] does the same job.
fn create_profile(path: &Path, profile: ClientProfile) -> Result<ClientProfile> {
    create_profile_with(path, profile, |tmp, path| std::fs::hard_link(tmp, path))
}

/// As [`create_profile`], with the linking step supplied (tests make it fail
/// the way a filesystem without hard links does).
fn create_profile_with(
    path: &Path,
    profile: ClientProfile,
    link: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<ClientProfile> {
    use std::io::Write;

    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(dir).map_err(|e| session_err(dir, "create directory", e))?;
    let json = serde_json::to_vec_pretty(&profile)
        .map_err(|e| session_err(path, "encode client profile", e))?;

    let tmp = dir.join(format!(".{PROFILE_FILE}.{}.tmp", uuid::Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|e| session_err(&tmp, "create", e))?;
    let written = file
        .write_all(&json)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all());
    drop(file);
    let stored = written
        .map_err(|e| session_err(&tmp, "write", e))
        .and_then(|()| match link(&tmp, path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            // No hard links on this filesystem (or not permitted): rename
            // instead, which must not replace a profile that is already there.
            Err(_) => rename_unless_present(&tmp, path),
        });
    let _ = std::fs::remove_file(&tmp);
    if stored? {
        Ok(profile)
    } else {
        // Another process stored a profile first; use theirs.
        read_profile(path)?
            .ok_or_else(|| session_err(path, "client profile vanished while reading", "no file"))
    }
}

/// Move `tmp` to `path` unless `path` already exists; `Ok(true)` when this call
/// stored it, `Ok(false)` when a profile was already there (the caller reads
/// it). A plain rename replaces an existing file, so the check and the rename
/// run under an exclusive lock file (`create_new`, which every filesystem
/// honours), and two processes cannot both rename: the second finds the first's
/// file and uses it.
fn rename_unless_present(tmp: &Path, path: &Path) -> Result<bool> {
    let lock = path.with_extension("json.lock");
    let deadline = std::time::Instant::now() + LOCK_WAIT;
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        {
            Ok(file) => {
                drop(file);
                let result = if path.exists() {
                    Ok(false)
                } else {
                    std::fs::rename(tmp, path)
                        .map(|()| true)
                        .map_err(|e| session_err(path, "store client profile", e))
                };
                let _ = std::fs::remove_file(&lock);
                return result;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if path.exists() {
                    // Give the winner a moment to finish its rename, then use it.
                    return Ok(false);
                }
                let stale = std::fs::metadata(&lock)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > LOCK_STALE);
                if stale {
                    let _ = std::fs::remove_file(&lock);
                    continue;
                }
                if std::time::Instant::now() >= deadline {
                    return Err(session_err(
                        &lock,
                        "another process is storing the client profile; remove the lock file if none is running:",
                        "timed out",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => return Err(session_err(&lock, "create lock", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The values grammers 0.10.0 sends when nothing is configured.
    fn grammers_defaults() -> ConnectionParams {
        ConnectionParams::default()
    }

    fn mac_facts() -> HostFacts {
        HostFacts {
            lang: Some("en_US.UTF-8".into()),
            mac_hw_model: Some("MacBookPro18,3".into()),
            mac_version: Some("15.2".into()),
            ..HostFacts::default()
        }
    }

    fn no_overrides() -> ClientProfileOverrides {
        ClientProfileOverrides::default()
    }

    #[test]
    fn macos_identifiers_map_to_families() {
        for (id, family) in [
            ("MacBookPro18,3", "MacBook Pro"),
            ("MacBookPro11,1", "MacBook Pro"),
            ("MacBookAir10,1", "MacBook Air"),
            ("iMac21,1", "iMac"),
            ("iMacPro1,1", "iMac"),
            ("Macmini9,1", "Mac mini"),
            ("MacPro7,1", "Mac Pro"),
            ("Mac13,1", "Mac Studio"),
            ("Mac14,2", "MacBook Air"),
            ("Mac14,3", "Mac mini"),
            ("Mac14,7", "MacBook Pro"),
            ("Mac14,8", "Mac Pro"),
        ] {
            assert_eq!(mac_family_from_identifier(id), Some(family), "{id}");
        }
        assert_eq!(mac_family_from_identifier("Mac99,99"), None);
        assert_eq!(mac_family_from_identifier("VMware7,1"), None);
    }

    #[test]
    fn unmapped_mac_identifier_uses_the_system_profiler_model_name() {
        let report = "Hardware:\n\n    Hardware Overview:\n\n      Model Name: MacBook Air\n      Model Identifier: Mac99,1\n";
        assert_eq!(model_name_from_system_profiler(report), Some("MacBook Air"));
        let facts = HostFacts {
            mac_hw_model: Some("Mac99,1".into()),
            mac_model_name: model_name_from_system_profiler(report).map(str::to_string),
            ..HostFacts::default()
        };
        assert_eq!(device_model(&facts), "MacBook Air");

        // A model name we do not recognise is not sent either.
        let facts = HostFacts {
            mac_hw_model: Some("Mac99,1".into()),
            mac_model_name: Some("Mac Prototype".into()),
            ..HostFacts::default()
        };
        assert_eq!(device_model(&facts), "Desktop");
    }

    #[test]
    fn linux_sends_a_product_family_never_a_machine_or_hypervisor_string() {
        let model = |name: &str| {
            device_model(&HostFacts {
                dmi_product_name: Some(name.into()),
                ..HostFacts::default()
            })
        };
        for (product, family) in [
            ("ThinkPad X1 Carbon Gen 11\n", "ThinkPad"),
            ("HP EliteBook 840 G8 Notebook PC", "EliteBook"),
            ("OptiPlex 7090", "OptiPlex"),
            ("Dell XPS 13 9310", "XPS"),
            ("Lenovo Legion 5 15ACH6H", "Legion"),
            ("Surface Laptop 4", "Surface"),
            (
                "Framework Laptop 13 (AMD Ryzen 7040Series)",
                "Framework Laptop",
            ),
            ("MacBookPro11,1", "MacBook Pro"),
        ] {
            assert_eq!(model(product), family, "{product:?}");
        }
        // Hypervisors, boards, SKUs, placeholders and empty values all become
        // "Desktop": each would identify the host or the virtualisation.
        for other in [
            "QEMU Standard PC (Q35 + ICH9, 2009)",
            "Standard PC (i440FX + PIIX, 1996)",
            "KVM",
            "KVM Virtual Machine",
            "VirtualBox",
            "VMware Virtual Platform",
            "VMware7,1",
            "HVM domU",
            "Google Compute Engine",
            "Amazon EC2",
            "20XW0055GE",
            "MS-7C94",
            "ROG STRIX B550-F GAMING",
            "B450M DS3H",
            "ThinkPadX",
            "XPSX",
            "To Be Filled By O.E.M.",
            "System Product Name",
            "Default string",
            "",
            "  ",
        ] {
            assert_eq!(model(other), "Desktop", "{other:?}");
        }
        assert_eq!(device_model(&HostFacts::default()), "Desktop");
    }

    #[test]
    fn host_strings_lose_control_characters_and_are_capped() {
        assert_eq!(sanitize("  macOS\u{1b}[31m 15.2\n\r\t "), "macOS[31m 15.2");
        let long = "x".repeat(500);
        assert_eq!(sanitize(&long).chars().count(), MAX_FIELD_CHARS);
        assert_eq!(sanitize(&"é".repeat(100)).chars().count(), MAX_FIELD_CHARS);
        assert_eq!(sanitize("\u{0}\u{7}"), "");

        // The os-release name and the final profile both pass through it.
        let os_release = format!("PRETTY_NAME=\"Evil\u{1b}]0;x\u{7} OS {long}\"\n");
        let name = pretty_name_from_os_release(&os_release).unwrap();
        assert!(name.chars().count() <= MAX_FIELD_CHARS && !name.chars().any(char::is_control));
        let profile = ClientProfile::from_facts(&HostFacts {
            os_release: Some(os_release),
            mac_version: Some("15.2\u{1b}[2J".into()),
            ..HostFacts::default()
        });
        for field in [
            &profile.device_model,
            &profile.system_version,
            &profile.app_version,
        ] {
            assert!(field.chars().count() <= MAX_FIELD_CHARS);
            assert!(!field.chars().any(char::is_control), "{field:?}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn system_tools_run_by_absolute_path_with_a_clean_environment() {
        // The probe's tools exist where they are called from.
        for tool in [
            "/usr/sbin/sysctl",
            "/usr/bin/sw_vers",
            "/usr/sbin/system_profiler",
        ] {
            assert!(Path::new(tool).is_file(), "{tool}");
        }
        // A name that is not a path is not looked up on PATH.
        assert_eq!(run_stdout("sysctl", &["-n", "hw.model"]), None);
        // The environment is empty, apart from LC_ALL=C.
        let env = run_stdout("/usr/bin/env", &[]).unwrap();
        assert_eq!(env.trim(), "LC_ALL=C");
        let model = run_stdout("/usr/sbin/sysctl", &["-n", "hw.model"]).unwrap();
        assert!(!model.trim().is_empty());
    }

    #[test]
    fn system_version_is_the_os_name_and_version() {
        assert_eq!(system_version(&mac_facts()), "macOS 15.2");
        let patched = HostFacts {
            mac_version: Some("15.2.1\n".into()),
            ..HostFacts::default()
        };
        assert_eq!(system_version(&patched), "macOS 15.2");

        let ubuntu = HostFacts {
            os_release: Some(
                "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"
                    .into(),
            ),
            kernel_release: Some("6.8.0-45-generic".into()),
            ..HostFacts::default()
        };
        assert_eq!(system_version(&ubuntu), "Ubuntu 24.04.1 LTS");

        let bare = HostFacts {
            kernel_release: Some("6.8.0-45-generic".into()),
            ..HostFacts::default()
        };
        assert_eq!(system_version(&bare), "Linux 6.8");
    }

    #[test]
    fn language_comes_from_lc_all_then_lang_then_en() {
        let lang = |lc_all: Option<&str>, lang: Option<&str>| {
            lang_code(&HostFacts {
                lc_all: lc_all.map(str::to_string),
                lang: lang.map(str::to_string),
                ..HostFacts::default()
            })
        };
        assert_eq!(lang(None, Some("de_DE.UTF-8")), "de");
        assert_eq!(lang(Some("fr_CA.UTF-8"), Some("de_DE.UTF-8")), "fr");
        assert_eq!(lang(Some("C"), Some("pt_BR")), "pt");
        assert_eq!(lang(Some("POSIX"), Some("C.UTF-8")), "en");
        assert_eq!(lang(None, None), "en");
        assert_eq!(lang(None, Some("")), "en");
    }

    #[test]
    fn profile_fields_are_never_the_grammers_defaults() {
        let defaults = grammers_defaults();
        for facts in [mac_facts(), HostFacts::default(), HostFacts::probe()] {
            let profile = ClientProfile::from_facts(&facts);
            assert_ne!(profile.device_model, defaults.device_model);
            assert_ne!(profile.system_version, defaults.system_version);
            assert_ne!(profile.app_version, "0.10.0");
            assert_ne!(profile.app_version, defaults.app_version);
            // The device model is never grammers' "<OS> <bitness>" form.
            assert!(
                !profile.device_model.ends_with(" 64-bit")
                    && !profile.device_model.ends_with(" 32-bit")
                    && !profile.device_model.ends_with(" unknown bitness"),
                "{}",
                profile.device_model
            );
            // grammers also falls back to "en", so the language codes are
            // checked for form, not for difference.
            for code in [&profile.system_lang_code, &profile.lang_code] {
                assert!(
                    (2..=3).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_lowercase())
                );
            }
        }
        assert!(!env!("CARGO_PKG_VERSION").starts_with("0.10"));
    }

    #[test]
    fn profile_does_not_pose_as_an_official_client() {
        let facts = ClientProfile::from_facts(&mac_facts());
        let all = format!("{facts:?}").to_ascii_lowercase();
        assert!(
            !all.contains("telegram") && !all.contains("tdesktop"),
            "{all}"
        );
        let params = facts.connection_params();
        assert_eq!(params.device_model, facts.device_model);
    }

    #[test]
    fn connection_params_carry_the_profile() {
        let profile = ClientProfile::from_facts(&mac_facts());
        let params = profile.connection_params();
        assert_eq!(params.device_model, "MacBook Pro");
        assert_eq!(params.system_version, "macOS 15.2");
        assert_eq!(params.app_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(params.system_lang_code, "en");
        assert_eq!(params.lang_code, "en");
        assert!(!params.use_ipv6);
        let defaults = grammers_defaults();
        assert_ne!(params.device_model, defaults.device_model);
        assert_ne!(params.system_version, defaults.system_version);
        assert_ne!(params.app_version, "0.10.0");
    }

    #[test]
    fn the_profile_is_created_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);

        let first = ClientProfile::load_or_create_with(&path, &no_overrides(), || {
            ClientProfile::from_facts(&mac_facts())
        })
        .unwrap();
        assert_eq!(first.device_model, "MacBook Pro");
        let stored = std::fs::read(&path).unwrap();

        // A later login on a host that now reports something else (new
        // hardware, new OS release, another locale) still sends the first
        // profile, and the detector is not even called.
        let second = ClientProfile::load_or_create_with(&path, &no_overrides(), || {
            panic!("the detector must not run when a profile is stored")
        })
        .unwrap();
        assert_eq!(second, first);
        assert_eq!(std::fs::read(&path).unwrap(), stored);

        // The detector's later answer is not what was stored.
        let other = ClientProfile::from_facts(&HostFacts::default());
        assert_ne!(other, first);
    }

    #[test]
    fn overrides_apply_to_every_field_without_changing_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);
        let generated = ClientProfile::load_or_create_with(&path, &no_overrides(), || {
            ClientProfile::from_facts(&mac_facts())
        })
        .unwrap();
        let stored = std::fs::read(&path).unwrap();

        let overrides = ClientProfileOverrides {
            device_model: Some("Studio Laptop".into()),
            system_version: Some("Debian 12".into()),
            app_version: Some("3.4.5".into()),
            system_lang_code: Some("de".into()),
            lang_code: Some("fr".into()),
        };
        let applied = ClientProfile::load_or_create_with(&path, &overrides, || {
            panic!("the detector must not run when a profile is stored")
        })
        .unwrap();
        assert_eq!(applied.device_model, "Studio Laptop");
        assert_eq!(applied.system_version, "Debian 12");
        assert_eq!(applied.app_version, "3.4.5");
        assert_eq!(applied.system_lang_code, "de");
        assert_eq!(applied.lang_code, "fr");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            stored,
            "overrides are not stored"
        );

        // One override leaves the other fields alone, and dropping it returns
        // to the generated profile.
        let one = ClientProfileOverrides {
            lang_code: Some("it".into()),
            ..ClientProfileOverrides::default()
        };
        let partial = ClientProfile::load_or_create_with(&path, &one, || {
            panic!("the detector must not run when a profile is stored")
        })
        .unwrap();
        assert_eq!(partial.device_model, generated.device_model);
        assert_eq!(partial.lang_code, "it");
        let back = ClientProfile::load_or_create_with(&path, &no_overrides(), || {
            panic!("the detector must not run when a profile is stored")
        })
        .unwrap();
        assert_eq!(back, generated);

        // Overrides given on the very first login shape what is sent but not
        // what is stored.
        let fresh = dir.path().join("fresh").join(PROFILE_FILE);
        let sent = ClientProfile::load_or_create_with(&fresh, &overrides, || {
            ClientProfile::from_facts(&mac_facts())
        })
        .unwrap();
        assert_eq!(sent.device_model, "Studio Laptop");
        let kept: ClientProfile = serde_json::from_slice(&std::fs::read(&fresh).unwrap()).unwrap();
        assert_eq!(kept.device_model, "MacBook Pro");
    }

    #[test]
    fn overrides_are_read_from_the_environment_lookup() {
        let env = |key: &str| match key {
            ENV_DEVICE_MODEL => Some(" Mac mini ".to_string()),
            ENV_LANG_CODE => Some("es".to_string()),
            ENV_APP_VERSION => Some(String::new()),
            _ => None,
        };
        let overrides = ClientProfileOverrides::from_lookup(env);
        assert_eq!(overrides.device_model.as_deref(), Some("Mac mini"));
        assert_eq!(overrides.lang_code.as_deref(), Some("es"));
        assert_eq!(overrides.app_version, None, "empty means unset");
        assert_eq!(overrides.system_version, None);
        assert_eq!(overrides.system_lang_code, None);
    }

    #[cfg(unix)]
    #[test]
    fn the_profile_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let session = dir.path().join("sub").join("teagarden.session");
        let session = session.to_str().unwrap();
        // Created beside the session, in a directory made on demand.
        ClientProfile::load_or_create(session, &no_overrides()).unwrap();
        let path = dir.path().join("sub").join(PROFILE_FILE);
        assert_eq!(ClientProfile::path_for_session(session), path);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode is {mode:o}");
        // No temporary file is left behind.
        let names: Vec<_> = std::fs::read_dir(dir.path().join("sub"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![PROFILE_FILE.to_string()]);
    }

    #[test]
    fn an_unreadable_profile_is_an_error_not_a_new_device() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);
        std::fs::write(&path, b"{not json").unwrap();
        let error = ClientProfile::load_or_create_with(&path, &no_overrides(), || {
            ClientProfile::from_facts(&mac_facts())
        })
        .unwrap_err();
        assert!(error.to_string().contains(PROFILE_FILE), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), b"{not json");
    }

    #[test]
    fn racing_first_logins_agree_on_one_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);
        let results: Vec<ClientProfile> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|n| {
                    let path = path.clone();
                    scope.spawn(move || {
                        ClientProfile::load_or_create_with(&path, &no_overrides(), || {
                            let mut profile = ClientProfile::from_facts(&mac_facts());
                            profile.device_model = format!("Candidate {n}");
                            profile
                        })
                        .unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(
            results.windows(2).all(|pair| pair[0] == pair[1]),
            "{results:?}"
        );
    }

    fn no_hard_links(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }

    #[test]
    fn a_filesystem_without_hard_links_still_stores_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);
        let profile = ClientProfile::from_facts(&mac_facts());
        let stored = create_profile_with(&path, profile.clone(), no_hard_links).unwrap();
        assert_eq!(stored, profile);
        let on_disk: ClientProfile =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(on_disk, profile);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "mode is {mode:o}");
        }
        // Neither the temporary file nor the lock is left behind.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![PROFILE_FILE.to_string()]);
    }

    #[test]
    fn the_rename_fallback_never_replaces_an_existing_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);
        let first = ClientProfile::from_facts(&mac_facts());
        create_profile_with(&path, first.clone(), no_hard_links).unwrap();
        let before = std::fs::read(&path).unwrap();

        let mut second = first.clone();
        second.device_model = "Somebody Else".into();
        let used = create_profile_with(&path, second, no_hard_links).unwrap();
        assert_eq!(used, first, "the stored profile wins");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn racing_first_logins_agree_without_hard_links() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);
        let results: Vec<ClientProfile> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|n| {
                    let path = path.clone();
                    scope.spawn(move || {
                        let mut profile = ClientProfile::from_facts(&mac_facts());
                        profile.device_model = format!("Candidate {n}");
                        create_profile_with(&path, profile, no_hard_links).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(
            results.windows(2).all(|pair| pair[0] == pair[1]),
            "{results:?}"
        );
        let on_disk: ClientProfile =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(on_disk, results[0]);
        assert!(!path.with_extension("json.lock").exists());
    }

    #[test]
    fn a_lock_left_behind_by_a_crash_does_not_stop_login() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);
        let lock = path.with_extension("json.lock");
        std::fs::write(&lock, b"").unwrap();
        let old = std::time::SystemTime::now() - LOCK_STALE - std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&lock)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let profile = ClientProfile::from_facts(&mac_facts());
        let stored = create_profile_with(&path, profile.clone(), no_hard_links).unwrap();
        assert_eq!(stored, profile);
        assert!(!lock.exists());
    }
}
