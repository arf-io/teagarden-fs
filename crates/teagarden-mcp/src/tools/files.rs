use schemars::JsonSchema;
use serde::Deserialize;

// ── Input types ─────────────────────────────────────────────────────────────

/// Input for the `file_read` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FileReadInput {
    /// Absolute path of an ALREADY-mounted teagarden FUSE volume on this host
    /// (obtain it from `teagarden volume list`). It is verified against
    /// `/proc/mounts` before any I/O; a path that is not a live teagarden mount
    /// is refused.
    pub mount_point: String,
    /// Path of the file to read, relative to (or absolute inside) the mount.
    pub path: String,
}

/// Input for the `file_write` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FileWriteInput {
    /// Absolute path of an ALREADY-mounted teagarden FUSE volume on this host
    /// (obtain it from `teagarden volume list`). It is verified against
    /// `/proc/mounts` before any I/O; a path that is not a live teagarden mount
    /// is refused so plaintext can never be written to an unencrypted host path.
    pub mount_point: String,
    /// Path of the file to write, relative to (or absolute inside) the mount.
    pub path: String,
    /// UTF-8 content to write.  Binary content should be base64-encoded and
    /// the `encoding` field set to `"base64"`.
    pub content: String,
    /// `"utf8"` (default) or `"base64"`.
    #[serde(default = "default_encoding")]
    pub encoding: String,
}

fn default_encoding() -> String {
    "utf8".into()
}

// ── Mount verification + path safety (Linux) ─────────────────────────────────
//
// The MCP file tools operate ONLY on a live teagarden FUSE mount, and they prove
// that fact before touching a byte. Two independent checks are required and
// neither substitutes for the other:
//
//   1. "Is it ours?"  — /proc/mounts must list a `teagarden:<uuid>` device with an
//      fstype of `fuse`/`fuse.*` at the exact (canonicalized) mount path. This is
//      the only thing that distinguishes our mount from sshfs/gvfs/any other FUSE.
//   2. "Is it a live mount, race-free?" — we open the mount as an O_PATH root fd
//      and confirm the fd's own st_dev differs from its parent's (a mount
//      boundary). The check runs on the PINNED fd we will resolve I/O beneath, so
//      an unmount racing between the /proc/mounts read and the open is caught: the
//      fd would then point at the underlying host directory, whose st_dev equals
//      the parent's, and we refuse — plaintext never reaches an unmounted path.
//
// After the root fd is verified, every user path is resolved beneath it with
// `teagarden_core::fs_safe` (`openat2` + `RESOLVE_BENEATH`), the same primitive
// that closed the NFS/S3 gateway TOCTOU: a concurrent tree mutator cannot swap a
// component for an escaping symlink between check and use, and an O_PATH fd stays
// pinned to the FUSE superblock even if the path is later unmounted.

/// The error surfaced whenever a user path would escape the mount.
#[cfg(target_os = "linux")]
const ESCAPE_MSG: &str = "path traversal or symlink escape not allowed";

/// The error surfaced when `mount_point` is not a live teagarden FUSE mount.
#[cfg(target_os = "linux")]
const NOT_A_MOUNT_MSG: &str = "refusing file I/O: path is not a live teagarden FUSE mount \
     (verify with `teagarden volume list`; mount with `teagarden volume mount <volume> <dir>`)";

/// Un-escape, at the BYTE level, the octal escapes the kernel writes into
/// `/proc/mounts` fields: `\040` space, `\011` tab, `\012` newline, `\134`
/// backslash. Non-ASCII bytes (e.g. a UTF-8 mount path) are passed through the
/// kernel unescaped, so we must preserve raw bytes — decoding through `char`
/// would Latin-1-widen each UTF-8 byte and corrupt the path.
#[cfg(target_os = "linux")]
fn unescape_mount_field(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|&b| (b'0'..=b'7').contains(&b)) {
                // `oct` is three ASCII octal digits → valid UTF-8; parse as u8
                // (a `\777`-style overflow falls through to a literal backslash).
                if let Ok(v) = u8::from_str_radix(std::str::from_utf8(oct).unwrap(), 8) {
                    out.push(v);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Pure predicate (testable without a real mount): does `mounts_text` — the
/// contents of `/proc/mounts` — contain a line mounting a teagarden FUSE volume
/// EXACTLY at `canonical_mount`? The device must be `teagarden:<...>` and the
/// fstype `fuse` or `fuse.<subtype>` (the CLI sets Subtype "teagarden", so the
/// kernel shows `fuse.teagarden`; older mounts show plain `fuse`).
#[cfg(target_os = "linux")]
fn is_teagarden_fuse_mount(mounts_text: &str, canonical_mount: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    for line in mounts_text.lines() {
        let mut parts = line.splitn(4, ' ');
        let device = parts.next().unwrap_or("");
        let raw_mp = parts.next().unwrap_or("");
        let fstype = parts.next().unwrap_or("");

        let is_fuse = fstype == "fuse" || fstype.starts_with("fuse.");
        let is_ours = device.starts_with("teagarden:");
        if is_fuse && is_ours {
            let mp = unescape_mount_field(raw_mp);
            if std::ffi::OsStr::from_bytes(&mp) == canonical_mount.as_os_str() {
                return true;
            }
        }
    }
    false
}

/// Open `mount_point` as a `RESOLVE_BENEATH` root fd, but ONLY after proving it is
/// a live teagarden FUSE mount. All subsequent I/O is resolved beneath the
/// returned fd. Errors (never a partial success) if the path is not a live,
/// teagarden-owned FUSE mount.
#[cfg(target_os = "linux")]
fn open_verified_teagarden_mount(
    mount_point: &str,
) -> Result<teagarden_core::fs_safe::RootDir, String> {
    use std::os::linux::fs::MetadataExt;
    use teagarden_core::fs_safe::RootDir;

    // Canonicalize the operator-supplied mount path so the /proc/mounts match and
    // the parent-dev lookup use a stable, symlink-free path.
    let canon = std::fs::canonicalize(mount_point)
        .map_err(|e| format!("mount point '{mount_point}' cannot be resolved: {e}"))?;

    // Check 1 — is it ours? Only /proc/mounts proves the FUSE mount is teagarden.
    let mounts = std::fs::read_to_string("/proc/mounts")
        .map_err(|e| format!("cannot read /proc/mounts: {e}"))?;
    if !is_teagarden_fuse_mount(&mounts, &canon) {
        return Err(format!("{NOT_A_MOUNT_MSG}: '{}'", canon.display()));
    }

    // Open the pinned root fd we will resolve every I/O beneath.
    let root = RootDir::open(&canon)
        .map_err(|e| format!("cannot open mount '{}': {e}", canon.display()))?;

    // Check 2 — race-free mount-boundary check on the PINNED fd. `stat_beneath(".")`
    // fstats the fd itself (no path re-resolution), so if an unmount raced in after
    // check 1 and `RootDir::open` grabbed the underlying host directory, its st_dev
    // now equals the parent's and we refuse. A genuine mount always sits on a
    // distinct st_dev from its parent.
    let root_dev = root
        .stat_beneath(std::path::Path::new("."))
        .map_err(|e| format!("cannot stat mount '{}': {e}", canon.display()))?
        .st_dev;
    let parent = canon.parent().unwrap_or_else(|| std::path::Path::new("/"));
    let parent_dev = std::fs::metadata(parent)
        .map_err(|e| format!("cannot stat mount parent '{}': {e}", parent.display()))?
        .st_dev();
    if root_dev == parent_dev {
        return Err(format!("{NOT_A_MOUNT_MSG}: '{}'", canon.display()));
    }

    Ok(root)
}

/// Reduce a user path to a mount-RELATIVE path, rejecting any `..`/prefix that
/// would climb above the mount. A leading `/` and `.` are stripped; the result is
/// always resolved beneath the root fd with `RESOLVE_BENEATH`, which enforces
/// containment.
#[cfg(target_os = "linux")]
fn rel_beneath(user_path: &str) -> Option<std::path::PathBuf> {
    use std::path::Component;
    let mut rel = std::path::PathBuf::new();
    for component in std::path::Path::new(user_path).components() {
        match component {
            Component::Normal(p) => rel.push(p),
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(rel)
}

/// Map an `fs_safe` `io::Error` to a user-facing message: a `RESOLVE_BENEATH`
/// escape refusal (EXDEV/ELOOP) becomes the escape message; anything else keeps
/// the operation's own error text.
#[cfg(target_os = "linux")]
fn classify(op: &str, e: std::io::Error) -> String {
    match e.raw_os_error() {
        Some(code) if code == 18 || code == 40 => ESCAPE_MSG.to_string(), // EXDEV=18, ELOOP=40
        _ => format!("{op} failed: {e}"),
    }
}

/// Read a file beneath an already-verified teagarden mount root fd.
#[cfg(target_os = "linux")]
fn read_from_mount(mount_point: &str, user_path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use teagarden_core::fs_safe::OpenMode;

    let root = open_verified_teagarden_mount(mount_point)?;
    let rel = rel_beneath(user_path).ok_or_else(|| ESCAPE_MSG.to_string())?;
    let fd = root
        .open_beneath(&rel, OpenMode::Read)
        .map_err(|e| classify("read", e))?;
    let mut f = std::fs::File::from(fd);
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    Ok(buf)
}

/// Write a file beneath an already-verified teagarden mount root fd, creating
/// parent directories race-free (refusing any escaping-symlink component).
#[cfg(target_os = "linux")]
fn write_to_mount(mount_point: &str, user_path: &str, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use teagarden_core::fs_safe::OpenMode;

    let root = open_verified_teagarden_mount(mount_point)?;
    let rel = rel_beneath(user_path).ok_or_else(|| ESCAPE_MSG.to_string())?;
    if let Some(parent) = rel.parent() {
        if !parent.as_os_str().is_empty() {
            root.mkdir_p(parent).map_err(|e| classify("mkdir", e))?;
        }
    }
    // CreateWrite resolves beneath root; RESOLVE_BENEATH refuses a final escaping
    // symlink atomically.
    let fd = root
        .open_beneath(&rel, OpenMode::CreateWrite(0o644))
        .map_err(|e| classify("write", e))?;
    let mut f = std::fs::File::from(fd);
    f.set_len(0).map_err(|e| format!("write failed: {e}"))?; // overwrite semantics
    f.write_all(bytes)
        .map_err(|e| format!("write failed: {e}"))?;
    Ok(())
}

// ---- non-Linux: no verifiable-mount primitive → fail closed --------------------

/// Off Linux we have neither `/proc/mounts` nor `openat2(RESOLVE_BENEATH)`, so we
/// cannot prove a path is a live teagarden FUSE mount. Rather than trust an
/// unverifiable path (and risk writing plaintext to a host directory), the file
/// tools refuse.
#[cfg(not(target_os = "linux"))]
fn read_from_mount(_mount_point: &str, _user_path: &str) -> Result<Vec<u8>, String> {
    Err(
        "MCP file I/O is only supported on Linux, where a teagarden FUSE mount can \
         be verified against /proc/mounts"
            .to_string(),
    )
}

#[cfg(not(target_os = "linux"))]
fn write_to_mount(_mount_point: &str, _user_path: &str, _bytes: &[u8]) -> Result<(), String> {
    Err(
        "MCP file I/O is only supported on Linux, where a teagarden FUSE mount can \
         be verified against /proc/mounts"
            .to_string(),
    )
}

// ── Handlers ────────────────────────────────────────────────────────────────

/// Read a file from a live teagarden FUSE mount.
///
/// The mount is verified live against `/proc/mounts` (device `teagarden:<uuid>`,
/// fstype `fuse`/`fuse.*`) and confirmed to sit on its own filesystem before any
/// byte is read, so this never reads from an unmounted host directory. Path
/// resolution is race-free (`openat2` + `RESOLVE_BENEATH`).
pub fn file_read(input: FileReadInput) -> serde_json::Value {
    match read_from_mount(&input.mount_point, &input.path) {
        Ok(bytes) => match String::from_utf8(bytes.clone()) {
            Ok(text) => serde_json::json!({
                "path": input.path,
                "encoding": "utf8",
                "content": text,
                "size_bytes": bytes.len(),
            }),
            Err(_) => serde_json::json!({
                "path": input.path,
                "encoding": "base64",
                "content": base64_encode(&bytes),
                "size_bytes": bytes.len(),
            }),
        },
        Err(e) => serde_json::json!({ "error": e }),
    }
}

/// Write content to a file inside a live teagarden FUSE mount.
///
/// The mount is verified live against `/proc/mounts` and confirmed to sit on its
/// own filesystem before any byte is written — a path that is not a live
/// teagarden mount is refused, so plaintext is never written to an unencrypted
/// host directory. Creates intermediate directories if they do not exist. Pass
/// `encoding: "base64"` when writing binary content.
pub fn file_write(input: FileWriteInput) -> serde_json::Value {
    let bytes: Vec<u8> = if input.encoding == "base64" {
        match base64_decode(&input.content) {
            Ok(b) => b,
            Err(e) => return serde_json::json!({ "error": format!("base64 decode failed: {e}") }),
        }
    } else {
        input.content.clone().into_bytes()
    };

    let written = bytes.len();
    match write_to_mount(&input.mount_point, &input.path, &bytes) {
        Ok(()) => serde_json::json!({
            "path": input.path,
            "bytes_written": written,
            "status": "ok",
        }),
        Err(e) => serde_json::json!({ "error": e }),
    }
}

// Simple base64 without pulling in an extra dep — teagarden-core already has
// base64ct but that crate isn't a direct dep here; use std only.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) & 0x3f] as char);
        out.push(ALPHABET[(n >> 12) & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u8, String> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            b'=' => Ok(0),
            _ => Err(format!("invalid base64 char: {}", c as char)),
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        if chunk.len() < 4 {
            break;
        }
        let (a, b, c, d) = (
            val(chunk[0])?,
            val(chunk[1])?,
            val(chunk[2])?,
            val(chunk[3])?,
        );
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            out.push((b << 4) | (c >> 2));
        }
        if chunk[3] != b'=' {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // A plain host directory is NOT a live teagarden FUSE mount, so file_write must
    // refuse and MUST NOT create the file — this is the plaintext-to-host hole the
    // old `mounted` flag left open. file_read must refuse too.
    #[test]
    fn file_write_refuses_when_not_a_real_mount_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().to_str().unwrap().to_owned();

        let w = file_write(FileWriteInput {
            mount_point: mount.clone(),
            path: "secret.txt".into(),
            content: "plaintext that must never land on the host".into(),
            encoding: "utf8".into(),
        });
        assert_ne!(
            w["status"], "ok",
            "write to a non-mount must not succeed: {w}"
        );
        assert!(w["error"].as_str().is_some(), "expected an error: {w}");
        assert!(
            !dir.path().join("secret.txt").exists(),
            "file_write must not create any file on a non-mount host directory"
        );

        let r = file_read(FileReadInput {
            mount_point: mount,
            path: "secret.txt".into(),
        });
        assert!(
            r["error"].as_str().is_some(),
            "read from a non-mount must error: {r}"
        );
        assert!(r.get("content").is_none(), "must not return host content");
    }

    #[test]
    fn file_read_refuses_nonexistent_mount_point() {
        let r = file_read(FileReadInput {
            mount_point: "/nonexistent/mount/path".into(),
            path: "x".into(),
        });
        assert!(r["error"].as_str().is_some());
    }

    // The /proc/mounts predicate is the "is it ours?" gate. Exercise it directly
    // with fixtures so the sentinel logic is proven without needing a real mount.
    #[cfg(target_os = "linux")]
    #[test]
    fn is_teagarden_fuse_mount_fixtures() {
        use std::path::Path;
        let p = Path::new("/home/u/vault");

        // Our mount with the fuse.teagarden subtype.
        let ours_subtype = "teagarden:abcd-1234 /home/u/vault fuse.teagarden rw,nosuid,nodev 0 0";
        assert!(is_teagarden_fuse_mount(ours_subtype, p));

        // Our mount with a plain `fuse` fstype (older mounts).
        let ours_plain = "teagarden:abcd /home/u/vault fuse rw 0 0";
        assert!(is_teagarden_fuse_mount(ours_plain, p));

        // A different FUSE filesystem at the same path must be rejected.
        let sshfs = "user@host:/ /home/u/vault fuse.sshfs rw 0 0";
        assert!(!is_teagarden_fuse_mount(sshfs, p));

        // A non-FUSE filesystem at the same path must be rejected.
        let ext4 = "/dev/sda1 /home/u/vault ext4 rw 0 0";
        assert!(!is_teagarden_fuse_mount(ext4, p));

        // Right device/fstype but a DIFFERENT path must not match.
        let elsewhere = "teagarden:abcd /home/u/other fuse.teagarden rw 0 0";
        assert!(!is_teagarden_fuse_mount(elsewhere, p));

        // Prefix-collision: /home/u/vault-evil must not match /home/u/vault.
        let collide = "teagarden:abcd /home/u/vault-evil fuse.teagarden rw 0 0";
        assert!(!is_teagarden_fuse_mount(collide, p));

        // Octal-escaped space in the mount path (\040) is un-escaped before compare.
        let spaced = "teagarden:abcd /home/u/my\\040vault fuse.teagarden rw 0 0";
        assert!(is_teagarden_fuse_mount(
            spaced,
            Path::new("/home/u/my vault")
        ));

        // Non-ASCII path (é = raw UTF-8 bytes, passed through by the kernel) plus a
        // \040-escaped space must un-escape byte-exactly — a char-widening un-escape
        // would mojibake the multi-byte character and fail to match.
        let utf8 = "teagarden:abcd /home/u/café\\040vault fuse.teagarden rw 0 0";
        assert!(is_teagarden_fuse_mount(
            utf8,
            Path::new("/home/u/café vault")
        ));
    }

    #[test]
    fn base64_roundtrip() {
        let orig = b"binary \x00 data \xff test";
        let enc = base64_encode(orig);
        let dec = base64_decode(&enc).unwrap();
        assert_eq!(dec, orig);
    }
}
