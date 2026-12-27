# Apple File Provider — Scope Document

**Status:** Superseded by `SWIFT_FILEPROVIDER_PLAN.md`; retained as a historical
scope document.

> **Correction, 2026-09-01.** "Planned — not yet scheduled" is wrong for the
> daemon half. `crates/teagarden-xpc` exists with 41 passing tests, and
> `platform/macos/FileProvider` holds a Swift extension package. The daemon does
> **not** match this document's design: it is backed by `LocalFsVolumeHandle`
> over a **plain unencrypted directory** (not a teagarden volume), its binary
> crate is `teagarden-xpc`, and its IPC framing differs from the protocol
> sketched here. Its protocol also carries operations this document never
> lists — `Stat`, `Rename`, `CreateDir`, `SyncAnchor`, `Changes` — plus
> change-tracking version fields. See the correction table in
> `SWIFT_FILEPROVIDER_PLAN.md` for the specifics.


**Priority:** Medium (implement after S3 and NFS are stable)  
**Complexity:** Medium-high  
**Platforms:** macOS 12+, iOS 16+, iPadOS 16+

---

## What File Provider Is

`FileProvider.framework` is Apple's official API for cloud storage providers
on macOS, iOS, and iPadOS.  It is the same framework used by iCloud Drive,
Dropbox, OneDrive, and Google Drive to integrate with the operating system at
a deep level.

File Provider replaces the older Finder Sync / FUSE-based approach.  It is an
app extension — a sandboxed process that the OS spawns on demand — so it does
not require kernel extensions (kexts), FUSE drivers, or elevated privileges.

---

## What It Enables

By implementing a File Provider extension, teagarden gains:

| Capability | Notes |
|---|---|
| **Finder integration** | Volume appears in the Finder sidebar like iCloud Drive |
| **On-demand sync** | Files are downloaded only when opened (placeholder model) |
| **File tagging** | Finder color labels are preserved |
| **Spotlight indexing** | File contents and metadata are indexed for search |
| **Quick Look thumbnails** | Previews without downloading the full file |
| **iOS / iPadOS Files app** | Same extension works on iOS 16+ without change |
| **No FUSE required** | Works on stock macOS with no third-party kernel extensions |
| **App Sandbox compatible** | Extension runs inside the macOS security model |
| **Time Machine awareness** | System can exclude provider files from local backups |

---

## Why It Matters for teagarden

teagarden currently requires either FUSE (macOS-FUSE / macfuse) or a local
NFS mount to expose the filesystem.  Both require additional software
installation and do not work on iOS at all.

A File Provider extension removes these barriers:

- **No FUSE install** — the extension is distributed inside the app bundle.
- **iOS support** — the same codebase runs on iPhone and iPad via the Files
  app, with no code changes to the extension interface.
- **Native macOS security model** — the extension runs in a sandbox, reducing
  the attack surface compared to a kernel extension.
- **App Store distribution** — File Provider extensions are permitted on the
  Mac App Store and iOS App Store.

---

## Implementation Path

### App extension type

```
com.apple.fileprovider-nonui
```

Bundled inside a macOS/iOS app target.  The extension is a separate process
with its own sandbox; it communicates with the host app (and the teagarden
daemon) via XPC.

### Protocol: `NSFileProviderReplicatedExtension` (macOS 12+)

The replication-based model (introduced in macOS 12 / iOS 16) is the correct
choice for teagarden.  In this model, the extension maintains a local replica
of metadata and downloads file content on demand:

```
Finder / Files app
    │  File Provider framework (system daemon: fileproviderd)
    ▼
NSFileProviderReplicatedExtension  (teagarden extension process)
    │  XPC / Unix socket
    ▼
teagarden daemon (Rust)  ←  AES-GCM + Telegram storage
```

### Key methods to implement

| Method | Purpose |
|---|---|
| `fetchContents(for:version:request:completionHandler:)` | Download file bytes from Telegram |
| `createItem(basedOn:fields:contents:options:request:completionHandler:)` | Upload new file to Telegram |
| `modifyItem(_:baseVersion:changedFields:contents:options:request:completionHandler:)` | Update existing file |
| `deleteItem(identifier:baseVersion:options:request:completionHandler:)` | Remove file from Telegram |
| `enumerateItems(for:startingAt:syncAnchor:request:observer:)` | List directory contents |
| `enumerateChanges(for:from:request:observer:)` | Push incremental changes to the system |

The `fetchContents` method is the critical path: the system calls it when the
user opens a placeholder file, the extension downloads and decrypts the file
from Telegram, and returns a local URL to the decrypted content.  After the
system has ingested the data it removes the temporary decrypted file.

### teagarden integration

The extension itself is a thin Swift or Objective-C shim.  All crypto and
Telegram I/O lives in the teagarden daemon (pure Rust binary), which the
extension contacts via a local Unix domain socket or XPC service:

```
Extension (Swift/ObjC)  →  XPC/socket  →  teagarden daemon (Rust)
```

The daemon exposes a simple request/response protocol:
- `list(path)` → `[Entry]`
- `download(fileId, range)` → `Data`
- `upload(path, data)` → `FileId`
- `delete(fileId)` → `OK`

The daemon re-uses the same `teagarden-core` encryption and
`teagarden-telegram` transport as every other teagarden transport.

---

## Rust Bridge

The extension process itself must be written in Swift or Objective-C because
`NSFileProviderReplicatedExtension` is an Objective-C protocol, and the
`FileProvider.framework` headers are not yet fully covered by `objc2`.

Recommended approach:

1. **Extension host:** Swift, implementing `NSFileProviderReplicatedExtension`.
   Each delegate method calls into the teagarden daemon via XPC.
2. **Daemon:** Pure Rust (`teagarden-daemon` binary), built as a regular Tokio
   async server.  The daemon is bundled inside the `.app` and launched on
   demand by the extension.
3. **`objc2` / `swift-bridge`:** If any Rust code needs to call into
   Apple frameworks directly (e.g., `NSFileProviderManager` for programmatic
   domain registration), use the `objc2` crate (or `swift-bridge` for
   bidirectional Swift↔Rust calls).

This split keeps the Rust codebase clean and avoids fighting Apple's
Objective-C runtime from Rust, while still keeping all business logic in Rust.

---

## iOS Path

The exact same `NSFileProviderReplicatedExtension` implementation works on
iOS 16+ without modification.  The Files app automatically discovers and
presents the extension's storage.  The daemon runs as an XPC service embedded
in the iOS app bundle.

Differences from macOS:

- The daemon cannot be a long-running background process on iOS; it must be an
  XPC service that the OS activates on demand and may suspend.
- File sizes are more constrained on iOS due to memory limits; the download
  path must stream rather than buffer the full file in memory.
- No Spotlight indexing on iOS (the API exists but indexing is less reliable).

---

## Entitlements and Sandboxing

The app and extension require the following entitlements:

| Entitlement | Reason |
|---|---|
| `com.apple.developer.fileprovider.testing-mode` | Development/testing only |
| `com.apple.security.app-sandbox` | Required for Mac App Store |
| `com.apple.security.network.client` | Outbound TCP to Telegram API |
| `com.apple.security.files.user-selected.read-write` | Access user-chosen directories |

Sandbox restrictions mean the extension cannot access arbitrary filesystem
paths.  The daemon (if launched as a separate process outside the extension
sandbox) needs a separate entitlement profile.

---

## Complexity Rating

**Medium-high.**  The complexity comes from:

- Apple's File Provider framework is well-documented but has many edge cases
  around conflict resolution, version tracking, and sync anchors.
- Requires building a macOS app wrapper (extension cannot be distributed
  standalone).
- Swift/Rust interop adds a build system complexity layer (Xcode + Cargo must
  cooperate).
- iOS adds background execution constraints.
- App Store review requires File Provider entitlements from Apple.

The actual teagarden logic (crypto, Telegram I/O) is unchanged — complexity
is entirely in the Apple framework integration.

---

## Recommendation

Implement the File Provider extension after S3 and NFS transports are stable
and have received real-world validation.  The extension is the right long-term
path for macOS and iOS, but the NFS transport provides a working macOS mount
today (via `mount_nfs`) with far less Apple-specific complexity.

Suggested sequencing:

1. S3 transport (object storage, broadest compatibility)
2. NFS transport (file-level, macOS/Linux native mounts)
3. File Provider extension (macOS/iOS native, App Store distributable)
4. iSCSI transport (block-level, VM/database use cases)

---

## Attestation

**Attestation type: `record-is-true`.**

This signature attests only that the bytes above accurately describe what they
claim to describe, as observed on the commit that carries the signature. It is an
**observation, not an approval**.

It specifically does **not** mean:

- that any design described here is approved for development;
- that any unimplemented part of it should be built;
- that the described behaviour is correct, safe, or complete.

Under the ARF TDD rule, development requires a separate
`approved-for-development` attestation, which may only be requested after an
adversarial third-party review has returned **GO**. No document in this set
carries one.

Verify with:

```bash
bash scripts/check-design-attestations.sh
```
