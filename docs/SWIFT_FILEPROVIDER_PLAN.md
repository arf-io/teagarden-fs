# Apple NSFileProviderReplicatedExtension — Implementation Plan

**Status:** **Designated next major component** (after the v1.0 Portal management UI).
The Rust daemon side (`crates/teagarden-xpc`) is **already implemented and
unit-tested** — see "Current state" below; the Swift extension is a skeleton.
This plan is the component's spec; `platform/macos/README.md` is the developer
on-ramp.  

> **Correction, 2026-09-01 — the daemon is a local-filesystem prototype, not an
> encrypted one.** Audited against `crates/teagarden-xpc`; where this plan
> disagrees with the following, the code wins.
>
> | This plan says | The code does |
> |---|---|
> | `main.rs` loads the volume key from the **macOS Keychain** | No Keychain use at all (`grep -ci keychain main.rs` → **0**). It calls `create_dir_all(&mount_path)` and wraps it in `LocalFsVolumeHandle` — **a plain, unencrypted local directory** |
> | Depends on `teagarden-core` and `teagarden-telegram` | Depends on **`teagarden-s3`** (for `LocalFsVolumeHandle`). Neither core nor telegram is a dependency |
> | `lib.rs` provides an FFI surface for Swift | **Zero** FFI exports — no `extern "C"`, no `#[no_mangle]` |
> | `src/cache.rs` implements the local cache | **The file does not exist** |
> | `version_content` / `version_meta` carry `NSFileProviderItemVersion` tokens | Hardcoded `vec![]` and `0` (`handler.rs`). Change tracking cannot work against constant tokens |
> | Dispatches 10 request types | 9 |
> | `server.rs` accepts one client at a time | Spawns concurrent connection handlers |
> | Protocol uses a `SyncAnchor` type | A `u64`, in an `Anchor` variant |
> | macOS-gated in `Cargo.toml` | Compiled unconditionally |
>
> Also shipped and unmentioned below: a connection handshake and a **64 MiB
> frame-length hard cap** in `server.rs`.
>
> **What this means for the status line above.** "Already implemented and
> unit-tested" is true of the IPC daemon as an IPC daemon — 41 tests pass. It is
> **not** an encrypted-volume daemon: it serves a plaintext directory and holds
> no key. Do not read the tests as evidence that the encrypted path works.

**Supersedes:** `FILEPROVIDER_SCOPE.md` (scope document; keep for reference)  
**Platforms:** macOS 12+, iOS 16+, iPadOS 16+  
**Estimated total effort:** 20–28 engineer-weeks across four phases

---

## Current state (2026-06, post-v1.0)

What this plan called the "new" `teagarden-xpc` crate **now exists and works**:
`crates/teagarden-xpc/` implements the full `Request`/`Response` protocol
(`proto.rs`), a Unix-socket server (`server.rs`), and a handler that dispatches
all ten request types to a `VolumeHandle` (`handler.rs`), with roundtrip +
dispatch tests (`tests/xpc_tests.rs`). `Entry`/`EntryMeta` already carry the
`(version_content, version_meta)` pair for `NSFileProviderItemVersion`.

The **Swift extension** (`platform/macos/FileProvider/`) is still a skeleton:
every `NSFileProviderReplicatedExtension` method returns
`NSFeatureUnsupportedError`, and `XPCClient.swift` is wired for an `NSXPCConnection`
**mach service** — which does **not** match the daemon's **Unix-socket + bincode**
transport. **Unifying that transport is the first task of Phase 1** (the plan
recommends keeping the socket+bincode path the Rust side already implements;
details in `platform/macos/README.md`). The protocol message set below is no
longer aspirational — it is the shipped `proto.rs`.

---

## Architecture Overview

```
Finder / Files.app
    │  FileProvider framework (fileproviderd — Apple system daemon)
    ▼
NSFileProviderReplicatedExtension   [Swift — extension process, sandboxed]
    │  XPC / Unix domain socket
    ▼
teagarden-xpc daemon                [Rust — teagarden-xpc crate, new]
    │  async channel (tokio)
    ▼
teagarden-core                      [Rust — unchanged: AES-GCM, KDF, block store]
    │
teagarden-telegram                  [Rust — unchanged: MTProto transport]
    │
Telegram cloud storage
```

Three processes are involved at runtime:

1. **fileproviderd** — Apple's system daemon. The OS spawns and manages it; it
   calls into the extension via XPC.
2. **Extension process** — the Swift `NSFileProviderReplicatedExtension`
   implementation. Sandboxed; communicates with the daemon via a Unix socket or
   XPC service. Each method call translates into an RPC call to the daemon.
3. **teagarden-xpc daemon** — a regular Tokio async Rust binary bundled inside
   the app, launched on demand by the extension via XPC service configuration.
   Owns all crypto, Telegram I/O, and the volume keychain. It is the same
   logical entity as `teagarden serve`, adapted for XPC transport.

This split keeps all business logic in Rust and all Apple-framework interaction
in Swift, avoiding the unresolved `objc2` coverage gaps for
`NSFileProviderReplicatedExtension`.

---

## New Crate: `teagarden-xpc`

Located at `crates/teagarden-xpc/`. This crate becomes the Apple-platform
equivalent of `teagarden-api` — it exposes the volume and crypto layer over
an XPC/socket transport instead of HTTP.

```
crates/teagarden-xpc/
├── Cargo.toml
├── src/
│   ├── lib.rs          # public API surface used by the Swift side (via FFI)
│   ├── server.rs       # tokio Unix socket server — accepts one client at a time
│   ├── proto.rs        # request/response message types (serde + bincode)
│   ├── handler.rs      # dispatches requests to teagarden-core operations
│   └── main.rs         # binary entry point (launched by XPC service)
```

The wire protocol is a length-prefixed stream of bincode-encoded messages.
Because the extension and daemon are co-located on the same machine, latency is
negligible — frame overhead is not a concern.

### Protocol message set (initial)

```rust
pub enum Request {
    List { path: String },
    Stat { path: String },
    Download { file_id: String, offset: u64, length: u64 },
    Upload { path: String, data: Vec<u8> },
    Delete { file_id: String },
    Rename { from: String, to: String },
    CreateDir { path: String },
    SyncAnchor,
    Changes { since: SyncAnchor },
}

pub enum Response {
    Entries(Vec<Entry>),
    Stat(EntryMeta),
    Data(Vec<u8>),
    FileId(String),
    SyncAnchor(SyncAnchor),
    ChangeSet(Vec<Change>),
    Ok,
    Error(String),
}
```

---

## Phase 1 — Foundation (weeks 1–5)

Goal: extension skeleton running; file listing works in the macOS Files
browser with a mounted teagarden volume.

### 1.1  Rust side — `teagarden-xpc` crate

- Create `crates/teagarden-xpc/` with `Cargo.toml` referencing
  `teagarden-core` and `teagarden-telegram`.
- Implement Unix socket server listening at a known path inside the app's
  sandbox container (`~/Library/Group Containers/<team_id>.teagarden/daemon.sock`).
- Implement `Request::List` → calls `teagarden-core` directory enumeration →
  returns `Vec<Entry>`.
- Implement `Request::Stat` for single-entry metadata.
- Add `main.rs` binary entry point: parses config from environment variables
  set by the XPC service, opens the volume (loads key from Keychain), starts
  the listener.

### 1.2  Xcode project — extension target

- Create an Xcode workspace with two targets:
  - **teagarden** — macOS app (shell app, required by App Store; contains the
    extension and daemon).
  - **teagardenFileProvider** — `NSFileProviderExtension` target using
    `com.apple.fileprovider-nonui` extension point.
- Configure XPC service target to launch `teagarden-xpc` binary.
- Add a `NSFileProviderDomain` registration call in the app delegate:
  ```swift
  NSFileProviderManager.add(NSFileProviderDomain(
      identifier: NSFileProviderDomainIdentifier("io.teagarden.volume.\(volumeId)"),
      displayName: displayName
  )) { _ in }
  ```

### 1.3  Swift extension skeleton

Implement the `NSFileProviderReplicatedExtension` conformance with these
methods returning real data from the daemon:

```swift
func enumerateItems(
    for observer: NSFileProviderEnumerationObserver,
    startingAt page: NSFileProviderPage
)
```

All other methods return `NSFileProviderError(.notAuthenticated)` as stubs
for now, so the system does not crash on unexpected calls.

### 1.4  Build system integration

Add a `Makefile` target (or a `build.rs` in `teagarden-xpc`) that:
1. Runs `cargo build --target aarch64-apple-darwin` (and `x86_64-apple-darwin`
   for universal binary).
2. Copies the resulting binary into
   `teagarden.app/Contents/XPCServices/teagardenXPC.xpc/Contents/MacOS/`.
3. Xcode's build script phase calls `make daemon` before the Swift compile.

Add entitlements file `teagardenFileProvider.entitlements`:
```xml
<key>com.apple.security.app-sandbox</key><true/>
<key>com.apple.security.network.client</key><true/>
<key>com.apple.developer.fileprovider.testing-mode</key><true/>
```

### Deliverable

Running `teagarden-xpc` daemon paired with the Swift extension; Finder sidebar
shows the teagarden volume with a file listing but no downloads yet.

---

## Phase 2 — File Operations (weeks 6–11)

Goal: open, create, modify, and delete files through Finder as if the volume
were a local drive.

### 2.1  Download — `fetchContents`

```swift
func fetchContents(
    for itemIdentifier: NSFileProviderItemIdentifier,
    version requestedVersion: NSFileProviderItemVersion?,
    request: NSFileProviderRequest,
    completionHandler: @escaping (URL?, NSFileProviderItem?, Error?) -> Void
)
```

Implementation:
1. Call `Request::Download { file_id, offset: 0, length: full }` on the daemon.
2. Daemon decrypts blocks from Telegram, writes plaintext to a temp file in the
   extension's container.
3. Pass the temp file URL to `completionHandler`. The framework ingests the
   bytes and calls `completionHandler` again with `nil` URL to signal cleanup;
   the extension deletes the temp file.

Chunked download: for files larger than 50 MB, request in 512 KB chunks
matching teagarden's internal block size to avoid materialising the full file
in memory on iOS.

### 2.2  Upload — `createItem` and `modifyItem`

```swift
func createItem(
    basedOn itemTemplate: NSFileProviderItem,
    fields: NSFileProviderItemFields,
    contents url: URL?,
    options: NSFileProviderCreateItemOptions,
    request: NSFileProviderRequest,
    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void
)
```

Implementation:
1. Read bytes from `url` (the decrypted local copy the system passes in).
2. Call `Request::Upload { path, data }` on the daemon.
3. Daemon encrypts, uploads to Telegram, returns `file_id`.
4. Construct a new `NSFileProviderItem` with the assigned `file_id` as the
   `itemIdentifier`; pass to `completionHandler`.

`modifyItem` follows the same pattern; if `fields` includes
`.contentData`, re-upload the full file.

### 2.3  Delete — `deleteItem`

```swift
func deleteItem(
    identifier: NSFileProviderItemIdentifier,
    baseVersion: NSFileProviderItemVersion,
    options: NSFileProviderDeleteItemOptions,
    request: NSFileProviderRequest,
    completionHandler: @escaping (Error?) -> Void
)
```

Maps to `Request::Delete { file_id }`.

### 2.4  Rename / Move — `modifyItem` with `.filename` / `.parentItemIdentifier`

```swift
// Called when user renames or moves a file in Finder
func modifyItem(
    _ item: NSFileProviderItem,
    baseVersion: NSFileProviderItemVersion,
    changedFields: NSFileProviderItemFields,
    contents newContents: URL?,
    options: NSFileProviderModifyItemOptions,
    request: NSFileProviderRequest,
    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void
)
```

If `changedFields` contains `.filename` or `.parentItemIdentifier` but not
`.contentData`, issue `Request::Rename` without re-uploading data.

### 2.5  Version tracking

The File Provider framework uses `NSFileProviderItemVersion` to detect stale
reads and write conflicts. Each version is a pair of `(contentVersion,
metadataVersion)` opaque byte strings.

Map `contentVersion` to the SHA-256 of the encrypted block manifest for the
file (stable across re-mounts). Map `metadataVersion` to a monotonic counter
stored in the teagarden metadata DB.

### Deliverable

Full CRUD on files through Finder. Spotlight indexing begins to populate.

---

## Phase 3 — Offline Mode and Sync (weeks 12–18)

Goal: files opened while offline are served from a local cache; changes made
offline are queued and applied when the Telegram connection is restored.

### 3.1  Local cache layer in the daemon

The daemon maintains a directory-backed content cache:
```
~/Library/Group Containers/<team_id>.teagarden/cache/
    <volume_id>/
        <sha256_of_file_id>   ← plaintext file content
```

Cache eviction follows an LRU policy with a configurable size cap (default 2 GB).
The cache layer is implemented inside `teagarden-xpc/src/cache.rs` — it wraps
`Request::Download` with a check-before-fetch.

### 3.2  Sync queue

A SQLite table `sync_queue` in the daemon's database holds pending operations:
```sql
CREATE TABLE sync_queue (
    id          INTEGER PRIMARY KEY,
    op          TEXT NOT NULL,    -- 'upload' | 'delete' | 'rename'
    path        TEXT NOT NULL,
    file_id     TEXT,
    local_path  TEXT,
    created_at  INTEGER NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    last_error  TEXT
);
```

When `Request::Upload` fails because Telegram is unavailable, the daemon writes
to `sync_queue` and returns success to the extension (optimistic concurrency).
A background task retries queue items with exponential backoff.

### 3.3  Conflict detection

The framework passes `baseVersion` on every write. If the daemon's current
version for the file differs from `baseVersion`, a conflict has occurred.

Resolution strategy (Phase 3):
- **Last-write-wins** for most file types.
- **Preserve both** for conflicts on files modified on two devices simultaneously:
  the losing copy is renamed to `<name> (conflict <iso_date>).<ext>`.

This mirrors Dropbox's behaviour — familiar to users and implementable without
a full CRDT layer.

### 3.4  Change feed — `enumerateChanges`

```swift
func enumerateChanges(
    for observer: NSFileProviderChangeObserver,
    from anchor: NSFileProviderSyncAnchor,
    request: NSFileProviderRequest
)
```

The daemon maintains a `changes` log table:
```sql
CREATE TABLE changes (
    seq         INTEGER PRIMARY KEY,
    file_id     TEXT NOT NULL,
    op          TEXT NOT NULL,   -- 'created' | 'modified' | 'deleted'
    timestamp   INTEGER NOT NULL
);
```

`SyncAnchor` is the `seq` value serialised as a little-endian u64. Each call
to `enumerateChanges` returns items whose `seq > anchor`.

### Deliverable

Offline edits work. Background sync queue drains on reconnection. Finder shows
sync progress badges (cloud icons).

---

## Phase 4 — iOS Support (weeks 19–24)

Goal: the same extension binary works on iOS 16+ via the Files app with no
extension source changes.

### 4.1  Differences from macOS

| Aspect | macOS | iOS |
|---|---|---|
| Daemon lifetime | Long-running XPC service | On-demand XPC, suspended by OS |
| Memory | ~200 MB budget | ~50 MB, streaming mandatory |
| Background tasks | `NSBackgroundActivityScheduler` | `BGProcessingTask` |
| Network | Always-on | `URLSession` background sessions |
| Keychain access | `kSecAttrAccessibleAfterFirstUnlock` | `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` |

### 4.2  Daemon suspension handling

The daemon must serialise all in-progress Telegram uploads to disk when the
OS sends `SIGTERM`. The XPC service's `NSXPCListenerDelegate` implements
`listenerShouldAcceptNewConnection(_:)` to log suspension events.

State checkpointing: add `checkpointing` state to the upload path so a partial
upload can be resumed from the teagarden multipart upload table rather than
restarted from the beginning.

### 4.3  Streaming downloads

On iOS, `Request::Download` is replaced by a chunked streaming protocol where
the daemon writes successive 512 KB chunks to a named pipe; the extension reads
from the pipe and writes to the `NSFileProviderItem`'s content URL incrementally.
This keeps the working-set memory below the iOS budget.

### 4.4  TestFlight distribution

The iOS app requires the `com.apple.developer.fileprovider` entitlement from
Apple's provisioning portal. This is a restricted entitlement; submit an
entitlement request via the Apple Developer portal before beginning Phase 4.

### Deliverable

teagarden Files.app location on iPhone/iPad showing the same volumes accessible
from macOS. Basic read/write functional; offline caching limited to 512 MB on
iOS (configurable in app settings).

---

## Key Apple API Methods

| Swift method | Rust RPC | Notes |
|---|---|---|
| `enumerateItems(for:startingAt:syncAnchor:request:observer:)` | `List` / `Changes` | Called on every directory open |
| `enumerateChanges(for:from:request:)` | `Changes { since }` | Called when anchor is provided |
| `fetchContents(for:version:request:completionHandler:)` | `Download` | Hot path; must be fast |
| `createItem(basedOn:fields:contents:options:request:completionHandler:)` | `Upload` | New file |
| `modifyItem(_:baseVersion:changedFields:contents:options:request:completionHandler:)` | `Upload` / `Rename` | File change or rename |
| `deleteItem(identifier:baseVersion:options:request:completionHandler:)` | `Delete` | Move to trash OR permanent delete |
| `importDidFinish(completionHandler:)` | — | Called after initial enumeration |
| `materializedItems()` | — | Returns items currently kept locally |

---

## Build System Integration

### Cargo workspace changes

Add to `Cargo.toml` members:
```toml
"crates/teagarden-xpc",
```

The crate is only compiled when targeting `aarch64-apple-darwin` or
`x86_64-apple-darwin`:
```toml
[target.'cfg(target_os = "macos")'.dependencies]
tokio = { workspace = true, features = ["full"] }
teagarden-core = { workspace = true }
teagarden-telegram = { workspace = true }
```

### Xcode build script (in `build-phases/build-daemon.sh`)

```bash
#!/usr/bin/env bash
set -euo pipefail
ARCH=$( [[ "$PLATFORM_NAME" == *simulator* ]] && echo x86_64 || echo aarch64 )
CARGO_TARGET="${ARCH}-apple-darwin"
cargo build --release --manifest-path "$SRCROOT/../../../Cargo.toml" \
            --package teagarden-xpc --target "$CARGO_TARGET"
cp "$SRCROOT/../../../target/$CARGO_TARGET/release/teagarden-xpc" \
   "$CODESIGNING_FOLDER_PATH/Contents/XPCServices/teagardenXPC.xpc/Contents/MacOS/"
```

This script runs before the Swift compiler phase so the binary is present when
Xcode code-signs the app bundle.

---

## Entitlements and Sandboxing

| Entitlement | Required by | Notes |
|---|---|---|
| `com.apple.security.app-sandbox` | Mac App Store | Mandatory |
| `com.apple.security.network.client` | Telegram TCP | Outbound only |
| `com.apple.security.files.user-selected.read-write` | Save panel | If user chooses import location |
| `com.apple.developer.fileprovider.testing-mode` | Development | Remove before production |
| `com.apple.developer.fileprovider` | Production | Restricted; request from Apple |
| `keychain-access-groups` | Keychain | Share keychain between app and XPC service |

The daemon binary does not run inside the extension sandbox; it runs inside the
XPC service sandbox (a lighter container). The Unix socket or XPC endpoint is
the only communication channel between the extension sandbox and the daemon
sandbox — no shared filesystem paths.

---

## Known Challenges

### Sandboxing

The extension cannot call arbitrary POSIX APIs or access paths outside its
container. All filesystem operations must go through the daemon via XPC. This
means the extension cannot open the teagarden volume's SQLite database
directly — only the daemon does.

### Code signing

Both the app binary and the `teagarden-xpc` Rust binary must be code-signed
with the same Developer ID. Add a `codesign` step to the Cargo build script:
```bash
codesign --force --sign "$EXPANDED_CODE_SIGN_IDENTITY" \
         --entitlements teagardenXPC.entitlements \
         "$CODESIGNING_FOLDER_PATH/.../teagarden-xpc"
```

### App Store rules

Apple will review the extension during submission. Known rejection triggers:
- XPC services that spawn additional processes (avoid `Command::new` in daemon).
- Access to paths outside the container without explicit user consent.
- Network access to non-HTTPS endpoints — Telegram's MTProto uses custom TCP
  (not HTTPS), so the `com.apple.security.network.client` entitlement must be
  present and the reviewer will scrutinise the traffic.

### `objc2` coverage

The `objc2-file-provider` bindings (from the `objc2` workspace) cover only
part of the FileProvider framework as of 2025. Rather than using `objc2` to
implement `NSFileProviderReplicatedExtension` directly from Rust, the Swift
shim approach is safer: the Swift code implements the full protocol and calls
the Rust daemon via plain XPC/socket with no Objective-C runtime interop needed
in Rust.

### Version anchor persistence

The File Provider framework invalidates the sync anchor if the extension process
crashes without storing the anchor. Always write the anchor to disk inside the
daemon before acknowledging a `Changes` response to the extension.

### iOS background execution

On iOS the XPC service can be suspended at any time after the extension returns
from a method. Ensure every method completion handler is called — failure to
call a completion handler causes fileproviderd to kill the extension after a
timeout (typically 60 seconds) and mark the domain as permanently unavailable
until the user reinstalls the app.

---

## Timeline Estimates

| Phase | Duration | Key milestone |
|---|---|---|
| 1 — Foundation | 5 weeks | File listing in Finder |
| 2 — File operations | 6 weeks | CRUD through Finder |
| 3 — Offline mode | 7 weeks | Offline edits + background sync |
| 4 — iOS | 6 weeks | Files.app on iPhone |
| **Total** | **~24 weeks** | (range: 20–28 depending on Apple review latency) |

Apple entitlement review for `com.apple.developer.fileprovider` typically takes
2–4 weeks; submit the request at the start of Phase 3 to avoid blocking Phase 4.

---

## References

- Apple Developer Documentation — FileProvider framework
  (`https://developer.apple.com/documentation/fileprovider`)
- Apple Developer Documentation — NSFileProviderReplicatedExtension
  (`https://developer.apple.com/documentation/fileprovider/nsfileproviderreplicatedextension`)
- Apple Developer Documentation — Creating a File Provider Extension
  (`https://developer.apple.com/documentation/fileprovider/creating_a_file_provider_extension`)
- WWDC 2021 — "What's new in File Provider"
- WWDC 2022 — "Sync files to the cloud with FileProvider on macOS"
- RFC for XPC Services programming guide (Apple Technical Note TN3179 is the
  current reference; search developer.apple.com for "XPC Services")
- `objc2` crate workspace — `https://github.com/madsmtm/objc2`
- `swift-bridge` crate — `https://github.com/chinedufn/swift-bridge`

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
