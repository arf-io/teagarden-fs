# teagarden on macOS — Native File Provider (the next major component)

This directory holds the **native macOS integration** for teagarden: an
`NSFileProviderReplicatedExtension` that surfaces an encrypted, Telegram-backed
teagarden volume directly in **Finder** (and, later, the iOS/iPadOS **Files**
app) — no FUSE, no `mount`, just a first-class cloud-storage provider the way
iCloud Drive or Dropbox appear.

After **v0.5.0** (the Portal management UI), this is the **designated next major
component** for teagarden. This document is the developer on-ramp: it states
exactly what exists today, what is stubbed, the one architectural decision that
blocks progress, and where to start. It is intentionally a *staging* document —
the component is positioned to be built next, not built here.

---

## Where the pieces live

| Piece | Path | Language | Status |
|-------|------|----------|--------|
| File Provider extension | `platform/macos/FileProvider/` | Swift | **Skeleton** — all `NSFileProviderReplicatedExtension` methods return `NSFeatureUnsupportedError` |
| XPC client (extension → daemon) | `.../Sources/TeaGardenFileProvider/XPCClient.swift` | Swift | **Skeleton** — uses an `NSXPCConnection` mach service; methods stubbed |
| Daemon (the Rust backend) | `crates/teagarden-xpc/` | Rust | **Implemented + unit-tested** — dispatches all 10 request types to a `VolumeHandle` |
| Full implementation plan | `docs/SWIFT_FILEPROVIDER_PLAN.md` | — | 4-phase, ~24-week plan (Foundation → File ops → Offline/sync → iOS) |
| Original scope notes | `docs/FILEPROVIDER_SCOPE.md` | — | Background/scope (superseded by the plan) |

## Runtime architecture

```
Finder / Files.app
   │  (FileProvider framework — fileproviderd, Apple's system daemon)
   ▼
NSFileProviderReplicatedExtension          platform/macos/FileProvider/   [Swift, sandboxed]  ← SKELETON
   │  transport: see "The one blocking decision" below
   ▼
teagarden-xpc daemon                        crates/teagarden-xpc/          [Rust]              ← IMPLEMENTED
   │  Arc<dyn VolumeHandle>  (the same volume abstraction the S3/portal/web gateways use)
   ▼
teagarden-core  →  teagarden-telegram  →  Telegram cloud
```

The split is deliberate: **all crypto, Telegram I/O, and volume logic stay in
Rust**; the Swift side is a thin shim that translates Apple framework callbacks
into daemon RPCs. This avoids the incomplete `objc2` FileProvider bindings — the
Rust side never touches the Objective-C runtime.

---

## What already works (the Rust daemon)

`crates/teagarden-xpc` is **not** a stub. `XpcHandler::dispatch` (`src/handler.rs`)
implements every request against a `VolumeHandle`:

| `Request` | Maps to | `Response` |
|-----------|---------|-----------|
| `List { path }` | directory enumeration | `Entries(Vec<Entry>)` |
| `Stat { path }` | metadata lookup | `Stat(EntryMeta)` |
| `Download { file_id, offset, length }` | block read | `Data(Vec<u8>)` |
| `Upload { path, data }` | encrypted write | `FileId(String)` |
| `Delete { file_id }` | unlink | `Ok` |
| `Rename { from, to }` | move | `Ok` |
| `CreateDir { path }` | mkdir | `Ok` |
| `SyncAnchor` / `Changes { since }` | change feed | `Anchor(u64)` / `ChangeSet(Vec<Change>)` |

The wire format is **length-prefixed bincode** (`proto.rs`: `encode_request` /
`decode_response`). `Entry`/`EntryMeta` already carry the
`version_content: Vec<u8>` + `version_meta: u64` pair the File Provider framework
needs for `NSFileProviderItemVersion`. The crate has roundtrip + dispatch tests
(`crates/teagarden-xpc/tests/xpc_tests.rs`); run them with:

```bash
cargo test -p teagarden-xpc
```

`XpcServer` (`src/server.rs`) listens on a Unix domain socket at
`~/Library/Group Containers/io.teagarden/daemon.sock`.

---

## The one blocking decision: transport mismatch

The Swift and Rust sides currently assume **different transports**, and they do
not interoperate as written:

- **Swift** (`XPCClient.swift`): `NSXPCConnection(machServiceName: "io.teagarden.daemon")`
  — a mach-service XPC connection with an Objective-C `remoteObjectInterface`.
- **Rust** (`server.rs`): a **Unix-domain-socket** server speaking
  **length-prefixed bincode**.

These cannot talk to each other. **The first task of the next milestone is to
pick one transport and make both sides use it.** Recommendation (consistent with
`docs/SWIFT_FILEPROVIDER_PLAN.md`): keep the **Unix-domain-socket + bincode**
path, because the Rust daemon already implements and tests it and it sidesteps
the `objc2`/NSXPC Objective-C-proxy plumbing. Then `XPCClient.swift` becomes a
small socket client (`Network.framework` `NWConnection` to a `.unix` endpoint, or
a raw `socket()`), length-prefix-framing the same bincode messages.

> If a mach-service XPC interface is preferred instead (e.g. for tighter sandbox
> integration / launchd activation), the Rust side needs an XPC listener and an
> `@objc` protocol shared with Swift — a larger lift than the socket path.

---

## Where to start (Phase 1 of the plan)

1. **Unify the transport** (above) — make `XPCClient.swift` speak the daemon's
   socket+bincode protocol; prove a real `List` round-trips from Swift.
2. Implement `enumerator(for:request:)` → `Request::List` so a mounted volume
   shows a **file listing in Finder**. Everything else can stay stubbed.
3. Wire the Xcode app/extension/XPC-service targets and entitlements per
   `docs/SWIFT_FILEPROVIDER_PLAN.md` §1.2–1.4.

From there the plan's Phase 2 (`fetchContents`/`createItem`/`modifyItem`/
`deleteItem` → the already-implemented daemon requests) makes the volume a
full read/write drive in Finder.

See **`docs/SWIFT_FILEPROVIDER_PLAN.md`** for the complete four-phase plan,
entitlements matrix, App Store review notes, and the Swift↔Rust method map.

---

## Building the skeleton today

The Swift package builds in isolation (it has no Rust dependency yet — the
transport is stubbed):

```bash
cd platform/macos/FileProvider
swift build      # requires macOS + the Swift toolchain
```

The Rust daemon builds/tests as part of the workspace on any platform:

```bash
cargo build -p teagarden-xpc
cargo test  -p teagarden-xpc
```

## Related

- `docs/SWIFT_FILEPROVIDER_PLAN.md` — the implementation plan (this component's spec)
- `crates/teagarden-xpc/` — the Rust daemon (the backend, already implemented)
- teagarden wiki: `systems-operations/teagarden` (hub)
