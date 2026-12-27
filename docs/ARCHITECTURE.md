# TeaGarden 1.0 Architecture

## System Overview

TeaGarden is a 26-member Rust workspace (24 publishable crates plus two test binaries) that implements an encrypted filesystem backed by Telegram's cloud storage. The system separates concerns into distinct layers:

```
+--------------------+
|   teagarden-cli    |  User-facing CLI
+--------------------+
         |
+--------------------+
|   teagarden-api    |  Service orchestration
+--------------------+
         |
+--------+--------+--------+--------+--------+--------+----------+
| core   | store  | tg     | cache  | fuse   | share  | deadman  |
+--------+--------+--------+--------+--------+--------+----------+
         |
+--------+--------+--------+--------+--------+--------+----------+
| mfa    | fuse-t | s3     | nfs    | web    | portal | bot [exp]|
+--------+--------+--------+--------+--------+--------+----------+
         |
+--------+--------+--------+--------+--------+
| nzb    | xpc    | iscsi  | metrics| mcp    |
+--------+--------+--------+--------+--------+
```

## Crate Responsibilities

### teagarden-core
The foundation crate with zero external service dependencies.

- **crypto/**: XChaCha20-Poly1305 AEAD, BLAKE3 hashing, HKDF-SHA256 key derivation, Argon2id password hashing, ML-KEM-768 post-quantum key exchange
- **block/**: Configurable fixed-size chunking, an LZ4/Zstd compression module
  that is **not wired into the write path**, and
  content-addressable deduplication (blocks upload as raw
  `nonce||ciphertext||tag`, with no on-wire header). A Rabin content-defined
  chunker (`block/cdc.rs`) and the `block/srb1.rs` / `block/srb2.rs` framed
  block formats also live here but are **not on the shipped write path** — the
  FUSE path uses fixed chunks and seals with `aead::encrypt` directly. Of the
  SRB modules only `srb2::sha256` is called in production, as a hash helper;
  the "SRB2 hashes" a volume records are the plaintext/ciphertext SHA-256 pair
  in the **local** block table, not an on-wire header.
- **metadata/**: Inode structures, file types, timestamps
- **policy/**: Path-based mutability policies with glob matching
- **sentence/**: 22-word mnemonic encoding for 256-bit keys (4 x 4096-word lists, 12 bits per word)
- **snapshot/**: Point-in-time inode state capture for versioning
- **volume/**: Volume configuration, lifecycle management, name generation

### teagarden-store
Encrypted SQLite persistence layer.

- **OpaqueSchema**: Derives all table/column/index names from Kschema via BLAKE3
- **InodeStore**: CRUD for encrypted inode metadata
- **BlockStore**: Content-addressable block records with reference counting
- **SnapshotStore**: Encrypted snapshot entries with timestamp indexing
- **PolicyStore**: Mutability policy storage
- **UserStore**: User record management for shared volumes
- **VolumeStore**: Encrypted volume configuration persistence
- **DeadmanStore**: Deadman switch state persistence
- **ManifestStore**: Immutable per-inode `FileManifest` version history
- **DagStore**: Parent edges for the manifest version DAG
- **SharingStore**: Share grant and invite persistence
- **JournalRecovery**: Crash-recovery state for the metadata journal

### teagarden-telegram
Telegram MTProto transport layer.

- **BlockTransport trait**: Async interface for upload/download/delete
- **TelegramClient**: Production implementation using grammers-client 0.10
  - Versioned SQLite session persistence through the Grammers `Session` trait,
    using teagarden's single rusqlite runtime (mode `0600` on Unix)
  - Upload to the per-volume topic in the shared supergroup forum (v0.6.0 forum-topic transport); bots upload via the Bot HTTP API
  - Download via `iter_messages()` + `iter_download()`
  - Delete via `delete_messages()`
  - Retry with exponential backoff, concurrency limiting via semaphores
- **MockTransport**: In-memory mock for testing
- **FakeTelegram**: A local MTProto server for testing. The real `TelegramClient` connects to it over the loopback address, so the requests it builds and the bytes it sends can be tested without an account

### teagarden-cache
Disk-persistent encrypted block cache.

- LRU eviction with configurable size limit
- Optional AEAD encryption of cached blocks at rest
- Subdirectory sharding for filesystem performance
- Cache statistics tracking

### teagarden-fuse
FUSE filesystem implementation using the `fuser` crate.

- **CryptFs**: Implements `fuser::Filesystem` with all standard operations
- **HandleTable**: File handle allocation and tracking, plus the images of files
  that have unsaved bytes. An image is an encrypted spool file on disk
  (`spool.rs`); a write changes only the blocks it touches, `close` reads the
  spool in pieces to upload it, and no part of the path holds the file in
  memory. An image exists only while there are unsaved bytes and is removed once
  they are saved, or when the file is deleted (unlink, or replaced by a rename),
  so a recycled inode number never inherits a deleted file's bytes.
  - On a current volume every writable descriptor has an image of its own, which
    starts from the version it opened or last saved. Two descriptors that write
    one file at the same time save two versions: the later one is the file, the
    earlier one stays in its history.
  - On a volume from before 1.0 all descriptors of a file share one image, so
    all their writes land in the saved file.
  - The first write after an open or a save fills the image with the whole saved
    file, and the save uploads the whole file as a new version. Changing a few
    bytes of a large file therefore costs a download and an upload of all of it.
- **Inode-number reuse**: `next_ino` is `MAX(ino)+1`, so a deleted file's number
  can be reused. Every delete (unlink, rmdir, rename over a target) bumps an
  in-memory FUSE generation for that number, which entry replies carry. The
  kernel then sees the newer file as a different inode and fails I/O on the
  deleted file's descriptors. Handles open on the deleted inode are also marked
  stale and refuse data operations with `ESTALE`. The generation is not
  persisted, because the kernel's inode cache does not outlive the mount.
- Operations: lookup, getattr, setattr, mkdir, create, open, flush, fsync, release, read, write, unlink, rmdir, readdir, rename, readlink, symlink, statfs
- **Durability contract**: `close(2)` (FUSE `flush`) and `fsync(2)` upload and
  journal a file's dirty data before they return, and return `EIO` if that
  fails, so `cp` and other careful writers see an upload failure. An image whose
  upload failed is kept while the file is still open, and a later
  close/fsync retries it. `release` (whose errors the kernel discards) only
  retries. Each queued block upload is bounded by a 120 s timeout. A timed-out
  upload fails the write, though it may still land on Telegram as an
  unreferenced message.
- **Limits**: on a current volume a file is one Telegram document, so a write or
  a truncate past the account's limit for one returns `EFBIG`
  (`teagarden_core::sdo::MAX_SDO_FILE_BYTES`, or `MAX_SDO_FILE_BYTES_PREMIUM`).
  On a volume from before 1.0 the limit is 64 GiB
  (`teagarden_fuse::fs::MAX_FILE_SIZE`). `renameat2` `RENAME_NOREPLACE` is honoured. `RENAME_EXCHANGE`,
  `RENAME_WHITEOUT` and unknown flags return `EINVAL`. In the default build
  the kernel already rejects flagged renames, because fuser negotiates FUSE
  ABI 7.18.

### teagarden-fuse-t [experimental, source-only]
Thin mount-option adapter around `fuser`. Its `fuse-t` feature emits FUSE-T
options, but the actual macOS libfuse is chosen externally by pkg-config. It is
not wired into the CLI, not included in either 1.0 archive, and has no native
FUSE-T release-runner proof; the supported macOS artifact uses macFUSE.

### teagarden-sharing
Multi-user volume sharing.

- **AccessLevel**: ReadOnly, ReadWrite, Admin. Roster levels are bookkeeping;
  imported read-only grants are enforced by the recipient client at the kernel
  mount and FUSE mutation boundaries, not cryptographically against a modified
  client holding the root.
- **Invite**: Time-limited, use-limited invite tokens with revocation
- **InviteCode**: Base64url-encoded invite codes for out-of-band sharing
- **Key exchange**: ML-KEM-768 encapsulation + AEAD root wrapping powers the real
  `share grant` / `share import` access-transfer path. The invite and roster
  types (and their store tables) remain in the library, but the CLI verbs that
  used them (`share create` / `list` / `revoke` / `invite` / `accept`) were
  removed in 1.0.0 because they granted and revoked nothing (see
  [COLLABORATION_AND_SHARING.md](COLLABORATION_AND_SHARING.md)).

### teagarden-deadman
Deadman switch subsystem.

- **TriggerEvaluator**: Evaluates 5 trigger types (heartbeat, network, OS, RPC, custom)
- **DeadmanController**: Arm/disarm state machine with check scheduling
- **DestructionExecutor**: Multi-phase data destruction (shred files, wipe dirs, custom commands)

### teagarden-mfa
Key slots for volumes — any one enrolled slot opens the volume (like LUKS). A `--key-protection` volume is **MK-rooted**: its master key is random and is released only by satisfying the vault's unlock policy, which the CLI only ever builds as any-one-of independent slots, so enrolling a device adds a way in and never makes it required. `teagarden keyslot remove-slot` (`unlock::remove_factor_slot`) removes a slot, authorised by a different remaining slot (`SlotVault::unlock_excluding`); every slot change first verifies the volume fully — hash, config HMAC and the vault anchor against the pre-change vault — and refuses a tampered config or rolled-back vault (mfa-H1). A vault holds at most 32 slots (`MAX_SLOTS`), enforced at enroll and at load. CLI-reachable slots: passphrase and an auto-enrolled recovery sentence (both created at `volume create --key-protection` time), plus TPM2 (optionally PCR-bound), FIDO2 hmac-secret, PKCS#11/HSM, and Tang network-bound decryption via `teagarden keyslot enroll`. age/ssh-ed25519 keypair slots (`KeypairProtector`) and N-of-M threshold policies (`SlotVault::add_threshold_group`) are implemented and tested in this crate but have no CLI or API caller — unreachable from the product surface, so not shipped factors. The FIDO2 protector delegates PIN-protocol/`alwaysUv`/biometric negotiation to libfido2 via the external `age-plugin-fido2-hmac` v0.5.0+ binary (which must be on `PATH` and expose the hybrid, identity-conversion, and algorithm capabilities); enrollment re-derives the KEK through the real unlock path and refuses to persist a slot that cannot reproduce it, structurally preventing the earlier silent lockout on FIDO2.1 `alwaysUv`/biometric authenticators. The rewritten protector has not yet been verified against physical hardware; legacy CTAP-direct slots are refused with re-enroll guidance.

### teagarden-api
Service orchestration and REST API layer.

- **VolumeService**: Create/open/list/delete volumes through the full stack
- **AuthService**: Telegram session management
- **SystemService**: System status and uptime tracking
- **REST Server**: axum 0.7-based HTTP API (see [API Reference](API_REFERENCE.md))
- **Error Handling**: All errors implement `suggestion()` and API errors implement `IntoResponse` with structured JSON

### teagarden-nfs
NFSv3 server adapter — exposes a mounted teagarden volume as a standard NFS export. Allows any NFS client (including systems without FUSE support) to access encrypted volumes over the network.

### teagarden-s3
S3-compatible API gateway — exposes a mounted teagarden volume as an S3 bucket. Compatible with any S3 client library or tool (AWS CLI, rclone, s3cmd, etc.). Implements SigV4 authentication.

### teagarden-web
Web GUI for browsing and sharing encrypted volumes via a browser. Provides a file browser UI with optional public-read mode and admin-protected upload/delete/share operations.

### teagarden-portal
Flagship HTTP portal — file browser, WebDAV, RBAC, and auth. Supports magic-link email login, session tokens, and is intended for multi-user deployments where fine-grained access control is required.

### teagarden-bot [experimental]
Telegram bot interface for teagarden. Allows bot owners and authorized users to interact with volumes, check status, and perform operations via Telegram messages. Integrates with the REST API as a backend.

### teagarden-nzb
NZB/Usenet download client that writes directly to a mounted teagarden volume. Supports parallel NNTP connections with SSL and optional dry-run mode.

### teagarden-metrics
Experimental observability library. It provides a registry, an in-process ring
buffer, and Prometheus/OpenMetrics, JSON-stats, and health handlers. The optional
standalone CLI creates a new registry in its own process and is not connected to
a running mount, so application counters remain zero. It is excluded from the
default CLI and 1.0 release archives.

### teagarden-mcp
Model Context Protocol server over stdio only; it has no listening socket or
authentication layer. On Linux, file read/write tools operate only after proving
the requested path is a live `teagarden:<uuid>` FUSE mount and resolving beneath
it with `openat2`. Volume lifecycle and cryptographic sharing tools fail closed
with CLI guidance because the server owns no Telegram session, passphrase, or
recipient identity. Its agent scratchpad and status/audit counters are
in-process, non-persistent, and unencrypted.

### teagarden-xpc [experimental]
macOS XPC service adapter for teagarden. Provides an XPC endpoint for inter-process communication on macOS, enabling integration with macOS system services and the File Provider extension.

### teagarden-iscsi
iSCSI protocol library — contains login and SCSI framing primitives. The CLI fails closed because SendTargets discovery and LUN enumeration are not interoperable with a real initiator; it does not currently expose a usable block device.

### teagarden-blockdev
Synchronous block-device trait abstraction (`BlockDevice`). The seam every block
transport binds to, so an engine can be exposed as a device without either side
depending on the other.

### teagarden-dev
Encrypted, position-addressed, **log-structured block storage engine** whose
segments are Telegram messages, with an in-RAM flash-translation layer and
recovery from the cloud alone. It is a separate storage model from the FUSE
filesystem: any filesystem can be placed on top of it. Its own format and threat
model are documented in `TEAGARDEN_DEV_THREAT_MODEL.md` and
`TEAGARDEN_DEV_TRANSPORTS.md`.

### teagarden-nbd
Network Block Device server exposing a `teagarden-blockdev` device over the NBD
newstyle protocol, which is how a kernel filesystem is mounted on a teagarden-dev
device.

### teagarden-cli
User-facing binary with clap-derived command structure. The default full 1.0
binary has 19 subcommands: `auth`, `volume`, `deadman`, `configure`, `status`,
`key`, `share`, `fstab`, `keyslot`, `serve`, `nfs`, `s3`, `web`, `portal`, `bot`,
`nzb`, `dev`, `completions`, and `man`. The source-only experimental `metrics`
and `iscsi` features are excluded from release binaries; metrics is disconnected
from running mounts, and iSCSI fails closed pending initiator interoperability.

### teagarden-stack-test
Internal integration test harness for the S3 gateway stack. Not published; used during CI to exercise the full S3 request/response cycle against a live teagarden-s3 server instance.

### teagarden-transport-test
Internal integration test harness for the Telegram transport layer. Not published; used to exercise upload/download/delete flows against a real or mock Telegram backend.

## Data Flow

### Write Path
```
User writes to mounted file
  -> FUSE intercepts write()
  -> Data buffered in HandleTable (one buffer per inode, shared by all handles)
  -> On close (FUSE flush), fsync, or a retrying release: split data using the
     volume's fixed chunk size; an upload/journal failure is returned as EIO
  -> Each block: AEAD encrypt (raw nonce||ciphertext||tag, no header/magic/
     length field of any kind) -> keyed block_id hash
     NOTE: blocks are NOT compressed. `block/compress.rs` exists and the volume
     config carries a `compression: CompressionAlgorithm` field, but
     `compress::compress` has no caller outside `tests/proptest_block.rs`, and
     the FUSE path records `compressed: false` unconditionally.
  -> Dedup check: if block_id exists, increment ref count
  -> Otherwise: upload to Telegram via BlockTransport, filename a fresh random
     UUID with no extension, empty MIME type
  -> Update inode manifest in InodeStore
  -> Cache block locally in BlockCache
```

### Read Path
```
User reads from mounted file
  -> FUSE intercepts read()
  -> Check BlockCache for cached block
  -> If miss: download from Telegram via BlockTransport
  -> AEAD decrypt (nonce||ciphertext||tag)   (no decompression step — see above)
  -> Cache decrypted block for future reads
  -> Return data to user
```

### Volume Creation
```
teagarden volume create
  -> Generate VolumeConfig (UUID, salt, KDF params)
  -> Derive root key: Argon2id(password, salt)
  -> Derive hierarchy: HKDF(root, "data"|"meta"|"schema"|...)
  -> Create volume directory structure
  -> Save config JSON (no keys!) to disk
  -> Initialize SQLite with opaque schema
  -> With --key-protection: display the enrolled recovery-slot sentence once
  -> Without key protection: no standalone recovery artifact is emitted
```

## API Server Architecture

The REST API is served by the `teagarden serve` CLI subcommand using axum 0.7.

### Components

```
teagarden serve --bind 127.0.0.1:8080
  |
  +-- AppState (Arc<AppStateInner>)
  |     +-- SystemService
  |     +-- VolumeService
  |     +-- AuthService
  |     +-- SessionManager      (open volume sessions with live keys)
  |     +-- DeadmanService      (deadman switch lifecycle)
  |     +-- AuthRateLimiter     (10 volume-open attempts / 60s)
  |
  +-- Middleware Stack
  |     +-- CorsLayer (localhost origins only, NOT permissive)
  |     +-- TraceLayer (tower-http)
  |     +-- request_logger (custom)
  |
  +-- Router (/api/v1)
        +-- /status, /version        -> system handlers
        +-- /auth/*                   -> auth handlers
        +-- /volumes/*                -> volume handlers
        +-- /shares/*                 -> sharing handlers
        +-- /deadman/*                -> deadman handlers
```

### Request Flow

1. Request enters via axum listener
2. CORS layer applies a restrictive allow-list: only
   `http://localhost:3000`, `http://localhost:8080`, `http://127.0.0.1:3000`
   and `http://127.0.0.1:8080` are accepted origins
   (`teagarden-api/src/server/mod.rs`)
3. TraceLayer logs request/response at tower-http level
4. Custom `request_logger` middleware logs method, path, and timing
5. Router dispatches to handler based on method + path
6. Handler extracts `State<AppState>` and request body/params
7. Handler delegates to the appropriate service layer
8. Errors are converted via `IntoResponse` to structured JSON

### Error Handling

Every error type across all crates implements a `suggestion()` method that returns a user-facing recovery hint. The API layer's `ApiError` additionally implements:

- `status_code()` — maps to HTTP status (400, 401, 404, 409, 500, 503)
- `error_code()` — machine-readable code string (e.g. `"VOLUME_NOT_FOUND"`)
- `IntoResponse` — serializes to `{ error, code, suggestion }` JSON

CLI commands use helper functions (`core_err`, `telegram_err`, `api_err`, etc.) that format errors with their suggestions for terminal display.

## Security Properties

1. **Confidentiality**: All data encrypted with XChaCha20-Poly1305 before leaving the device
2. **Integrity**: Every block includes AEAD authentication tags; BLAKE3 content hashes verify dedup
3. **Authenticity**: AAD binding prevents block reuse across contexts (different inodes, volumes)
4. **Epoch separation**: Rotation re-encrypts data under a deterministically
   derived epoch key and deletes old remote ciphertext. It limits an individual
   epoch-key leak, but is not forward secrecy from root/data-key compromise.
5. **Post-quantum sharing**: ML-KEM-768 (FIPS 203) wraps the volume hierarchy root in exported grant artifacts. This is an ML-KEM-only construction, not a classical/post-quantum hybrid, and it does not change the symmetric volume-data cipher
6. **Schema-name privacy**: Logical table, column, and index names are keyed and
   not recoverable without Kschema; SQLite layout, row counts, and other
   operational shape remain observable to a local database reader
7. **Key separation**: HKDF ensures compromise of one key doesn't compromise others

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
