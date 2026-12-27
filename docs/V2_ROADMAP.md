# teagarden v2 Roadmap

Design plans for the next major version. Each section states the goal, the
current state, a concrete design, the phases, and the main risks. These are
plans, not commitments — sequencing and scope will shift as work lands.

Headline themes for v2:

1. **Throughput** — improve Telegram-limited single-account throughput with a pool of
   parallel transport workers (automatic upload/download bots).
2. **Manageability** — a real portal management UI (users, volumes, shares,
   settings) and working observability (metrics wiring + graphing).
3. **Interop** — finish the S3 surface (ListObjectsV2 pagination, Range).
4. **Multi-device** — concurrent access from several devices with conflict
   resolution.
5. **Crypto hardening** — close the T7 block-substitution residual risk.

---

## 0. Security hardening: resolving T7 (block substitution / rollback)

**Recommended resolution. Do this first — it gates the multi-device work, which
widens the transport trust surface.**

### The constraint

File-content blocks are sealed with a *constant* AAD (`block-v1`) on purpose:
CABS deduplicates blocks by content, so one ciphertext is referenced from many
`(inode, offset)` locations and must decrypt at all of them. You therefore
**cannot** bind `inode:offset` into the block AAD without breaking dedup. Today
the only substitution defense is the per-block `ciphertext_sha256` /
`plaintext_sha256` records in the metadata store, and that check is *fail-open*
(skipped when the record is missing or all-zero).

### Three-part fix, in order of cost/value

1. **Make hash verification fail-closed (cheap, non-format-breaking — do now).**
   In `download_block` (`crates/teagarden-fuse/src/fs.rs`), require a non-zero
   `ciphertext_sha256` and `plaintext_sha256` for every block and refuse to
   serve a block whose record is missing or zero. New volumes always record
   these hashes, so the only fallout is legacy zero-hash blocks — handle with a
   one-time backfill pass (`volume verify --backfill-hashes`) or a per-volume
   `integrity_required` flag that defaults on for volumes created at v2+.

   **Status (DONE, v0.4.0):** implemented as `VolumeConfig.require_block_integrity`
   (default on for v0.3.0+ volumes). `download_block` refuses a missing/zero-hash
   record; the FUSE read maps the refusal to `EIO` (not silent truncation); the
   flag is HMAC-covered and wired on both the CLI and API mount paths; the cache
   path re-verifies on hit under fail-closed. The audit also caught and fixed a
   pre-existing CRITICAL: `key rotate` left `ciphertext_sha256` stale (now refreshed).

   **Part 1 closeout items (not blocking, tracked):**
   - *Forward-only rotation repair.* The rotation fix is forward-only: blocks
     rotated under ≤v0.3.0 retain a stale `ciphertext_sha256` and would read as
     EIO (fail-closed) / empty (legacy). Blast radius is effectively zero (v0.3.0
     was just cut; test volumes were cleared; v0.4.0 ships the fix together with
     fail-closed). The complete repair is a `volume verify --repair` that
     re-downloads each block, recomputes `ciphertext_sha256`, and updates the
     record — recommended before relying on fail-closed for any volume rotated
     earlier.
   - *`rotate()` integration test.* The store primitive and an end-to-end
     re-encrypt→read are tested, but `rotate()`'s own orchestration (marker
     threading, resume) needs a transport-injection seam + a `MockTransport`
     integration test for full production-path coverage.
   - *Cache re-verify cost.* Under fail-closed, every cache hit now does a store
     lookup + full-plaintext SHA-256 — an intentional integrity-over-speed
     tradeoff that adds latency on large blocks.

2. **Bind block identity into the AAD on a new block format (`block-v2`).** The
   AAD does not need the *location*, but it can include the block's *intrinsic*
   identity: `AAD = "block-v2" || epoch || block_id`, where
   `block_id = BLAKE3_keyed(K_blocks_epoch, plaintext)`. This is identical for
   every reference (dedup preserved) yet now the AEAD tag cryptographically binds
   the ciphertext to its content identity and epoch. An attacker who swaps in a
   different real block presents a ciphertext whose expected AAD (the `block_id`
   the metadata says should be there) does not match the one it was sealed with,
   so AEAD authentication fails — substitution is caught at the cipher layer,
   independent of the metadata hash records.

   **Status (DONE for new volumes, v0.4.1):** implemented via a per-volume
   *epoch threshold* `VolumeConfig.block_v2_from_epoch` (`crate::block::aad`): a
   block whose epoch is `>=` the threshold uses the block-v2 AAD. New volumes set
   `Some(0)` → every block is block-v2 from creation; legacy volumes leave it
   `None` → block-v1 (HMAC-compatible via `skip_serializing_if`). All five AAD
   sites (fuse encrypt ×2, fuse decrypt, rotation decrypt+encrypt) select the AAD
   from `(block.epoch, threshold)`. **WRITE-ONCE invariant** (the threshold may
   only be set above every existing block's epoch) is documented and guarded by
   `validate_block_v2_threshold`. A substitution-rejected test proves the cipher
   layer refuses a ciphertext served under the wrong `block_id`.

   The block-v1 → block-v2 **upgrade of existing volumes** would set the threshold
   during a rotation; with the rotation overhaul now shipped (§0a) it is
   **unblocked**, though the upgrade pass itself is not yet wired. New volumes
   already get block-v2, so this only affects pre-v0.4.1 volumes.

### 0a. Rotation overhaul (**DONE / SHIPPED** — `key rotate` is re-enabled)

`key rotate` is enabled and works. The block-v2 audit had confirmed it was broken
in three independent, pre-existing ways that would **destroy access to rotated
files**, so as of v0.4.1 the command was guarded to **refuse to run** (fail-safe)
until those were fixed. They are now fixed and the command is re-enabled. The
original defects and how each was resolved:

1. **Manifests are never rewritten (CRITICAL) — RESOLVED.** Rotation re-encrypts
   blocks and advances the `blocks` table epoch/message_id, but every
   `FileManifest` kept the stale `BlockPointer` (`epoch`, `message_id`), so reads
   hit deleted messages and the wrong epoch key/AAD. **Fix taken:** rather than
   rewrite every manifest, the read path (`CryptFs::download_block`) now resolves
   each block's *current* location (`message_id`, `epoch`) from the metadata store,
   treating the manifest's embedded pointer as a fallback. A file whose manifest
   still carries pre-rotation pointers therefore reads back correctly, so no
   manifest rewrite is needed.
2. **`config_integrity` is not re-signed (HIGH) — RESOLVED.** Rotation wrote
   `volume.json` with the new `current_epoch` but never recomputed the config HMAC
   (which covers `current_epoch`), so the next open failed the fatal integrity
   check. **Fix taken:** the epoch advance is persisted through the reusable
   `manager::save_config_resealed`, which recomputes the HMAC so the volume still
   opens.
3. **CLI mount epoch (fixed in v0.4.1) — RESOLVED.** The CLI mount calls
   `.with_epoch(current_epoch)` like the API path; previously CLI writes always
   ran at epoch 0.

Rotation **requires Telegram connectivity** (it downloads and re-uploads every
block); if it cannot connect it refuses and leaves the epoch untouched, so no data
is modified. The work is **two-phase and resumable** via a `RotationMarker`
checkpoint — an interrupted run never advances the epoch and can be re-run to
completion. The fix is **forward-only**: volumes created or rotated under very old
versions (≤ v0.3.0) are not a supported migration target and may not rotate
cleanly — create a fresh volume if needed.

This also unblocks the block-v1 → block-v2 upgrade (§0 part 2), which would set the
threshold during a rotation.

**Remaining follow-ups (the only open items):**
- *Publish a fresh metadata snapshot after rotation.* Rotation mutates the local
  metadata store (new message_ids/epochs) but does not itself publish a new
  anti-rollback snapshot — the next mount does. Until then a previously-published
  snapshot could, on an explicit `restore`, reinstate the pre-rotation (now
  deleted) block locations. Single-user / deliberate-restore makes this low risk;
  a rotate-then-publish step would close it.
- *Full end-to-end `rotate()` orchestration integration test.* The store primitive
  and a re-encrypt→read are tested, but `rotate()`'s own orchestration (marker
  threading, resume) still needs a transport-injection seam + a `MockTransport`
  integration test for full production-path coverage.

3. **Snapshot anti-rollback (done, v0.4.2).** The metadata snapshot published to
   the channel on unmount embeds a monotonic `metadata_version` inside the AEAD
   plaintext (`metadata-snapshot-v2`), and the same version is recorded under the
   `config_integrity` HMAC. `teagarden volume restore` fetches, authenticates, and
   **refuses any snapshot older than the locally-known version** before atomically
   swapping the DB; it raises the HMAC-covered floor *before* the swap so a crash
   mid-restore fails closed. `volume mount` auto-reconciles the same way when the
   local DB is missing/empty (disaster recovery), never clobbering an intact DB.
   This closes residual gap (b) from part 1 (a malicious recovery snapshot can no
   longer downgrade integrity). **Residual:** a same-version replay is possible
   after a post-publish persist failure (crash or otherwise), and a transport
   attacker can hold that window open by suppressing uploads — see THREAT_MODEL.md
   T7. Fully closed by the §5 signed log.

   **Whole-volume anti-rollback (with multi-device, §5).** The stronger property —
   binding a monotonic counter into an append-only, signed sync log so the *entire*
   volume cannot be rolled to an earlier internally-consistent state (and the
   crash-window above is closed) — falls out of the multi-device DAG log and is
   done alongside it.

**Acceptance:** a tampered/substituted/rolled-back block is rejected at read
time without relying on the fail-open metadata check; `block-v2` volumes detect
substitution at the AEAD layer; THREAT_MODEL.md T7 downgraded from residual risk
to mitigated.

---

## 1. Automatic upload/download bot creation (throughput via a worker pool)

**Goal:** raise aggregate throughput above the measured single-account baseline by
sharding transfers across a pool of Telegram transport workers, with low-friction
provisioning.

**Current state:** one transport (one bot/account), one channel; `teagarden bot`
is an unrelated RBAC command interface, not a transport pool.

**Reality check:** Telegram bot *creation* via BotFather is interactive and
cannot be fully automated through the Bot API. "Automatic creation" therefore
means a **guided provisioning wizard** plus **automatic registration and load
balancing** of the resulting workers — not headless account minting.

**Design:**

- **`BotPool` transport** implementing the existing `BlockTransport` trait,
  wrapping N workers (each a bot token or MTProto user session, each with its own
  channel or a shared channel). Upload assigns each block to a worker by a
  load-balancing policy; download routes by the stored worker id.
- **Block locator extension:** today a block records `message_id`; extend the
  store record to `(worker_id, channel_id, message_id)` so downloads find the
  right worker. Backward compatible (single-worker volumes use worker 0).
- **Load balancer:** least-loaded / round-robin with per-worker token-bucket
  rate tracking, `FLOOD_WAIT` backoff, health checks, and automatic failover to
  a healthy worker (with re-upload on the failover worker if a block's worker is
  permanently dead).
- **Provisioning wizard:** `teagarden bot provision` walks the user through
  BotFather (or MTProto login), captures tokens/sessions, creates/links a channel
  per worker, and writes a `workers.toml`. `teagarden bot pool status` shows
  per-worker health and throughput.
- **Throughput target:** ~N× single-worker for large transfers, bounded by per-
  account FLOOD limits and the client's bandwidth.

**Phases:** (1) `BotPool` + multi-worker locator + round-robin (static worker
list). (2) Provisioning wizard + health/failover. (3) Adaptive least-loaded
balancing + premium-account awareness.

**Risks:** Telegram ToS around multi-account automation; FLOOD_WAIT storms;
channel/message-id management; making downloads resilient when a worker is lost.

---

## 2. Portal management UI (full configurability)

**Goal:** manage the whole deployment from the portal — users, volumes, shares,
settings, and activity — not just browse files.

**Current state:** portal does file browsing, WebDAV, RBAC, magic-link auth, and
signed shares. It lacks user management, volume management, a settings surface,
and the SPA links a dead `/admin`. `UserStore` lacks `delete_user`, `set_role`,
password reset, and email update.

**Design:**

- **Admin REST API** (Owner/Admin-gated, every action audit-logged):
  - `GET/POST/PATCH/DELETE /api/admin/users` — create, list, delete, change role,
    reset password, update email.
  - `GET /api/admin/volumes`, mount/unmount/create/delete proxied to the daemon.
  - `GET /api/admin/shares` + `DELETE /api/admin/shares/:id` — list and revoke
    (reuse the existing sharing service).
  - `GET/PUT /api/admin/settings` — SMTP, base URL, session/secret policy,
    persisted to the data dir (today these are CLI-only).
  - `GET /api/admin/activity` and `/api/admin/metrics` — feeds §3.
- **`UserStore`** gains `delete_user`, `set_role`, `reset_password`,
  `update_email` (the missing methods).
- **SPA admin panel** behind the (currently dead) `/admin` route: users table,
  volumes view, shares with one-click revoke, a settings form, and an activity /
  metrics dashboard (charts from §3).
- **Config-via-portal:** settings editable in the UI and persisted, so a
  production deployment no longer needs to edit CLI flags or Rust source.

**Phases:** (1) user-management API + UI. (2) shares list/revoke UI + settings.
(3) volume management. (4) metrics/activity dashboard (with §3).

**Risks:** the portal becomes a higher-value target — admin endpoints need
strict RBAC, CSRF protection on state-changing routes, and rate limiting; keep
secrets out of any settings GET response.

---

## 3. Metrics graphing + time-series wiring

**Goal:** make observability real — counters populated from the hot paths, a
24h+ time series, and graphs.

**Current state:** `teagarden-metrics` has a registry and a 1-minute / 24h
`RingBuffer`, but nothing pushes samples and most counters are never incremented;
no graphing. (`/metrics` and `/stats` exist but read ~zero.)

**Design:**

- **Instrument the hot paths:** increment registry counters/gauges/histograms at
  the call sites — transport bytes up/down, transfer latency, errors, `FLOOD_WAIT`
  count; FUSE op counts; cache hit/miss; dedup ratio; block/file counts; storage
  bytes; deadman state. Thread the registry handle (or a global) into
  `teagarden-store`, `-telegram`, `-fuse`.
- **Periodic sampler:** a background task that snapshots `StorageStats` into the
  `RingBuffer` every minute (the ring exists; only the producer is missing).
- **Time-series endpoint:** `GET /stats/series?metric=...&since=...` returns the
  ring samples as JSON for charting.
- **Persistence (optional):** flush the ring to disk so history survives a
  restart (today it is purely in-memory).
- **Graphing, two tiers:** (a) keep `/metrics` for external Prometheus/Grafana
  (document a starter dashboard); (b) a lightweight in-portal dashboard rendering
  `/stats/series` — throughput sparklines, storage-growth and dedup charts —
  delivered as part of §2's admin panel.

**Phases:** (1) instrument transport + store + sampler so `/metrics` and `/stats`
are real. (2) `/stats/series` + portal charts. (3) optional on-disk history +
Grafana dashboard JSON.

**Risks:** instrumentation overhead on hot paths (use atomics/lock-free
counters); cardinality of per-file download counters (cap/aggregate).

---

## 4. S3 ListObjectsV2 pagination, delimiter, and Range

**Goal:** complete the S3 surface so `aws s3 sync`, `rclone`, and SDKs work
against large buckets. This is the most self-contained item — a good first
v2 deliverable.

**Current state:** ListObjectsV2 ignores `delimiter` / `max-keys` /
`continuation-token` and always returns `IsTruncated=false`; GetObject ignores
`Range`. (See S3_COMPATIBILITY.md.)

**Design (in `teagarden-s3`):**

- Parse `prefix`, `delimiter`, `max-keys` (default 1000, hard cap), `start-after`,
  `continuation-token`, `encoding-type` into `BucketQueryParams`.
- **Deterministic order:** sort keys lexicographically so continuation tokens are
  stable; the token is an opaque base64 of the last-returned key.
- **Pagination:** return up to `max-keys` entries; when more remain set
  `IsTruncated=true` and `NextContinuationToken`. First pass: sort-and-slice in
  `LocalFsVolumeHandle::list_objects` (O(n) per page — fine for moderate
  volumes); revisit with a streaming cursor if needed.
- **Delimiter:** roll keys sharing a prefix up to `delimiter` into
  `CommonPrefixes`; count them against `max-keys`.
- **GetObject Range:** parse `Range: bytes=a-b`, return `206 Partial Content`
  with `Content-Range`; add a ranged read to the volume handle so it reads only
  the requested span instead of the whole object.
- Mark all of the above Supported in S3_COMPATIBILITY.md and add tests against
  the `aws` CLI and `rclone`.

**Phases:** (1) max-keys + continuation-token + ordering. (2) delimiter /
CommonPrefixes. (3) GetObject Range. (4) tool-interop tests.

**Risks:** continuation-token stability under concurrent writes; correct
CommonPrefixes counting; large-bucket memory (move to streaming if it bites).

---

## 5. Metadata journal (durability) → multi-device sync

**v0.4.3 priority — metadata durability journal (the orphan fix).** Today blocks
upload to Telegram synchronously on every flush, but the *metadata* (SQLite: the
block→file mapping, manifests, inodes) is only local, snapshotted just at unmount.
A crash/disconnect before that snapshot leaves the blocks durable in the channel
but **orphaned** — the map to reconstruct them lives only in the lost local DB.

The fix (user directive, 2026-06-16): **the metadata delta is published with the
same write transaction that uploads the block(s).** On each transaction boundary
(file release/fsync), append a small encrypted, versioned, authenticated metadata
delta to the channel alongside the block uploads; recovery = last full snapshot +
replay deltas in order. A periodic full-snapshot compaction bounds replay length.
This is the *same* append-only signed log that multi-device needs, so the two are
built as one mechanism: durability first (single-writer), then concurrent writers.

It also strengthens anti-rollback: once every metadata version has a unique
authenticated identity in the log (not a reusable counter), the same-version
replay residual of §0 part 3 (v0.4.2) is fully closed, and `volume mount`
auto-reconcile can safely adopt a strictly-newer channel state (multi-device),
not just the missing/empty-DB case it handles in v0.4.2.

**v0.4.3 build gate (advisor-reviewed 2026-06-16):**
- **Ordering invariant (three-way, generalizes the v0.4.2 floor-first fix):** per
  transaction — `BEGIN IMMEDIATE` → mutate (session records changeset) → capture
  changeset → publish `delta(seq=N, parent=prev_msg_id)` to channel → persist
  HMAC HEAD `{seq:N, msg_id}` via `save_config_resealed` **before** `COMMIT`. Every
  crash leaves the floor *ahead of* or level with local, never behind (no silent
  rollback). Publish-fail → rollback + EIO (matches today's block-flush-fail).
- **Payload = SQLite session changeset** (enable rusqlite `session`). **Gate item
  still open:** a 15-line spike must confirm the bundled build compiles `session`
  (needs `SQLITE_ENABLE_SESSION` + `SQLITE_ENABLE_PREUPDATE_HOOK`) and round-trips.
- **PK precondition (checked ✓ with one caveat):** `sqlite3session_attach` silently
  omits PK-less tables. All write-path tables (`volume`, `inodes`, `blocks`,
  manifest-versions, dirents) have a PK. **`path_policies` has NO primary key**
  (migrations.rs ~129) — it is not currently written on the FUSE path, but it MUST
  get a PK (e.g. on `pattern`) before it is ever wired to writes, or its changes
  would be silently dropped from the journal. Fix as a v0.4.3 prerequisite.
- **Recovery (single-device) = full deterministic rebuild:** decrypt last snapshot
  → apply deltas `snapshot+1..HEAD` in seq order into a fresh DB → `restore_db_
  atomically` (reuses the audited v0.4.2 swap). No incremental/idempotent replay,
  no conflict handling — that is v0.4.4 (multi-device).
- **Fail-closed replay (truncation defense):** refuse to mount unless the channel
  presents an authenticated, contiguous delta chain up to ≥ the HMAC HEAD seq
  (generalize `check_not_rolled_back` from a scalar to a chain; test truncation).
- **Verify before designing recovery:** confirm grammers can list channel history
  since a message-id (ranged fetch) vs. a serial parent-walk (one round-trip per
  delta). Affects recovery performance, not correctness.

**Goal:** safely use one volume from several devices, with history and conflict
resolution — built on the durability journal above.

**Current state:** not implemented. Persistent manifest history, `volume history`
/ `volume diff` / journaled `volume revert`, and the per-write metadata journal
now exist, but there is no device registry, signed event protocol, replay loop,
conflict resolution, or multi-device deletion protocol. The current
`MULTI_DEVICE_SYNC_SPEC.md` is a release boundary and security-requirements
document, not a finished wire-protocol design. Writes assume a single device.

**Design:**

- **Append-only commit log on a Telegram channel:** each device appends a signed
  manifest-commit entry forming a DAG; a commit references its parent(s) and the
  metadata snapshot (or a merkle digest of it). Concurrent edits create a fork
  (two children of one parent).
- **Persist manifest history + GC** (closes the Phase 4 gap): retain prior
  manifest versions so `history` / `diff` / `revert` are real and merges have
  common ancestors; add `volume gc` to reclaim orphaned blocks/manifests.
- **Conflict resolution:** content-addressed blocks never conflict at the block
  layer. At the file layer, default to last-writer-wins (timestamp + device-id
  tiebreak) with Dropbox-style conflict copies
  (`name (conflict from <device>).ext`); directories merge as a union of entries.
- **Sync protocol:** on mount and on a timer, fetch log entries since local HEAD,
  fast-forward or merge forks into a new merge commit, and publish it.
- **Identity & anti-rollback:** all devices share the volume key (via the
  existing ML-KEM invite); each device has its own signing key for log entries.
  The append-only, signed, monotonic log gives whole-volume anti-rollback (ties
  to §0 part 3) — a transport attacker cannot silently hide or reorder commits.

**Phases:** (0, **v0.4.3 — DONE**) **metadata durability journal** —
per-transaction encrypted+versioned deltas (SQLite session changesets) published
with the write before the local commit, an HMAC'd self-contained HEAD floor,
snapshot compaction at unmount, and deterministic replay-on-recovery
(`recover_from_head` → `rebuild_db_from_journal`); fixes the orphaned-drive gap,
lays the append-only log, and closes the v0.4.2 same-version replay residual.
(1) persist manifest history + `gc` (also unblocks `revert`). (2) single-writer /
multi-reader (devices observe each other's commits, no concurrent write).
(3) concurrent write + LWW conflict copies. (4) richer three-way merge.

**Risks:** the hardest correctness surface in the project — fork/merge bugs risk
data loss; needs an extensive property-test and fuzzing suite; depends on §0
(T7) being closed first since multi-device widens the transport trust surface.

---

## 6. Overlay / passthrough filesystem mode

**Goal:** let teagarden present a *merged* view over an existing local directory —
existing files visible immediately, new writes/modifications transparently
encrypted and pushed to Telegram — so a user can adopt teagarden over an existing
tree without a bulk re-upload, and keep a fast local working copy.

**Current state:** teagarden mounts a standalone encrypted volume; there is no
overlay/union/passthrough mode (verified — no `overlay`/`lowerdir`/`copy-up`
code exists).

**Design** — two related sub-modes:

- **Overlay (copy-on-write), `--lower <dir>`:** the FUSE mount composes an
  encrypted teagarden *upper* (Telegram-backed) over a local read-only *lower*
  directory, with overlayfs-style semantics:
  - *Read:* serve from the upper if present, else fall through to the lower.
  - *Write/modify:* copy-up — on first write to a lower file, read it, encrypt it
    into the upper, then apply the write there; new files go straight to the
    upper.
  - *Delete/rename:* whiteout markers and opaque-dir handling in the upper to
    hide lower entries.
- **Passthrough / transparent-encrypt:** a simpler mode that mirrors a local
  working directory 1:1, serving reads from the fast local copy while writing an
  encrypted copy through to Telegram as durable backing (write-through cloud
  cache). Useful as an encrypted, cloud-backed working directory.

**Phases:** (1) read-through overlay (lower visible, upper captures writes).
(2) full copy-up-on-write + whiteouts/opaque dirs. (3) passthrough mode with a
local working cache and background sync.

**Risks:** overlay semantics are subtle (whiteouts, opaque directories, cross-
layer rename); the lower directory is **plaintext** — the trust boundary must be
explicit and copy-up must encrypt before the upper persists; interaction with
CABS dedup (lower files are not content-addressed until copied up).

## 7. Distribution: crates.io, Homebrew, and prebuilt binaries

**Goal:** install via `cargo install teagarden-cli`, `brew install teagarden`, and
signed prebuilt release binaries — beyond the existing `scripts/install.sh`.

**Current state:** install is via `scripts/install.{sh,ps1}` (which download
release artifacts) and `cargo build`. Not on crates.io; no Homebrew formula; and
**no release-artifact CI job yet** (the install scripts reference artifacts
nothing currently produces).

**Design:**

- **Prebuilt-binary CI (prerequisite for the rest):** a tag-triggered job that
  builds Linux `x86_64`/`aarch64` and macOS `arm64`/`x86_64` binaries plus
  `checksums-sha256.txt`, attached to the GitHub release. Unblocks both
  `install.sh` and a Homebrew binary formula.
- **Homebrew:** a tap repo `arf-io/homebrew-teagarden` with a formula that points
  at the release tarball + sha256 (binary formula) or builds from source.
  `brew install arf-io/teagarden/teagarden`.
- **crates.io:** publish at least `teagarden-cli` and its dependency crates.
  Requires: per-crate `description`/`license`/`repository` metadata (mostly
  present); internal deps must carry a `version` (not path-only) for the published
  set; a publish order (leaf crates first); and a `cargo publish --dry-run` gate
  in CI. Then `cargo install teagarden-cli` works. **Publishing is irreversible
  (yank-only) and needs the maintainer's crates.io token** — done by a human on a
  tag, not automatically.

**Phases:** (1) release-artifact CI. (2) Homebrew tap + formula. (3) crates.io
`--dry-run` gate, then maintainer-run publish on tag.

**Risks:** crates.io publishing is irreversible; path-deps must become versioned;
the 26-member workspace needs an explicit public-vs-internal split; FUSE/WinFsp
native deps may complicate `cargo install` on some platforms (document
prerequisites).

---

## Suggested sequencing

1. **§0 part 1** (fail-closed hashes) and **§4** (S3 pagination) — small, high
   value, unblock trust and interop.
2. **§3** (metrics wiring) then **§2** (portal management UI, which consumes the
   metrics) — manageability.
3. **§1** (worker pool) — throughput, independent track.
4. **§0 part 2** (`block-v2` AAD via key rotation) and **§5** (multi-device) —
   the deepest changes, done last and together, since multi-device depends on
   both the crypto hardening and persisted manifest history.

## Build order and version cadence

This roadmap is being built feature-by-feature, each sealed (green → adversarial
audit → fix → tag → merge → GitHub release). Shipped so far: **v0.3.0** S3
ListObjectsV2 pagination, **v0.4.0** T7 part 1 (fail-closed integrity), **v0.4.1**
T7 part 2 (block-v2 AAD; `key rotate` fail-safe), **v0.4.2** T7 part 3 (snapshot
anti-rollback + `volume restore`), **v0.4.3** metadata durability journal
(per-write deltas; orphan fix; closes the v0.4.2 same-version residual), **v0.4.4**
write-path correctness (`inode.size`-authoritative truncate + read-modify-write
seeding; closes two pre-existing data-loss bugs the journal audit surfaced),
**v0.4.5** persisted manifest history (durable per-version archive; real
`history`/`diff`; the substrate for the rest of §5), **v0.4.6** CI/E2E hardening +
dependency security (repaired CI; real-mount E2E harness; fuser/lz4_flex advisory
fixes), **v0.4.7** write-path truncate-grow reconciliation (the manifest never
exceeds `inode.size`; fixes the shrink-then-grow stale-byte resurrection the harness
found), **v0.4.8** `volume revert` + the offline journaled-mutation substrate
(restore a file to a prior version in place without mounting; adds the `VolumeLock`
cross-process single-writer backstop; GC deferred), **v0.4.9** NFS server-loop
DoS/CPU-runaway hardening + real-application data E2E (first consolidation release:
read/write idle timeouts, connection cap, fragment + accept-spin guards; a hand-rolled
NFSv3 client round-trip + a RED-confirmed red-team matrix), **v0.4.10** iSCSI
server-loop hardening (same raw-TCP class: per-PDU read/write idle timeouts, connection
cap, accept backoff, Data-Out no-progress guard; red-team matrix RED-confirmed),
**v0.4.11** light-client hardening (NZB premature-EOF 100%-CPU spin + unbounded line
buffering + NNTP socket timeouts; bot reqwest connect/request timeouts), **v0.4.12**
portal + web GUI streaming file transfers (no whole-file buffering / no 2 GiB cap;
atomic temp+rename uploads; Content-Length from the open handle) + bcrypt-off-the-worker
+ constant-time login + global concurrency limit.

Remaining order and target versions (patch bumps, with the **Portal management
UI** earning the one minor bump to **0.5.0**, after which patch cadence resumes
toward a complete, solid v2):

| Next | Feature | Version |
|------|---------|---------|
| ✓ | §0 part 3 / §5 prerequisite — **anti-rollback + restore + auto-reconcile** | 0.4.2 |
| ✓ | §5 phase 0 — **metadata durability journal** (per-write deltas; orphan fix; multi-device foundation) | 0.4.3 |
| ✓ | **write-path correctness** (pre-existing data-loss bugs: partial-overwrite drops tail; truncate/`O_TRUNC` not authoritative) — read-modify-write seeding + truncate reconciliation + O_TRUNC, own test matrix + audit | 0.4.4 |
| ✓ | §5 phase 1a — **persisted manifest history** (durable per-version archive; real `history`/`diff`; recycled-inode fix) — the substrate the later phases build on | 0.4.5 |
| ✓ | **CI/E2E hardening + dependency security** — repaired the (silently broken since ~0.4.3) CI; real-mount E2E harness (kernel↔FUSE↔CryptFs via genuine syscalls, watchdog-guarded) + `e2e-mount` CI job; fuser 0.14→0.16 (RUSTSEC-2021-0154), lz4_flex (RUSTSEC-2026-0041) | 0.4.6 |
| ✓ | **write-path: truncate-grow reconciliation** — fix the shrink-then-grow stale-byte resurrection the real-mount harness found. Invariant: a committed manifest never describes more than `inode.size`; reconcile to `cut = min(s, old_size)` on every size change (shrink → materialize; grow-with-torn-manifest → metadata pointer-trim). Two-round audit | 0.4.7 |
| ✓ | §5 phase 1b (revert half) — **`volume revert` + the offline journaled-mutation substrate** — restore a file to a prior version in place (append-only, history preserved) via a transient journaled mount, NOT a FUSE mount. Adds `VolumeLock` (cross-process single-writer backstop) held by mount/revert/restore. 5-lens audit | 0.4.8 |
| ✓ | **Consolidation — NFS server-loop DoS/CPU-runaway hardening + real-app E2E** — read/write idle timeouts, connection cap, fragment-flood + accept-spin guards; hand-rolled NFSv3 client data round-trip + red-team matrix (RED-confirmed). First of the consolidation phase (per-surface coverage sweep across the shipped gateways) | 0.4.9 |
| ✓ | **Consolidation — iSCSI server-loop hardening** (same raw-TCP class) — per-PDU read/write idle timeouts, connection cap, accept backoff (a single accept error no longer tears down the target), Data-Out no-progress guard; red-team matrix (RED-confirmed). Lean audit caught + fixed a per-command-vs-per-PDU timeout regression | 0.4.10 |
| ✓ | **Consolidation — light-client hardening (NZB + bot)** — fixes a 100%-CPU runaway (NZB premature-EOF spin) + unbounded line buffering + missing NNTP socket timeouts; bounds the bot's reqwest clients (connect + request timeouts). RED-confirmed CPU-spin + line-cap tests | 0.4.11 |
| ✓ | **Consolidation — portal + web GUI: streaming file transfers + auth/DoS hardening** — uploads/downloads now STREAM (no whole-file buffering, no 2 GiB cap; atomic temp+rename so a failed upload can't destroy the prior object; Content-Length from the open handle); bcrypt off the async worker + constant-time; global concurrency limit. Found by the user pushing back on the 2 GiB buffering | 0.4.12 |
| ✓ | **Consolidation — S3 gateway streaming GET + single PUT** — extends the no-whole-object-buffering work to S3 (GetObject + single PutObject stream; PutObject is atomic via the shared temp+rename helper) | 0.4.13 |
| ✓ | **Consolidation — HTTP limits re-thought for the multi-bot pool** — concurrency cap made generous + configurable (`TEAGARDEN_HTTP_MAX_CONCURRENT`, default 1024) so it can't bottleneck an N-bot deployment; per-frame IDLE body timeouts (slowloris fix that never cuts a progressing transfer; `TEAGARDEN_HTTP_BODY_IDLE_SECS`, default 300 s) | 0.4.14 |
| ✓ | **Consolidation — MCP real-transport in-app test** — a real rmcp client drives the real server over a real transport (initialize handshake + tools/list dispatch); closes the MCP "in-app test of every surface" gap (v0.4.9–v0.4.15). _Correction: v0.4.15 framed this as "every delivered surface has a real-application test"; v0.5.0 found that overstated — the portal browse SPA was never auth-wired (its only test covered the unauth-rejected path), so its authenticated happy-path was untested and the UI was non-functional. v0.5.0 closes that gap._ | 0.4.15 |
| ✓ | **v0.5.0 — Portal management UI** — the one minor bump. (1) FIXED the shipped-but-broken portal browse UI (login modal + Bearer injection + `?access_token=` download auth on safe methods only); (2) ADDED the admin management surface (`/admin` + `/api/admin/*`, Admin-only): user CRUD, role assignment, password reset, session list/revoke, last-admin lock-out guards; (3) `GET /auth/me`. Red-teamed (Viewer/Editor lockout, self-escalation block, last-admin guard) + independent adversarial review (no defects). Closes the portal real-application-test gap | **0.5.0** |
| | Residual polish (post-0.5.0): S3 multipart streaming, iSCSI happy-path E2E, FUSE read-ahead, Mac FileProvider repositioning, 4-audience docs + `missing_docs` | later |
| → | §5 phase 1b (GC half) — **GC** (reclaim orphaned blocks/messages) — deferred: block-GC is gated on a snapshot-GC that does not yet exist; lands with the snapshot-retention design | later patch |
| | **single-writer hardening** — every daemon surface (API/portal/fuse-t) acquires the shared `VolumeLock`; closes the macOS-API-mount residual from the 0.4.8 audit | later patch |
| | §5 phases 2–4 — **multi-device sync** (multi-reader → concurrent write + LWW conflict copies → three-way merge) | after consolidation |
| | §3 — **metrics + time-series wiring** | next patch |
| | §1 — **bot worker pool** | next patch |
| ✓ | §2 — **portal management UI** (shipped: auth-wired browse UI + admin user/session management) | **0.5.0** |
| ✓ | §0a — **rotation overhaul** (`key rotate` re-enabled: reads resolve a block's current location from the store so manifests need no rewrite; `config_integrity` re-sealed via `save_config_resealed` on epoch advance) | shipped |
| | §6 — overlay/passthrough fs, §7 — distribution | subsequent patch/minor bumps |
