# teagarden-dev Threat Model

`teagarden-dev` is the encrypted block device that stores its data as segments on
Telegram. This document is the security **contract** the implementation must
satisfy — it is written before the storage engine (phase P1) so the code has a
fixed target. It complements the filesystem-level [THREAT_MODEL.md](./THREAT_MODEL.md);
read that for the FUSE/API/MFA surface.

Positioning matters here: teagarden-dev is meant for **archival, non-critical
storage** (logs, camera footage, backups, media). The guarantees below are
built for that use, not for a bank ledger or a boot disk.

## What we trust, and what we don't

| Component | Trust |
|---|---|
| The local machine (RAM, the staging log, the local cache, the `DeviceHead` file) | **Trusted.** Same boundary as LUKS: if an attacker has your unlocked machine, the game is over. *Note: the persistent cache is nevertheless stored as AEAD **ciphertext**, never plaintext (`teagarden-dev/src/cache.rs`), so a stolen cache file alone does not yield data. That is defence in depth, not a trust-boundary change — the keys are on the same machine.* |
| The password (and any MFA factors) | **Trusted secret.** Everything derives from it. |
| Telegram (the network, the servers, anyone who compromises the account transport) | **Untrusted.** Sees ciphertext, sizes, and timing — never plaintext or keys. May also lose, reorder, delay, or (for an *active* attacker) replay/roll-back messages. |

Two adversary strengths are in scope, and the second is optional:

- **Passive / honest-but-curious (the default, always on).** Telegram — or anyone
  who reads the transport — tries to learn your data or tamper undetectably, but
  serves messages faithfully. **All guarantees below are mandatory against this
  attacker.**
- **Active / malicious-provider (opt-in, off by default).** Telegram deliberately
  serves *stale* state — e.g. an old checkpoint to a freshly-set-up machine — to
  roll your device back to a past version. Defending this needs an out-of-band
  freshness anchor and is a separate feature track (plan task P2.6). With the
  default configuration this attack is **out of scope** and must be documented as
  such, not silently assumed away.

## Mandatory guarantees (passive attacker)

**Confidentiality.** Every record is sealed with XChaCha20-Poly1305 under a key
derived from the password via the existing teagarden KDF, bound to the device.
Telegram stores only ciphertext plus AEAD overhead. Logical table/column names,
LBAs, and file contents never appear in the clear. Each physical write draws a
**fresh 192-bit random nonce** — never a per-LBA deterministic nonce — so
rewriting the same LBA can never reuse a nonce (the classic position-addressed
crypto trap).

**Wire opacity (segment format v2, M2e).** *Every byte* of an uploaded document is
AEAD ciphertext or keyed-MAC output — indistinguishable from random. There are **no
plaintext structural markers**: the segment header (magic, version, segment_id,
epoch, device_uuid), the per-record framing, and the footer (index offset/length,
tail magic) are all sealed; upload filenames are benign random names drawn from the
same grammar the teagarden block layer uses (`{hex}.{jpg,png,mp4,…}`, MIME
`application/octet-stream`). So an observer of the transport **cannot** fingerprint
the software, tell that a document is a block-device segment, link a device's
documents by a plaintext uuid, order segments by id, observe key-rotation epochs,
count records, or infer per-record block sizes. A teagarden-dev upload is byte- and
name-indistinguishable from an ordinary teagarden upload in the same forum topic.

**What remains observable (stated plainly, not assumed away).** The *shape* of
activity is not hidden: document **sizes** (segments cluster near the ~45 MiB bucket;
the `DeviceHead` checkpoint is a small doc bucketed to 4 KiB) and **upload timing /
count / order**. This is the same shape the teagarden sibling produces — a stream of
~45 MiB data documents plus occasional small metadata-snapshot documents (there, the
manifest; here, the head) — so the size mix is **not** a teagarden-dev-vs-teagarden or
block-device-vs-filesystem distinguisher; it only reveals "a Telegram-storage tool is
in use," when it writes, and roughly how much. The head's bucketed size still leaks a
coarse FTL-fragmentation class, and a small-doc upload signals a flush/checkpoint
barrier — matching the sibling's manifest cadence. Full traffic-analysis defense
(batching, cover traffic, uniform sizing) is an opt-in track, not a default guarantee.

**Key epochs (rotation) — scope of the guarantee.** Each record is sealed under a
*per-epoch* data key derived from the device data master (**HKDF-SHA256** over the
epoch number). Rotating the epoch advances to a fresh, independent key for new
writes while old-epoch records stay readable (a read re-derives the record's own
epoch key — no re-encryption). This limits blast radius **across epochs**:
disclosure of one epoch's derived key does not reveal another's. It is **not** a
re-key against **master** compromise — every epoch key is derivable from the data
master, so an attacker who obtains the master obtains all epochs. Rotation is a
hygiene/limiting control, not post-master-compromise recovery.

**Integrity / anti-tamper.** The record AAD is
`"tgdev-rec-v1" ‖ device_uuid ‖ epoch ‖ segment_id ‖ record_offset ‖ lba ‖ plain_len`
— the leading `RECORD_AAD_CONTEXT` domain-separation tag
(`teagarden-dev/src/sector_crypto.rs:25`) is part of the authenticated bytes, so an
independent implementation that omits it will fail to decrypt every record. A flipped bit, a truncated
record (the bound plaintext length no longer matches), or a
record **relocated** to a different LBA/segment/offset fails to decrypt —
fail-closed, no partial plaintext returned. The segment footer carries a keyed
MAC; the sealed superblock and `DeviceHead` are authenticated, so capacity,
epoch, and generation cannot be **forged** or edited.

They are **not** protected against **rollback**. The MAC/AEAD proves a blob was
written by this device, not that it is the newest one, and nothing outside the
blob anchors `generation`:

- Anyone who can write the device directory can put back an OLDER authentic
  `superblock` — reverting a resize or an epoch rotation — and `open()` accepts
  it.
- The `DeviceHead` AAD binds only a context label and the `device_uuid`, so
  **every head the device ever published stays a valid recovery input**.
  Whoever picks the head message id (the operator, a stale registry entry, or a
  provider that controls the channel) can recover an older prefix and silently
  lose everything after it.

Both are pinned by `superblock_and_head_rollback_are_accepted`
(`crates/teagarden-dev/src/device.rs`). Detecting either needs an externally
anchored generation (TPM counter, pinned head); none exists today.

**Anti-replay (within a live device).** The in-RAM FTL of the running device is
the freshness authority: a valid-but-stale *record* an attacker re-injects is
rejected because the FTL no longer points at it. This is the one property
content-addressing gave for free that a position-addressed device must rebuild
deliberately. It holds only for the live session. The FTL a device is
**opened or recovered with** comes from the local staging log or from a
`DeviceHead`, and neither is protected against being replaced by an older
authentic copy (see the rollback paragraph above).

**Crash recovery under an honest service.** A crash never yields a torn or
half-applied device. The local write-back **staging log** is fsync-durable
before a barrier acks; on restart the FTL is rebuilt from staging plus the cloud
segments up to the last **cloud-consistent watermark** — a FLUSH/FUA barrier for
which *every* preceding write is confirmed. Because uploads are asynchronous and
reordered, the cloud-recoverable point is always a barrier-consistent **prefix**,
never an arbitrary subset of writes (otherwise an overlay filesystem could replay
a committed journal over absent data — silent corruption). Recovery is
idempotent: reopening twice yields the identical FTL.

What makes that hold on a real disk (`crates/teagarden-dev/src/{staging,device,dirlock}.rs`):

- **Torn tails are trimmed, not just skipped.** Replay stops at the first
  incomplete or unauthenticated entry. `open()` truncates the log to that valid
  prefix (fsynced) before appending, so the next session's writes are never
  hidden behind the tear. An append that fails part-way (disk full) is cut back
  at once.
- **A failed fsync is sticky.** After a staging or catalog fsync fails, the
  kernel may report a *later* fsync as successful although the earlier data
  never reached disk. So the device enters a failed state: every later write,
  flush, checkpoint, gc and config change returns an error (EIO to an NBD
  client) until the device is reopened, which re-reads what is actually on disk.
- **A segment is confirmed only when its catalog entry is durable.** A failed
  catalog append is cut back and propagates; the segment stays staged and is
  re-uploaded.
- **One writer.** Each open device holds an exclusive `flock` on its directory.
  A second opener (`dev status` / `gc` / `resize` while `dev serve` runs) is
  refused, because `open()` writes the log and a concurrent writer's
  acknowledged entries would be truncated.
- **Recovery is all-or-nothing.** `recover_from_head` marks the directory
  `recovery.incomplete` before touching it and clears the marker only when
  everything is durable. `open()` refuses a marked directory. `create` refuses a
  directory that already holds a device, and `recover_from_head` refuses a
  non-empty one unless forced.

The local files involved are listed in [`FORMAT.md`](FORMAT.md) §5, "Local
device directory".

## Durability tiers (and their honest limits)

- **Local-durable (default, decision D8).** A barrier acks after the local
  staging fsync — no Telegram round-trip on the hot path. A process crash or
  power-cycle loses **nothing**. Losing the **machine or disk** before the tail
  uploads loses only the not-yet-uploaded writes; a fresh machine recovers to the
  last cloud-consistent watermark. This is ordinary write-back-cache behavior and
  is the right default for archival streaming.
- **Cloud-durable (opt-in) — PLANNED, NOT YET IMPLEMENTED.** The design reserves a
  mode where every barrier blocks until the data is confirmed on Telegram (an
  fsync would then survive total loss of the machine). This is **not built**: the
  cloud WAL substrate (`wal.rs`) is an empty stub and `DurabilityMode::Cloud` does
  not exist. The only durability mode that ships today is local-durable (D8). Do
  not rely on cloud-durable semantics — they are a roadmap item (P1.7).

## Explicitly NOT defended (say it plainly)

- **Active rollback on a fresh machine** — see the opt-in track above. By default,
  a fresh machine trusts the latest pinned checkpoint Telegram serves it.
- **Rollback or replay of device state, locally or from the cloud.** An older
  authentic `superblock` placed in the device directory is accepted on open.
  Any older authentic `DeviceHead` recovers its older prefix. Nothing detects
  either; see "Integrity / anti-tamper" above.
- **Durability against object loss.** There is **no replication or erasure coding**
  in v1. One lost, expired, or deleted Telegram message = one unrecoverable
  segment = data loss across every LBA mapped into it. Keep an independent backup
  of anything you cannot lose. (This is why the positioning is *non-critical*.)
- **Secure erase.** `discard`/TRIM and GC delete the *references* and eventually
  the Telegram messages, but a deleted message's bytes may persist server-side.
  Confidentiality still holds — the bytes are ciphertext — but "discarded" does
  **not** mean "provably destroyed."
- **Old heads as recovery points, once GC has run (P4).** Before GC, every
  authentic `DeviceHead` was a usable recovery point (messages were immortal).
  GC deletes segment messages that the **latest** published head provably no
  longer references — which retroactively invalidates **older** heads: recovering
  from a stale head id can succeed at open and then fail closed (transport error,
  never wrong data) on reads whose segments GC has since deleted. **After any GC
  pass, only the newest head is a viable recovery point**; `gc()` reports its
  message id and the operator-recorded recovery id must be updated to it (P3.2
  pinning will automate this). For the same reason, deleting *superseded heads
  themselves* is opt-in (`delete_superseded_head`, default off) until pinning
  lands.
- **Metadata / traffic analysis.** Telegram sees when you write, how much, and
  that you are storing a stream of ~45 MiB documents in a forum topic. The
  *contents* are hidden; the *shape and timing* of activity are not. GC adds a
  recognisable rhythm of its own: a compaction pass is an upload burst followed
  by a deletion burst, which fingerprints "maintenance ran" (though not what
  moved). GC output segments are padded and named exactly like ordinary
  segments, so the *content* stays indistinguishable; only the delete pattern is
  new. Part of the M2f size/timing residual; no cover deletions are attempted.
- **Other local users while a device is served.** `dev serve nbd` binds a TCP
  socket (default `127.0.0.1:10809`), and NBD has no authentication: while the
  device is being served, **any local uid that can reach that socket gets full
  read/write access to the decrypted block device**. This is weaker than the
  `/dev/mapper` model it otherwise resembles, where the device node is
  root-owned. On a single-user machine loopback is equivalent to your own uid;
  on a shared machine, do not serve, or isolate with a network namespace. Never
  bind a non-loopback address on a network you do not fully trust.
- **A compromised local machine.** Same as LUKS: keys live in RAM while attached;
  root on the host defeats the encryption.

## Availability

Reads are single-session (bot sessions are upload-only) and Telegram
soft-throttles sustained downloads without an error (measured in the pre-build
feasibility spike: cold-read p50 swung from ~0.4 s to ~20 s between runs). The
persistent local cache is the mitigation and the reason the device is usable at
all; a cold, cache-cold, working-set-exceeds-cache scan will be slow. This is an
availability/performance property, not a confidentiality or integrity one.

**No send-rate governor exists yet.** Uploads are not rate-budgeted: nothing
paces the segment-upload rate against Telegram's flood limits, so a sustained
write burst can draw throttling. The write path's only brake is staged-bytes
backpressure — `write_at` fails with `StagingFull` once staged-but-not-yet-
uploaded bytes hit their budget — which bounds local resource growth but does
not pace the wire. The planned governor (P3.4) is unbuilt; this is a known gap
for 1.0.0, stated here rather than papered over.

## STRIDE summary

| Threat | Defense | Residual |
|---|---|---|
| **S**poofing (forged segment/head) | AAD binding + footer/superblock/head MACs; fail-closed | Compromised local key material |
| **T**ampering (bit-flip, relocate, truncate) | AEAD + position-AAD; keyed MAC | — |
| **R**epudiation | Out of scope (single-owner device) | — |
| **I**nfo disclosure | Per-record AEAD, ciphertext-only on Telegram | Timing/size metadata |
| **D**oS (throttle, message loss) | Local persistent cache; staged-bytes backpressure on the write path | No redundancy; provider can withhold; **no send-rate governor exists yet** |
| **E**levation | Local uid ownership; no network-exposed control plane in the device itself | Host compromise |
| **Rollback** (replay stale state) | In-RAM FTL rejects stale records within a live session; cloud watermark keeps recovery prefix-consistent | NOT detected: an older authentic superblock (local) or `DeviceHead` (recovery) is accepted → needs an external anchor (P2.6) |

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
