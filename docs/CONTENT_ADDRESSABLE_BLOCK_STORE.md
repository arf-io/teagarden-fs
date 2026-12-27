# Content-addressable block store

This document describes the implementation that ships in the teagarden 1.0
candidate. It is not a roadmap. Planned multi-device work and alternative
chunking exploration live in
[`MULTI_DEVICE_SYNC_SPEC.md`](MULTI_DEVICE_SYNC_SPEC.md) and
[`V2_ROADMAP.md`](V2_ROADMAP.md).

## Data path

For each plaintext chunk, teagarden computes an epoch-scoped secret identifier:

```text
Kblocks_epoch = HKDF(Kblocks, "epoch:" || epoch)
block_id       = BLAKE3_keyed(Kblocks_epoch, plaintext)
```

The keyed identifier enables deduplication within a volume and epoch without
publishing an unkeyed proof-of-possession hash. The same plaintext produces a
different identifier in a different volume or epoch.

The current FUSE write path uses fixed chunks, not FastCDC or the separate Rabin
chunker in `teagarden-core`. The maximum plaintext chunk size comes from the
volume's `BlockConfig`; the default is 45 MiB and the runtime clamps it to the
cloud Bot API limit. A final partial chunk is not padded.

New blocks are sealed with XChaCha20-Poly1305. Block-v2 associated data binds:

```text
"block-v2" || epoch_le || block_id
```

The store also records expected ciphertext and plaintext SHA-256 values. A 1.0
volume enables the block-integrity requirement and block-v2 from epoch zero, so a
missing integrity record, corrupted ciphertext, wrong epoch, or substituted
block fails closed.

## Telegram representation

Every upload, including a metadata snapshot, receives a fresh UUID-v4 filename
with no extension, and no MIME type is sent: the MTProto client sets
`mime_type: String::new()`, and the Bot API transport sends the document part
with no `Content-Type` header at all. (Until 2026-09-01 the Bot API path sent a
constant `application/octet-stream`, which was itself a fingerprint.)

The key hierarchy derives a `filename` key (`teagarden.v1:filename`) that is
**not used**: `derive_block_identity` binds it as `_fn_key` and calls
`Uuid::new_v4()`. No grammar-filename masking is implemented — see
`docs/audits/DESIGN_DOC_REALITY_AUDIT_2026-09-01.md` §2.4. The payload is encrypted
binary data; filenames do not encode the block id, plaintext hash, inode, path,
or content type.

This is opacity, not camouflage. Telegram can observe the account and network
identity, forum group and per-volume topics, message counts, document sizes,
total stored volume, and access timing. Fixed chunk sizes and the unpadded final
chunk provide additional traffic-analysis signals. A teagarden channel may be
distinguishable from ordinary media storage. The project makes no plausible-
deniability or traffic-indistinguishability claim.

## Local metadata

`metadata.db` is SQLite with keyed BLAKE3 table, column, and index names.
Sensitive structured records such as inodes, manifests, users, policies, volume
records, snapshots, shares, and deadman configuration are serialized and
XChaCha20-Poly1305-encrypted before insertion. Their AAD binds each record to its
logical context. Some operational lookup fields and block-routing data remain
queryable; the database file is not a whole-file encrypted container.

The block table stores the keyed block id, Telegram message id, filename, epoch,
sizes, reference count, compression flag, and integrity hashes. These fields are
needed to locate and validate ciphertext. Keyed schema names do not replace
record encryption or integrity checks.

## Manifest history

Each committed file version is an encrypted `FileManifest` with a keyed
`manifest_id`, version number, block list, total size, and parent identifiers.
`ManifestStore` persists immutable manifest bodies by inode and version;
`DagStore` records parent edges. FUSE updates the block rows, inode head,
manifest history, and DAG edges in one journaled metadata transaction after the
new ciphertext blocks have uploaded.

The user-visible maintenance surface is:

- `teagarden volume history` — list persisted versions;
- `teagarden volume diff` — compare two versions;
- `teagarden volume revert` — materialize a selected old version as a new head.

Remote garbage collection and tombstone-based multi-device deletion are not
implemented in 1.0.

## Metadata durability and rollback

Metadata mutations produce an encrypted SQLite changeset. The changeset is
published before the local transaction commits, and a keyed on-disk journal head
records the monotonic sequence. Full metadata snapshots carry a monotonic
version inside authenticated plaintext. Restore refuses a snapshot older than
the authenticated local floor.

This protects the documented single-writer recovery model. Reverting an entire
local volume directory, including all authenticated floors, to a mutually
consistent older copy cannot be detected without external monotonic state.

## Key rotation and deduplication

`teagarden key rotate` increments the epoch and re-encrypts/re-uploads blocks in
that domain. It limits exposure of an individual epoch key and prevents
cross-epoch identifiers from matching. Epoch keys are deterministically derived
from the volume hierarchy, so compromise of the root or data key is not forward
secrecy.

Deduplication is deliberately scoped:

- identical chunks in one volume and epoch share a block;
- different volumes never share identifiers;
- rotation creates new identifiers and ciphertext;
- the fixed-chunk boundary means inserting bytes can change subsequent chunks.

## Relevant implementation

- `crates/teagarden-core/src/block/aad.rs` — block-v1/v2 AAD;
- `crates/teagarden-core/src/crypto/blake3.rs` — keyed identities;
- `crates/teagarden-fuse/src/fs.rs` — chunk, seal, upload, journal, and restore path;
- `crates/teagarden-store/src/block_store.rs` — block routing and integrity rows;
- `crates/teagarden-store/src/manifest_store.rs` — encrypted manifest history;
- `crates/teagarden-store/src/dag_store.rs` — parent edges;
- `crates/teagarden-core/src/volume/metadata_journal.rs` — encrypted deltas;
- `crates/teagarden-core/src/volume/metadata_snapshot.rs` — authenticated snapshots.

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
