# TDD — wire metadata minimisation (RETIRED)

Solution-Design: docs/SECURITY_MODEL.md

**Status: RETIRED 2026-09-02, on the reviewer's explicit recommendation after
three rounds. Do not implement. Do not revise a fourth time.**

Round 1 NO-GO (6 defects) → round 2 NO-GO (5 resolved, 5 new) → round 3 NO-GO
with the verdict *"**RETIRE THIS DESIGN.** It is not worth the storage tax or
architectural complexity."* The review rounds are an internal record and are not in this tree.

## Why it is retired, and what that means for the requirement

**The design cannot deliver what it was for.** Revision 3 narrowed it to padding
only the final chunk, on the sound observation that `data.chunks(block_size)`
already makes every other chunk uniform. But that is exactly why it fails: since
full chunks are unpadded, an observer counts them and learns the file size to
within one block anyway. Padding the tail buys **one block of ambiguity** in
exchange for real storage overhead — up to 12.9 MiB of zero padding on a single
tail at a 45 MiB `block_size` — plus a new on-disk format (`block-v3`) and its
migration.

Two earlier attempts failed for their own reasons, and the sequence is the
argument:

1. **Pad every block, compress first** — compressing before classing made the
   size class a function of plaintext *entropy*. A content oracle.
2. **Pad every block, compress inside the envelope** — padding the compressed
   output back to the class means compression saves nothing, anywhere. The stage
   was decorative.
3. **Pad only the tail** — correct about the mechanism, but the privacy gain is
   one block wide.

**The honest conclusion for the operator's directive.** *"Absolutely zero
metadata leakage… everything compressed and encrypted to hide actual size and
content"* is **not achievable in this architecture**, and the three rounds
establish why rather than merely asserting it:

- **compression and size-hiding are mutually exclusive** — any byte compression
  saves is a byte of size signal;
- **file size is revealed by block count**, not by block size, so padding blocks
  cannot hide it — only a design that hides *how many documents exist* could,
  and that needs cover traffic and a scheduler, which is a different product;
- **the local `metadata.db` holds exact plaintext sizes** (`BlockRecord.plaintext_size`)
  regardless of anything done on the wire.

What teagarden actually provides is what
`CONTENT_ADDRESSABLE_BLOCK_STORE.md` already says: *"This is opacity, not
camouflage… The project makes no plausible-deniability or
traffic-indistinguishability claim."* **That sentence was right all along, and
three review rounds could not improve on it.** The correct action on this
requirement is to keep that disclosure accurate, not to build a mechanism that
would let it be quietly softened.

If size-hiding is genuinely required, the design that could deliver it is
**uniform-size documents with cover traffic** — every upload identical, padding
to a fixed size, decoy uploads to mask count and timing. That is a different
product with a real bandwidth cost, and it needs its own TDD written from
scratch rather than a fourth revision of this one.

*(Round 3 also caught a real error in revision 3's own header: it credited a
resolution to "C10", and no C10 existed — the table ran C0–C9. Noted rather than
silently fixed, since the document is retired.)*

---

*The design as it stood at revision 3 follows, kept as the record of what was
considered and rejected.*

*Original authority: operator directive 2026-09-01 — "we want absolutely zero metadata
leakage whatsoever… no magic, no metadata clear text, and we want everything
compressed and encrypted to hide actual size and content". ARF TDD rule
(2026-09-02): TDD → adversarial review → GO → signature → implementation.*

## 0. Why this exists — what an observer can see today

Measured against the tree at `fda80b3`, not recalled.

**Already achieved, and worth stating so the work is not redone:**

- **No magic bytes, no header, no length field on the wire.** The FUSE path seals
  with `aead::encrypt` directly (`fs.rs:644`, `:807`); the uploaded object is
  `nonce‖ciphertext‖tag`. `srb1::encode`/`srb2::encode` exist but have **no
  production callers** — this was verified after two separate reviews claimed
  otherwise.
- **No MIME type.** The MTProto path sends `mime_type: String::new()`; the Bot
  API path now sends no `Content-Type` at all (fixed 2026-09-01 — it previously
  sent a constant `application/octet-stream`, itself a fingerprint).
- **No filename structure.** A fresh UUID-v4, no extension.
- **The teagarden-dev head is already size-bucketed** — padded to a multiple of
  4096 B before sealing (`head.rs:128`) so its ciphertext length reveals a size
  class rather than the exact FTL extent and catalog counts. **This is the
  precedent the rest of this design generalises.**

**What still leaks, and this is the work:**

| # | Signal | Evidence |
|---|---|---|
| L1 | **Plaintext size, via block size.** Blocks are **not compressed** and not padded, so ciphertext length ≈ plaintext length + 16 B tag + 24 B nonce | `compress::compress` has no caller outside `tests/proptest_block.rs`; every FUSE block record sets `compressed: false` |
| L2 | **File size, via the final partial chunk.** The last chunk is unpadded, so `(n_full, tail_len)` gives file size to the byte | `CONTENT_ADDRESSABLE_BLOCK_STORE.md`: "A final partial chunk is not padded" |

**[R1] Which block size, precisely.** Revision 1 said "45 MiB default" without
saying whose. There are two, both real:
`BlockConfig::target_block_size` defaults to **45 MiB** (`config.rs:172`) and is
what a volume created through the CLI uses; `CryptFs::fuse_block_size` defaults
to `UPLOAD_CHUNK_SIZE` = **512 KiB** (`fs.rs:52`, `:211`), the backstop for a
directly-built mount. The design must hold for both, and for anything in
between — which is why the class schedule below is defined relative to the
configured size rather than to a constant.
| L3 | **File count and write pattern**, via document count and upload timing within a topic | one document per block, uploaded as written |
| L4 | **Volume identity**, via the per-volume forum topic | one topic per volume by design |
| L5 | **Total stored size**, via the sum of document sizes | inherent to the container |

**The honest starting position.** `CONTENT_ADDRESSABLE_BLOCK_STORE.md` says
today: *"This is opacity, not camouflage… The project makes no
plausible-deniability or traffic-indistinguishability claim."* That sentence is
accurate and this TDD does not delete it — it narrows what it has to cover.
**L1 and L2 are the parts that are fixable without changing the product's shape.
L3–L5 are not, and §3 says so.**

## 1. Capabilities and their cases

| # | Capability | Positive case | Negative case |
|---|---|---|---|
| C0 | **Version-gated; old volumes never misread, and mixed volumes are legal** | Padded blocks seal under a new AAD tag (`block-v3`) and the volume config records that its writer pads. A reader opens `block-v2` and `block-v3` blocks in the **same** volume — because a volume written before this change and appended to after it legitimately contains both | An old reader meeting a `block-v3` block **fails closed** on the AAD mismatch rather than returning garbage. A test builds a volume with blocks of both vintages, reads it end to end, and asserts an old reader refuses cleanly |
| C1 | **Full chunks are untouched** | A file larger than `block_size` produces `n-1` chunks that are already exactly `block_size` and are written **unchanged** — no padding, no new copy | A test asserts the on-wire length of every non-final chunk is identical to today's. Padding a full chunk would be pure overhead for zero gain, and this is the case revisions 1 and 2 got wrong |
| C2 | **The tail chunk is padded to a size class** | A tail of 1 B, 300 KiB and `block_size - 1` each seal to one of the schedule's classes | Two files whose tails differ in length but share a class produce **identical** on-wire lengths. A test over random file sizes asserts the distinct tail-length count equals the class count, not the input count |
| C3 | **The class schedule is concrete and bounded by `block_size`** | Classes are `4 KiB · 2^k` for `k = 0…`, clamped so the largest class is exactly `block_size`; the schedule is a **pure function of `block_size`** and needs no separate versioning | Worst-case overhead is <2× the tail and average ≈33% *of the tail only* — one tail per file, not per block. A test computes overhead across a size corpus and fails if it exceeds the stated budget. Because the largest class is `block_size`, which the runtime already clamps below the Bot API limit, **no class can exceed the transport cap** |
| C4 | **Padding is authenticated and stripped exactly** | The true plaintext length is a field of the **authenticated** plaintext; decrypt strips padding using it | Flipping a padding byte fails decryption. Padding must never be an unauthenticated region |
| C5 | **Round-trip is byte-exact** | A property test over sizes spanning every class boundary, and both sides of `block_size`, decrypts to the input exactly | Any mismatch fails |
| C6 | **Deduplication is unaffected** | `block_id` is a keyed hash over **plaintext**, so it is computed before padding and is unchanged. Two identical files still dedup | Two identical tails must pad identically — guaranteed because the class is a function of plaintext length alone. A test writes the same file twice and asserts one upload |
| C7 | **Rotation preserves class** | `key rotate` re-seals a block into the same class under the new epoch key and updates `encrypted_size` | A rotated block must not change on-wire length — otherwise the change itself reveals which blocks were rotated. A test rotates and asserts the length multiset is unchanged |
| C8 | **The cost is measured before the schedule is fixed** | Overhead is reported as a percentage of stored bytes over a realistic corpus | If it exceeds budget the schedule is wrong and returns for revision rather than shipping an unmeasured tax. For a 45 MiB `block_size` the largest tail class is 45 MiB, so a 1 KiB file costs 45 MiB — **the schedule must therefore start small and step geometrically, and small-file-heavy workloads must be measured, not assumed** |
| C9 | **[Round-2 defect 3] The local database is in scope, and is stated honestly** | `BlockRecord.plaintext_size` (`block_store.rs:20`) holds exact plaintext length in SQLite. Padding the wire while the local DB keeps true sizes protects against Telegram but not against someone reading the disk | **This design does not fix that**, and must not imply it does. The metadata DB already encrypts sensitive records; `plaintext_size` is a routing field that is not encrypted. Either it moves inside an encrypted record — a metadata-schema change with its own migration — or the threat model states plainly that exact block sizes are readable from a stolen `metadata.db`. **The reviewer is asked which**, because doing neither is how a half-measure ships |

## 2. The rule this exists to enforce, stated once

**The only block whose on-wire length may vary with content is none of them.**
Full chunks are already uniform; the tail must be padded to a class. A length
field outside the AEAD, an unpadded tail, or any reintroduction of compression
before padding defeats this — the last because it makes length track *entropy*
rather than size, which is the same leak wearing a different hat.

## 3. Explicitly NOT in scope

Naming these keeps "zero metadata leakage" from becoming a claim the design
cannot support.

- **Compression.** Removed in revision 3 — see the header. It cannot coexist
  with size-class padding, and this design chose padding.
- **File size at `block_size` granularity.** Padding the tail hides the file size
  *within* its last block; it does **not** hide how many full blocks precede it.
  A 10 GiB file is still visibly ~10 GiB. What this design removes is the exact
  byte count, not the order of magnitude — say that plainly rather than let
  "hide actual size" be read as more.
- **Document count, upload timing, and total stored size (L3, L5).** One block is
  one document. Hiding count or timing needs cover traffic and a scheduler —
  a different design, with a real bandwidth cost, and not this one.
- **Volume ↔ topic correspondence (L4).** Structural to the product.
- **Account and network identity.** Telegram knows who is connected.
- **Traffic-indistinguishability or plausible deniability.** This design narrows
  a size oracle; it does not make a teagarden topic look like a photo album, and
  no document may claim it does.
- **Retrofitting existing volumes.** Padding changes the stored format. Migration,
  if any, is separate work.

## 4. Verification — how each will be observed

- **C1–C6** by unit and property tests in `teagarden-core`, plus a
  **planted-defect proof** per the ARF rule: disable tail padding and C4 must
  fail; move the `compressed` flag into a cleartext prefix and C2 must fail;
  restore both and the suite must pass. Both observations recorded verbatim.
- **C3 measured on the wire, not in a unit test**: write a corpus of files
  through a real FUSE mount to a real Telegram topic, then enumerate the
  resulting document sizes and assert the distinct-length count. A padding scheme
  proven only in a unit test has not been proven where the observer stands.
- **C7** by a benchmark on a realistic corpus, published in
  `docs/TEAGARDEN_DEV_BENCHMARKS.md` alongside existing figures.
- **Docs to sweep on landing**: `CONTENT_ADDRESSABLE_BLOCK_STORE.md`
  (the "opacity, not camouflage" paragraph must be **narrowed, not deleted**),
  `ARCHITECTURE.md` (its compression claim is currently corrected to say
  compression is absent — that reverses when C1 lands), `FORMAT.md` (the block
  layout changes), `THREAT_MODEL.md` and `TEAGARDEN_DEV_THREAT_MODEL.md`.

**Open questions for the re-review:**

1. **Is `4 KiB · 2^k` right?** It gives <2× worst-case overhead on the tail, but
   with a 45 MiB `block_size` the top classes are enormous — a 30 MiB tail pads
   to 45 MiB. Is a hybrid better: geometric to some knee, then linear?
2. **C9 — the local database.** Padding the wire while `BlockRecord.plaintext_size`
   holds exact lengths in SQLite is a real half-measure. Should this design
   absorb the metadata-schema change, or should the threat model simply state
   that a stolen `metadata.db` reveals exact block sizes? **Doing neither is not
   an option**, and the reviewer is asked to pick.
3. **Does C1 leak by omission?** Full chunks are uniform, so a file's block count
   is exact. Combined with a padded tail, an observer learns
   `size ∈ [n·block_size, (n+1)·block_size)`. Is that materially better than
   today, or is the whole exercise buying one block's worth of ambiguity for a
   real storage cost?
4. **Is this worth doing at all?** Question 3 is the honest form of it. If the
   answer is no, say so — a NO-GO that retires this design is a better outcome
   than a fourth revision of something that buys little.
