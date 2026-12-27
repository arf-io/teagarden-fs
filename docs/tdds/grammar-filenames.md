# TDD — grammar filenames: stop naming uploads like structured data

Solution-Design: docs/SECURITY_MODEL.md

**Status: NO-GO. Reviewed 2026-09-01, rejected — and the review may have ended
this design rather than merely delayed it.**
No code may be written against this document.

Adversarial review: `grammar-filenames.review.md` (internal review record, not in this tree).

**The premise did not survive.** Open question 4 asked whether English filenames
on 45 MiB binary blobs are *more* identifying than the UUIDs they replace. The
reviewer's answer is yes: synthetic word combinations attached to large binary
documents are a **more** anomalous fingerprint than UUID-v4, which is what most
tools upload. If that holds, this design makes the masking objective **worse**,
and the correct outcome is to abandon it rather than revise it.

Remaining blocking defects, if it is revised rather than dropped:

1. **Factual error in §0.** UUID generation is at `fs.rs:615`, `:624`, `:719`
   and `:726`; `:706` is the `_fn_key` binding, not the generation. (The
   `_fn_key` discard claim itself is correct, at `:602` and `:706`.)
2. **Key rotation would break.** `key rotate` and
   `BlockStore::update_block_epoch` (`block_store.rs:238`) reuse existing
   filenames across epochs, so C5 is unimplementable without changing the
   rotation workflow.
3. **C1 and C4 are mutually unsatisfiable.** Avoiding collisions over realistic
   volume sizes needs 5–6 words per block, which is not "short enough to be
   unremarkable". The birthday bound and the conspicuousness goal contradict.

**Recommended disposition: retire this TDD** unless defect 2 above can be
answered with evidence that word-like names are less conspicuous at scale, not
more. That evidence does not currently exist.

*Authority: operator directive 2026-09-01 — "the point of the sentence refs was
to make block ids derivable, deterministic, and moderately clandestine to the
Telegram servers, as the threat model is they can see clear text of what we're
naming files as they go up… UUIDs and hexadecimal numbers are obviously data. By
using sentence refs, it provides a slight signal mask." ARF TDD rule
(2026-09-02).*

## 0. Why this exists — the key exists, the feature does not

`KeyHierarchy` derives a `filename` key from `teagarden.v1:filename`
(`kdf.rs:133`). It is stored on the FUSE struct and passed through
`with_block_keys`. It is then **never read**:

```rust
// teagarden-fuse/src/fs.rs:706
if let (Some(bid_key), Some(_fn_key)) = (&self.block_id_key, &self.filename_key) {
    ...
    // Filenames reveal nothing about the plaintext or block identity:
    // a fresh random UUID, no extension.
    let filename = uuid::Uuid::new_v4().to_string();
```

The `_fn_key` binding is the compiler-silenced marker of an unused variable, at
both of its use sites (`fs.rs:602` and `:706`). Every uploaded document is named
with a UUID-v4 — **precisely the "obviously data" shape the directive names.**

Worse, until 2026-09-01 `crypto/keys.rs` documented that key as performing
`filename_seed = BLAKE3_keyed(HKDF(filename, "epoch:N"), block_id)`, "grammar
filename derivation (see CABS spec §4)". That derivation is performed nowhere and
**CABS has no §4** — it has no numbered sections at all. A reader inspecting the
hierarchy had every reason to believe filenames were masked. Those comments are
now corrected; this TDD is the other half — building the thing they described.

**What is honest today:** `CONTENT_ADDRESSABLE_BLOCK_STORE.md` says "This is
opacity, not camouflage". A UUID leaks nothing *about the block* — it is not a
confidentiality hole. What it leaks is **that this account uploads
machine-generated identifiers**, uniformly, forever. That is a fingerprint of the
tool, not of the data, and it is the thing this design removes.

## 1. Capabilities and their cases

| # | Capability | Positive case | Negative case |
|---|---|---|---|
| C1 | **A filename is derived, not random** | `filename = f(K_filename_epoch, block_id)` is deterministic: the same block in the same volume and epoch always yields the same name | Two different `block_id`s must not collide within a volume. A collision test over a large corpus asserts uniqueness |
| C2 | **A filename reveals nothing about plaintext** | The derivation takes `block_id` (already a keyed hash of plaintext) and a per-epoch key, so an observer without the volume key cannot invert or correlate | Two volumes storing **identical plaintext** must produce **different** filenames — verified by encoding the same file into two volumes and asserting disjoint name sets |
| C3 | **A filename reads as ordinary English** | Output is words from the production wordlists, in a shape a human would not flag as machine output — no hex, no UUID grouping, no fixed-width tokens | A test asserts the output matches `^[a-z]+([ _-][a-z]+)*$` and contains **no** hex-looking or digit-only tokens |
| C4 | **The name is short enough to be unremarkable** | Names fall within a length band typical of real filenames | A 22-word sentence is **wrong** for this: it is as conspicuous as a UUID, in the other direction. The design must pick a small word count (see open questions) and a test must enforce the upper bound |
| C5 | **Epoch rotation changes names** | After `key rotate`, the same plaintext yields a different filename | Old and new names must not be linkable without the key — asserted by rotating and checking disjointness |
| C6 | **Lookup does not depend on the name** | The block store resolves blocks by `(block_id, message_id)`; the filename is decoration | A test proves a volume still reads correctly when filenames are arbitrary, so the scheme can change again without breaking stored data |
| C7 | **No collisions within an epoch break storage** | If the namespace is small enough that collisions are possible, the design states the birthday bound and either sizes the namespace to make it negligible or tolerates duplicates | Silent overwrite is not acceptable; a collision must be either impossible by sizing or handled explicitly |

## 2. The rule this exists to enforce, stated once

**A filename is cosmetic and must stay cosmetic.** It is derived from
`block_id`, never the reverse; nothing may ever resolve a block *by* its name.
The moment correctness depends on the filename, changing the scheme becomes a
format break and the masking can never be improved again.

## 3. Explicitly NOT in scope

- **Any confidentiality claim.** This changes what uploads *look like*, not what
  they *reveal*. A UUID already leaks nothing about content. Anyone describing
  this as protecting data is wrong, and no document may say so.
- **Traffic-indistinguishability.** Sizes, counts and timing are untouched here —
  see `wire-metadata-minimisation.md`. Plausible-looking names alongside a
  uniform 45 MiB size distribution do not make a topic look like a photo album.
- **Retrofitting existing volumes.** Names are recorded in the block table;
  existing volumes keep their UUIDs. Both must be readable.
- **File extensions or MIME.** No extension, no MIME — that stays as it is.
- **The teagarden-dev segment naming**, which is separate and already
  teagarden-matched.

## 4. Verification — how each will be observed

- **C1–C3, C5–C7** by unit tests in `teagarden-core` and `teagarden-fuse`, with a
  **planted-defect proof**: replace the derivation with `Uuid::new_v4()` and C1
  and C3 must fail; restore and the suite must pass.
- **C2 cross-volume** by creating two volumes, writing identical content, and
  asserting the uploaded name sets are disjoint. This is the test that would have
  caught the current state, where the key is derived and discarded.
- **C4 by eye as well as by assertion.** Print 50 generated names and read them.
  A test can enforce a regex; only a person can say whether the output looks like
  filenames or like a word-salad generator, which is the entire point.
- **Live confirmation**: upload through a real FUSE mount to a real Telegram
  topic and look at the resulting document names in a client. The claim is about
  what an observer sees, so the evidence must come from where they see it.
- **Docs to sweep on landing**: `CONTENT_ADDRESSABLE_BLOCK_STORE.md` (the
  UUID-v4 paragraph and the note that the filename key is unused),
  `crypto/keys.rs` (the `KeyHierarchy::filename` doc-comment currently says
  UNUSED), `FORMAT.md`, `ARCHITECTURE.md`, and audit §2.4.

**Open questions the reviewer should press on:**

1. **How many words?** C4 and C1 pull against each other: fewer words is less
   conspicuous but a smaller namespace and a real collision risk. State the
   birthday bound for the chosen count against the expected block count per
   volume-epoch.
2. Should names be a *phrase* (`quiet-harbor-lantern`) or single words with an
   ordinary separator? Which looks less generated at scale, when an observer sees
   ten thousand of them in one topic?
3. Does determinism (C1) create a correlation risk *within* a volume — an
   observer who learns one plaintext learns that block's name forever. Is
   per-epoch rotation enough, or should the derivation take a nonce, giving up
   dedup-visible determinism?
4. Is a wordlist name **more** identifying than a UUID in practice? Random UUIDs
   are what most tools upload; conspicuously English filenames on 45 MiB binary
   blobs may be *more* unusual. This question is the one most likely to sink the
   design, and it should be answered before any code is written.
