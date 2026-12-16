# HANDOFF: feat/multi-topic

Updated 2026-12-15. Branch `feat/multi-topic` from 3395d3b (the combined
`check/traffic-shape-combined`), worktree
`/Users/hedon/teagarden-fs-wt/wt-multi-topic`. Not pushed. The older sections
below belong to `fix/opaque-wire-objects` and are kept for their pointers.

## Request

"We can have multiple topics, and the files can go into any one of the topics
randomly, along with the rebuildable journal/sqldb that can be used to recover
a drive from the remote." Plan: docs/design/TDD-traffic-shape.md, section 6,
"Several topics per volume".

## Done

- Home topic stays `telegram_topic_id`; the set is `topics::TopicSet`, recorded
  in header member `extra_topics` and config field `extra_topic_ids` (both
  absent when empty, so old volumes keep their bytes and MACs).
- Transports hold an optional set (`set_upload_topics`); uploads spread at
  random, `upload_home` (standalone headers) goes home; a streamed upload is
  pinned to `set.all()[publication_id.rem_euclid(len)]`; Bot API uses
  `message_thread_id`; a topic read no longer rebinds the upload topic.
- Reads: `topic_poller::SetPager` keeps each topic's unused messages and offset
  (3000 messages over 4 topics: 36 requests, was 124); `list_set_page` is its
  one-page form; the two-pass first page sends its bound as the offset too
  (Telegram slices by offset and limit before min_id/max_id; the mock now pages
  that way for good).
- Review changes applied (2026-12-15): offset fix; pager; resumable
  `volume delete` (config field `deleted_extra_topic_ids`, typed
  `TelegramError::TopicNotFound`, mock deleted-topic model); a sealed header
  with an unknown member stops the scan with an upgrade message
  (`BlockTransport::was_sealed`); `--extra-topics N`; cleanup of topics a
  failed create made; `HeaderDocument::topic_set()` is fallible; legacy
  `key rotate` installs the topic set. TDD section 6 updated in the same
  commits; changelog has the two messages an older build gives.
- Each fix was removed once and its test failed (results in the report of this
  change; the guards are listed in the TDD "Tests").
- Tests on this branch after the review changes: telegram 129, core lib 322,
  cli (all targets) 352, fuse 198 passed, none failed; clippy clean with and
  without `teagarden-cli/key-rotation`; rustfmt clean. The key-rotation test
  suite was not run (known failing for wire-seal keys across root rotation,
  fixed elsewhere).

## Next actions, in order

1. Live Telegram test: create, check each topic receives documents, attach on a
   second computer, mount, write, delete; delete a topic by hand and see the
   read error; interrupt `volume delete` and rerun it. Telegram's error names
   for a missing topic (`TOPIC_ID_INVALID`, and `MSG_ID_INVALID` on reads) come
   from its method pages, not from a run.
2. Retired-topics header member (owner-signed, move-in only), so a topic an
   administrator deleted does not make the whole volume unreadable (TDD, "Known
   gap").
3. `volume add-topic`: needs the poller to adopt a header that adds topics
   mid-mount first; the list of what it must cover is in the TDD.
4. Real-client no-rebind rule and the real client's pinned topic in
   `upload_stream` have no test without Telegram.

## Gotchas

- The cli unit suite takes ~6 minutes on a quiet machine, more when loaded.
- A build before this change cannot attach a volume with extra topics (header
  parse fails on the unknown member); `volume create --extra-topics 0` makes a
  volume it can attach.
- `volume create` removes the topics it made only while the volume has no
  local state; after that a failure leaves them (TDD).

---

# HANDOFF: fix/opaque-wire-objects

Updated 2026-12-15. Branch `fix/opaque-wire-objects` from `main` at b84a430,
worktree `/Users/hedon/teagarden-fs-wt/claude-20261215-0955`.

## Request

The operator found documents in Telegram named `teagarden-header-v1.tgh` and
`teagarden-file-v3.tgf` with cleartext structure inside. Requirement: every
document sent is wrapped in a UUID name and nothing travels in clear text; also
inventory anything else that makes the app identifiable.

## Done

- `teagarden-core::wire`: the wire seal. Format: docs/OBJECT_FORMAT.md
  ("Wire seal"). Design, limitations and the signal inventory:
  docs/design/TDD-wire-seal.md.
- Every transport seals uploads, opens downloads (including range reads),
  names every document with a random UUIDv4, and refuses plaintext TGHD, TGFV
  and TGKU uploads when no keys are installed.
- CLI: keys are created on `volume create`, carried encrypted in the TGHD2
  `wire` member (XChaCha20-Poly1305 under HKDF of the hierarchy root,
  deterministic nonce), learned on `volume attach`, stored per computer in
  `wire-seal.bin`. Mount and every publishing command refuse without them;
  read-only commands open with what is there.
- New `teagarden volume seal` for 1.0.0 volumes (owner first, then each other
  computer).
- `teagarden decrypt` opens sealed downloads (`--volume GROUP_ID:TOPIC_ID` with
  a password; sentences need nothing more).
- Plaintext maxima reduced by the 128 seal bytes; docs and CLI help updated.
- Security review (`security_audit` agent) applied. Changes made:
  - in-flight 1.0.0 uploads restart sealed;
  - restore, republish, revert, slot changes, revocation and root rotation install or require the keys;
  - fixed Argon2 cost for P, plus known-answer tests;
  - a keystream range error instead of a panic;
  - `subtle` comparison, and zeroized pads;
  - header discovery skips malformed candidates;
  - offline decrypt warns about unopened files;
  - TDD corrections.
  Not taken (recorded in the TDD): the seal cutoff for unopenable documents,
  a staging-dir option, and a per-intent seal seed (the reasoning is in the TDD).
- Full `cargo test --workspace --no-fail-fast` at 218ef0c: 1444 passed,
  0 failed (mock transports only). After the follow-up commit (range check
  by arithmetic, restore-version gate, slot-change refusal test, header
  member known answer): telegram + fuse + cli 579 passed, 0 failed; core
  `wire::` and `header_wire_member` 12 passed. The slot-change refusal test
  fails with the guard removed. `cargo clippy --workspace --tests` (with
  key-rotation): clean.
- Republish, revert and restore-version on an unsealed 1.0.0 volume used to
  work and now refuse until `teagarden volume seal` has run (named in the
  CHANGELOG and TDD). Only the slot-change refusal has its own test; the
  others share `wire_seal::require` and were not exercised end to end.

## Next actions, in order

1. Open the PR. The remote has no `integration` branch, so the policy route
   (feature → integration → main) needs the operator to create
   `integration` from `main`, or to name the target. Do not merge.
2. Live Telegram test (not done): create, attach on a second computer,
   mount, write, `volume seal` on a 1.0.0 volume, decrypt a raw download,
   and look at the documents in a Telegram client.

## Pending operator decisions

- Old plaintext documents: the operator deleted them (15 December 2026).
  Volumes whose 1.0.0 documents were deleted cannot be attached, sealed or
  restored from Telegram; only their local directories hold data.
- Remaining signals (sizes/padding, empty MIME type, grammers InitConnection
  identity, group naming, polling timing): listed in the TDD; each needs its
  own change.
- Seal cutoff (TDD "Known limitations"): whether unopenable documents posted
  after sealing should be treated as foreign.

## Gotchas

- `CARGO_TARGET_DIR=$HOME/.cache/teagarden-target-claude` (off the NFS pool).
  A full `cargo test --workspace` takes about 15 minutes.
- Mock `uploaded_filenames()` returns wire (UUID) names; caller labels are in
  `uploaded_labels()`. `mock.get_raw` returns sealed bytes, `get_document`
  the opened bytes; `put_document` writes raw bytes past the seal (legacy
  fixtures) and forgets the cached classification.
- Tests that fake a 1.0.0 upload through a transport need
  `mock.allow_plaintext_uploads(true)` or `put_document`.
- Header members must be deterministic: a pending header revision is
  retried only if its bytes are unchanged.
- The `tdd_needs_sdd.py` hook strips a leading `../` from the
  `Solution-Design:` value; use a repo-root-relative path. Reported to the
  operator.
- No Asana tools were connected in this session; no Asana task exists for
  this work.
