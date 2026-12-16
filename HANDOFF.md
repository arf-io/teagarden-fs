# HANDOFF: traffic shape (wire seal and what still identified the app)

Updated 2026-12-15. Worktree `/Users/hedon/teagarden-fs-wt/claude-20261215-0955`.
Every branch below is pushed to GitHub (`origin`, arf-io/teagarden-fs) and to
the forge (`claude-forge:hedon/tgcryptfs.git`, always with
`--no-follow-tags`), except where marked.

## Request

1. Every document sent to Telegram is named with a UUID and carries nothing
   readable: the wire seal on `fix/opaque-wire-objects`.
2. Operator follow-up on 15 December 2026:
   - push to git.arf.io and its CI;
   - give the refusals in republish, revert, restore-version and revocation
     their own tests;
   - remove what still identified the app: sizes, MIME type, client
     identity, group names and descriptions, bot titles and names, polling,
     one topic per volume.

## Branches and merge order

Merge `fix/opaque-wire-objects` first. The feature branches each contain it
and can follow in any order. They conflict only on neighbouring
CHANGELOG.md and `crates/teagarden-telegram/src/mock.rs` additions; keep
both sides. `feat/multi-topic` contains all of them and goes last.

| Branch | What it does | Design |
|---|---|---|
| `fix/opaque-wire-objects` | Wire seal. Refusal tests for every publishing command. Sizes drawn from fixed buckets (64 KiB, then each edge plus an eighth). Authenticated 16-byte length field. `application/octet-stream`. Transport read hardening. Seal keys carried across a root rotation (`key-rotation` build). | TDD-wire-seal, TDD-traffic-shape §1–2 |
| `feat/push-updates` | Watcher wakes on Telegram's pushed updates. Random 3–9 min re-read, or 30–90 s after a re-read finds documents no push announced. Update stream drained, including after an interactive login. Channel ids normalised. | TDD-traffic-shape §6 |
| `feat/device-seal` | Block-device segments, heads and checkpoints sealed and padded with keys from the device root. Checked sealed tail reads. `p3_device_e2e` seals too. | TDD-traffic-shape §7, BLOCK_DEVICE |
| `feat/client-identity` | Per-installation `ConnectionParams` profile (`client-profile.json`) instead of grammers' defaults. Random bot admin titles and `setMyName` display names. Username warnings. | TDD-traffic-shape §3 |
| `feat/group-shape` | Group titles from nine templates, with no hex suffix. Random topic icon colour. Encrypted 17-byte note carried in English-looking sentences in the group's about text. `teagarden group description`. Atomic `group.json`. | TDD-traffic-shape §4 |
| `feat/multi-topic` | One to three extra topics per volume. Uploads spread over them; reads merge them. See the notes below. | TDD-traffic-shape §6 "Several topics" |

## Validation (mock transports; no live Telegram)

- `check/traffic-shape-combined-3` (local only) is the four feature branches
  merged together, including the rotation fix:
  - `cargo test --workspace --all-targets --features teagarden-telegram/test-util`:
    1537 passed, 0 failed;
  - the same with `key-rotation`: 1573 passed, 0 failed;
  - clippy `-D warnings` for both feature sets: clean;
  - `cargo fmt --check`: clean.
- Fix branch alone, at ebbfc94: default 1458 passed, 0 failed; with
  `key-rotation`, 1494 passed, 0 failed.
- Mutation checks each failed their test with the fix removed:
  - the refusal guards;
  - every rotation seal step (list in the rotation commit messages);
  - the missed-push short re-read;
  - the slow idle re-read (150 reads in 10 min with the old 4 s timer).
- `feat/multi-topic` at b6de0ce, with every branch above merged in:
  - default features: 1588 passed, 0 failed;
  - `key-rotation`: 1623 passed, 1 failed. The failure was
    `a_rotation_moves_the_seal_to_the_new_credentials_and_keeps_old_documents`,
    which listed only the home topic while its marker went to a random topic.
    It was fixed in b6de0ce and passed 3 of 3 runs alone. The full suite was
    not rerun after that test-only change.
  - clippy for both feature sets: clean.

## Next actions, in order

1. Operator: re-register the forge runner. `forgejo-runner-ci` (container
   124151201 on demonic) was seen logging "unregistered runner", so every
   forge run waits. It needs a Forgejo admin registration token. The agent
   account cannot read container state (`pct` needs root).
2. Operator: create `hedon/teagarden-fs` on git.arf.io, where push-to-create
   is off, or name the repository to use. The branches are in
   `hedon/tgcryptfs` for now, whose own history is unrelated.
3. Operator: create `integration` from `main` on GitHub. Then open the PRs
   in merge order:
   ```
   gh pr create --base integration --head fix/opaque-wire-objects
   gh pr create --base integration --head feat/push-updates
   ```
   Do the same for the other branches. No PR is open and nothing is merged.
4. Live Telegram test. Not done.
   - Create a volume, attach on a second computer, mount on both, write.
   - Check that a push wakes the other mount within seconds.
   - In a Telegram client, check:
     - document names, sizes and MIME type;
     - the session-list entry;
     - the group title and about text;
     - bot titles and names;
     - the topics.
   - `dev create`, write, and read back.
5. Not built:
   - BotFather automation for creating bots;
   - `volume add-topic`;
   - a retired-topics header member (an admin deleting an extra topic stops
     reads of the set);
   - a `keyslot enroll` for passwords (it would need the bootstrap described
     in TDD-wire-seal "Known limitations").

## Operator decisions and facts

- The operator deleted the old plaintext documents on 15 December 2026.
  1.0.0 volumes whose documents are gone cannot be attached, sealed or
  restored from Telegram; only their local directories hold data.
- MIME type: `application/octet-stream`, the type ordinary clients send for
  a file they cannot classify. An empty type was distinctive, and naming a
  false type would invite previews and invite checks against the bytes.
- The application name in Telegram's session list comes from the api_id
  registered at my.telegram.org. Only the account owner can change it.
- Open: whether unopenable documents posted after sealing should be treated
  as foreign (the seal cutoff in TDD-wire-seal).

## Gotchas

- Build caches:
  - use `CARGO_TARGET_DIR=$HOME/.cache/teagarden-target-<name>` (off the NFS
    pool);
  - the disk is about 96% full;
  - one full-workspace run takes about 15 minutes per feature set.
- CI runs the whole suite with `--features key-rotation` as well. Run both.
- `teagarden-telegram`'s `sdo_enumeration` test needs `--features test-util`.
- Push with `--no-follow-tags`: `push.followTags=true` once pushed `v1.0.0`
  to the forge, and that tag had to be deleted.
- Mock transport helpers:
  - `uploaded_filenames()` returns wire (UUID) names, and
    `uploaded_labels()` the caller's labels;
  - `get_raw` returns sealed bytes, and `get_document` opened bytes;
  - `message_ids()` lists stored messages;
  - `push_topic_message()` simulates a pushed update;
  - faking a 1.0.0 upload needs `allow_plaintext_uploads(true)` or
    `put_document`.
- A test that counts upload parts must count the stored (sealed, padded)
  document, not the inner size.
- Header members must be deterministic: a pending header revision is
  retried only when its bytes are unchanged.
- The `tdd_needs_sdd.py` hook strips a leading `../` from `Solution-Design:`.
  Use a repo-root-relative path.
- No Asana tools were connected in these sessions, so no Asana task exists.

## feat/multi-topic in detail

Branch `feat/multi-topic`, worktree `/Users/hedon/teagarden-fs-wt/wt-multi-topic`.
Request: "we can have multiple topics, and the files can go into any one of
the topics randomly, along with the rebuildable journal/sqldb that can be used
to recover a drive from the remote." Design: docs/design/TDD-traffic-shape.md
section 6, "Several topics per volume". Reviewed (`red_team_medium_high`);
every review item applied or recorded in the TDD.

### Done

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
- Tests on this branch after the review changes (before the final merges): telegram 131, core lib 322,
  cli (all targets) 354, fuse 198 passed, none failed; clippy clean with and
  without `teagarden-cli/key-rotation`; rustfmt clean. The final merged
  branch's full-workspace results are in "Validation" above.

### Next actions, in order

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

### Gotchas

- The cli unit suite takes ~6 minutes on a quiet machine, more when loaded.
- A build before this change cannot attach a volume with extra topics (header
  parse fails on the unknown member); `volume create --extra-topics 0` makes a
  volume it can attach.
- `volume create` removes the topics it made only while the volume has no
  local state; after that a failure leaves them (TDD).
