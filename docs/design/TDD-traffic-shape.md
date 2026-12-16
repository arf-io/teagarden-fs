# TDD: traffic shape and client identity

Solution-Design: docs/SECURITY_MODEL.md

Status: in progress (December 2026). Implemented: section 1 (padding) and
section 2 (MIME type) on `fix/opaque-wire-objects`; several topics per volume
(section 6) on `feat/multi-topic`. Follows
[TDD-wire-seal.md](TDD-wire-seal.md), which made every document's content and
name opaque. This document covers what an observer can still learn from the
shape of the traffic and from how the client presents itself, and what
changes for each.

## Problem

After the wire seal, Telegram and members of the group still see:

1. document sizes that follow content sizes (small files cluster near the
   7.7 KB TGFE overhead; block-device segments are exactly 8 MiB);
2. an empty MIME type on every document;
3. grammers' default connection parameters at every login (device model
   "<OS> <bitness>", app version "0.10.0", the library's locale defaults);
4. group titles from one generator, short titles padded with 32 hex
   characters, and empty descriptions;
5. bots promoted to administrator with an empty title, named however the
   user named them in BotFather;
6. topic polling every 4 s while active and 30 s while idle, one topic per
   volume, and standalone header documents at policy changes.

The operator's requirement (15 December 2026): every document is randomly
sized with random padding at both ends; the client does not identify as the
library; group names vary and carry descriptions that hide an encrypted
description in English text; bots get real titles and unpredictable names;
updates arrive by push instead of polling; files may spread over several
topics.

## 1. Padding (part of the wire seal format)

The seal has not been released, so padding goes into the v1 format instead
of a later v2.

```text
offset            length  field
0                 128     seal prefix (unchanged: nonce, check, three wraps)
128               16      inner length N (u64 LE) ‖ tag   ┐
144               F       front padding                     │ all XOR the
144 + F           N       inner document                    │ seal keystream
144 + F + N       B       back padding                      ┘
```

- The padding bytes are keystream over zeros: pseudorandom, no extra
  randomness needed.
- Sizes come from a fixed grid of buckets, not from `N` plus noise. The
  bucket edges are 64 KiB and then each edge plus an eighth of it (rounded
  down). A document uses the first bucket whose lower edge is at least
  `N + 144 + 16 KiB`, and its total size is uniform in that bucket. The size
  shows which bucket `N` fell in and nothing finer: an 8 MiB block-device
  segment and one 4 KiB smaller draw from the same range. The first design
  added a uniform pad of width `max(64 KiB, N / 8)` to `N`; the security
  review (December 2026) showed its lower edge and its width each gave `N`
  away after a few hundred documents of one size, so it was replaced before
  release.
- `F` and the position in the bucket come from `keyed BLAKE3(WK, "pad" ‖
  nonce)`. `F` depends only on that value, so a reader that has opened the
  prefix knows `F` and reads any inner range at `144 + F + offset` without
  another request. A streamed resume derives the same `F` and total from the
  same seed, so retries stay byte-identical, and the total size is known
  before the first part is sent.
- Overhead: every document is padded by at least 16 KiB. Rounding up to a
  bucket and the draw within it add on average about 12 % on large documents.
  A 7.7 KB file object goes out as 64 KiB to 72 KiB, like every other small
  document.
- Cap: the padded document never exceeds the transport's document limit
  (2,097,152,000 bytes for user sessions, 4,194,304,000 with Premium;
  52,428,800 bytes through the Bot API). A bucket reaching past the limit is
  cut at it; a document whose bucket starts past the limit is uniform between
  its unpadded size and the limit, so documents near the limit are not all
  exactly the limit. `F` always fits because the plaintext maxima reserve
  `16 + 16 KiB` more than before.
- The inner length carries an 8-byte tag, `keyed BLAKE3(keyed BLAKE3(WK,
  "length" ‖ nonce), N)`, encrypted with it. Whoever stores the document
  cannot change `N` unnoticed (the review found the untagged 8-byte length
  could be bit-flipped). Reading a whole document or a tail uses `N`; range
  reads within it do not need it.
- Residual: the bucket edges are visible. Documents cluster between fixed
  sizes, the same for every volume, which marks the grid but not any one
  document's size.

Block-device segments (`teagarden-dev`) are not sealed today: the block
device uses an unkeyed transport and reads segment tails. Sealing and
padding them is a separate step (section 7).

## 2. MIME type

Documents go up as `application/octet-stream`. That is what Telegram Desktop
and the mobile apps send for a file whose type they do not recognise, and
Telegram does not process it (no thumbnail, no media conversion). An empty
MIME type is something ordinary clients do not send. Claiming an image,
audio or video type would make Telegram try to process the bytes and fail
visibly. The UUID filename with no extension remains: it is unusual, but the
operator requires a UUID name.

## 3. Client identity

TeaGarden sets every `initConnection` field itself instead of grammers'
defaults:

- `device_model`: the host's hardware model name as the operating system
  reports it (for example "MacBook Pro", "Mac mini", a product family such as
  "ThinkPad" derived from the DMI product name on Linux), falling back to
  "Desktop".
- `system_version`: the operating system name and version ("macOS 15.2",
  "Ubuntu 24.04", "Linux 6.8").
- `app_version`: the TeaGarden version.
- `system_lang_code` and `lang_code`: from the system locale, falling back to
  "en".

The profile is created once per installation, stored next to the session
(`client-profile.json`, mode 0600) and reused at every login, because a
profile that changes at each login shows up as a new device each time. Every
field can be overridden in the configuration. TeaGarden does not present
itself as an official Telegram client.

Implementation (`crates/teagarden-telegram/src/client_profile.rs`):

- The profile is passed to grammers through
  `SenderPool::with_configuration`. `create_client` builds the only sender
  pool; the main client and the part client share its handle, so both send it.
- macOS: `sysctl -n hw.model` mapped by prefix ("MacBookPro18,3") or, for
  the "MacNN,N" identifiers of later Apple silicon, by a table of identifiers
  whose family is known; otherwise the "Model Name" of `system_profiler`, which
  runs once because the profile is stored. Linux: `/sys/class/dmi/id/product_name`,
  with firmware placeholders ("To Be Filled By O.E.M.") treated as absent.
- Overrides are environment variables (read from `.env` like every other
  setting): `TEAGARDEN_CLIENT_DEVICE_MODEL`, `_SYSTEM_VERSION`, `_APP_VERSION`,
  `_SYSTEM_LANG_CODE`, `_LANG_CODE`. `TelegramConfig.client_profile` carries
  them. They are applied each time the profile is loaded and are not written to
  the file, so removing one returns to the stable generated profile.
- The language codes can equal grammers' own fallback ("en"), so they are
  checked for form, not for difference. Device model, system version and app
  version are checked never to equal grammers' defaults.
- A `client-profile.json` that exists but cannot be parsed is an error that
  names the file; it is not regenerated, because that would be a new device.
- One profile file per session directory.
- Host facts are read defensively. `sysctl`, `sw_vers` and `system_profiler`
  run by absolute path (`/usr/sbin/sysctl`, `/usr/bin/sw_vers`,
  `/usr/sbin/system_profiler`) with an empty environment and `LC_ALL=C`;
  command output and `/sys`, `/proc` and `/etc/os-release` reads are bounded
  (16 KiB), stripped of control characters and each field is capped at 64
  characters.
- Linux DMI `product_name` is never sent as it is. It is mapped to a product
  family (ThinkPad, EliteBook, OptiPlex, XPS, Surface, "MacBook Pro" for
  Linux on Apple hardware, and a few more); anything else becomes "Desktop".
  That covers hypervisor strings ("QEMU Standard PC", "KVM", "VirtualBox",
  "VMware Virtual Platform"), board names, SKUs such as "20XW0055GE" and
  firmware placeholders, each of which would identify the host or its
  virtualisation.
- The profile file is stored by hard link of a private temporary file. On a
  filesystem without hard links (FAT, some SMB and NFS mounts) it falls back to
  a rename that is not allowed to replace an existing file: the check and the
  rename run under an exclusive lock file
  (`client-profile.json.lock`, created with `create_new`; a lock older than
  30 seconds is treated as left by a crash). A process that finds the file
  already there reads and uses it, so racing first logins still agree.

What the profile does not hide:

- `app_version` is the crate version ("1.0.0"). It is the same for every
  TeaGarden installation of that release, so it remains a per-product mark in
  the account's session list. This is deliberate: the alternative is to send
  a version that belongs to an official Telegram client, which TeaGarden does
  not do. `TEAGARDEN_CLIENT_APP_VERSION` can replace it, at the cost of
  presenting a number that is not TeaGarden's.
- The Bot API HTTP clients (`bot_api.rs`, `BotApiTransport::with_api_base`
  and `short_lived_client`) are built without a `User-Agent`, and their TLS
  hello is the one rustls produces. The profile covers only the MTProto
  `initConnection`; Telegram and anything on the path can still see a
  rustls/reqwest client on the Bot API route.

Not fixable in code: the session list also shows the application name
registered for the api_id at my.telegram.org. Only the account owner can
change it there.

## 4. Groups and topics

- Default group titles come from several templates (word pairs, "The …",
  possessives, a word and a year, a place and an activity), not one
  three-word pattern. A title the user types is sent as typed; the
  32-hex-character suffix for short titles is removed.
- Topic titles keep their random words; the topic icon colour is chosen at
  random from Telegram's six topic colours instead of always the default.
- Group description: an English-looking text that carries an encrypted
  description. Built as described below; the code is
  `crates/teagarden-core/src/volume/description.rs`.

### Description codec (as built)

Bytes become sentences. Each sentence is one of four templates, chosen by two
bits, and each of the five slots in it selects one of 256 words, so a sentence
carries 2 + 5 x 8 = 42 bits:

| # | Template | Example |
|---|----------|---------|
| 0 | `Adj Plural Verb Adj Plural.` | Quiet otters wander old harbors. |
| 1 | `Adj Plural Verb the Adj Noun.` | Quiet otters guard the old harbor. |
| 2 | `the Adj Noun Verbs Adj Plural.` | The quiet otter guards old harbors. |
| 3 | `Adj Plural Verb in Adj Plural.` | Quiet otters wander in old harbors. |

- Lists: `Adj`, `Noun` and `Verb` are hand-written lists of 256 lower-case
  ASCII words (at most six letters each). `Plural` is `Noun` + `s` and `Verbs`
  is `Verb` + `s`; nouns and verbs end in a letter that takes a plain `s`. All
  five lists and the fixed words `the` and `in` are pairwise disjoint (tested),
  so every word names one list and index and the sequence of lists names the
  template. Decoding is exact and needs no search.
- The lists are the format: changing a word makes every description written
  with the old list unreadable, so they are frozen once a release has used
  them. Nouns are regular count nouns (no "sheep", "rice" or "mouse"), so the
  plurals read as English.
- Payload: `[length byte] ++ data`, most significant bit first, over as many
  sentences as it needs; the unused bits of the last sentence are random filler.
  The description layer always passes 30 bytes, so the length byte is 30; the
  codec itself carries any length up to 30.
- Capacity: the encoder promises that any payload fits in 255 characters, so
  the bound comes from the longest word of each list: the longest sentence is
  41 characters (template 2), six sentences are at most 251 characters, seven
  could reach 293. Six sentences hold 252 bits, which is **30 bytes** of codec
  payload after the length byte. Typical text is shorter than the bound.
- Fixed length: a description is always exactly 30 codec bytes, so it is
  always six sentences and the codec's length byte is the constant 30. A reader
  with the public word lists and no key sees the same length for every note and
  for no note at all.
- Encryption: the note goes in a fixed 18-byte block, `length byte ++ note ++
  random pad`. Two BLAKE3 `derive_key` subkeys of the 32-byte description key
  (MAC and cipher). The tag is the first 12 bytes of keyed BLAKE3 of the whole
  block, pad included; it is the nonce of ChaCha20 (IETF) under the cipher
  subkey, and it is checked in constant time on decrypt. The codec payload is
  `tag ++ ciphertext` (12 + 18 = 30), so the longest note is **17 bytes**. A
  longer one is refused with "the description is N bytes; the limit is 17
  bytes", before Telegram is contacted.
- Equal notes: the pad is random and covered by the tag, so the same note gives
  different text each time (setting the same note again changes the text). The
  pad is 17 minus the note's length bytes long, so a 17-byte note has none and
  its text repeats exactly, and a 16-byte note has a one-byte pad (256
  variants). Those notes can show equality across texts. `set_group_about`
  still treats Telegram's `CHAT_ABOUT_NOT_MODIFIED` as success for the repeat
  case.
- No description: the codec carries 30 random bytes. Reading with the key, they
  fail the tag check, which the CLI reports as "no description is set"; the same
  report covers a wrong key and edited text.
- Residual: the word lists and templates are fixed and public to anyone who has
  this source, so the text still marks itself as this codec. The design hides
  the note and its length, not that the codec is in use. Changing that would
  mean per-identity word orders or templates, which the frozen format does not
  have.
- Key: 32 random bytes as hex in `group.json` (`description_key`, absent from
  older files, which still load). Made when the group is created and saved in
  the same write as the group id; made on first `group description --set` for
  an older file. Debug output shows it redacted.
- CLI: `volume create --group-description TEXT` and `dev create
  --group-description TEXT` (group creation only); `group description` reads
  the about text from Telegram (`channels.getFullChannel`) and prints the note;
  `group description --set TEXT` writes it (`messages.editChatAbout`; an empty
  TEXT writes random text).

## 5. Bots

- Each bot is promoted with a non-empty administrator title (rank, up to 16
  characters) drawn from a varied list.
- TeaGarden sets each bot's display name (Bot API `setMyName`) to a random
  human-style name, and leaves its description empty.
- The username is chosen in BotFather and cannot be changed through the API.
  `volume add-bot` warns when it contains "teagarden", "storage", "relay",
  "vault", "sync" or the old generated `{adjective}_{noun}_{number}_bot`
  shape.
Implementation (`crates/teagarden-telegram/src/bot_identity.rs`,
`bot_api.rs`, `commands/volume.rs`, `add_bot`):

- The title list is 44 ordinary group-admin titles of at most 16 characters
  (none contains "bot", "storage", "relay", "vault" or "sync"); one is drawn
  for each promotion. A bot that was added earlier gets a title and a name
  by running `volume add-bot` again with its token: the invite tolerates an
  existing membership, the promotion replaces the title, and the recorded
  token is left as it was.
- `add_bot` calls `setMyName` after the Telegram login is confirmed and
  before the bot is invited and promoted, so group members never see the
  BotFather name. A `setMyName` failure (for example the Bot API's rate
  limit on name changes) stops the command before anything has changed in
  the group. A rerun, which is also how an existing bot is updated, works
  once the Bot API accepts another name change; until then it fails at the
  same step. Skipping the call when `getMyName` already returns a name from
  our lists would avoid that, and is not built. "Leave its description empty" is read as: no
  `setMyDescription` or `setMyShortDescription` call.
- The username warning is advisory and never stops the command. Usernames
  are compared in lower case.
- Tests observe the `EditAdmin` request that is built (rank, rights) and the
  `setMyName` form body received by a local HTTP server. The grammers client
  call that carries the request is not exercised without live Telegram.

- Creating bots automatically through BotFather, as the earlier tgcryptfs
  did, is a separate later change.

## 6. Updates, headers and topics

- Updates (built, `feat/push-updates`): every logged-in session reads
  grammers' update stream for as long as it is connected
  (`topic_watch::spawn_drain`). The stream used to be opened and never read,
  so its unbounded queue grew with every update the account received while a
  mount ran. grammers fills gaps with `updates.getDifference` and
  `updates.getChannelDifference` on Telegram's documented deadlines. A new
  message in a watched topic (`UpdateNewChannelMessage`; posted messages name
  the topic in `reply_to_msg_id`, replies in `reply_to_top_id`, General has
  no topic header) wakes the mount's watcher, which waits a random 0.5–3 s
  so one save's documents are read together, then reads the topic with
  `collect_topic_batch` as before. Updates are only a wake signal; the cursor
  and pagination are unchanged. With no push the watcher re-reads the topic
  after a random 3–9 minutes, drawn afresh each time. It also reads once at
  start and when local file activity wakes it, as before. The fixed 4 s / 30
  s polling is gone: an idle mount made 20 topic reads in ten minutes and now
  makes at most 4. Bot API sessions receive no pushes; a mount with bots
  takes its pushes from the user session. Not verified against live
  Telegram: that a user session is pushed every new message in a forum
  supergroup it belongs to.
- After the security review (December 2026):
  - watches and deliveries use the bare channel id, so the Bot API's `-100…`
    form names the same channel;
  - a session that logs in interactively starts reading its update stream
    as well;
  - when a timed re-read finds documents no push announced, the watcher
    logs it once and re-reads every 30–90 s until a re-read finds nothing
    new. That bounds the delay if pushes do not arrive. A mount's own
    uploads can trigger it, at the cost of a few extra reads.
  - Residual: anyone who can post in the topic sees the topic read 0.5–3 s
    later, which shows a mount is live.
- Headers: every file object's TGFE trailer already carries the complete
  header, so the header travels with every file. With sealing and padding, a
  standalone header document is indistinguishable from any other document.
  Standalone headers stay, because header discovery and policy changes made
  without a file upload depend on them.
- Topics: a volume may own several topics, and each file object, metadata
  snapshot and journal delta goes into one chosen at random. The design is in
  "Several topics per volume" below.

### Several topics per volume (`feat/multi-topic`)

The operator's request (15 December 2026): "One topic per volume makes it easy
to parse. but I mean we can have multiple topics, and the files can go into any
one of the topics randomly, along with the rebuildable journal/sqldb that can
be used to recover a drive from the remote."

**Home topic.** `VolumeConfig.telegram_topic_id` stays the volume's home topic.
`volume attach GROUP_ID:TOPIC_ID` names it. Headers (TGHD, standalone) and the
password and key derivations stay bound to it: `wire::password_key` is salted
by `(group_id, home topic)`, `derive_hierarchy_v1` takes the home topic, and
`discover_latest_header` reads only the home topic. Headers are sealed and
padded, so a header in the home topic looks like every other document. The
other documents of a volume (file objects, snapshots, deltas, device handoffs)
may be in any topic of the set; nothing in their seal names the topic they sit
in, so they open wherever they are.

Standalone headers are the policy documents: they carry the owner's
signed policy (revocations, generation cutoffs, the topic set) and discovery
reads the newest of them from the home topic. Device handoffs and device
records are file objects and are found by reading every topic.

**Topic set.**
- Header member `extra_topics` (TGHD, both formats): the topic ids other than
  home, strictly ascending, each greater than 1 (General is never a volume
  topic), none equal to home, at most 16. The strict order is the canonical
  form, so the same set always encodes to the same bytes and a pending header
  revision is retried only with unchanged bytes. The member is absent when
  empty (`skip_serializing_if`), so a volume with no extra topics produces
  exactly the header bytes it did before this change.
- Config field `extra_topic_ids` in `volume.json`, same rule: absent when
  empty. `compute_config_integrity` hashes the serialized config, so an
  always-present field would change the MAC of every existing config and lock
  old volumes out. A test creates a volume with no extras, checks that
  `volume.json` has no such member, reopens it and checks its anchors; because
  the serializer skips the field when empty, the bytes the MAC covers are the
  bytes a build without the field wrote. (No config file written by an older
  build is kept as a fixture.)
- A header without the member means "home topic only". Headers decode with
  `deny_unknown_fields`, so a binary older than this change cannot attach a
  volume that has extra topics. It fails to parse the header; it does not read
  a partial volume.
- `require_policy_successor`: the new set must contain every topic of the
  previous set. A replayed older header cannot make readers stop reading a
  topic that still holds data. Topics may be added later by publishing a new
  header; none can be dropped.
- `volume create` draws 1 to 3 extra topics at random and creates each with
  `allocate_topic` (random title, random icon colour). The set is written to
  the config before the first header is built, so the first header already
  carries it. `volume delete` deletes every topic of the set.
- Attach reads the header from the home topic, takes the set from the
  authenticated header, then scans all topics. The set goes into the new local
  config.
- `volume create --extra-topics N` (0 to 3, checked before Telegram is asked,
  also by clap) sets the number of extra topics; omitted, one to three are
  drawn. With 0 no member is written to the config or the header, so a build
  from before several topics can attach the volume. If create fails after some
  topics exist (the home topic, or an extra, or setting the upload set), the
  topics it made are deleted again, newest first, and the error names any it
  could not delete. This covers every failure up to and including writing the
  local volume (a read-only volumes directory, for example), for password and
  key-protected volumes. After the local volume exists a failure (the seal
  store, recording the extras, the first header not published) leaves the
  topics, because the local volume's pending header record still points at
  them, and the error says `teagarden volume delete <id>` removes the volume
  and its topics. `HeaderDocument::topic_set()` returns an error
  for a set that is not canonical instead of falling back to the home topic
  alone (decoding refuses such a header already, so only an in-memory header
  can hit it), and its callers pass the error on. The legacy `key rotate`
  installs the volume's topic set on its transport
  (`wire_seal::install_topics`), so the re-encrypted blocks and the snapshot
  spread like other uploads; it does not install the opening keys that
  `wire_seal::install` falls back to, because that transport would then refuse
  every upload.
- A header with a member this build does not know. Anyone in the group can post
  a malformed header, so the scan for the newest header skips a candidate that
  does not parse. A candidate that opens under the volume's wire seal is
  different: only a holder of the volume's keys can seal a document, so it
  comes from a newer build, and skipping it would attach or mount an older
  revision as though it were the newest. If such a candidate fails to parse
  because of an unknown member, the scan stops with "header revision N uses a
  newer format; upgrade teagarden". Whether a document opened is read from the
  transport's seal cache (`BlockTransport::was_sealed`, filled when the
  document is read). An unsealed header with the same member is still skipped.
  Builds before this one give two other messages for a volume with extra
  topics: on attach "no TGHD header found in Telegram topic" (their header
  parse refuses the member, so every header of the volume is skipped), and
  when opening the local config "volume config integrity check failed — KDF
  parameters may have been tampered" (the config's integrity MAC covers the
  extra-topic list, which they drop on read). Both are in the changelog.

**Writes.** Each transport holds an upload topic set, installed by the CLI
with the same call that installs the wire keys (`set_upload_topics`). Without
a set a transport uploads to its one selected topic, as before, so devices and
old volumes are unchanged. With a set:
- `upload_block`, `upload_file_object`, `upload_file_source` and
  `sync_metadata` choose a topic uniformly at random from the set for each
  upload (file objects, metadata snapshots and journal deltas), with one
  exception. A streamed upload (`upload_file_source`) carries a durable
  publication id, the `random_id` of its `SendMedia`, which is kept across
  crashes so that a resumed upload re-sends the same id. Its topic is
  `set.all()[publication_id.rem_euclid(len)]` (`Placement::Publication`), so
  the resumed send goes to the topic that may already hold the first one
  instead of a fresh random topic, and Telegram's duplicate check by
  `random_id` has the same peer and topic to compare. Uploads without a stable
  id (in-memory documents, which draw a `random_id` per call and keep their
  topic through that call's retries) stay random. Not verified against
  Telegram: whether its duplicate check is per chat or per topic; the pin does
  not depend on which.
- `upload_home` is a separate method, for documents that must be in the home
  topic: standalone headers. Its default is `upload_block`; transports with a
  set override it. The choice is by method, never by the filename label, which
  is for logs only.
- MTProto sends use `top_msg_id`/`reply_to_msg_id` of the chosen topic; Bot API
  posts use it as `message_thread_id`. The chooser sits in each transport, so a
  `MultiTransport` forwards the set to every session and each session picks
  for its own uploads.
- A read of a topic used to rebind the transport's selected topic as a side
  effect. With several topics read in turn the last one read would become the
  upload route. A read now binds only when nothing is selected or the group
  differs.

**Reads.** `topic_poller::SetPager` pages the union of the set newest first.
Per topic it keeps the messages fetched and not yet returned, the topic's own
offset and an exhausted flag. A page is the newest `limit` ids of the merged
buffers (ids are channel-wide and increasing, so the merge is the true order);
a topic is asked again only when it is not exhausted and its buffer does not
reach down to the page's cutoff, the `limit`-th newest id buffered, because
everything the topic holds below its buffer is older than its oldest buffered
id. Refills ask for 100. The page is exhausted only when every topic is and
every buffer is empty. A scan of 3000 messages over four topics cost 124
requests when each page asked every topic for a full page and kept a quarter
of each; with the pager it costs 36 (the test allows 40): about one request per
hundred messages, plus the probe of each topic that the first page makes. With
a one-topic set the pager is that topic's own pages. The watcher's batch, the
mount-time scan, the export and the device-transition scan hold one pager for
the whole read. `list_set_page` is the one-page form for a caller that
continues from a cursor. The watcher, mount-time scan, attach, history,
restore, export and device-transition reads all page through these. Journal replay and snapshot restore fetch by message id
(`parent_msg_id`, `metadata_snapshot_id`), which is channel-wide, so they need
no change.

**Cursor.** The persisted cursor is one message id (`sdo_poll_cursor`), and the
mount refuses a cursor that moves backwards. Per-topic cursors would change
that table and the mount's apply path. The scheme used instead keeps one
cursor and fixes the race:

> Reading topics one after another with one cursor loses messages. Read B
> (newest 480), then A (newest 500); message 490 lands in B between the two
> reads; the cursor becomes 500 and 490 is never read.

Rule: the first page of a read of a set is taken in two passes. Pass 1 asks
each topic for its newest id above the cursor; M is the largest. Pass 2 reads
every topic with exclusive upper bound M + 1, sent as `offset_id` as well as
`max_id`. The batch's high-water id, and the next cursor, is M.

Why the bound is also the offset. Telegram slices a page by `offset_id` and
`limit` and only then filters by `min_id` and `max_id`. With `max_id = M + 1`
and no offset, the slice is the newest `limit` messages of the topic, and the
filter drops those above M. If k messages landed in a topic between the passes
the page holds `limit - k` messages, the topic reads as exhausted (a short
page), and the cursor passes the messages below. With `offset_id = M + 1` the
slice starts at M and the filter has nothing to remove. A watcher with a
backlog of more than one page in one topic, or a member who floods a topic,
loses messages this way; tests cover both.

Proof that nothing at or below M is missed. Message ids are assigned in
increasing order channel-wide (one counter for the supergroup), and a message
is readable once assigned: the same assumption `collect_topic_batch` makes for
one topic when it fixes its high-water id. M was observed in pass 1, so every
message with id <= M was already assigned when pass 2 began. A message that
lands during or after pass 1 and is not in pass 1's view has an id above the
newest id seen in its own topic, but it may still be at or below M (the 490
case). Pass 2 starts after pass 1 ended and reads each topic up to M, so it
sees 490. Messages assigned after M was observed have ids greater than M and
are read next time, because the cursor is M. The cost is one extra request per
topic on the first page of a read (N requests, limit 1), only when the set has
more than one topic.

The same two-pass first page serves the mount-time scan, where the cursor
that the watcher starts from is the scan's high-water id.

**Watcher.** `TopicWake::watch` is per `(channel, topic)`. The watcher takes a
`Notify` for every topic of the set before its first read and waits on all of
them each round with `select_all`, so a push in any topic wakes it. Resync
timers are unchanged.

**As built.**
- The set is installed on a transport by `wire_seal::install` (from the local
  config; every command that installs the seal keys gets it), by
  `prepare_sdo_mount` (from the authenticated header, which wins) and by the
  history commands (from the header they discover). `volume create` installs
  it on the creating session.
- Device records and key handoffs are file objects and spread like any other;
  only standalone headers go to the home topic (`upload_home`). Readers read
  every topic, so nothing depends on where a handoff sits.
- `volume delete` deletes the extra topics first and the home topic last, and
  can be run again after a failure. Each extra topic it deletes is recorded in
  the volume's config (`deleted_extra_topic_ids`, resealed like any other
  config field, absent while empty) before the next is deleted; a retry skips
  the recorded ones. A topic Telegram says does not exist counts as deleted
  too (`TelegramError::TopicNotFound`, mapped from `TOPIC_ID_INVALID` only: a
  deletion that is wrongly taken for done would let the local volume, the only
  record of where the data is, be removed while the data stays on Telegram. A
  read also maps `MSG_ID_INVALID`, which `messages.getReplies` lists), which covers a deletion whose answer was lost
  before it was recorded and a topic an administrator deleted. The local volume
  is removed only when every topic is gone. The mock models a deleted topic
  (its messages go, reads and a second deletion fail) and can fail the n-th
  deletion; the retry has not been tried against Telegram, and the error names
  are the ones Telegram's method pages list, not ones observed here.
- A read of a volume with a missing topic fails with "topic N of volume V does
  not exist on Telegram": the pager returns the typed error and the CLI adds
  the volume at every set-read site (mount scan, attach, export, device
  transition, the watcher's log line).
- The mock does not list metadata snapshots as topic messages (it never did);
  it records the topic of every upload, snapshots included, for tests
  (`MockTransport::upload_topic_of`). That a snapshot or delta posted to an
  extra topic is found again is therefore covered by the fetch-by-id design,
  not by a listing test.
- The watcher's topic set is fixed when the mount starts. A header that adds
  topics later is picked up at the next mount.

**Known gap: a topic deleted by someone else.** A group administrator can
delete an extra topic. The volume's headers still name it, so every read of
the set fails with the error above until the topic is retired: a read cannot
tell a deleted topic from one that holds no documents yet. Fixing it needs a
retired-topics member in the header, signed by the owner (it is part of the
header the owner signs), that readers skip and that a successor may add to but
never remove from ("move-in only", the mirror of the add-only topic rule).
That member is not built; it is the follow-up, and until it exists such a
volume stays unreadable (its other topics' documents are not lost, only not
readable through this build).

**Not built: `volume add-topic`.** Publishing a new header with one more topic
is small, but a computer that is mounted when it happens keeps watching its old
set and would not read files that land in the new topic until it remounts.
Making the poller adopt a changed header set is its own change, so adding
topics waits for it. The header rule (a successor may add, never drop) and the
transport call (`set_upload_topics` replaces the set) are ready for it.

What the change has to cover, found while reading the code for it:
- `start_prepared_sdo_mount_poller` reads the header a second time
  (`discover_latest_header`) and takes the watcher's topic set from that
  second read, while the mount scan took its set from the first. A header
  published between the two reads gives the scan one set and the watcher
  another. Both must use the same header.
- `refresh_device_transition` and `encode_slot_header` build their topic set
  from the local config (`config.topic_set()`, `config.telegram_topic_id`),
  not from the newest header. After an add they would read, or write, the old
  set until the config is updated.
- A watcher that adopts a new topic must first read that topic from its
  creation id (the topic id is its first message id, so ids above it are the
  topic's whole history), and only then resume the shared cursor. The cursor
  is one message id for the whole set; it is already past the messages that
  landed in the new topic before the watcher knew of it.
- Precondition: every computer of the volume runs a build with the header scan
  that stops on a header it cannot parse (above). An older build skips the new
  header, as junk, and keeps the old set silently; with the scan above it stops
  and says to upgrade. Adding a topic is safe only after every computer has
  that build.

**Topic ids show the grouping.** `volume create` makes the extra topics straight
after the home topic, with the same account, so their ids (a topic id is the id
of its creation message) are close to consecutive, with only the volume's own
messages and other accounts' between them. Anyone who can list the group's
topics can see that these topics were made together, and which ones. Options,
none built: create the extras later, at random times (costs: a first header
that names topics that do not exist yet, or an add-topic that is not built, and
a window with one topic); create a pool of topics ahead, some unused, so ids do
not follow volume creation (costs: empty topics in the group that look odd, and
a pool to manage and delete); share topics between volumes (costs: a volume's
readers then page through another volume's messages, and `volume delete` could
no longer delete a topic outright).

**Tests** (against `MockTransport`; none touches Telegram):
- core: header round trip and absence, a header and a config written before
  this change decode and open unchanged, the canonical-form rules, the
  successor rule, `HeaderDocument::topic_set()` refuses a set that is not
  canonical, `TopicSet::pinned` picks `n.rem_euclid(len)` (negative numbers
  included), the config's `deleted_extra_topic_ids` is absent when empty and
  covered by the integrity MAC;
- telegram: uploads spread over every topic and none outside the set, `upload_home`
  always home, a streamed upload goes to the topic its publication id selects
  (and `Placement::Publication` always picks the same one), a read does not move
  the upload topic, merged paging covers the union once in order, the cursor
  race on the watcher's batch and on the newest-first scan, the two-pass first
  page with a backlog of more than a page in one topic and with a flood of
  foreign messages (both under Telegram's slice-then-filter paging), a scan of
  3000 messages over four topics takes at most 40 requests (36), the pager
  reads skewed topics once in order at every page size, the mock's deleted
  topic loses its messages and refuses reads and a second deletion, the
  deletion and read error classifiers (`topic_gone_on_delete` accepts
  `TOPIC_ID_INVALID` only), the watcher wait, a `MultiTransport` forwards the
  set, Bot API posts name the chosen `message_thread_id` (a local HTTP server
  reads the form);
- cli: `create` makes 1 to 3 extras and records them in the config and the
  first header; `--extra-topics` is 0 to 3 in clap and again before Telegram is
  asked; 0 writes nothing an older build rejects; a volume with no extras
  mounts, writes and attaches as before; a create that fails part way (a topic
  creation, or a read-only volumes directory, for both volume kinds) deletes the
  topics it made and names any it could not; one that fails after the volume
  exists says how to remove it; every header revision lands in home; the watcher
  wakes and reads on a push in any topic and ignores a topic outside the set;
  `delete` removes every topic; a `delete` that fails part way records what it
  deleted, keeps the local volume and, rerun, deletes each topic once; a topic
  already gone counts as deleted; a read of a volume with a missing topic names
  the topic and the volume; a header sealed under the volume's keys with an
  unknown member stops attach with the upgrade message, the same bytes posted
  unsealed are skipped; legacy `key rotate` spreads its uploads over the
  volume's topics; a fresh computer attaches from the group, the home topic and
  the password, and rebuilds a 3-topic volume with 90 files, then writes into all
  three topics itself.

Each guard was removed once and its test failed (results in the commit
messages for core and telegram; cli below). cli: header upload by
`upload_block` fails `every_header_revision_goes_to_the_home_topic`; a scan of
the home topic only fails the fresh-computer test; a watcher on the home topic
only fails the watcher test; skipping `record_extra_topics` fails three tests;
deleting only the home topic fails the delete test; forwarding the set to the
first session only fails the `MultiTransport` test. Review changes of 15
December 2026: dropping `offset_id = bound` from pass 2 fails 4 of the cursor
tests (3 fixtures on the older `list_set_page`, 4 once the pager held it);
dropping the pager's buffers after each page (the old stateless behaviour)
fails the request-count test with 124 requests; refilling a topic only when its
buffer is empty fails the skew test; the mock not pinning a streamed upload,
`choose` ignoring the id, and `pinned` using the absolute value each fail their
test; not recording a deleted topic fails the resume test, treating a missing
topic as an error fails the already-gone test, reporting a missing topic in the
transport's own words fails the naming test; skipping the unknown-member stop
fails the sealed-header test and dropping the sealed condition fails the
unsealed one; no cleanup after a failed create, no upper bound in
`create_with_extra_topics`, clap accepting any number, `key rotate` not
installing the set, and `topic_set()` falling back to the home topic each fail
their test. One mutant survived: making the pager refill every topic that is
not exhausted at every page passes, because it is equivalent (the whole read
lands in the first page, which is correct and needs fewer requests).

Not verified without live Telegram: that `messages.getReplies` pages the way
the mock does, which follows Telegram's documentation of offsets
(<https://core.telegram.org/api/offsets>, "Additional filtering"): the page is
sliced by `offset_id` and `limit` first, and `min_id`/`max_id` only filter that
slice. A single-topic read sends `max_id` only together with an `offset_id`
that is already below it, so it never relied on `max_id` to slice; the first
page of a set read does, which is why pass 2 sends the bound as the offset as
well (see "Cursor"). Also not verified: that a user session is pushed every
message of every topic it belongs to, and the real client's no-rebind rule
(the same rule is tested on the mock).

## 7. Block-device segments

Built on `feat/device-seal`. Every `dev` command that connects (create,
status, serve, gc, resize, recover) installs seal keys on its transport, so
segments, heads and checkpoints go up sealed and padded like every other
document. The device's segments had a fixed size (the segment target,
8 MiB in the operator's observation); with padding each size is drawn from
its size bucket (section 1).

- Keys: `wire::device_keys(root)` derives the volume key, the password-slot
  key and the root-slot key from the device's hierarchy root. A device has no
  password or recovery slot of its own (its credential is its root), and
  every computer that opens it derives the same keys, so nothing is stored
  or carried in a header.
- Tail reads: `download_tail` reads the seal head (prefix and inner length)
  once per document, then the last bytes of the inner document, never the
  padding. A cold ranged read costs one more request of 136 bytes than
  before.
- Devices written before this read their unsealed segments as stored (the
  seal head does not open, so the tail is read raw) and seal what they write
  next.
- Tests: a device over the test transport with keys installed uploads only
  documents that open with the device keys, each padded by at least 16 KiB
  to a size within its bucket; ranged reads cost the seal head, the tail probe
  and one record; a fresh machine recovers from the head. A device with
  unsealed segments reads them after the keys are installed and seals its
  new writes.
- The `p3_device_e2e` measurement binary installs the device's seal keys
  too. The transport measurement binaries (`teagarden-transport-test`,
  `p1_feasibility`) still upload random test blobs unsealed.
- Tail reads check their arithmetic (`checked_add`, `range_fits`) and treat a
  length field that does not verify as an error (security review, December
  2026).

## Tests

Each section is tested where it is built:

- padding: known answers, size distribution bounds, the cap, byte-identical
  resumes, and range reads at random offsets;
- MIME: the value each transport sends;
- identity: the parameters passed to the connection;
- groups: template variety, the description codec round trip and its
  capacity limit, the absence of the hex suffix;
- bots: the rank and display name sent;
- updates: the watcher wakes on a pushed message without waiting for a
  timer.

Live Telegram is not used by these tests.
