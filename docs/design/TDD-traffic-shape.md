# TDD: traffic shape and client identity

Solution-Design: docs/SECURITY_MODEL.md

Status: in progress (December 2026). Implemented: section 1 (padding) and
section 2 (MIME type) on `fix/opaque-wire-objects`. Follows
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
- Topics: a volume may own several topics, and each document goes into one
  chosen at random, including metadata snapshots and journal deltas. The
  header records the volume's topics. Discovery, history, journal replay
  and the watcher read every topic of the volume. This is the largest change
  here and comes last; it gets its own section in this document when it is
  built.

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
