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
128               8       inner length, little-endian u64     ┐
136               F       front padding                         │ all XOR the
136 + F           N       inner document                        │ seal keystream
136 + F + N       B       back padding                          ┘
```

- The padding bytes are keystream over zeros: pseudorandom, no extra
  randomness needed.
- `F` and `B` come from `keyed BLAKE3(WK, "pad" ‖ nonce)`. `F` depends only on
  that value, so a reader that has opened the prefix knows `F` and reads any
  inner range at `136 + F + offset` without another request. `B` also
  depends on `N` and the size cap. A streamed resume derives the same `F`
  and `B` from the same seed, so retries stay byte-identical, and the total
  size is known before the first part is sent.
- Distribution: `F` is uniform in [0, 16 KiB). The total padding `F + B` is
  uniform in [16 KiB, 16 KiB + max(64 KiB, N / 8)]. Average overhead:
  about 48 KiB on small documents, 6.25 % plus 16 KiB on large ones. A 7.7 KB
  file object goes out as anything from about 24 KB to 88 KB.
- Cap: the padded document never exceeds the transport's document limit
  (2,097,152,000 bytes for user sessions, 4,194,304,000 with Premium;
  52,428,800 bytes through the Bot API). `B` shrinks to fit; `F` always fits because
  the plaintext maxima reserve `8 + 16 KiB` more than before.
- The 8-byte inner length is encrypted with the rest of the body. Reading a
  whole document uses it; range reads do not need it.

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
  reports it (for example "MacBook Pro", "Mac mini", a DMI product name on
  Linux), falling back to "Desktop".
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
- Capacity: the encoder promises that any payload fits in 255 characters, so
  the bound comes from the longest word of each list: the longest sentence is
  41 characters (template 2), six sentences are at most 251 characters, seven
  could reach 293. Six sentences hold 252 bits, which is **30 bytes** of codec
  payload after the length byte. Typical text is shorter than the bound.
- Encryption: plaintext, tag and ciphertext. Two BLAKE3 `derive_key` subkeys
  of the 32-byte description key (MAC and cipher). The tag is the first 12 bytes
  of keyed BLAKE3 of the plaintext; it is the nonce of ChaCha20 (IETF) under
  the cipher subkey, and it is checked in constant time on decrypt. The codec
  payload is `tag ++ ciphertext`, so the longest description is **18 bytes**
  (30 - 12). A longer one is refused with "the description is N bytes; the
  limit is 18 bytes", before Telegram is contacted.
- The same note and key give the same payload, so the leading sentences repeat
  and show that two notes are equal; only the unused bits at the end of the
  last sentence are random. An 8-byte note fills four sentences exactly, so its
  text is identical each time: `set_group_about` treats Telegram's
  `CHAT_ABOUT_NOT_MODIFIED` as success. The number of sentences shows a note's
  length to within about 5 bytes; descriptions are not padded to one length.
- No description: the codec carries 13 to 30 random bytes. Reading with the
  key, they fail the tag check, which the CLI reports as "no description is
  set"; the same report covers a wrong key and edited text.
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
8 MiB in the operator's observation); with padding no two share a size.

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
  documents that open with the device keys, each padded by at least 16 KiB,
  no two of the same size; ranged reads cost the seal head, the tail probe
  and one record; a fresh machine recovers from the head. A device with
  unsealed segments reads them after the keys are installed and seals its
  new writes.
- Not changed: the `teagarden-transport-test` binaries, which drive the
  device against live Telegram for measurements, install no keys.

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
