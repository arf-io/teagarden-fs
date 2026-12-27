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

### Reading the starts

A mount needs the header at the start of each document. The client reads it with one
request of a fixed length (`HEAD_LEN + KEPT_HEAD_LEN` in
`crates/teagarden-telegram/src/wire.rs`), whatever the header needs, and keeps it in
memory as Telegram holds it, sealed. Before, a third request had the length of the
header, and so told roughly how long the file's path was. Only a header longer than
4 KiB still costs a second request.

Where a document is comes with the list of the topic and is used for ten minutes. When
Telegram refuses the file reference, the client asks once and reads again. When a list
shows another document in a message, or this client deletes the message, what was kept
of it is dropped. The requests go out one after another, as before: fewer of them, not
more at a time, so that Telegram's limits are not nearer.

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
- The group is moved to the Archive and muted on the user's own account by
  default, so a stray tap in the chat list does not reach a topic (section 6,
  "Prevention").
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

### Creating bots through BotFather (`volume create-bots`)

`volume create-bots VOLUME [--count N] [--reuse]` drives @BotFather through the
user's own MTProto session and hands each new bot to the `volume add-bot` path
(`register_bot` in `commands/volume.rs`: `getMe`, `setMyName`, invite and
promotion with post rights only, token recorded under the `.env` lock).
Both commands call that one function. The token is a `BotToken`, which prints as
redacted; it reaches the `.env` file and the Bot API and nothing else.

This restores what commit cea1e94 removed. That change took out the dialog, its
flood-wait and help-menu parsers and `volume add-bots` because the dialog slept a
random 8 to 30 seconds between messages so that it would look like a person. The
random delays are not back.

Names:

- Display names (`/newbot`, and `setMyName` in `register_bot`) come from
  `random_bot_name`; administrator titles from `random_admin_title`.
- Usernames come from `random_bot_username(display_name)`: one of six shapes
  (first name and surname, joined or with an underscore; first name, surname
  initial and two digits; initial and surname; first name and a word; word, first
  name and two digits), lower case or CamelCase, ending in `bot`, `_bot` or
  `Bot`. A candidate is rejected when it is outside 5 to 32 characters, when
  `username_warning` flags it, or when it contains every word of the display name.
  Nothing in it is tied to the project. BotFather's "taken" and "invalid" replies
  make the dialog send another username, up to five in a row (it stays in the
  username step; BotFather keeps asking).

Pacing is set by BotFather's replies and Telegram's limits:

- One message is sent, BotFather's reply to it is read (`messages.getHistory` on
  the BotFather dialog with `min_id` set to the sent message's id, every
  second, 60 seconds at most), and only then is the next sent, never closer than
  2 seconds to the previous one. The fixed gap is the only delay the dialog adds.
  Replies are read from history because the update stream is consumed by the
  watcher's drain (section 6).
- "Please try again in N seconds" and an MTProto `FLOOD_WAIT_N` on a send are
  waited out for exactly N seconds: no margin and no clamp (the earlier tool added
  2 seconds and clamped to 600). A number with a unit ("3 minutes") is converted.
  A reply that says "too many attempts" with no number waits 60 seconds. A wait
  over 15 minutes stops with `RateLimited { seconds }`, so the user can run the
  command later. A flood reply to a username releases that name and starts the bot
  over from `/newbot`.
- Bounds per bot: 4 flood waits, 3 help-menu restarts, 5 usernames, 60 seconds
  per reply.
- Help-menu desync (the reply to `/newbot`, the display name or the username is
  BotFather's command menu): send `/cancel`, pause a fixed 30 seconds (the
  earlier tool's value, which worked live), start again from `/newbot`.
- BotFather allows 20 bots per account. A reply that says the limit is reached
  ends the command with `TelegramError::BotLimit`, "BotFather allows 20 bots per
  account", and no username pending. The wording of that refusal is not known:
  the parser matches a list of phrasings (`is_bot_limit`), and a reply that
  matches none stops the dialog as an unexpected reply that quotes BotFather
  (redacted). Premium accounts may own more than 20; the command does not count
  bots itself.
- Any reply that fits no step stops the command. It is not retried.

Crash safety (`commands/botfather.rs`):

- `botfather.json` (config directory, mode 0600, atomic write) has `pending`
  (usernames sent whose bot may exist) and `created` (bots this command
  registered, with their numeric ids). It holds no token.
- A username is written to `pending` before it is sent (`Ledger::username_sent`);
  it leaves `pending` when BotFather refuses it, or after registration. If
  registration fails (the group call, the Bot API), the bot stays pending.
- A run starts with `pending`: `Dialog::token_for` sends `/cancel`, then `/token`,
  looks for the bot among the buttons of BotFather's list and selects it. A bot
  not in the list is dropped (never created, or held by someone else). Pending
  bots count toward `--count`.
- `/token` issues a new token and revokes the old one (Telegram's bot features
  page: "use the /token command to generate a new one"). So it is used only for a
  bot whose token nothing uses: a pending bot (its token was never recorded) or,
  with `--reuse`, a bot this command made and that has left the `.env`. The
  command does not read `/mybots`, which would show bots it did not create, and
  does not adopt them; `volume add-bot` is the way to add those. Not built:
  retrieving the current token without revoking it, which `/mybots` offers only
  through inline-button callbacks.
- If the process dies after the token was recorded in `.env` and before
  `botfather.json` was updated, the next run revokes that token and records the
  new one in place (`bot_env` replaces a changed token of the same bot id).
- An exclusive non-blocking lock on `botfather.json.lock` is held for the whole
  run, so two runs never drive BotFather at once.

Token handling: a reply that fits no step is quoted in the error only after
`redact` has replaced every `digits:secret` run and any other 24-character run of
token characters, and cut it to 240 characters. `Reply` and `BotToken` do not
print their content in `Debug`. No reply is logged.

Not verified live (no credentials here): BotFather's texts for the limit, for
`/token` and for the invalid-username replies are recalled or constructed, and the
reply keyboard of `/token` is read from `ReplyKeyboardMarkup` and
`ReplyInlineMarkup` buttons. Telegram may rate-limit or restrict an account that
creates bots quickly; the user-facing text says so.

Tests: the reply parsers (the old tool's recorded texts, the recalled texts, and
a constructed limit text, each marked in `botfather::fixtures`), the dialog over
`FakeBotFather` (an in-process fake, `fake_botfather.rs`, not Telegram) with
paused time (the exact flood wait, an MTProto flood, the cap, the bounds, the
help menu, username retry, the limit, a lost reply, `/token`), and the loop in
`commands/botfather.rs` (the record written before the username is sent, crash
recovery after a lost reply and after a failed registration, pending counting
toward `--count`, `--reuse`, the limit, and that no token reaches an error, a
progress line or the record). The grammers-backed chat and the registration
against the real Bot API and group are not exercised without live Telegram.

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
  - a read that failed is tried again after 3, 6, 12, 24 and 48 s and then
    every minute, until one succeeds. The push that asked for it does not
    come twice, so the change waited for the timed re-read before, up to nine
    minutes. An idle mount whose reads succeed reads as seldom as before.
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

### Topic resilience (`feat/topic-resilience`)

Operator, 15 December 2026: a deleted extra topic must not stop reads, and "we
should try and prevent that from happening". This replaces the earlier "known
gap" (a topic deleted by someone else made every read of the volume fail) and
the "not built" note on `volume add-topic`.

**Retired topics (header member).** `HeaderDocument.retired_topics` (TGHD,
both formats) lists the extra topics that are gone from Telegram: strictly
ascending, each one of `extra_topics`, never the home topic (it holds the
headers and the key derivations are bound to it), absent when empty (so a
header with none encodes as before). `require_policy_successor` makes it
move-in only, the mirror of `extra_topics`: a revision may add to the list,
never remove from it, so a replayed older header cannot make readers ask a
deleted topic again or let uploads go to it. A retired topic stays in
`extra_topics`, which a header never drops.

`TopicSet` carries both lists. Its `all()`, `extra()`, `len()`, `contains()`,
`pinned()` and `pick()` describe the *live* topics only, so every reader and
every upload that takes its topics from `HeaderDocument::topic_set()` or
`VolumeConfig::topic_set()` skips a retired topic without a change of its own.
`declared_extra()` is the full list: what a header records and what `volume
delete` asks Telegram to delete (a topic wrongly taken for gone is deleted
rather than left behind). The local config has the same list
(`retired_topic_ids`, absent when empty, covered by the integrity MAC), for a
computer that found the topic gone before the owner published it.

**Reads skip a missing extra topic.** `SetPager::tolerating_missing_extras(home)`
drops a lane whose topic Telegram says does not exist (every topic but the home
topic), clears its buffer, and lists it in `missing_topics()`; the rest of the
read goes on. The home topic keeps failing: it holds the headers, and a volume
whose headers are gone has nothing to attach or mount. `collect_set_batch_
skipping_missing` is the watcher's form and returns the topics it skipped.
Without the opt-in a pager fails as before.

**Uploads skip it too.** `UploadTopics::retire(topic)` takes a live extra
topic out of a transport's installed set and returns whether it did (never the
home topic, never a topic outside the set). The real client maps
`TOPIC_DELETED` from `messages.sendMedia` (the error that method's page lists
for a deleted topic; not observed against Telegram here) to `TopicNotFound`,
and on that error retires the topic and sends to another one of the set. The
Bot API transport does not retire: it takes the live set the CLI installs, and
a send to a deleted thread fails. The mock refuses a send into a deleted topic
the same way, so a test can tell a write that went to a dead topic.

**A topic deleted by someone else: what each command does.** A group
administrator can delete an extra topic from any Telegram app (the bot has no
topic rights, see "Prevention"). A read cannot tell a deleted topic from one
with no documents, and `MSG_ID_INVALID` also maps to `TopicNotFound`, so a
pager that reports a topic missing is checked once more (`list_topic_page`
with limit 1) before anything is recorded; if Telegram answers the second
time, the command stops with "reported missing and then answered ... Nothing
was recorded. Run the command again.". Retirement is irreversible, so it is never recorded on one
unconfirmed read.

- `volume attach`: scans with the tolerant pager, and records the topic in the
  new config's `retired_topic_ids` together with the header's own list.
- Mount (`prepare_sdo_mount`): the same scan; the topic is recorded in the
  config, the transport's live upload set is replaced by the set without it,
  and, on the owner's computer only, the header revision that adds it to
  `retired_topics` is published (the header is owner-signed; any other
  computer records locally and publishes nothing). If publishing fails the
  mount goes on and the log says `volume repair` will publish it.
- Watcher (`start_sdo_topic_poller`): the same, from the batch reader that
  returns what it skipped. It does not publish; the owner's next mount does.
- One warning per volume and topic per process (`warn_gone_once`), naming the
  topic and the volume.
- A missing home topic stays fatal with "the home topic N of V does not exist
  on Telegram. It holds the volume's headers and the keys are bound to it, so
  the volume can be neither attached nor mounted nor read ... Nothing was
  changed on this computer." (`explain_home_gone`, applied where the headers
  are found: attach, mount, header discovery). The home topic is never
  recorded as retired.

**Which files lost their latest version.** After the scan the mount compares
what this computer remembers with what the live topics hold. This computer's
local indexes (`metadata.db` and each `mount-instances/*/metadata.db`) keep one
row per file version it has seen: the object's header and its message ids. A
file whose latest version (by the same clock rule the reader uses, and not a
deletion) was seen only in message ids that are not in the live topics is
listed, with a note when an older version survives. This is a report, not a
recovery: the indexes keep headers and no file content. A computer that has
never mounted the volume knows no versions, so it reports nothing: the report
covers what this computer has seen, and `volume repair` says so.

**One index of known versions (built).** Each mount leaves its index copy behind,
and after hundreds of mounts there are gigabytes of nearly equal copies. So a mount
merges the copies of the mounts before it into `known-versions.db` in the volume's
folder, in the background (`commands/volume/known_versions.rs`). It has the schema
and the keys of the other indexes and holds only the rows named above. A version
that was sent again keeps the later message. The table `merged_copies` names the
copies that are in it, so that each is read once. The report and `volume repair`
read this file like the other indexes.

- The mount holds the volume's lock, so no other mount works on a copy. Its own
  copy is left out.
- At most 16 copies go into one version of the file. It is built as
  `known-versions.next.db`, synced, opened again and compared with every copy that
  went in, row by row. Then the file in use is renamed to
  `known-versions.previous.db` and the new one takes its name. A stop at any point
  leaves at least one whole file and all copies. An unmount ends the merging after
  the copy in hand and gives up the unfinished version.
- A file that is damaged or belongs to other keys is renamed to
  `known-versions.damaged-<uuid>.db`, never deleted, and the merging starts from the
  other one.
- A copy that cannot be read stays and is named in the log.

No copy is deleted: that waits for a decision. The rule prepared for it: a copy may
go when both files name it in `merged_copies` and it is not one of the newest three.
Then a damaged file loses nothing that is not also in the other one.

**`volume add-topic VOLUME [--count N]` (built).** Owner only, on a computer
that does not have the volume mounted (it refuses, as `seal` does). N is 1 to 3
a run; a volume has at most 16 extra topics in all, retired ones included
(a retired topic stays in the header for good), checked before Telegram is
asked for any. The order is what makes an interrupted run recoverable:

1. A header revision an earlier run left pending is uploaded first
   (`repair_pending_header_before_mount`).
2. For each topic, its title (a fresh three-word name, the generator `volume
   create` uses) is saved in `config.pending_topics` *before* `create_topic`,
   and the id right after Telegram answers.
3. The owner-signed header revision with the new topics in `extra_topics` is
   published (`publish_signed_header_update_in_transaction`, which also keeps
   the exact bytes pending until the upload is acknowledged).
4. Only then does the config follow: `extra_topic_ids` takes the header's list
   and `pending_topics` is cleared, in one resealed save.

A run that stops after step 2 leaves topics recorded with ids; running the
command again finishes them (they count toward `--count`, so the same command
twice does not add them twice) and makes no topic a second time. A run that
stopped inside `create_topic` leaves a title with no id: the next run says a
topic of that title may exist in the group, unrecorded, and that the user
should look for it; it cannot know which topic it is. `volume delete` deletes
pending topics too, so an unfinished add leaves nothing behind.

A computer that has the volume mounted keeps its topic set until it mounts
again; the mount reads the header it finds. The watcher does not adopt a changed
header set. Adopting one needs more than a new list: a watcher that picks up a
topic must read it from its creation id before it resumes the shared cursor,
and `start_prepared_sdo_mount_poller` takes its set from a second read of the
header than the mount scan used. Not built; the command's help and the user
guide say to remount. `refresh_device_transition` and `encode_slot_header` read
`config.topic_set()`, which the command updates after the header, so they see
the new set on the next command.

Precondition, unchanged: every computer of the volume runs a build with the
header scan that stops on a header it cannot parse. An older build skips the
new header as junk and keeps the old set silently.

**`volume repair VOLUME` (built).** Owner only, not mounted. It reads the live
topics, retires every extra topic Telegram says is gone (confirming first;
header and config), makes a replacement topic through the add-topic path when
the volume would have no live extra topic left, installs the live set, and then
uploads again what this computer can.

What it can upload is set by what a computer keeps, which this work read from
the code rather than assumed. The local index (`sdo_versions`) holds each
version's *header*; `commit_sdo_version` truncates the wire to `34 +
encrypted_header_len`. The spool payload is removed when Telegram acknowledges,
the outbox entry is deleted after the ack, and the read cache is memory only.
So after an upload is acknowledged no computer keeps the file content. An
object with no content (a directory, a deletion, an empty file) *is* its header,
so it can be uploaded again exactly as uploaded; a file with content cannot.
Repair therefore:

- uploads again, from the local indexes, every version that is the newest of its
  path (by the clock rule, counting what the scan found live) and is not on
  Telegram, when its wire is a complete object (checked by decoding it). A lost
  deletion is among them: without it the file's older version would show again;
- lists by name every file whose newest version had content and is not on
  Telegram, with a note when an older version survives and shows instead;
- lists what it could not upload for another reason (an older object format);
- says when this computer knows no versions (it never mounted the volume), and
  that only what this computer has seen is listed.

It does not recover file content, and the output says so. Device records are
not uploaded again (they are not paths of the tree). A second repair finds the
retirement published and the objects live, uploads nothing, and lists the same
lost files. Another computer that had the lost file's old location keeps it
(`apply_remote_sdo_batch` ignores a known version id that arrives at a new
message id, except in key-rotation builds); this only matters for a version
with content, which is not uploaded again, so nothing a repair uploads is
affected. Sources considered and not used: the spool and outbox (empty after
an ack), `BlockCache` (legacy block volumes only), and a metadata snapshot
through `republish_core` (a legacy mechanism that does not carry SDO content).
There is no `volume check`; the mount log (above) and `volume repair` carry its
reports.

**Prevention.** Two measures; neither stops the owner, who can delete a topic
from any Telegram app.

- *Bots cannot manage topics.* Telegram's `ChatAdminRights.manage_topics`
  "allows the admin to create, delete or modify forum topics", and `other` is
  the "admin with no other flags" right. `add_bot_to_group` promotes a bot with
  `post_messages` and `other` only (a test pins the rights and the non-empty
  title: `bot_identity::tests::promotion_sends_a_non_empty_title_and_only_the_
  minimum_rights`), so a bot cannot delete or edit a topic. Bots do not create
  topics either: the user session does. `deleteTopicHistory` is documented as
  usable by users and bots with no rights listed; that is a message call, not a
  topic delete, and is not used here.
- *The group is hidden by default.* `volume create` moves the storage group
  into the Archive folder and mutes it, through the user's own session: a
  `folders.editPeerFolders` with `folder_id` 1, then an
  `account.updateNotifySettings` with `mute_until` at its maximum
  (`i32::MAX`). `--no-hide` skips it. `volume hide VOLUME` and `volume unhide
  VOLUME` do the same, or undo it, for an existing volume; they need no
  password. Hiding is per *group*, and the group holds every volume made on the
  account, so the output says so. `group.json` records `hidden` (written only
  when true, so an older file reads back unchanged), after both calls have
  succeeded. A failure at create is a warning that names `volume hide`; the
  volume is not abandoned. A second volume in an already hidden group makes no
  call. The requests are built in `teagarden-telegram/src/hide.rs` and
  recorded by the mock as `ForumCall::EditPeerFolders` and
  `UpdateNotifySettings`. Not observed against Telegram: that the Archive
  folder accepts a megagroup the user does not own the way it accepts a chat,
  and the exact error text on failure.

**Tests and mutation checks (topic resilience).** All against `MockTransport`;
none touches Telegram. Each guard was removed or inverted once and a named test
failed; the one mutant that first survived is listed.

- core: `retired_topics` round trip and absence when empty, canonical-extras
  rule, move-in-only successor rule (`a_policy_successor_may_retire_topics_but_
  never_unretire_one`), `TopicSet` live versus declared, the config's
  `retired_topic_ids` and `pending_topics` absent when empty and covered by the
  integrity MAC. Each of those five mutants failed its test.
- telegram: the pager skips a missing extra topic and reports it (tolerance off,
  tolerance for the home topic too, and not reporting each failed a test); the
  mock refuses a send into a deleted topic and the set stops choosing it
  (accepting the send, and not retiring, each failed); hide requests (wrong
  folder, mute not at the maximum, unhide leaving the mute each failed); the bot
  rights (adding `manage_topics`, adding `delete_messages` each failed
  `promotion_sends_a_non_empty_title_and_only_the_minimum_rights`); a
  `TOPIC_DELETED` send is a missing topic. One mutant survived: letting
  `UploadTopics::retire` retire the home topic, because `TopicSet::retiring`
  refuses it independently (an equivalent mutant; two guards on one rule).
- cli, attach and mount: reads continue with one warning and the topic recorded
  (removing the once-per-process dedupe, not recording the scanned topics at
  attach, and not publishing at the owner's mount each failed); a deleted home
  topic is fatal with the clear message (removing `explain_home_gone` failed);
  the mount log names exactly the files whose newest version was only in the
  deleted topic (counting a deleted file, ignoring a surviving older version,
  counting a surviving newest version, and ignoring the live versions each
  failed); the owner's mount installs the live set on the transport. That last
  guard's mutant first survived, because the mock re-chooses on a failed send
  by itself; `MockTransport::installed_upload_topics` and an assertion made
  after the mount, before any upload, now kill it.
- cli, add-topic: a topic recorded before and after creation (not saving the
  title, not saving the id), resume counting toward `--count`, the 16 limit,
  the owner check, the header carrying the new topics, pending cleared once
  published, an orphan title named, and `volume delete` deleting a pending
  topic: each mutant failed a test. A crash before the header upload and a
  `create_topic` that fails are both run and finished by a second run.
- cli, repair: re-uploading (skipped), the replacement topic (skipped), the
  retirement publication (skipped), the lost-file list (emptied), the owner
  check, reloading the config, and `lost_winners` ignoring live versions each
  failed a test. The core scenario writes files with content, empty files,
  directories and deleted files over two extra topics, deletes the busiest,
  repairs, and compares what a fresh computer attaches to against what was
  uploaded.
- cli, hide: not skipping a repeat call for an already hidden group, `--no-hide`
  still hiding, `volume hide` not updating `group.json`, using the volume's own
  hash over `group.json`'s, writing `hidden` when false, and recording before
  Telegram succeeded each failed a test.

Not verified without live Telegram: `TOPIC_DELETED` on `messages.sendMedia`,
the errors a read of a deleted topic returns (`TOPIC_ID_INVALID`,
`MSG_ID_INVALID`), that `folders.editPeerFolders` and
`account.updateNotifySettings` do what their pages say for a megagroup the user
does not own, and the Bot API transport, which does not retire topics.

**Topic ids show the grouping.** `volume create` makes the extra topics straight
after the home topic, with the same account, so their ids (a topic id is the id
of its creation message) are close to consecutive, with only the volume's own
messages and other accounts' between them. Anyone who can list the group's
topics can see that these topics were made together, and which ones. Options,
none built: create the extras later, at random times (costs: a first header
that names topics that do not exist yet, or an add-topic that spreads them
over time, and a window with one topic); create a pool of topics ahead, some unused, so ids do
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
  already gone counts as deleted; a header sealed under the volume's keys with an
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
