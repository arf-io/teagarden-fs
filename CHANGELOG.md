# Changelog

## Unreleased

- Licence: Tea Garden FS is licensed under the Apache License, Version 2.0
  from this release on (`LICENSE`, `NOTICE`, `license = "Apache-2.0"` in
  `Cargo.toml`). 1.0.0 and earlier stay under the MIT License they were
  released with.
- A volume can have several forum topics. `volume create` makes one to three
  extra topics (random titles and icon colours) besides the home topic you
  name in `volume attach GROUP_ID:TOPIC_ID`. Each file object, metadata
  snapshot and journal delta goes to one topic of the set chosen at random;
  headers stay in the home topic. The header records the set, so another
  computer learns it on attach; mount, attach, history, export and the watcher
  read every topic. `volume delete` removes every topic. A volume created
  before this has one topic and works unchanged. A build older than this one
  cannot attach a volume that has extra topics: `volume attach` says "no TGHD
  header found in Telegram topic", and opening the volume's local config says
  "volume config integrity check failed — KDF parameters may have been
  tampered". This build, given a header sealed under the volume's keys that it
  cannot parse, stops with "header revision N uses a newer format; upgrade
  teagarden" instead of using an older header. A volume's topics are read
  through one pager that asks a topic again only when it has to (a scan over
  four topics took 124 requests and now takes 36), a message arriving while
  the first page is read no longer makes the scan skip history, and an
  interrupted `volume delete` can be run again. A streamed upload that is
  resumed after a crash goes to the topic it first chose. See
  docs/design/TDD-traffic-shape.md, "Several topics per volume".
- A mounted volume learns of new documents from Telegram's pushed updates
  instead of reading its topic every 4 s while active and every 30 s while
  idle. Without a push it re-reads the topic after a random 3 to 9 minutes,
  or every 30 to 90 seconds after a re-read finds documents no push
  announced.
  Every logged-in session now reads its update stream, which was opened and
  never read, so its queue no longer grows while a mount runs.
- Block devices seal and pad every segment, head and checkpoint, with keys
  derived from the device credential, so their documents no longer share the
  segment size. Segments written before this still read.
- Storage-group titles no longer follow one three-word pattern: the default
  title comes from one of nine templates (a word pair, "The ...", a
  possessive, a word and a year, a place and an activity, a single word and
  others). A title you give with `--group-name` is sent as typed; the random
  32-hex suffix added to titles shorter than five characters is gone.
- Each new forum topic gets a random one of Telegram's six topic icon colours
  instead of always the default.
- The storage group's description is no longer empty: it is a few
  English-looking sentences that carry an encrypted note of at most 17 bytes
  (random bytes when you give none). `volume create --group-description TEXT`
  (and `dev create`) sets it when the group is created; the new `teagarden
  group description` prints it and `group description --set TEXT` changes it.
  The key is kept in `group.json`; a `group.json` without one still loads.
  See docs/design/TDD-traffic-shape.md, section 4.
- Every document a volume sends to Telegram is sealed and named with a random
  UUID. Telegram no longer sees `teagarden-*.tgh`/`.tgf`/`.tgk` names, format
  magics, the volume UUID, group and topic ids, salt, KDF cost, slot labels,
  owner key or header JSON. See docs/OBJECT_FORMAT.md ("Wire seal") and
  docs/design/TDD-wire-seal.md.
- Transports refuse to upload a plaintext header, file object or handoff when
  no wire-seal keys are installed.
- New `teagarden volume seal` for volumes created with 1.0.0: run it on the
  owner's computer (password, and the recovery sentence for key-protected
  volumes), then on every other computer. Mount refuses a volume that has no
  wire-seal keys on the computer and names this command. Documents uploaded
  by 1.0.0 stay in Telegram unchanged until deleted.
- `teagarden decrypt` opens documents saved straight from Telegram. With a
  password it needs the volume's `--volume GROUP_ID:TOPIC_ID` (or a volume
  attached on the computer); a recovery or exported-root sentence needs
  nothing more.
- The supported new-save plaintext maxima are 16,528 bytes smaller to make
  room for the seal and its padding: 2,092,843,656 bytes on ordinary accounts
  and 4,189,963,656 bytes with Premium.
- Every sealed document is randomly padded at both ends to a size drawn from
  a fixed grid of buckets (64 KiB, then each edge an eighth larger), so its
  size shows only its bucket: every small document goes out as 64 to 72 KiB.
  The inner length is authenticated. Documents go up as
  `application/octet-stream`.
- 1.0.0 cannot read sealed documents: upgrade every computer before sealing a
  shared volume.
- An upload that 1.0.0 left partly sent starts over sealed instead of
  resuming; its earlier parts were plaintext.
- Republish, revert, restore-version, slot changes and device revocation
  refuse before any local change on a computer without the volume's
  wire-seal keys (on a 1.0.0 volume: until `teagarden volume seal` has run);
  restore opens sealed snapshots.
- Header discovery skips topic documents that are not valid headers instead of
  failing.
- TeaGarden no longer identifies as the grammers library in Telegram's session
  list. It sends a device model taken from the computer ("MacBook Pro", "Mac
  mini", a product family such as "ThinkPad" on Linux, or "Desktop"; virtual machine and board strings are never sent), the operating system and
  version, TeaGarden's own version and the system language. The profile is
  created at the first login, stored as `client-profile.json` (mode 0600) next
  to the session file and reused at every later login. Any field can be
  replaced with `TEAGARDEN_CLIENT_DEVICE_MODEL`, `_SYSTEM_VERSION`,
  `_APP_VERSION`, `_SYSTEM_LANG_CODE` and `_LANG_CODE`. TeaGarden does not
  present itself as an official Telegram client. The language-pack field is
  sent empty, as grammers sends it. See docs/design/TDD-traffic-shape.md.
- `teagarden volume add-bot` gives each storage bot an ordinary administrator
  title (for example "Coordinator" or "Scribe", drawn at random; it used to be
  empty) and, through the Bot API `setMyName`, a random human-style display
  name instead of the one chosen in @BotFather. Descriptions are left empty.
  The command warns when the bot's username contains "teagarden", "storage",
  "relay", "vault" or "sync", or has the shape `adjective_noun_number_bot`;
  usernames are chosen in @BotFather and cannot be changed through the API.
  For a bot added earlier, run `volume add-bot` again with the same token: it
  changes the title and the name and leaves the recorded token as it was.
  Telegram limits how often a bot's name can be changed, so a second run soon
  after the first can be refused at the name step; run it again later.
- With the experimental `key-rotation` build, a root rotation or device
  revocation carries the wire-seal keys across: the volume key is kept (so
  documents sealed before still open), the password and recovery openers are
  recomputed from the new password and the new recovery sentence, the rotated
  header carries the keys under the new root, and a computer that adopts the
  rotation stores them under its new wrapping key. A fresh attach with the new
  password or the new sentence finds the rotated headers, and uploads after a
  rotation are sealed instead of refused. A rotated header may replace the
  header's `wire` member only at a higher key generation.

## 1.0.0

TeaGarden provides a personal encrypted filesystem backed by the user's own
Telegram account, and a separate encrypted block device.

- Each file version is a self-describing, segmented encrypted TGFV document,
  with supported new-save plaintext maxima of 2,092,860,184 bytes on ordinary
  accounts and 4,189,980,184 bytes with Premium. TGHD2 headers are owner-signed.
- `volume attach` reconstructs a volume from Telegram and supports owner-key
  pinning. Multiple computers can mount read-write and poll for changes; the last
  write wins, all versions are retained, and no conflict copies are made.
- `volume history` follows file identity across renames and shows full UUIDs;
  `volume diff` compares content and `volume restore-version` publishes a selected
  version as a new current version. Numeric `volume revert` is legacy-only.
- `device list` and `device revoke` manage installations. Revoke bans the
  account from the group or ends the session, and publishes a signed record.
  It has not been run against live Telegram (see docs/TEST_REPORT.md). It asks for the existing
  volume password to open the volume; it does not change the password or key.
  The owner signing key is stored separately and is not protected by that password.
  A removed device obtaining encrypted files elsewhere can still decrypt them
  with the password it knows. Frozen registered writer IDs require their exact
  signing keys; new IDs remain accepted. Revoke can run while the owner's volume
  is mounted. Key rotation is planned for a later release.
- Existing installations persist and enforce the highest authenticated header
  revision. A fresh attach has no prior revision observation.
- Export selects authenticated documents by content. Directory decrypt restores
  files and explicit visible empty directories, including modes and mtimes.
- `auth export` and `auth import` transfer a login. Key-protected volumes support
  recovery and hardware-factor slots; FIDO2 `pin-up` and `up` hardware testing
  remains pending.
- Symbolic links are refused with `ENOTSUP` on portable volumes.
