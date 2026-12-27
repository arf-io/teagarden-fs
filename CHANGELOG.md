# Changelog

## Unreleased

- The Mac archive that `scripts/build-release.sh` makes has the same features as the
  others. It lacked the REST server (`serve`), the dead man's switch (`deadman`), the
  policy for several factors (`slot-policy`) and the opening of older volumes
  (`legacy-volumes`). GitHub's
  release workflow builds the default features already.
- **Before you seal a volume made with 1.0.0: update Tea Garden on every computer
  that uses it, then run `teagarden volume seal`.** A computer that still runs
  1.0.0 cannot read what is saved after the seal, shows no error and goes on with
  the old state. What was sent before the seal stays readable. `volume seal` now
  says this, names the computers that have mounted the volume and asks; `--yes`
  answers for scripts.
- Mount, attach, `volume history` and `volume restore-version` ask Telegram for much
  less: once for the start of each document, where they asked about six times. The
  request has one length for all documents, so it no longer shows how long a file's
  header is.
- Connecting no longer writes every chat of the account into the login file again when
  nothing about it changed. On a busy disk that took more than 20 seconds.
- **A volume from before 1.0.0 can no longer be mounted.** 1.0.0 still mounts it. It
  cannot be sealed, because it names no owner. Mount and `volume seal` now say so, and
  how to copy its files into a new volume (`volume export-objects`, then `decrypt`).
  They leave the old volume as it is.
- `teagarden --version` shows which program it is. The number alone, `teagarden 1.0.0`,
  is the released program. A build of a later commit prints `teagarden 1.0.0 (after
  1.0.0, abc1234)`, and one from a source without Git says that the commit is not known.
- What a computer that still runs 1.0.0 saves, deletes or renames after the seal no
  longer replaces newer work on the other computers. It is held back, nothing of
  it is lost, and every computer shows the same. A mount says what is held back,
  `teagarden status` gives the number, and the new `teagarden volume held-back
  VOLUME` lists it and takes it over (`--take ID`, `--take-all`) or sets it aside
  (`--set-aside ID`).
- **A save that failed with an error is no longer sent later.** Without a connection a
  save was refused with "Input/output error", but the next mount sent it all the same,
  and it could replace what another computer had saved meanwhile. Now it is set aside on
  the computer that wrote it (`teagarden volume quarantine VOLUME`), and the file shows
  what is in the volume. A save that a crash cut off is still finished by the next mount.
- **`teagarden volume unmount` no longer fails because another program looked at the
  mount for a moment.** A busy mount is tried again for two seconds. The command also
  no longer looks into every other mounted volume, which kept those busy, and waited
  if one of them did not answer.
- **A mount that has lost its terminal stays up.** A warning that could not be written
  ended the program, and with it the mount.
- **A finished save that replaces another computer's is told.** When a mount finishes a save
  that was cut off and it replaces a version this computer had not seen, the mount names the
  file and gives the command that brings the other version back.
- **What is set aside is told.** A mount names each such save with its path and the
  commands that bring it back, at every mount until it is deleted, and at once when one is
  set aside while mounted. `teagarden status` counts them without naming files. A mount in
  the background (`--daemonize`) shows no messages.
- **A save that arrived although no answer came is neither sent again nor called refused.**
  It is in the volume and counts, and the copy that was set aside goes away. An unsent save
  that 1.0.0 or older left behind is set aside too, because those versions did not record
  whether they had refused it.
- **A connection that breaks for a moment at the end of a save no longer fails the save.**
  The last request is tried again after a pause, and if Telegram says that it already has
  the document, it is found in the topic.
- **A change from another computer is no longer minutes late after a failed request.** When
  the connection failed just as a mount read the news, it waited for the next change or up
  to nine minutes. Now it tries again after 3 seconds, then less and less often, at least
  once a minute.
- The new `teagarden volume quarantine VOLUME` lists the interrupted saves that a
  mount could not finish and set aside, and writes out what can still be read of
  them (`--save-to FOLDER`). Until now nothing could read them. `--delete ID`
  deletes only the one that is named, after asking. `teagarden status` shows their
  number, size and age.
- A mount gathers what the index copies of earlier mounts know in one file,
  `known-versions.db` in the volume's folder, which `teagarden volume repair` reads
  too. The copies in `mount-instances` stay for now.
- One saved version that carries the last possible clock no longer stops every
  computer of the volume from saving and from following the others. Only somebody
  with the volume's password can write such a version. A computer that already took
  such a clock over recovers with its next save. What stays: a change to the very
  file that carries that clock is not shown, because nothing is later. 1.0.0 has
  this fault.
- `teagarden key rotate` and `volume republish` on a block volume from before 1.0.0
  notice every older copy that another program puts over `metadata.db` while they
  work. A copy of the same size that arrived within a few milliseconds of their own
  write went unnoticed, and after a failed upload it passed for the current index.
  1.0.0 has this fault.
- `teagarden volume restore-version` brings back the folder as well when it has been
  deleted. The restored file was published but shown nowhere. It now refuses a path
  below a file or on a folder. 1.0.0 has this fault.
- A computer that attached a volume can mount it again after a file or folder that
  was there at the attach has been deleted or renamed, on this computer or on
  another. Every later mount was refused with "file or target version not found
  (errno 2)". 1.0.0 has this fault.
- Appending to a file that another computer has changed no longer damages it. The
  text landed in the middle of the content or behind a gap of zero bytes, because
  its position came from a size that was out of date. 1.0.0 has this fault.
- A new file no longer disappears from its folder when a change from another
  computer, or the mount's own save coming back, arrives while a program is still
  writing it. Saving through a temporary file, as most editors do, failed with
  "No such file or directory". 1.0.0 has this fault.
- "The last write wins" now counts from the end of a save. Until 1.0.0 it counted from
  the first write, so a file that was open for a long time lost against a change that
  another computer had made in between, although it was saved later. A file that is
  only held open, or closed without a change, does not bring back what was deleted.
- When a file that you saved here is no longer shown, because another computer has
  deleted, renamed or replaced its folder, the mount now says so, with the path, the
  computer and the way to get it back. `teagarden status` gives the number for 30 days.
  The save had been reported as done and nobody was told. The file is in the history,
  as before.
- `close` and `fsync` report "No such file or directory" if the saved file has no place
  in its folder any more, for example because another computer has deleted the folder.
  They reported success. The save is in the history either way.
- A save over a file that another computer has just deleted, renamed or replaced by
  a folder is there as soon as it is reported as done. If the change arrived between
  opening and closing the file, the name was gone until the save had come back from
  Telegram, usually for some seconds. The content was not lost, but a program that
  looked for its file found none, and one that added to it in that time began a new
  file. 1.0.0 has this fault.
- A mount no longer hangs for good when a change from another computer, or the
  mount's own save coming back from Telegram, is taken in while a program
  creates, renames, deletes or lists files in the same folder, or starts a
  program from the volume. 1.0.0 has this fault.
- A change from another computer shows up to about a second later than before.
  In return no program sees a mixture: new content cut to the old length, or a
  file that is listed but cannot be saved over.
- The first access right after mounting is no longer refused ("Permission
  denied"), which happened when it came within a few milliseconds.
- `teagarden key rotate`, which works on volumes from before 1.0, now says
  before it starts that Telegram will see the exact size of every re-encrypted
  block, and asks. A script passes the new `--allow-visible-sizes`; without it
  and without a terminal the command refuses and changes nothing.
- Security: without a volume's wire-seal keys the program now refuses every
  upload to Telegram. Before, it refused only its three known plaintext formats.
- The help of `--group-name` says that Telegram and everyone in the group see
  the title as typed.
- `teagarden deadman status`, `teagarden status` and the API's deadman status
  say whether a daemon is watching an armed switch. After a restart, a crash or
  Ctrl+C they said only "armed", although nothing checked the triggers any more.
  When the switch fires has not changed.
- Security: the MCP server (`teagarden-mcp`) moves to `rmcp` 3.16, clearing
  RUSTSEC-2026-0189. That advisory concerns an HTTP transport this server does
  not ship; it speaks over stdio only.
- `setup.sh` no longer aborts on macOS (bash 3.2) when credentials already
  exist, and checks for Rust 1.89, the version `Cargo.toml` requires. The new
  `scripts/check-bash3.sh` keeps both true.
- Licence: Tea Garden FS is licensed under the Apache License, Version 2.0
  from this release on (`LICENSE`, `NOTICE`, `license = "Apache-2.0"` in
  `Cargo.toml`). 1.0.0 and earlier stay under the MIT License they were
  released with.
- New `teagarden volume create-bots VOLUME [--count N] [--reuse]` creates
  storage bots through @BotFather using your own login (`/newbot`, a display
  name, a username, then the token) and hands each one to the `volume add-bot`
  steps: `getMe` check, human-style display name, administrator of the storage
  group with post rights only, token recorded as the next
  `TELEGRAM_BOT_TOKEN_N` in the config `.env`. The token is never printed,
  logged or put in an error. Display names and administrator titles use the
  random lists; usernames are random ordinary-looking handles (first name and
  surname or initial, a word, sometimes digits, lower case or CamelCase) ending
  in "bot", replaced when BotFather says they are taken or invalid.
  The command sends one message at a time, waits for BotFather's reply, keeps
  a fixed 2 second minimum between messages, and waits exactly N seconds when
  BotFather or Telegram says to (a wait over 15 minutes stops the command and
  names the number). Waits, help-menu restarts and username retries are
  bounded. It adds no random delays and does not try to look like a person.
  BotFather allows 20 bots per account and the command stops with an error at
  that limit; Telegram may rate-limit or restrict accounts that create bots
  quickly. A username is written to `botfather.json` (no tokens, mode 0600)
  before it is sent, so a bot created just before a crash is recovered by the
  next run with BotFather's `/token` (which issues the bot a new token) and
  registered, not orphaned. `--reuse` takes bots this command created earlier
  that have left the group; it never touches a bot it did not create. This
  restores the automatic creation that was removed in November, without its
  random "human-like" delays. BotFather's reply texts are matched as the
  earlier tool recorded them; the limit refusal and `/token` wording are not
  confirmed against the live service. See docs/BOTS.md and
  docs/design/TDD-traffic-shape.md, section 5.
- A key-protected volume can have a password for each computer and a new
  recovery sentence. `keyslot enroll-password VOLUME` adds a passphrase slot
  and publishes a copy of the newest header that the new password opens, so a
  computer with nothing of the volume can `volume attach` with it, and with
  any number of enrolled passwords. `keyslot replace-recovery VOLUME` does the
  same for a new recovery sentence, printed once, and retires the old one.
  Before, a password or sentence added outside a root rotation could unlock the
  volume but could not find its sealed headers on a new computer. Removing an
  enrolled password stops attaches with it but does not revoke it (the keys do
  not change); `key rotate` ends every enrolled password. A volume whose root
  comes from its one password refuses both commands. See
  docs/design/TDD-multi-device.md.
- Two computers that change one volume at the same time now keep following each
  other. A mount stopped applying other computers' changes (it retried every
  few seconds and showed `EIO`) after: a file written under a folder another
  computer had removed or renamed; a name that was deleted, created and deleted
  again; and a name that changed between a file and a folder. All three are
  fixed, and a folder that was removed or renamed now hides what another
  computer wrote inside it on every computer, the same way, with those versions
  kept in history. New tests run two independent filesystems over one topic
  through create, edit, rename, delete and mkdir, including the races. See
  docs/design/TDD-multi-device.md.
- Restored: nothing removed at 1.0.0 is deleted; each item below returns behind
  a cargo feature of `teagarden-cli` (see docs/OPTIONAL_FEATURES.md), or as its
  own crate or file. Default is whether it is in the shipped build.
  - `share` (default on): `share grant`, `share import` and `share key
    generate|show`, removed in 24fe74c and 952df51. Read-only,
    recipient-encrypted, fingerprint-verified grants; a grant carries the volume
    root and cannot be revoked. Tests restored with it.
  - `share-roster` (default OFF): `share create|list|revoke|invite|accept`.
    These keep bookkeeping rows in the volume's local roster; they grant and
    revoke nothing, and their help says so. `share revoke` cannot be made to
    revoke: the recipient of a grant holds the root key, `device revoke` cuts off
    installations only, and root rotation is not shipped.
  - `nzb` (default on): `nzb download` and the `teagarden-nzb` crate (NZB
    parser, yEnc decoder, NNTP downloader). Fixed on the way back: article
    bodies were passed through lossy UTF-8 conversion, which corrupted every
    downloaded file; the yEnc CRC-32 and size are now checked and a missing or
    damaged article fails the download instead of writing a truncated file.
    `--password-file` added next to `--password`.
  - `bot` (default OFF): `bot start` and the `teagarden-bot` crate, the
    role-based Telegram control bot. Off because its file and volume commands
    call the REST API, which is not in this build. `--token-file` added; the
    token is no longer printed.
  - `teagarden-mcp` (workspace crate, binary `teagarden-mcp`): the Model Context
    Protocol server over stdio. Its Linux file tools use the restored
    `teagarden-core` `fs_safe` module.
  - `teagarden-stack-test`: S3 end-to-end stack test, restored as files under
    crates/ and excluded from the workspace until the S3 gateway is present.
  - Documents removed by d5dd57c (architecture, threat model, benchmarks,
    File Provider and roadmap documents, TDDs and others, listed in
    docs/README.md), `website/`, `wiki/manifest.json`, the macOS File Provider
    Swift package under `platform/macos/` (a skeleton that builds), `Makefile`,
    `setup.sh` and the release, packaging and operator scripts. Internal
    material from the same commit is kept on the `archive/internal-docs`
    branch, not in the public tree.
- Key slots: the multi-factor features cut from 1.0 are back, on by default.
  `keyslot policy` makes unlocking require several factors together
  (`--require passphrase --require fido2`, `--threshold N` for k-of-n) using the
  vault's Shamir threshold groups, which no command could reach before. A
  recovery slot always stays and opens the volume alone; the command lists every
  slot that still does, and a result only lost hardware could open is refused.
  `keyslot setup` and `keyslot rotate` are real: each enrolls through the normal
  path and proves the new slot opens before relying on it (a slot that does not
  open is removed again; a rotation keeps the old slot on failure). Their TOTP,
  hardware-key and Secure Enclave flags stay refused, because that vault was
  never read when opening a volume. `volume mount`, `keyslot unlock` and
  `keyslot remove-slot` accept a passphrase or recovery file together with
  device flags. `keyslot status` prints the policy. Volumes written under the
  older HKDF labels (`SentenceRefs.v1`, `tgcryptfs.v1`) open again through the
  `legacy-volumes` feature. Rotating passphrase and recovery slots stays with
  `key rotate` (the wire seal ties them to the creation password and sentence).
  See docs/design/TDD-keyslot-policy.md.
- Restored from the 1.0 scope cut (8f9c080, 5300148, 68c48bc, 0e64499, d5dd57c),
  each behind its own cargo feature:
  - `deadman` (default on): `teagarden deadman arm | disarm | configure | status |
    checkin | audit | test-fire`, the `teagarden-deadman` crate, a `Deadman:` line
    in `status` and a wizard step that says how to set a switch up. Firing
    shreds every file in the named volumes' directories (including the MFA
    vault, device and wire-seal keys, which the original list missed), then the
    metadata database and cache. Limits: arming does not lock a volume (it can be
    mounted while armed), but a switch that fires while any target is mounted
    destroys nothing for any target and is recorded as failed, so a mounted
    volume is not protected by it; the Telegram-message deletion phase needs a transport and a
    message inventory the CLI does not have, so `deadman arm` withholds it and says
    so (the blocks stay in Telegram, undecryptable without the keys). `deadman
    disarm` from another process now works; it used to fail before clearing the
    armed flag. The state, audit log and key live in `$TEAGARDEN_DEADMAN_DIR`
    (default: the platform data directory, `teagarden/`).
  - `serve` (default on): `teagarden serve`, the REST API (`teagarden-api` feature
    `server`; docs/HTTP_API.md). New: `--unix-socket PATH` (0700 directory, 0600
    socket, other users' connections closed, bearer token still required) and
    `--token-file PATH` (stable token, never printed). The API's cache statistics
    are measured from the open sessions' cache directories (the original returned
    zeros) and its deadman status and disarm use the persisted switch state.
    Volume create, mount and delete, share and invite mutations, and `deadman/arm`
    stay refused over REST with an error that names the CLI command.
  - `metrics` (default off): `teagarden metrics serve`, the `teagarden-metrics`
    crate. Off by default because nothing in the product feeds its counters yet
    (they read zero), which the command's help and startup output say.
  - `teagarden-web` and `teagarden-portal` (the web file GUI and the sharing
    portal with WebDAV) are in the tree as source only, with no cargo feature and
    not workspace members: they need `teagarden-s3` from the gateways restore
    and could not be built or tested here. See docs/design/WEB-PORTAL-RESTORE.md.
  - `deadman-store` (teagarden-store feature, default off): the typed
    `deadman_store` record facade and its table, from 0906b4c^. Nothing calls it
    (the switch keeps its state in its own MAC-sealed file), and turning it on
    changes the database schema, so it is off.
  - `scripts/install.sh` gains `--no-deadman`, `--no-rest` and `--with-metrics`.
  - systemd and launchd units (`system/teagarden-api.service`,
    `io.arf.teagarden-api.plist`, `teagarden-deadman.service` and `.timer`).
  - docs/HTTP_API.md and docs/PORTAL_ADMIN_GUIDE.md.
- A deleted extra topic no longer stops a volume. A group administrator can
  delete a topic from any Telegram app; before, every read of the volume
  failed. Now `volume attach`, mount and the watcher skip a topic Telegram says
  is gone (after asking a second time), warn once naming the topic and the
  volume, stop uploading to it, and record it as retired: in the computer's
  config on every computer, and in a new header member `retired_topics` when
  the owner mounts (headers can only add to it, never remove from it). The
  mount log lists the files whose latest version this computer saw only in the
  deleted topic. A missing home topic (it holds the headers) is still fatal and
  now says why. A build older than this one cannot attach a volume whose header
  has `retired_topics`: it stops with "header revision N uses a newer format;
  upgrade teagarden". See docs/design/TDD-traffic-shape.md, "Topic
  resilience".
- `teagarden volume add-topic VOLUME [--count N]` gives an existing volume one
  to three more topics (16 in all, retired ones included). The title of each
  topic is saved before Telegram is asked to create it and its id right after,
  so a run that stops part-way is finished by running it again; a topic that
  may have been created without being recorded is named. It refuses while the
  volume is mounted. A computer that has the volume mounted reads the new
  topics after it mounts again.
- `teagarden volume repair VOLUME` after a topic was deleted: publishes the
  retirement, makes a replacement topic if the volume would have none, uploads
  again from this computer's index what has no content (directories, deletions,
  empty files) and lists by name the files whose content cannot be recovered
  (no computer keeps file content once Telegram has it).
- `volume create` moves the storage group into the Telegram Archive folder and
  mutes it by default, through the user's own session; `--no-hide` skips it.
  `teagarden volume hide VOLUME` and `volume unhide VOLUME` do it or undo it for
  an existing volume. It applies to the whole group, not one volume. `group.json`
  records `hidden` (only when true). Bots still cannot manage topics (a test pins
  the rights they are promoted with). The owner can still delete a topic from any
  Telegram app. `volume delete` also deletes topics an unfinished `add-topic`
  made.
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
- Restored from the 1.0 scope cut (commits 0de3aba, 5300148, 68c48bc,
  03df715, 9b670f7, 0e64499), each behind its own cargo feature or crate:
  - **NFSv3 gateway** (`teagarden nfs serve`, crate `teagarden-nfs`, feature
    `nfs`; on by default on Linux, absent elsewhere because its path safety
    uses `openat2`). File handles are now 48 bytes: the inode, a per-process
    boot id and an HMAC-SHA256 tag, so a forged or guessed handle is
    `NFS3ERR_BADHANDLE`, a handle from before a restart is `NFS3ERR_STALE`
    (clients must remount after a gateway restart), and an unknown inode is
    never mapped to the export root. Only connections owned by the user running
    the gateway are served on this machine (the owner is read from
    `/proc/net/tcp`); other RPC credential flavors than AUTH_NULL and AUTH_SYS
    are refused. Known: a kernel `mount -t nfs` connects as root and is
    probably refused unless the gateway runs as root (not tested against a
    kernel client). See docs/NFS_COMPATIBILITY.md and docs/design/TDD-gateways.md.
  - **S3 gateway** (`teagarden s3 serve`, crate `teagarden-s3`, feature `s3`;
    on by default on Linux). A bucket is a top-level directory of the volume.
    Bucket create, list and delete work; GET and HEAD honor `Range` and the
    conditional headers; PUT returns an ETag; multipart is tied to its bucket
    and key and `Complete` validates the part list; multi-object delete works.
    A request the gateway cannot honor (copy, user metadata, ACL, tagging,
    storage class, encryption, `If-*` on writes) is answered 501 instead of
    being served as a plain write. The start-up banner no longer prints the
    secret or the access key, and an empty secret is refused. Known: the
    secret may still be given as a flag value (with a warning); ETags are
    SHA-256; Content-Type and metadata are not stored; multipart state is in
    memory; no presigned URLs. See docs/S3_COMPATIBILITY.md.
  - **`s3 serve` and `nfs serve` refuse a directory that is not the live FUSE
    mount of the named volume.** `scripts/gateway-service-install.sh` installs
    either as a systemd service (127.0.0.1 by default), `scripts/install.sh`
    gained `--no-nfs`, `--no-s3`, `--no-dev` and `--features`, and
    `scripts/s3-interop-test.sh` drives the gateway with boto3.
  - **iSCSI** (crate `teagarden-iscsi`; CLI `teagarden iscsi serve`, feature
    `iscsi`, **off by default**). Login, SCSI framing, CHAP and a TCP server
    are restored with their tests. Known defect, not fixed: SendTargets
    discovery and LUN enumeration do not interoperate with a real initiator,
    so `iscsi serve` still refuses to start and says so. docs/ISCSI_SCOPE.md,
    docs/ISCSI_PLAN.md.
  - **`teagarden-xpc`** (Unix-socket daemon for a macOS File Provider) and
    **`teagarden-fuse-t`** (FUSE-T mount options) as workspace crates, in no
    default build of the CLI. The daemon's socket is now owner-only and checks
    the peer's user. Known: the daemon needs a volume backend and the only one
    is Linux's, so it does not run on macOS; there is no File Provider
    extension in this repository.
  - **Mock-backed serve bins** `teagarden-dev-nbd-serve` and
    `teagarden-dev-iscsi-serve` (crate `teagarden-transport-test`, feature
    `mock-serve`, off by default) with the kernel e2e scripts
    `scripts/test/teagarden-dev-{nbd,iscsi,fileproto}-mock-*e2e.sh`. They run
    the device over an in-memory transport and say so. The iSCSI and file
    protocol scripts are expected to fail until the defects above are fixed.
  - docs/SAMBA_GATEWAY.md (Samba over the mounted directory; there is no SMB
    server in TeaGarden).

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
