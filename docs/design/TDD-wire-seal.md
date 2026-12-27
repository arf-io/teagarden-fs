# TDD: wire seal for every document sent to Telegram

Solution-Design: docs/SECURITY_MODEL.md

Status: implemented on `fix/opaque-wire-objects` (December 2026). The project
has no separate Solution Design Document; `docs/SECURITY_MODEL.md` is the
closest whole-system description and this TDD extends its "what Telegram can
observe" section.

## Problem

The operator found TeaGarden documents in Telegram with fixed, product-named
filenames (`teagarden-header-v1.tgh`, `teagarden-file-v3.tgf`) and cleartext
structure inside them. The requirement: every document sent must carry a
random UUID name, and nothing may travel in clear text.

What 1.0.0 sent in clear, measured on the operator's own downloads:

| Document | Clear content |
| --- | --- |
| TGHD2 header | `TGHD` magic, format, length, then the whole header JSON: volume UUID, Telegram group and topic ids, KDF salt and cost, slot-vault labels, owner public key, revision, device registry |
| TGFV3 file object | `TGFV` magic, format, raw volume UUID, key generation and lengths (34 bytes); a TGFE trailer holding JSON with the complete header as a decimal array, `object_sha256` and wrapped keys, ending in ASCII `TGFE` |
| TGKU device handoff | `TGKU` magic |
| every document | product-named filenames: `.tgh`, `.tgf`, `.tgk`, `{volume uuid}.tgv` |

Already opaque in 1.0.0: block-device segments (random 12-hex names and
encrypted framing), metadata snapshots and journal deltas (plain AEAD).

## Design

### Names

Every transport (user session, bot, multi-session, mock) ignores the caller's
label and sends a fresh UUIDv4 with no extension as the document name
(`teagarden_telegram::wire::wire_document_name`). Readers never classify by
name: header, file-object and handoff documents are recognised by their
(opened) content.

### Seal format

Every document a volume uploads is `seal(inner)`, where `inner` is the existing
authenticated document (TGHD, TGFV, TGKU, snapshot, journal delta):

```text
offset  length  field
     0      24  nonce          keyed BLAKE3(WK, "nonce" || seed)[..24]
    24       8  check          keyed BLAKE3(WK, "check" || nonce)[..8]
    32      32  password wrap  WK XOR keyed BLAKE3(P, "password" || nonce)
    64      32  recovery wrap  WK XOR keyed BLAKE3(S, "recovery" || nonce)
    96      32  root wrap      WK XOR keyed BLAKE3(T, "root" || nonce)
   128      16  length ‖ tag   ┐
   144       F  front padding  │ (length ‖ tag ‖ zeros ‖ inner ‖ zeros)
 144+F       N  inner          │ XOR XChaCha20(derive_key(stream ctx, WK), nonce)
144+F+N      B  back padding   ┘
```

Padding (`F`, `B`) is specified in [TDD-traffic-shape.md](TDD-traffic-shape.md),
section 1.

A wrap whose opener the volume lacks (no recovery slot) is filled with
`keyed BLAKE3(WK, "filler" || label || nonce)`, indistinguishable from a real
wrap. Every byte of a sealed document is pseudorandom to anyone without a key.
The body stream is seekable, so a range read at any inner offset needs only the
24-byte nonce besides the range itself.

The seal provides confidentiality of the framing only. Integrity is unchanged:
every inner format already authenticates its bytes, and a modified body fails
that inner authentication.

### Keys

| Key | Derivation | Who holds it |
| --- | --- | --- |
| WK, volume key | random 32 bytes per volume | every member (local store and header) |
| P, password opener | `derive_key(Argon2id(password, derive_key(salt ctx, group_id ‖ topic_id), 256 MiB, t=4, p=4))` | anyone with the password and the group/topic |
| S, recovery opener | `derive_key(recovery-slot sentence secret)` | holders of the recovery sentence (key-protected volumes) |
| T, root opener | `derive_key(hierarchy root)` | every member; holders of an exported-root sentence |

Contexts are the `TeaGarden 2026-12-15 wire seal v1 …` strings in
`teagarden_core::wire`. The salt for P comes from the group and topic, which
every attacher already knows, so no salt has to be written anywhere in clear.
The Argon2id cost of P cannot be stored either, so it is fixed in
`wire::password_kdf_params` and does not follow the project's default KDF cost.
Known-answer tests (`wire::tests::known_answers`) pin the seal, P, S and T, so
any drift in the format fails CI instead of locking volumes out.

A writer needs WK, P and T (and S when the volume has a recovery slot); a
reader needs any one of WK, P, S or T. A computer holding only T (a member
without local keys) can read, but its transport refuses every upload.

### Nonce seed

Whole-buffer uploads use a random seed. Streamed file-object uploads use
`upload_id ‖ publication_id ‖ size`, so a resumed upload produces
byte-identical parts. Both ids are random 64-bit values held in the spool
intent, `restart_upload` draws a new `upload_id`, and an intent's content is
fixed once its plan is written, so two different documents share a seed only
if a spool directory is copied and then diverges, which the spool never does.
Reuse would matter: a TGFV object has a 34-byte clear prefix and a TGFE
trailer holding the header JSON, both predictable, so two bodies under one
stream would expose each other at those offsets.

An upload that a release without the seal left in flight has parts already on
Telegram in clear. The spool intent records `sealed`; when a sealed transport
resumes an intent with acknowledged parts and `sealed = false`, the upload
restarts under a new `upload_id` (`UploadSource::begin_sealed`) instead of
splicing sealed parts onto plaintext ones.

### Where keys live

- In the transport (`BlockTransport::install_wire_keys`): uploads are sealed and
  downloads opened transparently, including `download_range` at inner offsets.
  Documents the keys do not open pass through unchanged, so plaintext objects
  from before sealing still read. With no keys installed, a transport refuses
  every upload (fail closed). A caller whose documents are ciphertext already
  and whose readers cannot open a seal calls `allow_unsealed_uploads`; what
  starts with `TGHD`, `TGFV` or `TGKU` is refused even then.
  `download_tail` returns the end of the inner document, found through the
  stored inner length; only the block device uses it. Block devices seal with
  keys derived from their own hierarchy root (`wire::device_keys`); see
  [TDD-traffic-shape.md](TDD-traffic-shape.md), section 7. A range beyond the
  256 GiB keystream is an error, not a panic.
- In the header: TGHD2 gains an optional `wire` member, the keys encrypted
  with XChaCha20-Poly1305 under HKDF(hierarchy root,
  `teagarden.header.wire.v1`), bound to the volume id. Every file object's
  TGFE envelope embeds a copy of the header, and `volume export` writes both
  to local disk unsealed, so the keys are encrypted rather than stored in
  clear: a copied export reveals them only to someone who can unlock the
  volume. Once a revision carries `wire`, every successor must carry the
  identical member, except that a root rotation (a higher key generation) may
  replace it (`require_policy_successor`; see "Root rotation and revocation"). The member's nonce is a keyed
  hash of its plaintext, so rebuilding a header from the same state gives the
  same bytes; a pending header revision that is retried must be
  byte-identical.
- On each computer: `wire-seal.bin` in the volume directory, AEAD under the
  hierarchy's wrapping key with associated data
  `teagarden.wire.local.v1 ‖ volume_id`, mode 0600. T is derived at run time.

## Flows

- **Create:** derive P (and S from the new recovery sentence for key-protected
  volumes), generate WK, store locally, install, publish the first header with
  `wire`.
- **Attach:** install the credential's openers (P from password + group/topic,
  or S and T from a sentence), scan the sealed headers, authenticate the
  newest, take `wire`, install the full keys and store them. A credential that
  is not one of the volume's main openers (an enrolled password, a replacement
  sentence) opened a bootstrap copy: it then scans again with the full keys and
  moves to the newest header, which it must also open.
- **Mount:** install the local keys; refuse without them and name
  `teagarden volume seal`.
- **Root rotation and revocation** (`key-rotation` build): see the next
  section.
- **Commands that publish** (republish, revert, restore-version, slot
  changes, device revocation, root rotation): require the local keys and
  refuse before any local change without them, naming `teagarden volume
  seal`. On a 1.0.0 volume these worked before sealing and now refuse until
  `volume seal` has run.
- **`key rotate` on a block volume from before 1.0** is the one command that
  uploads unsealed. No current version has mounted such a volume (a mount gives
  it an author id, and `key rotate` then refuses), so the programs that use it
  are older and cannot open a sealed document; rotation deletes the old
  messages, so sealing would lock them out for good. The command says that the
  exact sizes show, asks, and only then calls `allow_unsealed_uploads`.
  `--allow-visible-sizes` answers for a script.
- **Commands that only read from Telegram** (history, diff, restore, export,
  device list): install the local keys, or T alone.
- **`teagarden volume seal`** (volumes created before sealing): on the owner's
  computer, with the password (and recovery sentence for key-protected
  volumes), generate and store keys, finish any pending header revision, then
  publish a sealed header revision with `wire`. On any other computer, fetch
  the keys from the sealed header. Refuses while the volume is mounted.
  Before anything is kept or sent, the owner's command says that every
  computer has to be updated first, names the computers that have mounted the
  volume, and asks; the default is no. Without a terminal it refuses unless
  `--yes` is given. Fetching the keys and a volume that is sealed already ask
  nothing.
  Objects queued in the outbox are sealed when the next mount uploads them;
  one already partly uploaded in clear starts over (see "Nonce seed").
- **Offline `teagarden decrypt`:** sealed inputs (documents saved straight
  from Telegram) are opened by streaming into a private 0700 temporary
  directory, then recovered as before. A password needs the group and topic:
  `--volume GROUP_ID:TOPIC_ID`, or the topics of volumes attached on this
  computer are tried. A recovery or exported-root sentence needs nothing more.
  Exports (`volume export`) are written unsealed and decrypt as before.

## Root rotation and revocation

Status: implemented (December 2026, merged into `integration` with `fix/opaque-wire-objects`), `key-rotation`
feature only. The rotation replaces the hierarchy root, the wrapping key, the
password and a new recovery sentence (`create_rotation_credentials`). The seal
follows them:

| Key | After a rotation |
| --- | --- |
| WK | kept, so every document sealed before still opens for every member |
| P | recomputed from the NEW password, group and topic |
| S | recomputed from the NEW recovery sentence (a rotation always creates one, so a volume that had none now has S) |
| T | derived from the new root, as always |

On the owner's computer, in `revoke_device_with_transport`:

1. Before any change, the current local keys are required.
2. The new keys are computed and the header's `wire` member is sealed under
   the NEW root, before the pending header bytes are encoded, so retries send
   the same bytes.
3. The new keys are staged under the new wrapping key
   (`wire_seal::stage`, file `wire-seal.<id>.bin`, next to the device key
   wrap), the rotated config is saved, and only then promoted to
   `wire-seal.bin` (`wire_seal::promote`). Writing `wire-seal.bin` first would
   leave it unreadable under the old config, which stays on disk until the
   config is saved, so a crash in between would make every publishing command
   refuse before a retry could run. With staging, a crash before the config
   is saved changes nothing a retry reads; a crash after it leaves the keys
   staged under the wrapping key now in force, `wire_seal::load` finds them
   there, and a resume promotes them (`wire_seal::settle`).
4. The new keys are installed on the transport right after the config is
   saved, before the device key handoffs, the rotated header and the history
   migration upload anything. A resumed rotation installs from the saved
   config.

A survivor that adopts the rotation (`apply_local_device_transition`, run on
every open and by `refresh_device_transition` at mount) takes the keys from
the new authenticated header (`from_authenticated_header` with the new
hierarchy) and stages them under its new wrapping key. Its own config is never
resealed, so `wire-seal.bin` keeps opening under the old one. A mounted
survivor's poller installs the new keys on its transport when it adopts the
handoff, and mount installs again after the transition is applied.

`HeaderDocument::require_policy_successor` still requires every successor to
carry the `wire` member byte for byte, with one exception: a revision whose
key generation is higher may replace it, but not drop it. The check cannot
tell whether WK was kept (it holds one root at a time); the owner signs the
header, so this is the owner's act.

A new computer attaches after a rotation with the new password (P) or the new
recovery sentence (S): the rotated headers are sealed under the new openers
and carry the keys under the new root. The old password finds no
header (the test sees `no TGHD header found in Telegram topic`) because
`finish_history_migration` deletes the superseded TGHD revisions. If that
deletion fails or a revision is left behind, that document keeps its old
password wrap, and someone holding the old password can open its framing;
they already hold WK, which is kept.

## Size limits

The plaintext maxima reserve the 128 seal bytes, the 16-byte length field and
the largest front padding (16 KiB): 2,092,843,656 bytes on ordinary accounts
and 4,189,963,656 bytes with Premium (16,528 fewer than 1.0.0). The back
padding is cut to fit the document limit. Padding is described in
[TDD-traffic-shape.md](TDD-traffic-shape.md), section 1.

## Saves without a seal

1.0.0 does not notice that a volume was sealed. It cannot open a sealed
document, passes it over without an error, and goes on: it does not see what
the others save, and it sends its own saves, deletions and renames in clear.
The updated computers read those, and by the clock rule
([TDD-multi-device.md](TDD-multi-device.md)) a save by somebody who had not
seen the current version would replace it everywhere; a folder removed there
would take files with it that 1.0.0 never showed.

So a **file or directory record that came without a seal after the volume was
sealed is held back**: it is kept, and it is no part of the tree.

- "After" is decided by message numbers: greater than the first message that
  opens under the volume's seal keys, which is the header `volume seal` (or the
  creation) published. Telegram numbers all messages of a group in one order.
  No clock has a part in it.
- A version that is there twice, with one copy sealed or from before the seal,
  counts as always. An upload that the old program began and the updated one
  finished is such a case.
- Both rules depend on the set of messages alone. Every computer shows the same
  tree, whatever the order in which it reads them, and a held-back version
  stays held back on the computer that saved it once that is updated.
- Device announcements and key updates are not held back. They are signed or
  bound to an installation and are no part of the tree.
- The same rule holds for everything that decides which version is current: a
  mounted computer's updates, the scan at mount and attach, `volume repair`, the
  warning about lost files, and `volume export`, which records in its
  provenance which objects are held back so that `decrypt` leaves them out.
- A root rotation (`key-rotation` build) sends every version that counts again,
  and leaves held-back ones as they are. It removes the header that told when the
  volume was sealed. After a finished rotation, therefore, a version without a
  seal that is still of an earlier key generation is held back.

Nothing is thrown away, and nothing is decided for the user. A mount says what
is held back (path, time, computer, what to do), `teagarden status` gives the
number, `volume history` shows the versions as `HELD`, and `teagarden volume
held-back` lists them. `--take` publishes one as a new version of this
computer, with the folders above it where they are missing; the version before
it stays in the history. It does not put a file over a folder or a folder over
a file. A deletion is only listed. `--set-aside` notes on this computer that a
version is not to be mentioned again (`held-back.json` in the volume's
directory: version ids, no names).

The list names of each computer and path the newest version, and only if it
says something else than the tree does: not a deletion of what is not there,
not the same content once more.

Limits:

- A save that 1.0.0 had not sent yet when that computer was updated is sent by
  the updated program, sealed, and competes by its clock like any other save.
  The file it was based on may be older than what the others have saved since.
- `decrypt` on documents that were saved from Telegram one by one, without an
  export, has no message numbers. There, a version without a seal gives way
  where its path has one with a seal, and is recovered as before where it has
  none.
- 1.0.0 itself shows its own saves and goes on without a word. Nothing that is
  sent makes one that is mounted stop.

## Compatibility and migration

- Documents uploaded before sealing remain readable.
- Old plaintext documents stay in Telegram until someone deletes them; sealing
  does not rewrite history. Re-uploading old objects sealed and deleting the
  plaintext ones is a separate, destructive step that this change does not
  perform.
- 1.0.0 binaries cannot read sealed documents. Upgrade every computer before
  sealing a shared volume. One that was left behind goes on with what it knows,
  without an error, and what it sends is held back (previous section). At its
  next mount or attach it still finds the old header, which sealing does not
  delete.
- TGHD1 volumes (pre-release only) cannot carry `wire`, and block volumes have no
  header at all. Mount and `volume seal` refuse both, say how to get the files out,
  and leave the volume's settings as they were. 1.0.0 still mounts a TGHD1 volume.
  There is no conversion: a TGHD1 header names no owner, so whoever signed the first
  TGHD2 header would become the owner, and any holder of the password could.

## Known limitations

- A revoked device keeps the volume key WK across a rotation (see "Root
  rotation and revocation"). It can still unwrap the framing of documents
  sealed after the rotation and see their inner sizes, but not read their
  contents, which are under the rotated keys. Rotating WK as well would need
  every pre-rotation document re-sealed and is not done.
- P is derived from the password the wrap was made for: the creation
  password, the rotation's new password, or a password added with `keyslot
  enroll-password`. A password slot added by editing the vault directly
  unlocks the volume but cannot discover sealed headers on a fresh computer;
  `slot_command_preserves_rotated_header_state` pins that. `keyslot
  enroll-password` and `keyslot replace-recovery` add the missing wrap: they
  upload a bootstrap copy of the newest header under a one-off `WireKeys` with
  the new P or S, attach opens that copy, takes WK from its `wire` member,
  installs WK and rescans, so the newest header opens even though later
  revisions carry only the older wraps. It is a copy of the acknowledged
  header, not a new revision as first planned; see
  [TDD-multi-device.md](TDD-multi-device.md) for why, what removal means and
  what a rotation does to enrolled passwords.
- Documents no installed key opens are read as they are, so a group member
  (or Telegram) can still post plaintext TGHD, TGFV or TGKU documents into a
  sealed topic. Attach authenticates headers against the pinned owner key, so
  this is an availability and parser-surface issue, not a forgery. Header
  discovery skips documents that do not parse as headers. File and directory
  objects among them that authenticate are held back ("Saves without a seal").
- Offline `decrypt` stages every sealed document of a directory in the
  temporary directory, which can be large; an interrupted run (SIGINT,
  SIGKILL) leaves the staged inner documents behind. They are the inner
  encrypted formats, not recovered plaintext.
- Removing the passphrase slot does not withdraw P as an opener of documents
  already sealed, nor of later ones (WK does not change).
- Revoking a device does not change WK; a revoked device that kept its keys
  can still open sealed documents it obtains. This matches the existing
  revocation model (the volume key does not change either).
- The seal hides content and structure, not traffic shape. See the signal
  inventory below.

## Remaining signals (not changed by this design)

These are recorded for the operator to decide on; each needs its own change.

1. **Sizes.** No padding. File-object sizes track plaintext sizes plus fixed
   overhead; small files cluster near the TGFE overhead (about 7.7 KB).
   Block-device segments are exactly 8 MiB.
2. **MIME type.** Documents are sent with an empty MIME type
   (`crates/teagarden-telegram/src/client.rs`, `mime_type: String::new()`),
   which ordinary clients do not do.
3. **Client identity.** TeaGarden uses grammers' default `ConnectionParams`
   (`SenderPool::new`), so every login sends `device_model` "<OS> <bitness>",
   the OS version, `app_version` "0.10.0" (grammers-mtsender's own crate
   version) and the system and user locales. These appear in the account's
   session list next to the `app_name` registered for the api_id, and
   "0.10.0" with that device model is a recognisable library fingerprint.
4. **Group and topic names.** A user-supplied group name is sent as typed;
   the default is three random words. A title shorter than 5 characters is
   padded with a space and 32 hex characters, a recognisable pattern. Topic
   titles are random words, with the default icon. The group is a forum
   supergroup with an empty description.
5. **Bots.** Volumes that use bots (`volume add-bot`) invite each bot into
   the group and promote it to administrator with an empty rank; the bots
   are visible members, and Bot API uploads go to api.telegram.org under
   the bot's token.
6. **Structure and timing.** One forum topic per volume, and a header
   document at creation and at each policy change. Topic polling every 4 s
   while active and every 30 s while idle was replaced by pushed updates and a
   random 3–9 minute resync ([TDD-traffic-shape.md](TDD-traffic-shape.md),
   section 6).
7. **History.** Plaintext documents uploaded by 1.0.0 remain until deleted.
   The operator deleted theirs on 15 December 2026. A 1.0.0 volume whose
   header and file documents were deleted cannot be attached, sealed or
   restored from Telegram any more; only its local volume directory holds
   its data.

The traffic-shape signals (1 to 6) are addressed in
[TDD-traffic-shape.md](TDD-traffic-shape.md).

## Tests

- `teagarden-core` `wire::tests`: every opener recovers the inner bytes; wrong
  keys and plaintext do not open; filler for a missing slot; writer
  requirements; byte-identical retries and unrelated prefixes; range
  decryption and out-of-range errors; no plaintext structure; password key
  depends on password and topic; the plaintext guard; known answers.
- `teagarden-core` `header_wire_member_tests`: the member opens only with the
  volume's root and id, is deterministic, and must be carried forward; only a
  higher key generation may replace it, and never drop it.
- `teagarden-core` `wire::tests`: documents sealed before a rotation open with
  the kept volume key under rotated openers, and not with a rotated opener
  alone.
- `teagarden-cli` (`key-rotation`): `a_rotation_moves_the_seal_to_the_new_credentials_and_keeps_old_documents`
  (local keys, header member, attach with the new password and the new
  sentence, the old password finds nothing, an untouched pre-rotation
  document still opens), `a_resumed_rotation_finds_keys_that_were_staged_but_not_promoted`,
  the survivor assertions in `revoke_command_scenario` (keys stored under the
  new hierarchy; an upload after adopting is sealed for the new password),
  and `wire_seal::tests` for staging, promotion and `rotated`.
- `teagarden-fuse`: an upload acknowledged without the seal restarts under it
  (`an_upload_acknowledged_without_the_seal_restarts_under_it`; fails with
  the restart removed).
- `teagarden-telegram`: sealed upload/download through every transport, UUID
  names, the plaintext guard on unsealed sessions, range reads.
- `teagarden-cli` `wire_seal` and `wire_seal_files`: local store binding and
  permissions, header round trip, offline staging (directory, single file
  with sibling headers, plaintext passthrough, the real Argon2 password
  opener, error guidance).
- `teagarden-cli` `multi_device_tests`: enrolled passwords and replacement
  sentences attach on a fresh computer (see TDD-multi-device).
- `teagarden-fuse` `convergence_tests`: two updated computers and one on 1.0.0;
  its saves, deletions, renames and new folders change neither tree, in either
  order of reading, for a computer that reads all at once, and for the old
  computer once it is updated; a second, sealed copy counts.
- `teagarden-cli` `held_back_tests`: what a mount shows, the list, taking over
  with the folders above, obstacles, setting aside, the note for `status`, an
  export that decrypts to what the volume shows. `wire_acceptance`: the question
  before sealing, and that nothing is kept or sent without a yes.
- End-to-end over the mock transport: `wire_acceptance` in
  `crates/teagarden-cli/src/commands/volume.rs`.

Live Telegram was not used for any of these tests.
