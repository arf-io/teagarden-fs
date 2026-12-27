# TDD: many computers, one volume

Solution-Design: docs/SECURITY_MODEL.md

Status: both parts implemented on `feat/multi-device` (December 2026): per-computer
credentials (`keyslot enroll-password`, `keyslot replace-recovery`) and
concurrent writers. The project has no
separate Solution Design Document; `docs/SECURITY_MODEL.md` is the closest
whole-system description. Wire seal keys and header discovery are described in
[TDD-wire-seal.md](TDD-wire-seal.md).

## Problem

The operator's requirement: "so many computers can use this data at the same
time... it's a cloud instance, it doesn't have locks and all of my machines and
all of my telegram clients should be able to use it."

Two things stood in the way:

1. Nothing gave a computer its own credential. Every computer attached with the
   volume's one password or recovery sentence, and no command added a password
   or replaced the sentence outside a root rotation.
2. "The last write wins and every version is kept" was documented but had never
   been run with two independent computers. When it was, the second computer's
   watcher stopped applying changes after some ordinary sequences (see
   "Concurrent writers", "What failed").

## Per-computer credentials

### Who this is for

The owner has several computers and wants each to attach with its own
password, so that no computer needs the password of another and one can be
dropped without retyping the rest. Before this change a fresh computer could
attach only with the creation password or the creation recovery sentence.

### What is and is not possible

- Only a **key-protected** volume (`volume create --key-protection`) can hold
  several passwords. Its volume root comes from a random master key that each
  slot of the vault wraps. A password-rooted volume's root is derived from its
  one password, so another password cannot open it: `keyslot enroll-password`
  and `keyslot replace-recovery` refuse there, naming `key rotate` and
  `--key-protection`.
- An enrolled password is a passphrase slot in the vault. It opens the volume
  on its own, like every slot. Unlock tries each passphrase slot in turn, one
  Argon2id run per slot, so a mount with the Nth password costs up to N runs.
- Only the owner (the computer with the owner signing key) can enroll or
  replace anything, because both publish a signed header. The command asks
  for an existing passphrase or the recovery sentence to authorise, and for the
  new password twice, or `--new-password-file`.

### The problem to solve: discovery

Every document in the topic is sealed (TDD-wire-seal). The prefix has three
wraps of the volume key WK: under P (the creation password), under S (the
creation recovery sentence) and under T (the root). A fresh computer holds only
a credential, so it tries P or S against each document. A password added to the
vault alone unlocks the volume but opens no document, so a fresh computer finds
no header. That is what `slot_command_preserves_rotated_header_state` pins for
a vault edited by hand.

### Design

`keyslot enroll-password` does, in order:

1. Opens the volume with the authorising credential and checks that it is
   key-protected, owned here, and has its local seal keys. It refuses a
   password under 8 bytes before anything changes. It derives the new password's
   key P_new once (Argon2id with the fixed `wire::password_kdf_params`, salted
   with group and topic).
2. Adds the passphrase slot and publishes the changed vault as the next signed
   header revision, through the existing slot-change transaction: the exact
   signed bytes are persisted, the vault is saved, the upload is retried by the
   mount if it fails. The header revision is sealed under the volume's normal
   keys, as every header is.
3. Publishes a **bootstrap copy**: the same acknowledged header bytes (same
   revision, same signature) uploaded a second time under a one-off `WireKeys`
   `(WK, P_new, S, T)`. Its prefix therefore has the new password's wrap, so
   `P_new` opens it.
4. Puts the transport's keys back to this computer's normal keys whatever
   happened to the upload.

`keyslot replace-recovery` is the same with a new recovery slot, the old
recovery slots removed in the same vault change, and the one-off keys
`(WK, P, S_new, T)`. The new sentence is shown once, right after the local
change and before anything is published, so a failed upload cannot lose it.

**This is a change from the design first written down** (TDD-wire-seal, "Known
limitations": "publish its header revision sealed with the new credential's
wrap"). A bootstrap copy replaces a bootstrap revision, for these reasons:

- A header revision is signed, numbered and tracked as pending until
  acknowledged; a mount retries a pending upload under whatever keys are
  installed then. Sealing one with a one-off key would either lose the
  one-off wrap on retry or need the new password kept on disk. A copy of an
  acknowledged header is independent: it can be uploaded again at any time with
  no persisted secret, which is how the command resumes (below).
- Same bytes at the same revision pass `scan_header_topic`, which rejects two
  headers only when their bytes differ, and are not a successor of anything, so
  `require_policy_successor` is not involved.

### Attach

A fresh computer with the new password:

1. derives P_new once and installs it as the password opener;
2. scans the topic's headers. Each document costs one BLAKE3 test of the
   opener against the prefix check, not a key derivation, so ten or a hundred
   bootstrap copies do not slow it down. The one copy sealed for P_new opens;
   no other does (test: `a_bootstrap_copy_opens_with_its_password_and_with_no_other`);
3. unlocks the vault inside that copy with the password, authenticates the
   header against the pinned owner key, and takes WK from its `wire` member;
4. installs the full keys. If the credential was not one of the volume's main
   openers (its key is not the keys' P, S or T), it scans again with WK
   installed, finds the **newest** header, derives the hierarchy from it with
   the same credential and requires it to follow the copy's header. If the
   credential does not open the newest header the attach fails with "this
   credential opened a bootstrap copy of header revision N, but it does not
   open the newest header (revision M): its slot was removed or replaced, or the
   volume's keys were rotated", and nothing is written to disk.

Step 4 matters because later revisions are sealed for the creation openers
only, so the enrolled password cannot open them directly. (Test:
`a_password_enrolled_before_later_revisions_still_attaches_at_the_newest`.)

### Answers to the open questions

- **Several enrolled passwords.** Each gets its own slot and its own bootstrap
  copy, because the prefix has one password wrap. Three passwords add three
  header revisions and three copies (six documents). The copy of the second
  enrollment contains both slots. Cost per attach: one Argon2id run for the
  password, then one BLAKE3 test per document.
- **Finding the copy cheaply.** See Attach: one Argon2id run, then a cheap
  per-document test.
- **Removal.** `keyslot remove-slot` deletes the slot and publishes the new
  vault, as before. A removed password then fails to attach with the
  message above, because it opens its old copy but not the newest vault. This
  is not revocation. WK and the master key do not change, the bootstrap copy
  and the earlier headers stay in the topic, and the holder of the removed
  password can still open them, whose vault still holds the slot. They can
  therefore recover the master key from those documents. Only `key rotate`
  (below) changes the keys. `remove-slot` prints this when it removes a
  passphrase or recovery slot. (Test:
  `removing_an_enrolled_password_stops_attaches_but_leaves_the_old_copy_readable`
  asserts both halves.)
- **Rotation (`key-rotation` build).** A rotation makes a fresh vault with one
  passphrase slot (the new password) and one recovery slot, re-seals headers for
  them, and deletes every earlier TGHD header (`finish_history_migration`: all
  header documents except the final one, bootstrap copies included; nothing else
  in the code deletes header documents). After it, **only the rotation's new
  password and new sentence attach**. The creation password, the creation
  sentence and every enrolled password fail. The owner enrolls them again,
  one command each. (Test:
  `a_rotation_ends_every_enrolled_password_and_they_can_be_enrolled_again`.)
  Revoking a device runs the same rotation (`revoke_device_with_transport` calls
  `create_rotation_credentials`, as `key rotate` does), so by reading the code it
  ends enrolled passwords the same way; no test revokes a device with enrolled
  passwords.
- **`require_policy_successor` and the `wire` member.** The member holds WK
  under the root. Enrolling a password or replacing the sentence changes
  neither WK nor the root nor the creation openers, so the member is
  byte-identical in every successor and the rule that a successor carries it
  unchanged is satisfied untouched. The rule is not edited.
- **Replacing the recovery sentence.** It fits the same mechanism and is done,
  with two differences to know about. The `wire` member's recovery opener S
  stays the creation sentence's until a rotation (the owner's local seal keys
  still hold it, and the header revision the replacement published is sealed for
  it), so the **old sentence still opens the framing of the documents** the
  volume writes (sizes, not contents),
  but it no longer unlocks the vault. Attaching with it fails with
  `authenticate newest Telegram header: integrity check failed: hash mismatch`
  and writes nothing: a recovery sentence that fails to unlock the vault is read
  as an exported root, as for every attach, which authenticates nothing. The new
  sentence opens only its bootstrap copy offline. (Test:
  `replacing_the_recovery_sentence_attaches_with_the_new_one_only` checks the
  sealing of the revision and the copy, the unchanged local seal, and the
  exact failure.)

### Failure and resumption

The slot change is local and durable first; the uploads follow. If the header
revision or the copy does not upload, the command says so and `keyslot
enroll-password` with the same password publishes the copy again and adds no
second slot (test: `running_the_enrollment_again_publishes_a_missing_bootstrap_copy`).
A failed upload does not leave the transport on the one-off keys (that test then
enrolls again and attaches normally). `replace-recovery` run again would
replace the sentence again, because the new sentence is not kept.

### Known limitations of this design

- Removal is not revocation (above). Revoke with `key rotate`.
- The bootstrap copy is a second document of the same size as the header at
  the same revision. A reader of the topic sees two same-sized documents where
  there was one; it is a minor traffic-shape signal.
- A rotation deletes the copies, so every enrolled password must be enrolled
  again after it.
- `teagarden decrypt` of documents saved straight from Telegram opens them with
  the creation password or sentence; an enrolled password opens only its
  bootstrap copy, not the other documents.
- Enrolling asks the owner's computer to be online and to hold the owner
  signing key; another computer cannot enroll for it.
- Not exercised: live Telegram; FIDO2 and other hardware slots with the new
  commands (they are independent of passphrase slots).

### Telegram clients

A Telegram Desktop client attaches as one more computer through
`crates/teagarden-api`, which is a thin local API over the same volume code.
What it needs:

- its own enrolled password, the one-command step above, so it never holds
  another computer's;
- the group id, topic id and owner public key (printed by
  `keyslot enroll-password`), or the `volume attach` line;
- `teagarden-api` to reach key-protected volumes. Observed: its session
  `open(volume_id, password)` calls `teagarden_core::manager::open_volume`,
  which derives the root from the password, and the crate does not depend on
  `teagarden-mfa`, which holds the slot vault. So today it cannot open a
  key-protected volume, and an enrolled password means nothing to it. It must
  call the `teagarden-mfa` unlock path (a new dependency) and learn the attach
  path in `teagarden-cli` (`attach_command`). This is the prerequisite for a
  Telegram Desktop client; nothing in this change does it.
- the concurrency rules below, which are the same for every writer: no lock, the
  last write wins per file, every version kept.


## Concurrent writers

### Model

There is no lock and no coordinator. Telegram's topic is an append-only log of
documents; every computer reads it and derives the same tree.

- Every change is a record: a path, a kind (file or directory), a deleted flag,
  a version UUID, the author's installation id and a hybrid logical clock
  (wall-clock milliseconds plus a counter). A computer that reads a record
  moves its own clock past it, so a write made after reading is later than
  what was read.
- The winner of a path is the record with the greatest
  `(clock_ms, clock_counter, author_installation_id, version_id)`. Records that
  were written without seeing each other are ordered by wall-clock time of the
  write, with the ids as a tie break that every computer evaluates the same
  way. A computer whose clock runs ahead wins such a tie more often; nothing
  else follows from skew.
- Not every record takes part: one that came without a seal after the volume was
  sealed is from a computer that still runs 1.0.0 and has not seen what it would
  replace. It is kept and held back
  ([TDD-wire-seal.md](TDD-wire-seal.md#saves-without-a-seal)).
- Every record stays: `SdoVersionStore` keeps each version's header and the
  file object stays in Telegram.
- The visible tree is the set of paths whose winner is live (not a tombstone)
  and whose every ancestor's winner is a live directory
  (`SdoView::is_visible`). The reduction depends on the set of records only,
  never on the order they arrived in.

What each operation publishes (`crates/teagarden-fuse/src/fs.rs`):

| Operation | Records |
| --- | --- |
| create, write, truncate | a file version at the path |
| `mkdir` | a directory record at the path (so an empty directory exists on every computer) |
| `unlink`, `rmdir` | a tombstone at the path |
| `rename` of a file | a version at the new path, a tombstone at the old path |
| `rename` of a directory | the same for the directory and for every descendant the renaming computer knows of; there is no directory identity that links old and new |

Each computer's watcher reads the topic past its cursor, fetches each TGFV
header range, and applies the batch in one transaction
(`CryptFs::apply_remote_sdo_batch`): new versions, the reduced namespace, the
clock and the cursor commit together. A computer's own uploads come back
through its watcher and change nothing.

### Outcomes

All rows are tested by `crates/teagarden-fuse/src/fs/convergence_tests.rs`
(two independent filesystems over one mock topic, each acting before it has
read the other). Both computers end with the same tree and the same set of
versions in every row.

| Race | Outcome |
| --- | --- |
| both edit one file | the later write wins on both; both versions stay in history |
| both create one path | the later write wins; both versions stay |
| edit against delete of one file | the later of the two wins: an edit written after the delete brings the file back, a delete written after the edit removes it |
| rename of a file against an edit of it | both survive: the new name holds the content the renamer had, the old name holds the edit (the edit is a later record at the old path than the tombstone) |
| both rename one file to different names | both new names exist, the old name is gone |
| a file and a folder created at one path | one record wins the path on both; what lost is hidden, children of a folder that lost are hidden |
| a file replaced by a folder of the same name (and back), one step per batch | the remote computer follows each step |
| create against `rmdir` of the folder, or against a rename of the folder | see "Directories" |
| a computer that was away | one batch brings it level |

### Directories

A directory is a path prefix with its own record, not a node with an identity.
When one computer renames or removes a directory while another writes inside
it, the writer's record has a path under a directory whose winning record is a
tombstone. The rule, applied by every reader: **a path under a deleted
directory is hidden, and stays in history.** It is not copied to the new name
and not resurrected.

- The renaming computer moved the files it knew of. A file the other computer
  created in the old folder meanwhile (or an edit of a file in it) is not shown
  on either computer after both have read the topic. It is not lost: both
  computers hold its version, and its file object is in Telegram.
- If a later record makes the directory live again (a new `mkdir` of the same
  path wins), what was under it shows again.
- The save had been reported as done, so its computer tells the user
  (`SdoView::hidden_files`, `HiddenSave`, `volume/hidden_saves.rs`): at the mount and
  while it is mounted, once for each version, and with a number in `teagarden status`.
  Told are files with content that this computer saved, that nothing has replaced at
  their own path, and whose content is not shown under another name either. A file that
  the other computer renamed along with the folder is therefore not mentioned. The
  mention ends when the file is shown again, or 30 days after the save or the deletion,
  whichever is later: nobody can tell a file that is missed from one that is not.
  `hidden-saves.json` in the volume's folder holds version ids and times, no names.
- Not done: surfacing such files (a "recovered" folder) or moving them with the
  rename. That needs a directory identity that rename keeps; it would change
  the record format. The rule above is deterministic and needs none.

### What failed, and the fix

The convergence tests found three defects. Each was reproduced first
(`apply_remote_sdo_batch` returned `EIO`, the watcher keeps its cursor and
retries every few seconds, so the computer stops following the volume until the
history is repaired):

1. **A file under a deleted directory made the batch fail.**
   `SdoView::is_visible` accepted an ancestor whose winner was a directory
   tombstone, because it compared the record's kind and ignored its deleted
   flag. The file counted as visible while its parent did not, and the apply
   step failed looking the parent up. `is_visible` now requires a live
   directory at every ancestor. This also fixes the same view used by attach
   and offline `decrypt`.
2. **A name that left the tree three times.** A removed path's inode stays in
   the store with parent 0 and its old name, and `(parent, name)` is unique.
   Delete a name, create it, delete it again and read the topic in between:
   the second inode could not take parent 0 and the batch failed. Detached
   inodes now get a name of their own (`.detached-<inode>`); they keep their
   number, so `next_ino` still never reuses it.
3. **A name that changed between file and directory.** The old inode still held
   `(parent, name)` when the replacement was inserted, so the insert failed.
   The old inode is detached first.

Detached inodes have no path: `path_for_inode` already answers `ENOENT` for
them, whatever their name.

`CryptFs::create_impl` and `mkdir_impl` were split out of the FUSE callbacks
(as `rename_impl`, `unlink_impl` and the others already were), so the test
drives the real create and mkdir code.

### A new file before it is saved

A new file has no version until its first save, so the history does not know it.
A batch that arrives meanwhile leaves such a file in its folder as long as a
program here has it open for writing; until 1.0.0 it took the file out of the
tree, and a program that writes a temporary file and renames it over the old one
found it gone. What has no version and no writer, such as the rest of a create
that a crash cut off, leaves the tree with the next batch.

### A save that was refused

A save that fails is answered with an error, and the program that saved knows it. Until
1.0.0 the next mount sent it all the same, and it won against a save that another
computer had made before it: observed with two computers on 24 December 2026. A
save that was cut off by a crash looked the same on disk.

The two are now told apart. Before the error is returned, `refused` is written into the
save's own file in the outbox. As long as the program has the file open it can try
again, and if that works the save counts. When it closes the file, or at the next mount,
a refused save goes to the quarantine and is not sent. The tree is then computed again
from the history (a batch with nothing in it), because opening the file had already
emptied it here.

A request can arrive although no answer comes. Then the program is told that its save
failed, and nobody can take the save back: it is in the history and counts. What the
history holds is therefore never called refused. Before a save is sent again, and before
it is set aside, the program looks for its version in the history it has read; if it is
there, nothing is sent and the local copy goes. If the history tells of it only after the
save was set aside, the entry leaves the quarantine. A mount reads the whole topic before
it looks at the outbox, so at the latest the next mount knows. Without this look, only
Telegram's memory of `random_id` kept such a save from being stored twice, and that is not
for ever.

Most lost answers never get that far. The last request is sent again after a pause with the
same `random_id`. If the first one arrived, Telegram answers `RANDOM_ID_DUPLICATE`; the
document is then looked for in the topic by its name, a random UUID made for this one
upload, and by its size, and the save is reported as done.

1.0.0 and older wrote no mark, so a prepared save that they left behind may be a refused
one or one that a crash cut off. It is not sent but set aside, with a reason that says so.
Nothing is lost that was reported as done: a save is reported only when Telegram has
confirmed it, and a confirmed one is still completed. A new empty file that a crash cut
off before anything was sent is still finished as before.

What is set aside was not stored, so silence is not enough. Every mount names it for
as long as it lies there: how many, up to ten lines with id, time, path and reason, and
the commands that write it out and delete it, in one message. A save that is set aside
while the volume is mounted is told at once with the same line. `teagarden status` asks
for no password, so it gives the count and the command and names nothing; no note on disk
holds a name in clear. The name comes from the save's own record. A record that cannot be
read is told by its id, and control characters in a name are written out.

Both messages go to the error output of the mounting program. A mount started with
`--daemonize` has none, so there only `teagarden status` tells of them.

A cut-off save that a mount does finish can replace what another computer saved in
between, because it takes its place by time like any save. Who wins is unchanged, but
the mount says so: if the version shown at the path before the save goes out is another
computer's and is not the one the save names as its predecessor, and the save is shown
afterwards, the mount names the file and gives the `volume restore-version` command for
the replaced version, which needs the volume unmounted. It says this once. It covers only
a save that this mount sends: one through a temporary file finishes the temporary file
and not the rename, and a save that reached the history before the kill is not sent again,
so neither is told of.

### The place of a save

"The last write wins" counts from the end of a save, not from its beginning. A save
gets its time when the program closes or syncs the file and before the upload starts
(`persist_spool`). A deletion, a rename or a newer version that this computer reads
while a program is still writing is therefore older than the save, whatever the
clocks say. Up to 1.0.0 the first write set the time, so a file that was open for a
long time lost against everything that came in between.

- **While a file is being written** it keeps its name and its inode when a batch
  arrives that deletes it or puts a folder in its place
  (`HandleTable::begun_saves`). The save is then there as soon as it is reported,
  and a descriptor that stays open goes on writing to the file under the name.
- **Only holding a file open is no change**, and neither is closing it. Such a file
  goes with the deletion. Emptying it when it is opened is a change.
- **A save that is tried again** after a failed upload keeps its time. The first
  try may have arrived all the same, and one version cannot have two times.
- **A new file left empty by a crash** keeps the time of its creation when the next
  mount publishes it.
- **No success for a file that is not there.** If the file has no place in the tree
  after its save, because its folder is gone or because a deletion came between two
  tries, `close` and `fsync` fail with "No such file or directory". The save is in
  the history all the same.

Up to 1.0.0 a batch took the file out of the tree although the save was the later
one. The save was published and `close` reported success, but the name came back only
when the save itself was read from the topic. Measured with two computers and the
local fake server: about 4 seconds with 1.0.0. A program that appended to the file in
that time began a new one, and the save was then only in the history.

### What the kernel may still believe

A batch is applied by the thread that answers the kernel's requests, at the start
of one of them. The kernel remembers names, sizes and rights it was told, for as
long as each answer allows: one second (`TTL`).

The mount never tells the kernel to forget something. Up to 1.0.0 it did
(`inval_inode`, `inval_entry`), and that can hang the mount for good. While the
kernel waits for the answer to a create, a lookup, a listing, a rename or a
deletion it holds the folder's lock, and while it reads a page of a mapped file it
holds the page's lock. `inval_entry` needs the first and `inval_inode` the second.
Sent by the answering thread, the notice waits for that thread's own answer. Sent
by a thread of its own it no longer does, but if the program is then killed while
a notice waits, that thread cannot end, so the device stays open and whoever
holds the lock waits for ever. Both have been seen. A notice about the root folder
right after mounting had another effect: it made the kernel drop the root's
attributes that were just on their way, and refuse the first access (`EACCES`).

Instead a change waits for the kernel's memory to run out:

- **Waiting.** When a batch arrives that holds a version this computer does not
  know, it waits until the longest answer already given has run out, at most 1.1
  seconds. Answers given meanwhile are valid until that same moment and no longer
  (`trust`), so they do not put it off, and the kernel's memory still serves. The
  batch is applied at the first request after it (`apply_pending_sdo_poll`).
- **Steady changes.** The poller hands over the next batch when the last one is
  applied, with all that has come in meanwhile. With another computer saving ten
  times a second, a save showed after 1.6 seconds (middle) and 2.2 (longest), and
  89 % of the answers could still be trusted for a time.
- **Own saves** come back from Telegram as well. Their versions are known, they
  change nothing, and they neither wait nor cost the kernel its memory.
- **What a program sees.** The state before the change or the state after it. It
  never acts on a name or a size from before a change that was already applied:
  no save over a file that is gone, no new content cut to the old length.
- **Files that are open to be read** keep the version they were opened at. The
  kernel keeps one length and one set of pages for each inode, so the new version
  gets an inode of its own and takes over the name, as after a rename over it.
- **Files that are open to be written** keep their inode, because the save belongs
  under that name. Their content stays at the version they were opened at, but
  once the other computer's save is applied the kernel is told the new length:
  see Limits. No change is applied while the kernel asks about a file that is
  open, so opening and at once asking for the size gives one version unless
  another program asks for a name in between.
- **Appending.** The kernel proposes the offset of an append from the size it last
  heard of. That is not taken: an append goes to the end of the content its
  descriptor holds. Up to 1.0.0 it was, and an append after another computer's
  save overwrote the middle of the content or left a gap of zero bytes.

Asking anew for every name instead (`TTL` of zero) would need no waiting, but it
costs too much: see the measurement in the pull request that brought this in.

`crates/teagarden-fuse/tests/remote_change_mount.rs` tests this on a real Linux
mount. It hands a change over inside each kind of request that holds a lock, and
between two looks at one file. It also kills a mount in the middle of such a
request; with a thread that sends notices, neither the mount nor the program that
waits for it ends. If changes are applied without the wait, a mapped
file shows new content cut to the old length and a save over a file that was
deleted elsewhere is refused. macOS has not been tested; nothing here is specific
to Linux.

### Limits

- A program that has a file open for reading and writing, while another computer
  saves that file, goes on reading the version it opened but is told the length of
  the new one. If the new one is shorter it may read only the beginning; if it is
  longer, a read ends early and a mapped file has zero bytes at the end. If it
  then writes back what it read, that becomes the current version. Both versions
  before it stay in the history. It takes the same file on two computers at the
  same time, one of them holding it open for writing.
- A change reaches another computer when its watcher reads the topic: seconds
  after a pushed update, otherwise up to nine minutes (see
  [TDD-traffic-shape.md](TDD-traffic-shape.md), section 6). "At the same time"
  means within that window, and the window is where the races above happen.
- What this computer has not read yet is compared by the clocks of the two computers.
  If the clock of the one that deletes is ahead by some minutes, its deletion also
  wins against a save that ended up to so many minutes later, until the saving
  computer has read it. The save was reported as done, shows on this computer until
  the deletion is read, and is then only in the history. Nobody is told.
- A save has its time before its upload. A deletion made elsewhere while a large file
  is on its way is later than the save, and wins.
- A file that is saved into a folder which another computer has deleted or renamed,
  and this one has not read that yet, is reported as saved and hidden later. The user
  is told then. See "Directories".
- A write through a file that was deleted elsewhere before the first write fails
  with "No such file or directory".
- The tests run `apply_remote_sdo_batch` directly with the watcher's batch
  building copied from `start_sdo_topic_poller`; the poller itself is in
  `teagarden-cli` and is covered by its own tests. These tests mount nothing;
  `remote_change_mount.rs` does, with one filesystem and a made-up remote save.
- Tests do not run against live Telegram.
