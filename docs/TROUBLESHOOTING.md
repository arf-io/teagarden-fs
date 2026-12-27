# Troubleshooting

- **No TGHD header or authentication fails:** check the group and topic, login,
  credential and owner public key. Attach requires an owner-signed TGHD2 header.
- **Telegram login fails:** run `teagarden auth status` and sign in again as needed.
  A copied session cannot be used simultaneously on two computers; use separate
  authorizations for concurrent mounts.
- **Stale mount after a killed process:** run `teagarden volume unmount <mountpoint>`
  and mount again.
- **An empty file after a crash:** when the program or the computer stops while a
  new file is being copied into the volume, the file can be left there with
  length 0. The copy was not reported as finished: copy it again. If the original
  is gone, keep what the next entry describes; it may hold what was written so far.
  The next mount sends the empty file too, so every computer of the volume shows
  it. A file that was being replaced is not left empty; it keeps its old content
  until the new one is saved.
- **Warning "set aside in volume", "refused or interrupted":** a mount first finishes the saves that a
  crash interrupted. One that it cannot finish safely, because the program stopped
  before the file was completely saved or because the upload was refused for good,
  is set aside, and the mount goes on without it. A save that failed with an error,
  for example "Input/output error" without a connection, is set aside too: the program
  that saved knows that it failed, so it is never sent later by itself. The same goes for an unsent save
  that version 1.0.0 or older left behind. If the connection broke just as the save arrived, the
  program is told of an error, but the save is in the volume and is not set aside. Each is kept in a folder of its
  own on the computer that wrote it. Every mount names them until they are deleted, as
  does the mount that sets one aside while it runs. `teagarden status` shows how many
  there are, their size and the age of the oldest; it asks for no password and so names
  no file. A mount in the background (`--daemonize`, also from fstab) shows no messages.
  On that computer:

  ```bash
  teagarden volume quarantine VOLUME                    # list: id, time, path, size, cause
  teagarden volume quarantine VOLUME --save-to FOLDER   # write out what can still be read
  teagarden volume quarantine VOLUME --delete ID        # delete this one for good, after asking
  ```

  What was written out can end early or hold a gap of zero bytes; the command says
  so for each file. Compare it with what is in the volume before you copy it back.
  Nothing is ever deleted by itself: one of these saves can be the only copy of
  what was being written. They lie under
  `VOLUMES/<volume id>/outbox/<installation id>/write-spools/quarantine/`,
  encrypted with keys of the volume, with the cause in `reason.txt`. `VOLUMES` is
  `~/.local/share/teagarden/volumes` on Linux and
  `~/Library/Application Support/teagarden/volumes` on macOS, unless
  `TEAGARDEN_VOLUMES_DIR` names another place.
- **Warning "held back in volume":** a computer of this volume still runs 1.0.0,
  although the volume has been sealed. Update it and run `teagarden volume seal
  VOLUME` on it. What it saved in the meantime is kept: `teagarden volume held-back
  VOLUME` lists it and can make it the current version. See
  [USER_GUIDE.md](USER_GUIDE.md#if-a-computer-was-left-on-100).
- **A computer does not see what the others save, without any error:** it still runs
  1.0.0 and the volume has been sealed. Update it, then run `teagarden volume seal
  VOLUME` on it.
- **"is a volume from before 1.0.0" or "is a block volume from before 1.0.0":** this
  version does not mount it, and nothing was changed. The message says how to get
  the files out. See [USER_GUIDE.md](USER_GUIDE.md#volumes-from-before-100).
- **The folder `mount-instances` grows:** each mount works on a copy of the volume's
  index in `VOLUMES/<volume id>/mount-instances/` and leaves it there. Do not
  delete these folders by hand while `teagarden volume repair` may be needed: they
  tell it which files were in a topic that was deleted from Telegram. A mount
  gathers what the copies of earlier mounts know in `known-versions.db` beside
  them, and keeps the version before it as `known-versions.previous.db`. The copies
  stay for now, and there is no command yet that clears them.
- **Write fails with EIO:** check connectivity and Telegram access, then retry the
  write. The supported new-save plaintext maximum is 2,092,843,656 bytes on ordinary
  accounts or 4,189,963,656 bytes with Premium.
- **Volume not found on this computer:** attach it using the Telegram group and
  topic, the credential and the owner public key. See [USER_GUIDE.md](USER_GUIDE.md).
- **Owner capability does not match:** use the owner signing capability associated
  with the pinned owner key. Do not replace the pin based only on the password.
- **Revocation publication pending:** retry the same revoke command after restoring
  connectivity. The access cut and signed publication are distinct steps.
- **Directory recovery:** decrypt restores visible explicit empty directories,
  their modes and modification times as well as files. Export selects authenticated
  documents by content, including documents with changed filenames.
- **Revoked device still uploads:** later writes under the revoked ID are rejected;
  a frozen registered ID requires its exact signing key. A new, never-seen ID is
  accepted as a new author. Existing installations enforce a persisted header
  revision floor; a fresh attach needs a separate freshness check. See
  [SECURITY_MODEL.md](SECURITY_MODEL.md).
- **Revoke without a terminal:** supply `--password-file PATH` or
  `--recovery-file PATH`. For a broad session reset, supply the exact confirmation
  `YES` and use a separate credential file if stdin carries that confirmation.
- **A topic of the volume was deleted from Telegram:** the log says "topic N of
  volume V was deleted from Telegram". If it is an *extra* topic, the volume
  carries on without it: attach, mount and the watcher skip it, new files go to
  the other topics, and the mount log lists the files whose newest version this
  computer had seen only there. Run `teagarden volume repair VOLUME` on the
  owner's computer (volume unmounted) to publish the retirement, make a
  replacement topic if none is left, and upload again what has no content
  (directories, deletions, empty files). File content that was only in the
  deleted topic cannot be recovered by anything teagarden keeps; repair lists
  those files by name, so restore them from a backup. If the *home* topic was
  deleted ("the home topic N of V does not exist on Telegram"), the volume
  cannot be attached, mounted or read: the headers were in it. No command can
  bring it back. Deleting a topic cannot be prevented from the owner's own
  Telegram app; `volume create` hides the group (Archive and mute) to make a
  slip less likely, and `volume hide VOLUME` does the same for an older volume.
- **`volume add-topic` stopped part-way:** run it again. It finishes the topics
  it made, makes none twice, and names a topic that may exist in the group
  without being recorded; delete that one in Telegram. It refuses while the
  volume is mounted, and on a computer that does not hold the owner key.
- **Legacy snapshot recovery:** `volume restore` downloads a remote snapshot and
  replaces local metadata; `volume republish --from-local-db` publishes local
  metadata. Neither is the default TGFV attach workflow.

## Block device

### ``open device (wrong credential, or in use by a running `dev serve`?)``

The credential is wrong, or another process (usually `dev serve nbd`) has
the device open. Only one process opens a device at a time.

### `dev serve nbd … did not shut down cleanly`

On stopping (Ctrl+C, SIGTERM, or `nbd-client -d`), `dev serve nbd` uploads the open
segment and publishes a final checkpoint. If that fails (usually no connection),
it exits non-zero. Everything acknowledged by FLUSH is still in the local staging
log: start `dev serve nbd` again once Telegram is reachable (it replays the log),
then stop it cleanly. A second Ctrl+C (or SIGTERM) while it is finalizing has the
same effect: it exits at once with status 1 and says finalization is incomplete.

### `device is failed after an earlier durability error`

A local write or fsync failed (often a full disk). The device refuses further work
until it is reopened. Stop the server, fix the disk problem, and start it again.

### `refusing to recover '…': the directory is not empty`

`dev recover` never overwrites existing local state, which can hold writes that
were never uploaded. Move the directory aside as the message shows, then rerun it.

### `refusing to delete device '…'`

Another command holds the device, usually `dev serve nbd`. Stop it, then run
`dev delete` again. Nothing was deleted. A wrong credential refuses the same way
(`wrong device credential for '…'`), with nothing deleted. With no terminal to
ask, `dev delete` refuses until you pass `--force`; a state directory that is a
symlink or holds files TeaGarden did not write is refused too, and the message
says what to change.

### `the device's Telegram topic could not be deleted`

`dev delete` deletes the topic before the local state, and the topic delete
failed. The local state and registry entry are intact. Fix the connection and
rerun `dev delete`.

### `device '…' has no state directory at …`

`dev delete` checks the credential against the device's local state, which is
missing. Run `teagarden dev recover <name>` first, then `dev delete`. Nothing was
deleted.

### `the Telegram topic is deleted, but removing the local state of '…' failed part-way`

The topic and everything in it are gone from Telegram. Remove the state directory
named in the message and the device's registry entry
(`<name>.json` in the registry directory, see
[BLOCK_DEVICE.md](BLOCK_DEVICE.md#commands)) by hand.
