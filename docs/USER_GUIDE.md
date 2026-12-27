# User guide

This guide covers everyday use of TeaGarden volumes. Installation and the first
mount are in [GETTING_STARTED.md](GETTING_STARTED.md); the block device is in
[BLOCK_DEVICE.md](BLOCK_DEVICE.md). Every command's exact options are in
[CLI_HELP.txt](CLI_HELP.txt).

Use the exact volume display name or full UUID when a command takes a volume.
Some commands also accept a unique UUID prefix; see their help for details.

## Volumes

A volume is an encrypted filesystem. Each saved file version lives on Telegram
as one encrypted TGFV object, with independently encrypted segments for ranged
reads. Filesystem metadata lives in a local SQLite database whose sensitive rows
are encrypted, and is also published to Telegram in encrypted form.

```bash
teagarden volume create --name personal          # password-rooted
teagarden volume create --name work --key-protection   # key slots
teagarden volume list
teagarden volume info personal
```

There are two kinds of volume:

| | Password-rooted (default) | Key-protected (`--key-protection`) |
|---|---|---|
| Keys come from | Argon2id of your password | a random 256-bit master key |
| Opens with | the password | any one enrolled key slot |
| Recovery sentence | none is printed at creation | one is enrolled and printed once at creation |
| Hardware factors (TPM2, PKCS#11, Tang, FIDO2) | not available | `keyslot enroll` |

The kind is fixed at creation. Choose `--key-protection` for a recovery
sentence or hardware factors.
`volume create` of a password-rooted volume prints that the password is the only
way in, and names `teagarden key export` and `volume create --key-protection`.

A volume has its own Telegram topic and, by default, one to three more. Its
documents are spread over all of them, so no one topic holds the whole volume;
the header, which another computer reads to attach, stays in the first topic.
`--extra-topics N` sets how many more, from 0 to 3; left out, a random one to
three are made. Use `--extra-topics 0` when an older teagarden must be able to
attach the volume: a build from before several topics cannot attach a volume
that has any, and says "no TGHD header found in Telegram topic" (and, opening
the volume's local files, "volume config integrity check failed"). If creating
the volume fails after some topics were made, they are deleted again. `volume
delete` deletes every topic of the volume and can be run again after a failure.

```bash
teagarden volume create --name archive --extra-topics 3
teagarden volume create --name legacy-ok --extra-topics 0
```

### Adding topics, and a topic that was deleted

`teagarden volume add-topic VOLUME [--count N]` gives an existing volume N more
topics (1 to 3 a run; a volume has at most 16 in all). Run it on the owner's
computer with the volume unmounted. The new topics join the ones new files are
spread over. If it stops part-way (a lost connection, a crash), run the same
command again: it finishes the topics it had made, makes none twice, and says
if a topic may exist in the group without being recorded (look for a topic with
the title it prints, and delete it). Another computer that has the volume
mounted keeps reading the old topics until it unmounts and mounts again.

```bash
teagarden volume add-topic personal --count 2
```

**The owner can still delete a topic from any Telegram app**, and teagarden
cannot stop that. The bots it adds cannot (they have no topic rights), and the
group is moved into your Telegram Archive folder and muted when the volume is
created, so a tap in the chat list does not land in it. If an *extra* topic is
deleted anyway, the volume carries on:

- `volume attach`, mount and the watcher skip the deleted topic, say so once in
  the log (naming the topic and the volume), stop uploading to it, and remember
  it as retired. The owner's mount publishes the retirement in the header, so
  other computers learn it; the header can add to the retired list and never
  take a topic back.
- Files whose only copy was in that topic cannot be read. The mount log lists the
  files whose newest version this computer had seen only there.
- A deleted *home* topic (the one `volume attach GROUP_ID:TOPIC_ID` names) cannot
  be worked around: it holds the headers and the keys are bound to it. The
  volume cannot be attached, mounted or read, and the error says so.

`teagarden volume repair VOLUME` (owner's computer, volume unmounted) finishes the
job: it publishes the retirement, makes a replacement topic if the volume would
have none left, uploads again what this computer can, and names what it cannot.
What it can upload is what has no content: directories, deletions (without which
a deleted file would come back) and empty files, from the versions this computer
has seen. **It cannot recover file content.** Once Telegram has accepted a file,
no computer keeps a copy of its content in the local index or cache, so a file
whose newest version was only in the deleted topic is lost; repair lists each
by name, and says when an older version is still on Telegram and shows instead.
Restore those from a backup or another copy. A computer that never mounted the
volume knows no versions and can upload nothing again; run repair on the
computer that used the volume.

### Hiding the storage group

`volume create` moves the storage group into your Telegram Archive folder and
mutes it, using your own Telegram session, so the chat that holds your volumes
is out of the chat list. `--no-hide` skips this. For a volume that already
exists, `teagarden volume hide VOLUME` does it and `teagarden volume unhide
VOLUME` puts the group back in the main list and unmutes it; neither needs the
volume's password. It is **per group, not per volume**: the group holds every
volume made on the account. It changes only how the group looks in this Telegram
account, which you can change from any app. If hiding fails at `volume create`
the volume is still made and a warning says to run `volume hide`.

```bash
teagarden volume create --name quiet --no-hide
teagarden volume hide personal
teagarden volume unhide personal
```

Each file version is one Telegram document. The supported new-save plaintext maximum is
2,092,843,656 bytes on ordinary accounts or 4,189,963,656 bytes with Premium. Each revision is a new object
linked in encrypted metadata; earlier messages remain unchanged.

### Local state

Each computer keeps local configuration and an index, including mount-instance
state. Back up the owner signing capability separately. An attached installation
can reconstruct the volume from its Telegram topic and credential; preserve the
owner public key independently for pinning.

## The storage group and its description

All volumes and devices live as topics in one private Telegram group. Its title
is random (one of several shapes, so it does not look like a TeaGarden name)
unless you pass `--group-name`: Telegram and everyone in the group see that name
exactly as you type it. Its description is a
few English-looking sentences, for example "Quiet otters wander in old
harbors." They are not prose: each word is one byte of an encrypted note.

```bash
teagarden volume create --name personal --group-description "meet at six"
teagarden group description                   # prints: meet at six
teagarden group description --set "snowed in"  # replaces it
teagarden group description --set ""           # clears it (random text)
```

- The note is at most 17 bytes. A longer one is refused with that limit,
  before anything is sent to Telegram.
- `--group-description` applies only when the command creates the group. For a
  group that exists, use `group description --set`.
- Without a note the description is random text, so every group has one.
- The note is encrypted with a key kept in `group.json` in the configuration
  directory, so the key goes wherever `group.json` goes (`auth export` and
  `auth import` carry it). Without the key the sentences cannot be read. A
  `group.json` written by an earlier version has no key; `group description
  --set` makes one the first time.
- `group description` reads the text from Telegram, so it needs your login.

## Storage bots

Bots are optional extra uploaders for legacy and block-transport volumes in the
storage group; the default volumes upload through your login alone. Each bot is
an administrator of the group with post rights only, under a random ordinary
title and display name, and its token goes into the configuration `.env`. Full
details: [BOTS.md](BOTS.md).

```bash
teagarden volume create-bots personal --count 2   # make two through @BotFather
teagarden volume add-bot personal --token-file ~/bot.token   # or add your own
teagarden volume remove-bot personal --bot-id 123456789
```

`create-bots` drives @BotFather through your own login: `/newbot`, a display
name, a random ordinary-looking username that ends in "bot", then the token,
which is never printed. It sends one message at a time, waits for BotFather's
reply, and waits exactly as long as BotFather or Telegram say when they ask it
to wait. BotFather allows 20 bots per account, and the command stops with an
error at that limit. Telegram may rate-limit or restrict an account that creates
bots quickly, so create only the bots you need. A bot created just before an
interruption is found and registered by the next run. `--reuse` takes bots the
command created earlier that have since left the group.

## Moving to another computer

### Set up another computer without a code

On the new computer, run `teagarden auth login --qr`. Scan the displayed QR code
in Telegram mobile: **Settings → Devices → Link Desktop Device**. Keep the
terminal open until TeaGarden confirms the login. If Telegram asks for the cloud
password, enter it at the prompt or pass `--cloud-password-file PATH`.

On an already logged-in computer, run `teagarden auth approve
'tg://login?token=...'` with the URI printed by the new computer. Approval gives
that computer full access to this Telegram account. A token is safe to approve
only when you started that login yourself. TeaGarden asks you to type `YES`; use
`--yes` for a script.

`teagarden auth login --qr` creates a separate Telegram authorization for each
computer. You can revoke it from Telegram's **Settings → Devices**.

`teagarden auth export <DIR>` copies the API settings (`.env`), the storage-group
record (`group.json`) and the Telegram session into `DIR`; `teagarden auth import
<DIR>` installs them on the other computer (`--force` replaces an existing
configuration). `DIR` is created with mode 0700 and its files with mode 0600, and
it holds the login to your Telegram account unencrypted: move it only over a
channel you trust and delete it afterwards. The login code of `teagarden auth
login` arrives as a message from **Telegram** in an app that is already signed in,
or by SMS, call or Fragment if none is. Use separate Telegram authorizations for
simultaneous connections; the same copied session cannot be used concurrently. Details are in
[TELEGRAM_SETUP.md](TELEGRAM_SETUP.md#set-up-a-second-computer).

Attach a local copy of an existing volume with its forum group and topic IDs:

```bash
teagarden volume attach GROUP_ID:TOPIC_ID --owner-public-key OWNER_HEX --password-file ~/volume-password.txt
# or use --recovery-file ~/recovery-sentence.txt (recovery slot or exported root)
```

Copy `OWNER_HEX` from the creating computer's `Owner public key` output through a
trusted channel. The password alone cannot identify the owner of a fresh TGHD2
attach. Version 1.0 accepts only owner-signed TGHD2 headers and always prints
the authenticated owner fingerprint after attaching.


Attach reads the newest TGHD header from Telegram, verifies it with the current
credential, and creates a new local volume identity. The existing local volume
directory is left untouched if the header cannot be authenticated.

Back up `owner-signing.key` separately. This mode-0600 file holds the owner
signing key; the volume password does not protect it.

### Sealing a volume made with 1.0.0

Everything a volume sends to Telegram is sealed and named with a random UUID
(see [SECURITY_MODEL.md](SECURITY_MODEL.md)). A new volume is sealed from the
start, and attaching it stores its wire-seal keys on the new computer. A volume
created with 1.0.0 has no wire-seal keys, and mount refuses it until it is
sealed.

**Update Tea Garden on every computer that uses the volume first, then seal.** A
computer that still runs 1.0.0 cannot read what is saved after that, and it does
not say so: it goes on showing the old state.

Type `teagarden --version` on each of them. If it prints `teagarden 1.0.0` and nothing
more, that computer still has the old program. A program built from a later state of
the source has the commit beside the number, such as
`teagarden 1.0.0 (after 1.0.0, abc1234)`.

```bash
# On the owner's computer (the one holding owner-signing.key), unmounted:
teagarden volume seal personal --password-file ~/volume-password.txt
# A key-protected volume is sealed with its recovery sentence as well:
teagarden volume seal personal --password-file ~/volume-password.txt --recovery-file ~/recovery-sentence.txt
# Then on every other computer that uses the volume:
teagarden volume seal personal
```

On the owner's computer the command names the computers that have mounted the
volume and asks before it seals (`--yes` answers for scripts). Sealing does not
change documents already in Telegram: they stay readable for you, and they keep
their old plaintext names and framing until they are deleted.

Such an old document shows Telegram the volume's header, that it belongs to Tea
Garden and how large the file is, to the byte. It shows neither names of files nor
contents. Tea Garden deletes nothing of this by itself. By hand, the way would be to
create a new volume, copy everything into it, compare the two, and only then remove the
old one with `teagarden volume delete`. Nobody has tried this from beginning to end yet.

### Volumes from before 1.0.0

This version can neither mount nor seal a volume that was made before 1.0.0. It says
so and changes nothing. The old volume names no owner, so sealing it would make an
owner of anyone who knows the password. To go on with its files, copy them into a new
volume:

```bash
teagarden volume export-objects --out OBJECTS old-volume
teagarden decrypt OBJECTS --out FILES
teagarden volume create --name new-volume
```

Then mount the new volume and copy `FILES` into it. `FILES` holds the current version
of each file. For an older version, decrypt its object in `OBJECTS` alone. The old
volume stays as it is. Compare the two before you delete anything.

A **block volume** is older still and has no header in Telegram. No version since
1.0.0 can mount one. Mount it with the program that made it, and copy the files into a
new volume.

### If a computer was left on 1.0.0

What that computer saves, renames or deletes after the seal does not replace
anything on the others by itself. It is held back, and nothing of it is lost. A
mount says so, and `teagarden status` shows the number. To look at it, unmount
the volume and run:

```bash
teagarden volume held-back personal                   # list: id, time, path, computer
teagarden volume held-back personal --take 1a2b3c4d   # make this one the current version
teagarden volume held-back personal --take-all        # every saved file and folder
teagarden volume held-back personal --set-aside 1a2b3c4d
```

Taking one over publishes it as a new version; the version that was current
stays in `teagarden volume history`. A deletion is only listed: delete the file
in the mounted volume if it should go. `--set-aside` leaves a version where it is
and does not mention it on this computer again.

Then update the computer and run `teagarden volume seal personal` on it. Changes
it had not sent yet are sent at its next mount, as ordinary saves: if somebody
has changed the same file since, the later save is the current one and the other
is in the history.

## Device revocation

Run `device revoke` from an owner administration installation. For a device on
the same Telegram account, use the owner-confirmed session map described below.

On a terminal, `device revoke` asks for the existing volume credential to open
the volume; it does not change the password. The owner signing key is loaded
separately from `owner-signing.key`. Without a terminal, supply
`--password-file PATH` (`-` reads stdin) or `--recovery-file PATH`. There is no
replacement-password prompt. Revoke works while the owner's volume is mounted on
the same computer; a separate administration lock serializes concurrent revokes.

Revoke resets the selected owner-confirmed authorization on the same Telegram
account and publishes an owner-signed record. For a different account, Telegram
confirms a storage-group ban for the installation's registered account. The
per-device cutoff is immutable. Publication can be retried after a transport
failure without repeating a completed access cut or moving its cutoff.

Revoke does not change the volume key, password, recovery credential or retained
encrypted files. A removed device that obtains encrypted files another way can
still decrypt them with the password it knows. Key rotation is planned for a
later release.

With the current signed policy, readers reject later writes claiming the revoked
installation ID. Revoke freezes the signing keys of non-revoked registered
installations. A write claiming a frozen ID must carry a valid signature from its
exact frozen key; a missing or different signature is rejected, including by
directory decrypt with `--include-unverified`. If a registered survivor lacks an
authenticated signing key, revoke refuses before cutting access.

If a removed device can upload through another route, it can claim a new,
never-seen installation ID. Readers accept that ID as a new author, which can
also write to existing paths. Frozen keys do not make new IDs owner-approved.

Each existing installation persists its highest authenticated owner-header
revision outside the disposable index. Mount startup, the live poller, history,
diff, restore-version, export and device list reject an older revision, including
after restart. Losing or rolling back trusted local installation state is outside
this protection. A fresh attach has no earlier revision observation: the owner key
pin authenticates the owner but cannot prove that the latest header was delivered.
Establish freshness separately when provisioning a new installation.

Run `teagarden device list personal` to inspect installations and their Telegram
bindings. Same-account revocation requires an explicit owner-confirmed map.
Use [direct owner QR approval](TELEGRAM_SETUP.md#set-up-another-computer-without-a-code)
to identify the login for each installation. Telegram can show `0` for an
installation's own login. With a separate owner-approved login for each
installation that needs a mapping, prepare a private JSON file
with their installation UUIDs and the signed decimal `Hash:` values from their
respective approvals. For example:

```json
[
  {"installation_id": "82fdda5e-e735-43b2-9887-2df8f6c722ea", "authorization_hash": "88"},
  {"installation_id": "4793830d-5659-4576-9384-d356b7e42ce9", "authorization_hash": "-99"}
]
```

From the owner profile, run `teagarden device revoke personal INSTALLATION_UUID
--telegram-session=HASH --confirmed-session-map PATH`. Include the target and
every other active installation on this account.
The owner's own installation is excluded. TeaGarden checks that the named
authorizations are distinct and currently visible from the owner's login.
If a fresh owner-approved login replaced a previously registered login, add
`"previous_authorization_hash": "OLD_HASH"` to that installation's row when the
owner's registry still shows the old value. Copy the new `authorization_hash`
from the owner's approval response for the replacement login. TeaGarden accepts
the renewal after the previous authorization has ended and its hash appears
only in that row.
Installations that share an imported login cannot be revoked individually
because ending that authorization would sign out every installation using it.
With a verified target authorization,
`--log-out-all-other-telegram-sessions` signs out every other authorization after
the exact response `YES`. Scripts may supply `YES` on stdin while using a separate
password file.

## Mounting and durability

```sh
teagarden volume mount personal ~/private
teagarden volume unmount ~/private
```

By default the mount runs in the foreground; `--daemonize` backgrounds it after
startup. A writable mount requires Telegram access. Multiple computers may mount
read-write simultaneously; each is told of new documents by Telegram's pushed
updates. The last write wins, all
versions remain in history, and no conflict copies are created. Changes may take
time to appear on other computers.

There are no locks, so two computers can change the same thing before either
sees the other. Per file, the later write wins on every computer and the
earlier version stays in history. A rename of a file and an edit of it leave
both: the new name with what the renamer had, the old name with the edit. A
folder that one computer removes or renames while another writes inside it
takes those writes out of view on every computer: they stay in history, and
they are not copied to the renamed folder. The computer that saved such a file
says so where the volume is mounted, with the path, the id of the version and the
computer that changed the folder, and `teagarden status` gives the number for 30
days. To get the file back, unmount the volume and run `teagarden volume
restore-version VOLUME PATH ID`: that makes the folder again, or puts the file at
another path that you give. See [TDD-multi-device.md](design/TDD-multi-device.md).

`close` and `fsync` report an I/O error if the file version cannot be uploaded.
They report "No such file or directory" if the version was uploaded but the file has
no place in its folder any more, for example because another computer has deleted the
folder. `teagarden volume history` then shows the version.
Ordinary writes use an encrypted on-disk spool. Renaming an open file saves any
pending changes before moving it, which can add a version to the file's history.
The supported new-save plaintext maximum is
2,092,843,656 bytes on ordinary accounts or 4,189,963,656 bytes with Premium. Hard links are unsupported and symbolic link creation is
refused with `ENOTSUP`. If a killed process leaves a stale mount, run `volume
unmount` on the mount point and mount again. `--allow-other` requires the FUSE
configuration described in [Supported platforms](SUPPORTED_PLATFORMS.md#linux).

## Key slots

A key-protected volume (`volume create --key-protection`) works like LUKS: a random
master key is wrapped separately by each key slot, and **any one enrolled slot
opens the volume on its own**. Adding a slot adds another way in and leaves every
existing slot sufficient. You can remove slots you no longer want. At
least one passphrase or recovery-sentence slot always remains, so a device (TPM2,
FIDO2, PKCS#11, Tang) is never mandatory: after you remove the passphrase
slot, the recovery sentence opens the volume without the device. Keep the
recovery sentence offline.

`mfa` is accepted as a hidden alias for `keyslot`.

To require several factors together instead, use `keyslot policy` (below). A
recovery slot always stays and opens the volume by itself.

| Slot type | How it is created | Notes |
|---|---|---|
| Passphrase | at `volume create --key-protection` | Argon2id (256 MiB, 4 passes, 4 lanes) |
| Recovery sentence | at `volume create --key-protection`, printed once | 22 words, see [RECOVERY_SENTENCE_FORMAT.md](RECOVERY_SENTENCE_FORMAT.md) |
| TPM2 | `keyslot enroll --tpm2 [--pcrs sha256:0,1,7]` | Uses `tpm2-tools`. Without `--pcrs`, any boot state of this TPM unseals it |
| Tang | `keyslot enroll --tang URL [--tang-thumbprint TP]` | Uses `clevis`. This slot opens only where that Tang server is reachable; other enrolled slots can open independently. Without a thumbprint the server key is trusted on first use |
| PKCS#11 | `keyslot enroll --pkcs11-module PATH [--pkcs11-token-label L] [--pkcs11-key-id HEX]` | Needs an existing RSA key pair on the token with that key id (default `01`); the PIN is prompted. `keyslot enroll` prints whether RSA-OAEP with SHA-256 or the SHA-1 fallback wrapped the key |
| FIDO2 | `keyslot enroll --fido2 [--fido2-mode pin-up\|up]` | Uses `age-plugin-fido2-hmac` v0.5.0+. Asks for the verification mode first (or takes `--fido2-mode`): `pin-up`, the key's PIN and a touch, or `up`, a touch. `pin`, `pin-uv` and `uv` are refused with the reason. The mode is recorded in the slot. Enrolling takes 2 touches and the PIN once (in mode `up` only if the key has a PIN); unlocking and mounting take 1 touch, after the PIN in mode `pin-up` |

FIDO2 hardware testing is pending. Checking or unlocking a slot can work offline.
Enrollment and removal publish the changed header to Telegram; a publication
failure can be reported after the local slot change has already occurred.

```bash
teagarden keyslot status work                   # lists slots and their ids
teagarden keyslot enroll work --tpm2            # asks for the passphrase to authorise
teagarden keyslot unlock work --tpm2            # proves the slot opens the volume; does not mount
teagarden volume mount work ~/work --tpm2       # mount with the TPM instead of the passphrase
teagarden keyslot remove-slot work 1 --tpm2     # remove slot 1, authorised by the TPM slot
```

### A password for each computer

Each computer can have its own password, so that none needs another's and a
fresh computer can attach with it:

```bash
teagarden keyslot enroll-password work --label laptop      # asks for the existing passphrase, then the new one twice
teagarden keyslot enroll-password work --new-password-file /secure/laptop.pw --password-file /secure/owner.pw
teagarden keyslot replace-recovery work                    # prints a new recovery sentence once
```

Run them on the computer that created the volume (they need the owner key and
publish to Telegram). The command prints the `volume attach` line for the other
computer. Enrolled passwords work only on key-protected volumes; a volume
created without `--key-protection` has one password its keys come from.

- Each enrolled password adds one slot and one extra document in Telegram (a
  copy of the newest header the new password can open). Run the command again
  with the same password if its upload failed: it adds no second slot.
- `keyslot remove-slot` stops new attaches with a password. It is not
  revocation: the volume's keys do not change, and someone who used the password
  can still open the older documents it opened. `key rotate` replaces the keys
  and, at the same time, ends every enrolled password; enroll them again after.
- `keyslot replace-recovery` makes a new sentence and retires the old one: the
  old sentence no longer attaches. The keys do not change, so it is not
  revocation either.
- A mount with a password tries each passphrase slot in turn, one Argon2id
  run (256 MiB) each, so many enrolled passwords make a mount slower for the
  last of them.

- `keyslot enroll` is authorised with the passphrase, or with the recovery
  sentence via `--recovery-file`. Choose exactly one factor per call.
- `keyslot remove-slot` must be authorised by a **different** slot that will
  remain. It refuses to remove the last slot, and the last durable slot (a
  passphrase or recovery slot). Device-bound slots (TPM2, Tang, PKCS#11, FIDO2) do
  not count as durable, because losing the device would lose access.
- Removing a slot does not revoke a sentence already exported with `key export`.
- `volume mount`, `keyslot unlock` and `keyslot remove-slot` take a passphrase or
  recovery file together with device flags (`--password-file PATH --fido2`).
  `keyslot unlock` tells you when the passphrase alone already opened the volume
  and so did not prove the device.
- `--pkcs11-module` and `--fido2` need a terminal (PIN prompt, touch), so they
  cannot be combined with `--daemonize`. `--tpm2` and `--tang` can.
- FIDO2 enrollment first prints the exact sequence for the chosen mode, and an
  unlock or mount prints the mode the slot recorded. Every PIN entry is announced
  as `>>> Enter the PIN of your security key now <<<`, and every touch as `>>> Touch
  your security key now (touch N of M: ...) <<<`, confirmed with `✓ key confirmed`.
  Enrollment does not test-unlock the slot; run
  `teagarden keyslot unlock <volume> --fido2` to check it.
- In mode `up`, a key that always verifies its user (it lists `alwaysUv` in
  `fido2-token -I <device>`) also reads a fingerprint during each touch, and
  refuses if none is enrolled.
- On a password-rooted volume, `keyslot status` reports that key protection is not
  active. Key slots cannot be added to it; create a new volume with
  `--key-protection` and copy the files across.
- `keyslot remove` deletes a legacy vault file that was never enforced. It
  refuses to run on a key-protected volume.

### Requiring several factors: `keyslot policy`

```bash
teagarden keyslot policy work                                   # the policy in words
teagarden keyslot policy work --require passphrase --require fido2
teagarden keyslot policy work --require tpm2 --require fido2 --require passphrase --threshold 2
teagarden volume mount work ~/work --password-file pw.txt --fido2   # unlock a policy volume
```

`--require` names the factors (`passphrase`, `tpm2`, `tang`, `pkcs11`, `fido2`),
at least two; `--threshold N` is how many of them must be presented (default all).
Each is enrolled as a new slot and proved by unlocking with it, then the slots
that would open the volume without the group are removed. The recovery slot stays,
and the command prints every slot that still opens the volume on its own. A
result that only hardware could open is refused. The new passphrase of a
`passphrase` member is asked for twice, or read with `--new-password-file`.
Other flags (`--pcrs`, `--tang URL`, `--pkcs11-module PATH`, `--fido2-mode`) belong
to the factor they name and are refused without it.

### Guided setup: `keyslot setup`

```bash
teagarden keyslot setup work --tpm2 --tang http://tang.example
teagarden keyslot setup work            # on a terminal: asks which factors
```

Each factor is enrolled through the same path as `keyslot enroll`, then the new
slot is opened by itself with that factor. A slot that does not open is removed
again and reported. These are additional ways in (any one opens the volume); use
`keyslot policy` to require them together. `--totp`, `--hardware` and `--sep`
belonged to a vault that opening never read, so they protected nothing and are
refused.

### Replacing a slot's credential: `keyslot rotate`

```bash
teagarden keyslot rotate work 2 --password-file pw.txt           # a TPM2 or FIDO2 slot
teagarden keyslot rotate work 3 --tang http://new-tang.example --password-file pw.txt
```

A replacement of the same kind is enrolled and opened before the old slot is
removed; on any failure nothing changes. Passphrase and recovery slots are replaced
with `key rotate` (which also replaces the wire seal), and a member of a policy by
running `keyslot policy` again.

### Failed-password delays

For password-rooted volumes, each wrong password makes the next attempt wait:
1 second after the first failure, doubling each time, up to one hour. The counter
is stored in `auth_lockout.json` in the volume directory and resets on success.
The delay slows guessing through TeaGarden itself. Someone with a copy of the
volume directory guesses offline at the cost of one Argon2id run per guess.
Key-protected volumes have no such counter; the Argon2id cost of the passphrase
slot is the only limit.

## Recovery sentence

A key-protected volume is created with a recovery slot whose 22-word sentence is
printed once. Write it down offline. Either the passphrase or the sentence opens
the volume; lose both (and every other slot) and the data is gone.

To use it, save the sentence in a file and pass `--recovery-file` (or `-` for
standard input) to any command that unlocks a volume, for example:

```bash
teagarden volume mount work ~/work --recovery-file ~/sentence.txt
teagarden keyslot enroll work --tpm2 --recovery-file ~/sentence.txt
```

`--recovery-file` also accepts the root sentence printed by `key export` (next
section). The sentence is tried first as the volume's recovery slot; if the
volume has no such slot, or the slot does not open, it is tried as the exported
root. This also works for key-protected volumes with
`volume attach` and with single-object or directory `decrypt`; authentication and
owner-pin checks still apply. The exception is `keyslot enroll` and
`keyslot remove-slot`: they change the key-slot vault, which only a key slot can unlock, so they need the recovery
slot's sentence (or another slot).

A sentence is accepted only from a file or standard input, never on the command
line. `--daemonize` does not accept `--recovery-file`.

## Exporting the root key

`teagarden key export personal` prints a root sentence. Treat it as a secret:
anyone holding it and the corresponding encrypted data can decrypt that data.
Removing a slot or revoking a device does not change the root. Keep recovery
credentials offline.

## History and recovery

```sh
teagarden volume history personal /notes/todo.txt
teagarden volume diff personal VERSION_UUID_A VERSION_UUID_B
teagarden volume restore-version personal /notes/todo.txt VERSION_UUID
```

History shows full file, version and installation UUIDs across computers and
follows file identity across renames. Diff compares content hashes and sizes.
Restore-version publishes the selected old content as a new current version, and
the folders above it again if they have been deleted.
`volume revert` uses legacy numeric versions and is limited to legacy block volumes.

A save that was interrupted, because the program or the computer stopped, is
finished by the next mount. If that replaces what another computer saved meanwhile, the
mount names the file and the `volume restore-version` command that brings the other version
back; a mount in the background cannot say it. If finishing is not safe, the mount sets it aside on this
computer, says so and goes on. A save that ended with an error, for example because
there was no connection, is not sent later. It is set aside in the same way, and the
file shows again what is in the volume. A mount names what is set aside, with the commands
below, every time until you delete it; a save that is set aside while the volume is mounted
is named at once. A mount in the background (`--daemonize`, also from fstab) cannot say
anything: look at `teagarden status`, which counts them without naming files.
`teagarden volume quarantine personal` lists these
saves, and `--save-to FOLDER` writes out what can still be read of them. They stay
until you delete one by name with `--delete ID`. See
[TROUBLESHOOTING.md](TROUBLESHOOTING.md).

To reconstruct a volume on a computer, use `volume attach` with the group and
topic, credential and owner public key, as shown above. For a downloaded
self-describing file, `teagarden decrypt FILE --password-file PASSWORD_FILE`
recovers it independently; `--recovery-file` accepts a recovery-slot sentence or
an exported hierarchy-root sentence, including for key-protected volumes.
Documents saved straight from Telegram are sealed: with a password, also pass
the volume's `--volume GROUP_ID:TOPIC_ID` (volumes attached on the computer are
tried without it); a recovery or exported-root sentence opens them on its own.
Directory decrypt restores files and explicit visible empty directories, including
nested empty directories, directory modes and modification times. It applies
directory attributes after children; deleted directories remain deleted and
symlinks are not restored. Export selects authenticated documents by their wire
content, including those with changed filenames. Keep separate backups and see
[OBJECT_FORMAT.md](OBJECT_FORMAT.md).

Legacy block-volume `volume restore` downloads a remote metadata snapshot and
replaces local metadata; it does **not** publish local changes. Legacy `volume
republish --from-local-db` publishes local state. These are distinct operations,
not the reconstruction workflow for default TGFV volumes.

## Deleting a volume

`teagarden volume delete personal` deletes the Telegram topic and its TGHD and
TGFV history, then removes local state. `--local-only` removes local state while
leaving the topic and its documents in Telegram. Local deletion cannot guarantee
removal of copies on SSDs, copy-on-write filesystems, snapshots or backups.

## Logging

`-v` / `--verbose` turns on debug logging for any command. Without it, the level
comes from `RUST_LOG` (default `warn`).
