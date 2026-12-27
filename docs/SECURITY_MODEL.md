# Security model

TeaGarden encrypts file contents locally before storing them in your Telegram
account. Each new file version is a segmented, authenticated TGFV document with
its own credential envelope. The owner signs the TGHD2 volume header. See
[OBJECT_FORMAT.md](OBJECT_FORMAT.md) for the framing and cryptographic details.

While a file is being written, its local spool stores encrypted, authenticated blocks under a key derived from the volume hierarchy and intent ID; only bounded working buffers hold plaintext in memory.

Every document a volume sends is sealed and named with a random UUID: Telegram
sees no product name, magic, version, volume identifier, salt, owner key or JSON
(see [OBJECT_FORMAT.md](OBJECT_FORMAT.md#wire-seal)). Telegram can still observe
your account and network address, group and topic titles (drawn from
ordinary-looking templates), message timing, and document counts. Document
sizes are padded into fixed buckets, so Telegram learns which bucket a
document fell in, not its exact size
([TDD-traffic-shape.md](design/TDD-traffic-shape.md)). Documents uploaded by 1.0.0,
before sealing, stay in Telegram in their old plaintext framing until deleted.
A computer that still runs 1.0.0 after the seal goes on sending in that framing;
its files are held back and do not become current versions by themselves
([TDD-wire-seal.md](design/TDD-wire-seal.md#saves-without-a-seal)).
Local configuration, session files, the wire-seal keys (`wire-seal.bin`) and
owner signing capability need filesystem protection. The owner public key
should be copied through a trusted channel and pinned on attach; a password alone
does not independently identify the owner.

Concurrent read-write mounts read the topic as Telegram announces new documents.
The last write wins, all versions remain, and no conflict copies are made; a
folder removed or renamed on one computer hides what another wrote inside it
(see [TDD-multi-device.md](design/TDD-multi-device.md)). Retain independent backups: Telegram may
remove data and credentials may be lost. Downloaded self-describing objects can
be decrypted with their password or recovery sentence. An object made before a
credential change retains its original credential.

A key-protected volume can give each computer its own password
(`keyslot enroll-password`) and can replace its recovery sentence
(`keyslot replace-recovery`). Removing such a password (or the old sentence)
stops new attaches with it; it does not revoke it. The volume's keys do not
change, and the earlier header documents, which stay in Telegram, still hold
the slot the credential opens. Only `key rotate` cuts a credential off, and it
ends every enrolled password at once (see
[TDD-multi-device.md](design/TDD-multi-device.md)).

Device revoke asks for the existing volume password to open the volume and does
not change it. The owner signing key is kept separately in `owner-signing.key`
with mode 0600; the volume password does not protect that file. Without a
terminal, use `--password-file PATH` or `--recovery-file PATH`. Revoke works while the owner volume is mounted on the
same computer. Revoke is meant to stop the device reaching the volume
through Telegram, by banning its account from the group or ending its specific
session, and publishes an owner-signed record. The code and the automated tests
cover this, but revoke has not been run against live Telegram yet (see the
[test report](TEST_REPORT.md)). The volume key does not change.
A removed device that obtains encrypted files another way can still decrypt them with the password it knows. Key rotation is planned for a later
release. Revocation cannot recall plaintext or ciphertext already copied.

With the current signed policy, readers reject later writes claiming the revoked
installation ID. Revoke freezes the signing keys of non-revoked registered
installations. A write claiming a frozen ID must carry a valid signature from its
exact key; absent or wrong-key signatures are rejected, including in directory
decrypt with `--include-unverified`. A registered survivor without an authenticated
signing key makes revoke refuse before the access cut. If a removed device can
upload through another route, it can use a new, never-seen installation ID;
readers accept it as a new author, including for writes to existing paths.

Existing installations persist and enforce their highest authenticated owner
header revision across mount startup, live polling, history, diff, restore-version,
export and device list, including after restart. Losing or rolling back trusted
local installation state is outside that protection. A new attach has no prior
revision observation: the owner pin authenticates the owner but cannot establish
that the latest header was delivered. Establish freshness separately.

Directory decrypt restores files and explicit visible empty directories, including
nested empty directories, modes and modification times. Export selects the
authenticated header and accepted file objects by content, not Telegram filename.

A key-protected volume can use password, recovery and hardware-factor slots.
FIDO2 supports `pin-up` and `up` enrollment; its hardware test remains pending.
Software-backed factor tests do not establish hardware behavior. See
[USER_GUIDE.md](USER_GUIDE.md#key-slots). The separate block device has its own
[durability and recovery model](BLOCK_DEVICE.md).

## Desktop client

Status: designed, not built. Tea Garden Desktop is a patched Telegram Desktop
(and an AyuGram variant) that browses, views, uploads to and backs up into
teagarden volumes. A separate `teagarden helper serve` process holds every key
and its own Telegram session. The client talks to it over a local socket.
Design: [TDD-desktop-client.md](design/TDD-desktop-client.md).

### Trust boundaries

| Boundary | What crosses it | What protects it |
|---|---|---|
| Client and helper (Unix socket or named pipe) | File names, plaintext of files the user opens or saves, commands | A 0700 per-user runtime directory. Peer credentials (uid or SID). A per-launch secret proved in both directions. A code-signing check where the platform has one. A one-time pairing confirmed in the helper's prompt. Keys, passwords, the recovery sentence and the session never cross. |
| Helper and Telegram | Sealed, padded documents and the helper's own MTProto session | The wire seal and traffic shape, as for the CLI. The helper's session is separate from the client's. |
| Telegram Desktop's own session and the storage groups | Nothing written | The client hides storage groups, refuses sends, deletes and leaves, and does not auto-download from them. The helper archives and mutes them for every app of the account. The account owner can still delete them from any app. |
| Helper and the OS key stores | Local wraps of a volume's root and the optional recovery-sentence copy | Secure Enclave with user presence (macOS), DPAPI and Windows Hello (Windows), TPM2 with a PIN, or FIDO2. Each wrap is bound to its computer and never shared. |
| Helper and the prompt program | Passwords, PINs and recovery sentences typed by the user | A separate pinentry program started by the helper. The client never shows a password field. |
| Helper and OS viewers | Decrypted copies of files opened in other apps | Mode 0400 files in a private directory (tmpfs on Linux), removed on lock, on exit, at start and after 30 minutes. Once another app has the file, it may copy it. |

The client is trusted with the plaintext of files the user browses while a
volume is unlocked. It is not trusted with keys. A modified client could read
unlocked files or draw a window that looks like the password prompt.
Administrators, root and kernel malware on a running computer are outside this
model, as they are for the CLI.

### Personas

- **The everyday user.** Uses Telegram Desktop all day and wants an encrypted
  store and an archive of their chats without learning a command line.
- **The owner with several computers.** A Mac laptop and a Linux desktop, both
  writing to the same volumes, unlocking each with that computer's own factor
  (Touch ID, TPM or a security key).
- **The shared-computer user.** Shares a computer with another OS user and
  expects that user to see none of their volumes or secrets.
- **The user starting again.** Has lost a computer and has the written
  recovery sentence and a Telegram login.

### Customer journeys

1. **First run.** Install, log in to Telegram as usual, and open Tea Garden in
   the main menu. Start the helper, approve its login with a QR code shown in
   the client, and confirm the pairing in the helper's prompt. Then create a
   volume or attach an existing one.
2. **Daily use.** Unlock with Touch ID or a key, browse, open a photo or video
   in the built-in viewer or a PDF in the system viewer, and save attachments
   from chats. Volumes lock on idle, screen lock, Telegram's passcode lock or
   quit.
3. **Backup.** Turn it on, choose chats and kinds, and watch the status line.
   Protected and self-destructing content is never copied.
4. **Second computer.** Install, link, attach the volume with its password or
   sentence, and enroll that computer's own factor. Both computers write, and
   the last write wins with every version kept.
5. **Starting again on a new computer.** Link Telegram and attach with the
   recovery sentence. Local wraps and the stored sentence copy from the lost
   computer do not move. They were bound to its hardware.
6. **An accidental delete.** Deleting, leaving or clearing a storage group is
   refused in the client, with the volumes it holds named. In another app it
   succeeds. What remains is the spread over several topics, `volume repair`,
   and local copies and exports.

## Sharing a volume with someone else

`teagarden share grant` seals the volume's key-hierarchy root to the recipient's
ML-KEM public key and writes a grant file; `share import` opens it with the
recipient's identity key after checking the exact `b3:` fingerprint the owner
sent over a separate channel. The recipient gets a read-only copy of the
snapshot the grant names and a passphrase of their own; nothing of the owner's
password crosses. Read-only is enforced by the client, not by cryptography: the
recipient holds the root key.

A grant therefore **cannot be revoked**. Removing the recipient's Telegram
access does not stop them decrypting objects they already have or any they can
obtain, `key rotate` does not change the root, and `device revoke` applies to
installations of the owner's own volume, not to a grant. To cut someone off,
move the data to a new volume they have no grant for. The roster verbs
(`share create|list|revoke|invite|accept`, built only with the `share-roster`
feature) record rows in a local table and revoke nothing.

## Key slots and unlock policy

The master key of a key-protected volume is wrapped by independent slots. By
default any one slot opens the volume. `keyslot policy` makes several factors
required together: the vault holds one group whose members each wrap a share of
the master key, and the volume opens only when `k` of them are presented
(`--require passphrase --require fido2` means both). The policy is enforced by
the cryptography of the vault, not by a check in the program: without the
members' secrets the master key cannot be computed.

Limits, stated plainly:

* A recovery slot stays after a policy is set and opens the volume by itself.
  It is the way in that survives a lost key. Anyone who holds the recovery
  sentence is outside the policy, and `keyslot policy` and `keyslot status` list
  the slots that open the volume alone. Keep the sentence offline.
* A volume can never be left openable only by hardware that can be lost: a
  change that would leave no durable opener (a standalone passphrase or recovery
  slot, or a group with at least `k` durable members) is refused before any
  device is touched.
* Every slot enrolled by `keyslot setup`, `keyslot policy` and `keyslot rotate`
  is proved by opening exactly that slot with its factor before the old state is
  given up. Software-backed tests do not establish hardware behaviour.
* Passphrase and recovery slots are not rotated by `keyslot rotate`: the wire
  seal derives its openers from the creation password and sentence
  (docs/design/TDD-wire-seal.md). `key rotate` replaces them.
* Volumes written under the earlier HKDF labels open through the
  `legacy-volumes` feature (on by default). A wrong password is still refused
  under every label set.

Design and tests: docs/design/TDD-keyslot-policy.md.
