# Collaboration & Sharing

What the `teagarden share` commands do in 1.0.0 — the real access-transfer path
first, then the local bookkeeping, then the honest limits.

> **Volume sharing is real, and it is one command pair: `share grant` on the
> owner's machine, `share import` on the recipient's.** A grant wraps the
> volume's key hierarchy root to the recipient's post-quantum public key, so the
> recipient opens the volume with **no password of yours**. The *same* mechanism
> serves two people sharing a volume **and** one operator bringing a volume up on
> a second computer. Import requires the exact `b3:...` artifact fingerprint
> printed by the owner; send it over a separate authenticated channel because
> encryption to the recipient does not authenticate the issuer.
>
> The roster verbs (`share create` / `list` / `revoke` / `invite` / `accept`)
> were **removed in 1.0.0**. They kept local bookkeeping about who you gave
> access to, but granted and revoked no cryptographic access, and a `revoke`
> that does not revoke misleads. The store tables they wrote are left in place
> (no migration), and nothing reads them.

This guide is for the **collaborator**: someone working with others around a
volume, or bringing one volume onto several machines.

---

## Two things called "sharing"

teagarden has two systems that touch the word "sharing". They are not the same:

| | **`share grant` / `import`** | **Portal accounts** (`portal serve` + `/admin`) |
|---|---|---|
| What it grants | **Real cryptographic access** — the recipient can open and decrypt the volume | Login + permissions on a running **portal** HTTP server |
| Mechanism | ML-KEM-768 wrap of the volume's hierarchy **root** into a `.tgci` grant artifact | bcrypt / magic-link sessions + RBAC |
| Revocation | **None** — a grant is an irrevocable bearer capability; the only eviction is migrating to a new volume | disable the account / revoke the session |
| Where | CLI, offline artifact | one server, many browser users |

Use **`share grant` / `import`** to give a real second operator (or your own
second machine) cryptographic access. Use **portal accounts** if collaborators
should work through a browser with enforced per-user permissions.

---

## Identity keys (one-time setup, on the recipient's machine)

A recipient of a grant needs an ML-KEM-768 identity keypair. It is generated
once and its public half is handed to volume owners:

```bash
teagarden share key generate     # create your identity keypair (once)
teagarden share key show         # print your public encapsulation key (hex)
```

`share key show` prints a hex string. The recipient sends that to the owner; the
owner passes it as `--recipient-key`. The private (decapsulation) half never
leaves the recipient's machine, and no password of the owner's ever crosses.

---

## Granting real access (`share grant` → `share import`)

This is the whole mechanism. Two commands, one artifact between them.

### Precondition: the volume must have a published metadata snapshot

The recipient rebuilds the filesystem from the metadata snapshot stored on the
volume's Telegram channel. A snapshot is published when a volume is unmounted,
so **mount and unmount the volume once** before granting. If no snapshot exists,
`share grant` refuses rather than hand out a grant that would open to an empty
filesystem.

### Owner: produce the grant

```bash
teagarden share grant \
  --volume myvolume \
  --access read-write \
  --recipient-key <hex-from-recipients-share-key-show> \
  --out grant.tgci
```

This opens the volume **with your own factor** (so `share grant` asks for your
passphrase — or takes `--recovery-file <path>` if the volume is key-protected
and you unlock it with a recovery sentence), then wraps the volume's 32-byte
hierarchy **root** — the value every one of the volume's keys derives from — to
the recipient's ML-KEM public key, bound to the complete config plus access level,
derivation, and claimed creator, and writes `grant.tgci` (mode `0600`). It also
prints the exact artifact's BLAKE3 fingerprint (`b3:...`). `--password-file <path>`
reads the owner's password from a file instead of prompting.

**Grant format v3 (sharing-M1).** The config inside the grant carries neither its
`password_verification_hash` nor its `config_integrity` HMAC. For a
password-rooted volume both are keyed by Argon2id(password), so either one let
anyone who saw the *file* confirm password guesses offline. Before sealing,
`share grant` checks that the root authenticates the config; the recipient
recomputes both anchors from the unwrapped root. Grants made before v3 (v2)
still import unchanged; a teagarden build older than v3 refuses a v3 grant with
`unsupported grant version 3`.

**Password-rooted volumes: the recipient can still guess your password.** The
root of such a volume *is* Argon2id(password, salt), and the grant gives the
recipient both. They can test guesses offline at Argon2 speed. `share grant`
prints a warning for these volumes. Use a password you use nowhere else, or
share a `--key-protection` volume, whose root comes from a random master key.

`--access` is one of `read-only`, `read-write` (default), or `admin`. See the
limits below for exactly what "read-only" does and does not enforce.

Hand `grant.tgci` to the recipient by a channel you trust to carry a bearer
capability (see the limits — treat it like the key itself). Deliver the printed
fingerprint over a **separate authenticated channel**; sending both values through
the same unauthenticated path does not authenticate the owner.

### Recipient: import the grant

```bash
teagarden share import grant.tgci \
  --expected-fingerprint b3:<fingerprint-from-owner>
teagarden volume mount <volume-id> ~/shared
```

`share import` unwraps the root **with the recipient's identity key** (no owner
password is involved), first requires an exact fingerprint match, writes the
owner's config (verbatim from a v2 grant; from a v3 grant with the verification
hash and integrity HMAC recomputed from the root — byte-identical to the
owner's), builds the recipient's **own**
passphrase-protected vault around the root (it prompts for a new local
passphrase, or reads one with `--passphrase-file <path>`), and marks the volume
as shared. Before it reports success it **self-checks that the root actually
opens the volume** — if the check fails it installs nothing. (For a v3 grant
this check is weaker than it reads: the anchors it verifies were just
recomputed from that same root. The root-matches-config guarantee comes from the
owner-side check in `share grant` plus the AEAD binding of the shipped config
to the wrapped root.)

On success it prints a **local recovery sentence** for the recipient's own vault.
Write it down: it, or the chosen local passphrase, opens this machine's copy.

The `granted_by` text is AEAD-bound against relay edits, but it is not a signature
or identity credential. Its authenticity comes from verifying the artifact
fingerprint through the authenticated owner channel.

`teagarden volume mount <volume-id> ~/shared` then derives the identical key
hierarchy from the root and decrypts the owner's data.

### Bringing a volume onto your own second computer

Multi-computer, single-operator onboarding is the *same* mechanism: on the
second machine run `share key generate` / `share key show`, grant to that public
key from the first machine, and `share import` on the second. There is no
separate cross-computer protocol — a grant to your own second identity is how a
volume moves between your machines.

---

## Honest limits — read these before you grant

- **A grant is a bearer capability for the volume root, and it cannot be
  revoked.** Whoever holds `grant.tgci` (before import) — and whoever imports it —
  has full cryptographic access to the volume. **No shipped command takes that
  access back.** `key rotate` does not: it advances the block-encryption epoch but
  leaves the hierarchy root unchanged, and epoch keys derive deterministically
  from that root, so a grant holder derives the new epoch keys exactly as the
  owner does. The only real eviction is to create a **new** volume (new root),
  copy the data across, and destroy the old one. Grant to people you would trust
  with the volume itself, over channels you would trust with the key.
- **Read-only is client-enforced, not a cryptographic barrier.** A recipient
  granted `read-only` holds the volume root and could, with modified software,
  read *and* write. What the shipped client does is mount the share read-only:
  the FUSE layer refuses every mutating operation with `EROFS`, and the mount is
  also taken read-only at the kernel level. That protects against **accidental**
  writes by a cooperating recipient. It is not a wall against a recipient who
  chooses to bypass it. If you need enforced read-only access, use a portal
  account instead.
- **Multi-operator sharing over Telegram needs the recipient on the Telegram
  group/topic.** The grant hands over the *cryptographic* ability to decrypt.
  For a genuinely different person (a distinct Telegram account) to *fetch* the
  encrypted blocks, that account must also be a member of the volume's Telegram
  group and topic — otherwise it can open the volume metadata but cannot download
  the block data. The crypto handoff works entirely offline; live remote reads
  for a second operator require that Telegram membership. (This follows from the
  recipient needing group access to download blocks; the grant itself carries no
  Telegram credential.)

---

## Revocation and re-keying

**There is no revocation.** Once someone holds a grant (the volume root), no
shipped command removes their cryptographic access.

`teagarden key rotate <volume>` is **not** revocation. It advances the volume's
block-encryption *epoch*: it downloads every block, re-encrypts it under a fresh
epoch key, re-uploads it, and deletes the old message. But the epoch key is
`HKDF(hierarchy.data, "epoch:N")`, derived deterministically from the volume's
hierarchy — which is derived from the root the grant handed over. A grant holder
therefore derives the new epoch key exactly as the owner does and can still read
blocks written after the rotation. Rotation limits the blast radius of a leaked
*epoch key* (defense-in-depth); it does not evict anyone who holds the root.

The only real eviction is to **create a new volume** (which has a new, unrelated
root), copy the data into it, re-grant to the people who should still have
access, and destroy the old volume. Plan grants accordingly: give one only to
someone you would trust with the volume for its lifetime.

(`key rotate` requires Telegram connectivity — run `teagarden auth login` first —
and is two-phase and resumable: an interrupted run never half-advances the epoch,
so just re-run it. It remains worthwhile as blast-radius control, just not as
access removal.)

---

## Concurrent writers

Two people writing the same volume at the same time is unsafe today — teagarden
assumes a single writer (enforced by a cross-process volume lock for local
mounts). The multi-device sync design (multi-reader → concurrent write with
conflict copies → three-way merge) is specified in
[MULTI_DEVICE_SYNC_SPEC.md](MULTI_DEVICE_SYNC_SPEC.md) but not built. For now,
coordinate so only one collaborator mounts read-write at a time; others can hold
read-only shares.

---

## Sharing via the portal instead

If your collaborators should use a browser rather than the CLI, run a
[portal](PORTAL_ADMIN_GUIDE.md) and give them accounts — this is the enforced
per-user access control teagarden has, with real `Viewer` / `Editor` / `Admin`
roles. Editors can also generate time-boxed **share links** to individual files
(read or read-write) from the browse UI — these need no account and are signed,
expiring URLs.

---

## Related

- [Portal Admin Guide](PORTAL_ADMIN_GUIDE.md) · [User Guide](USER_GUIDE.md) · [Security](SECURITY.md) · [Best Practices](BEST_PRACTICES.md) · [Multi-Device Sync Spec](MULTI_DEVICE_SYNC_SPEC.md)
