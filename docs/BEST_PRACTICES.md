# Best Practices

Operational and security guidance for running teagarden safely. Everything here
reflects what the code actually does today. For the underlying design, read the
[Security Model](SECURITY.md) and the [Threat Model](THREAT_MODEL.md) — this
document assumes you have skimmed both.

teagarden is experimental software (see the disclaimer in the
[README](../README.md)). None of the advice below makes Telegram a durable
backend. Read [Backups](#backups) before you trust it with anything you cannot
afford to lose.

---

## Protect the keys, not just the files

The encryption is only as strong as the secrets that protect it. Most realistic
failure modes are about a leaked password, a lost recovery phrase, or an exposed
service — not broken cryptography.

### Write down and store the key-protection recovery sentence

A volume created with `--key-protection` prints and enrolls a recovery sentence
as a real vault slot. That sentence can open the existing volume through
`--recovery-file`; it cannot reconstruct lost volume configuration or a deleted
slot vault. A separate `teagarden key export` produces the hierarchy root;
`key import --recovery-file` verifies which local volume it opens. That exported
root bypasses the slot vault and every factor, but still cannot reconstruct
missing configuration, metadata, Telegram routing information, or ciphertext.

- Write it down on paper (or stamp it into metal). Do not leave it in a plaintext
  file, a screenshot, a password manager note synced to a cloud, or shell history.
- Store it somewhere physically separate from the device that holds the volume.
- Anyone with the enrolled recovery sentence can satisfy that vault slot; protect
  it like the passphrase.
- Anyone with an exported hierarchy-root sentence can bypass every factor;
  protect it like all factors combined.
- Back up the volume configuration, slot vault, metadata, and Telegram routing
  information separately. The sentence alone cannot reconstruct them.

### Use a strong volume password

Passwords are stretched to the root key with Argon2id (256 MiB memory, 4
iterations, 4 lanes — `Argon2Params::default()`). New passphrase *slots* of a
key-protected volume use the same cost; slots enrolled before mfa-M5 keep the
64 MiB / t=2 / p=1 they were created with until re-enrolled. That makes guessing
expensive, but it does not rescue a weak password. Use a long, high-entropy
passphrase.

teagarden also applies exponential brute-force lockout at three independent layers
(core library, REST API, CLI) with delays growing from one second up to one hour.
This slows online guessing; it does nothing for an attacker who copies the volume
and attacks Argon2id offline. Password strength is what protects you there.

### Add MFA factors where they help

Create the volume with `teagarden volume create --key-protection`. That makes it
**MK-rooted**: its keys derive from a random master key held in a slot vault,
rather than from the password.

**Key slots are any-one-of (like LUKS): any one enrolled slot opens the volume.**
Enrolling a TPM2 or FIDO2 slot adds a way in — it does not make that device
required, and the passphrase slot keeps opening the volume on its own. To make
a device necessary, remove the slots you no longer want:

```
teagarden keyslot enroll <volume> --tpm2                 # add the device slot
teagarden keyslot status <volume>                         # note the passphrase slot id
teagarden keyslot remove-slot <volume> <SLOT> --tpm2      # authorise with the device
```

Keep the recovery-sentence slot (or another durable slot): `remove-slot`
refuses to remove the last durable slot, because losing the one remaining
device would destroy the volume. There is no N-of-M (threshold) CLI.

> **`mfa setup` (now `keyslot setup`) has been REMOVED.** It built a vault that volume open never
> consulted, so any volume it "protected" was protected by its password alone. Its
> TOTP, hardware-serial and macOS factors were never enforced on any code path and no
> longer exist. (The macOS one was called "Secure Enclave" but was a Keychain item.) Use `--key-protection`.

Enroll additional factors with `teagarden keyslot enroll <volume> <factor>`:

- `--tpm2` — a TPM2 chip (requires `tpm2-tools` and a TPM2 device); add
  `--pcrs sha256:0,1,7` to bind the seal to boot state (anti-evil-maid).
- `--fido2` — a FIDO2 hardware authenticator (hmac-secret; touch required, PIN
  prompted on the terminal if the token demands one). Requires the external
  `age-plugin-fido2-hmac` v0.5.0+ binary on `PATH`. You may generate within teagarden or
  pass the plugin's complete prior output with `--fido2-identity-file FILE`.
  The plugin's PIN-required and separate-identity questions are your choices;
  teagarden answers neither and accepts every combination. Choose standard,
  symmetric (`--fido2-symmetric`), or ML-KEM-768/X25519 hybrid
  (`--fido2-post-quantum`) recipient mode, and optionally an authenticator
  algorithm with `--fido2-algorithm es256|eddsa|rs256`. The protector was
  rewritten on libfido2 after the earlier CTAP-direct code silently locked out FIDO2.1
  `alwaysUv`/biometric users; enrollment now proves the unlock round-trip before
  persisting, so a slot that cannot unlock is refused at enroll time — but the
  rewrite has not yet been verified against physical hardware. Do not enroll
  FIDO2 as the *only* factor.
- `--pkcs11-module <PATH>` — a PKCS#11 / HSM token (RSA-OAEP KEK wrap).
- `--tang <URL>` — Tang network-bound decryption: the volume opens only where that
  server is reachable.

Plus the slots created at `volume create --key-protection` time: the **passphrase**
and an auto-enrolled **recovery sentence**. age / ssh-ed25519 keypair slots and
N-of-M threshold policies are implemented in the `teagarden-mfa` library but are
not reachable through any CLI verb today — you cannot enroll them.

Notes:

- The vault is a local file. It strengthens the *local* device against theft, but
  it does not travel with the volume — set MFA up per machine.
- Hardware-bound and TPM2 factors tie the volume to specific hardware. If that
  hardware changes (or TPM2 PCRs change), the old slot stops unlocking. Enroll a
  replacement slot with `keyslot enroll`, unlocking the vault with your passphrase or
  recovery sentence (`--recovery-file`) — the recovery co-slot exists precisely
  for this. Then delete the stale slot with `keyslot remove-slot` (authorised by a
  different, working slot). `keyslot remove` is a different verb: it only deletes the
  legacy non-enforcing vault and refuses on key-protected volumes. Keep the
  recovery phrase — it is the fallback when a device factor becomes permanently
  unavailable.
- Removing a slot does not revoke a hierarchy-root sentence from `key export`
  or a share grant already issued: both bypass the slots and cannot be revoked.

### Rotate keys when warranted

`teagarden key rotate <volume>` re-encrypts the volume's blocks under a new key
epoch. This gives epoch separation, not forward secrecy from compromise of the
root/data key — data
written before the rotation staying protected if the previous key later leaks.
Rotate after a suspected leak of an epoch key, or on a periodic schedule for
long-lived volumes. Note it does **not** evict someone who holds a grant or the
root — epoch keys derive from the unchanged root, so a root-holder derives the new
ones too (see the Sharing section); real eviction means migrating to a new volume.
Rotation re-encrypts blocks, so for large volumes it takes time and bandwidth —
plan for it rather than running it reflexively. It is for volumes from before 1.0,
whose blocks go to Telegram without the wire seal, so their exact sizes show; the
command says so and asks first (`--allow-visible-sizes` answers for a script).

---

## Lock down the network surface

Every gateway and server binds to `127.0.0.1` (loopback) by default. Keep it that
way unless you deliberately put a properly authenticated, TLS-terminating reverse
proxy in front. Do not bind these services to `0.0.0.0` or a public interface and
expose them directly.

### REST API (`teagarden serve`)

- Default bind `127.0.0.1:8080`.
- All endpoints except `/api/v1/status` and `/api/v1/version` require a bearer
  token. When you do not supply one, the server generates a random token and
  prints it to stderr at startup (`teagarden-api: bearer token: ...`). Capture
  that token; clients send it as `Authorization: Bearer <token>`.
- For remote access, terminate TLS and add authentication at a reverse proxy;
  leave the API itself on loopback.

### Portal (`teagarden portal serve`)

The portal is an RBAC file browser with WebDAV and magic-link email auth. Two
secrets matter.

**HMAC signing secret.** The portal signs session and share-link tokens with an
HMAC secret. The CLI flag `--hmac-secret` ships with the placeholder default
`change-me-in-production`. You have two safe options:

1. **Set a real secret.** Pass `--hmac-secret` with 16+ characters (32+ random
   bytes recommended). Use this when you need the same signing key across
   machines or want to manage it yourself.
2. **Rely on the auto-generated persisted secret.** If you leave the placeholder
   (or pass anything shorter than 16 characters), teagarden treats the value as
   unset: it generates a random 32-byte secret, writes it to
   `<data-dir>/session_hmac.key` (mode `0600`), reuses it on subsequent starts so
   tokens survive restarts, and prints a warning telling you where it lives. The
   default data dir is `~/.local/share/teagarden/portal`.

Either way, the publicly-known placeholder is never used to sign live tokens.
Protect `session_hmac.key` like any other key material if you depend on it.

**SMTP for magic links.** With no SMTP configured, the portal falls back to a
log-only sender: magic links are written to the log instead of being emailed
(fine for dev, useless and unsafe in production). Configure real delivery via
environment variables before going live:

- `SMTP_HOST` (required to enable SMTP at all)
- `SMTP_PORT` (default `587`)
- `SMTP_USERNAME`, `SMTP_PASSWORD`
- `SMTP_FROM` (default `teagarden@<host>`)
- `SMTP_TLS` — `tls`/`implicit`/`465` selects implicit TLS (port 465); anything
  else uses STARTTLS.

Set a real `--base-url` so the links in those emails point at the right host. As
with the API, put a TLS proxy in front for remote access.

### MCP server (`teagarden-mcp`)

The MCP server uses **stdio only**; there is no listening network socket. It
has no authentication layer, so do not bridge its stdin/stdout to a socket or an
untrusted client. On Linux, its file tools accept only a path beneath a proven
live teagarden FUSE mount; lifecycle and cryptographic sharing mutations fail
closed and direct the operator to the CLI. Agent memory and the MCP-local
status/audit counters are **in-process only** — not persisted and not encrypted
at rest. Do not put secrets in them or treat them as durable evidence.

### iSCSI / NFS / S3 gateways

- NFSv3 gateway (`teagarden nfs serve`) binds `127.0.0.1:2049` by default.
- S3 gateway (`teagarden s3 serve`) binds `127.0.0.1:9000` by default and uses
  SigV4 credentials (`--access-key`, default `teagarden`).
- The source-only metrics experiment binds `127.0.0.1:9090` by default, but it
  cannot observe a running mount and is not shipped as a supported gateway.
- iSCSI library login/SCSI primitives are experimental, but the CLI fails closed:
  SendTargets discovery and LUN enumeration do not interoperate with Linux
  open-iscsi, so it is not a usable exported block device. Use the independently
  verified teagarden-dev NBD path instead.

These wire protocols have weak or no built-in authentication and were not designed
for hostile networks. Do not expose them to untrusted networks. If a remote client
genuinely needs them, run them over a private network segment or a VPN, never the
open internet. The shipped NFS gateway is `LocalFsVfs` and operates over an
already-mounted directory; treat its exposure surface accordingly.

---

## Dead man's switch

The switch shreds a named volume's key material when a trigger fires. Arm it
against a real target — `deadman arm --volume <name>` (repeatable) or `--all` —
it prints what it will destroy and refuses to arm with no target. Prefer
**key-protected** volumes (`volume create --key-protection`): the slot vault is
the only local wrapping of the random master key, so shredding it makes the
Telegram-stored ciphertext unrecoverable. A password-derived volume only loses
its local state — a password-holder could rebuild from Telegram.

- **Configure a trigger before arming.** A switch armed with no active trigger
  monitors nothing and never fires. Start from a `deadman configure` file with at
  least one heartbeat (or other) trigger, and keep it fed with `deadman checkin`.
- **`arm` runs in the foreground; disarm from another shell.** `deadman disarm`
  persists `armed = false`, which the running daemon re-checks every tick
  (including mid-grace) and aborts on.
- **The switch does not start by itself after a restart.** It stays armed on
  paper, but nothing checks the triggers and nothing is destroyed until `deadman
  arm` runs again. `deadman status` then says `NOT RUNNING`.
- **Don't put `DeleteTelegramMessages` in a CLI-armed config unless you accept an
  incomplete report.** The shipped `deadman arm` wires no Telegram transport, so
  that phase errors and the run ends **DESTRUCTION INCOMPLETE** (non-zero exit) —
  the local key material is still shredded, and for a key-protected volume the
  remote ciphertext is already unreadable, but the blocks are not deleted.
- **Preflight with `deadman test-fire`** (non-destructive) to see which phases
  resolve to real targets, and verify the tamper-evident `deadman audit` log.
- **Arming is only protection once armed with a target.** `deadman checkin` and
  the bundled systemd heartbeat oneshot only record heartbeats; they are not the
  armed destruction daemon.

---

## Telegram session and account hygiene

- The Telegram session file lives at `<config-dir>/teagarden/teagarden.session`
  (e.g. `~/.config/teagarden/teagarden.session` on Linux) and is set to mode
  `0600` on Unix. It authenticates as your Telegram account — anyone who copies it
  can act as you on Telegram. Keep the config directory on an encrypted disk and
  do not sync it to other devices or back it up in plaintext.
- Version 1.0 uses a versioned SQLite session through Grammers 0.10. A binary
  pre-1.0 Grammers session is detected before modification and is not converted:
  preserve or rename it, then run `teagarden auth login` once to create the 1.0
  session. An unknown future SQLite schema also fails closed.
- Remove it with `teagarden auth logout` when retiring a machine.
- Account-level risk is outside teagarden's control: per the
  [Threat Model](THREAT_MODEL.md), a compromised or seized Telegram account can
  delete your encrypted blocks (it still cannot read them). Use strong Telegram
  account security (2FA on the account itself) and assume the blocks could vanish.

### Telegram bot

If you run the bot (`teagarden bot start`), the bot token (`--token` /
`TEAGARDEN_BOT_TOKEN`) and the REST API bearer token (`--api-token` /
`TEAGARDEN_API_TOKEN`) are secrets — pass them via environment variables rather
than on the command line, and restrict who can message the bot via `--owner-id`
and the role store.

---

## Sharing

Transfer access with `share grant` / `share import`, not the roster. `share
grant` wraps the volume's hierarchy root to a recipient's ML-KEM public key; the
recipient opens it with `share import` and their own identity key, with no
password of yours crossing. The same mechanism onboards your own second computer.

- **Authenticate the grant issuer out of band.** `share grant` prints a `b3:...`
  fingerprint and `share import` requires it. Send the fingerprint through a
  separate authenticated channel. Anyone can encrypt a fabricated grant to a
  public recipient key; ML-KEM recipient binding alone does not authenticate the
  claimed creator.
- **A grant is an irrevocable bearer capability.** Whoever holds `grant.tgci` —
  and whoever imports it — has full cryptographic access. Treat the artifact like
  the key. **No shipped command revokes a grant:** `key rotate` advances the
  block-encryption epoch but leaves the root unchanged, and epoch keys derive from
  that root, so a grant holder derives the new epoch keys too. The only eviction
  is to create a new volume, copy the data across, and destroy the old one. Grant
  only to those you would trust with the volume for its lifetime.
- **Do not share a password-rooted volume whose password you use elsewhere.**
  Its root is Argon2id(password, salt); the recipient receives both and can grind
  the password offline (`share grant` warns). Share a `--key-protection` volume,
  whose root is random. Since grant format v3 a third party who only sees the
  grant *file* no longer gets an offline oracle (the config's verification hash
  and integrity HMAC are not shipped); the recipient still does.
- **`--access read-only` is advisory.** The mount refuses writes (FUSE `EROFS` +
  kernel read-only), which stops accidental writes; it is not a wall against a
  recipient who holds the root. For enforced read-only access, use a portal
  account.
- **A distinct Telegram account needs group/topic membership** to fetch blocks;
  the grant only conveys the ability to decrypt.
- **There is no roster.** The `share create` / `list` / `revoke` / `invite` /
  `accept` verbs were removed in 1.0.0: they kept local bookkeeping that granted
  and revoked nothing. A `share grant` cannot be revoked. To cut someone off,
  move the data to a new volume.
- Keep an independent backup of anything important. Do not let a teagarden volume
  be the only copy.
- Back up your *metadata and config* too — the encrypted SQLite metadata, volume
  salts, and MFA vault. Without them, the blocks on Telegram are unrecoverable
  even with the password. Back these up encrypted and store them separately from
  the recovery phrase.
- The [recovery phrase](#write-down-and-store-the-recovery-phrase) recovers the
  *key*, not the *data*: if the blocks themselves are gone from Telegram, no phrase
  brings them back. A real backup of the data is the only protection against that.

---

## See also

- [Security Model](SECURITY.md) — key hierarchy, primitives, trust boundaries.
- [Threat Model](THREAT_MODEL.md) — STRIDE analysis and what teagarden does and
  does not defend against.
- [Getting Started](GETTING_STARTED.md) — installation and first volume.
