# Use Cases

Concrete ways people actually use teagarden, with the exact commands for each
and honest notes on where it fits and where it does not.

Before anything else, read the disclaimer in the [README](../README.md):
Telegram can delete your channel, suspend your account, or change its API at any
time, and your data goes with it. Nothing here is a substitute for a real
backup. Treat teagarden as one encrypted copy among several, never the only one.

A constant across every use case below:

- **Throughput is variable and archive-oriented.** Telegram throttling and
  account/bot-pool state dominate. There is no unsigned 1.0 performance number;
  use only signed runs linked from the benchmark provenance documentation. This
  is unsuitable for video editing, databases, or latency-sensitive workloads.
- **Encryption happens locally.** Telegram only ever receives encrypted blocks
  with random filenames. Plaintext keys are not sent to Telegram; exported
  sharing grants intentionally carry an ML-KEM-wrapped hierarchy root.
- **A mount is a prerequisite for the gateways.** The S3, NFS, web, and portal
  servers all expose an *already-mounted* volume directory. You mount the volume
  with FUSE first, then point the gateway at that mountpoint.

All commands assume you have already run `teagarden auth login` and have
Telegram API credentials configured (see
[Getting Started](GETTING_STARTED.md) and [Telegram Setup](TELEGRAM_SETUP.md)).

---

## 1. Encrypted off-site archive of sensitive documents

**Who it's for:** anyone who wants a second, encrypted copy of contracts, scans,
tax records, or legal paperwork stored somewhere other than their own disk —
without trusting a cloud provider with the plaintext.

**Why teagarden fits:** files are encrypted before they touch the network, so
Telegram holds ciphertext only. Cold-archive write patterns (copy once, read
rarely) fit the intended archive-style workload.

```bash
# Create the volume and mount it.
teagarden volume create --name archive
teagarden volume mount archive ~/archive

# Copy documents in with ordinary tools.
cp -r ~/Documents/legal ~/archive/
rsync -a ~/Documents/tax-2025/ ~/archive/tax-2025/

# Unmount when done; data stays encrypted in Telegram.
teagarden volume unmount ~/archive
```

Optionally export a hierarchy-root recovery sentence after opening the volume:

```bash
teagarden key export archive
```

```bash
teagarden key import --recovery-file /secure/offline/recovery.txt
```

The import command verifies which existing local volume the sentence opens. The
sentence does not recreate missing configuration, Telegram routing metadata, or
ciphertext. On a key-protected volume it bypasses all enrolled factors, so store
it with correspondingly strong controls.

**Caveats:**

- This is *a* copy, not *the* copy. Keep at least one independent backup.
- Large initial loads can take a long time under Telegram throttling. Measure
  your own account and bot pool before planning a migration window.
- For a key-protected volume, preserve the recovery sentence enrolled at
  creation plus the configuration, slot vault, metadata, and Telegram routing
  information. To bring the same volume up on another of your own computers, use
  the `share grant` → `share import` flow (grant to that machine's identity key);
  see [use case 3](#3-sharing-a-volume-with-a-second-person-or-a-second-computer).

---

## 2. Journalist / researcher field storage (deadman switch)

**Who it's for:** a reporter, researcher, or activist carrying sensitive source
material on a laptop in the field, who wants the local key material destroyed if
they can no longer check in.

**What is real:** the volume is encrypted at rest, and `deadman arm` runs a
monitoring daemon that shreds the target volume's key material (config + slot
vault), metadata database, and cache when a trigger fires and the grace period
elapses. Create the volume with `--key-protection` so the slot vault is the
**only** local wrapping of the random master key — shredding it makes the
Telegram-stored ciphertext unrecoverable.

```bash
# Set up the field volume, key-protected so destruction is cryptographically complete.
teagarden volume create --name fieldnotes --key-protection
teagarden volume mount fieldnotes ~/fieldnotes
```

The switch is configured from a JSON file, then loaded with
`teagarden deadman configure`. A heartbeat trigger fires if you do not check in
within the timeout. The `phases` below are local-only; `DeleteTelegramMessages`
is omitted because the CLI-armed daemon wires no Telegram transport, so including
it would end the run as DESTRUCTION INCOMPLETE (the local shred still happens, and
for a key-protected volume the remote ciphertext is already unreadable). Save
this as `deadman.json`:

```json
{
  "enabled": true,
  "check_interval_secs": 3600,
  "grace_period_secs": 600,
  "max_missed_checks": 3,
  "triggers": [
    {
      "id": "heartbeat-1",
      "name": "field check-in",
      "trigger_type": "Outgoing",
      "active": true,
      "params": { "Heartbeat": { "timeout_secs": 86400 } }
    }
  ],
  "destruction": {
    "phases": ["WipeKeys", "ShredDatabase", "WipeCache"],
    "delete_telegram_messages": false,
    "shred_metadata_db": true,
    "shred_passes": 3,
    "wipe_key_hierarchy": true,
    "wipe_cache": true
  }
}
```

```bash
# Load and inspect the configuration.
teagarden deadman configure deadman.json
teagarden deadman status

# Non-destructive preflight: which phases resolve to real targets.
teagarden deadman test-fire

# Arm against the field volume and run the monitoring daemon (foreground).
teagarden deadman arm --volume fieldnotes
```

Keep the switch fed with a heartbeat check-in on your schedule:

```bash
teagarden deadman checkin
```

Disarm from another shell (the daemon re-checks the persisted state every tick,
even during the grace countdown):

```bash
teagarden deadman disarm
```

Verify the tamper-evident audit log at any time:

```bash
teagarden deadman audit
```

---

## 3. Sharing a volume with a second person (or a second computer)

**Who it's for:** an owner who wants to give another person real access to a
volume, or bring one volume up on a second machine of their own. The *same*
mechanism — `share grant` → `share import` — does both.

**What is real:** `share grant` wraps the volume's key hierarchy root to the
recipient's ML-KEM public key; `share import` unwraps it with the recipient's
identity key and materializes the volume locally, with **no password of the
owner's** crossing. The recipient then mounts it.

The recipient generates an identity keypair and sends you their public
encapsulation key:

```bash
# On the recipient's machine.
teagarden share key generate
teagarden share key show      # prints the public encapsulation key (hex)
```

As the owner, mount and unmount the volume once so a metadata snapshot exists
(the recipient rebuilds from it; `share grant` refuses without one). `volume
mount` runs a foreground FUSE process, so mount in one shell and unmount from
another (or from the mount's own session once it has come up):

```bash
teagarden volume mount archive ~/archive      # foreground; unmount from another shell:
teagarden volume unmount ~/archive

teagarden share grant \
  --volume archive \
  --access read-write \
  --recipient-key <hex-from-share-key-show> \
  --out grant.tgci
```

Send `grant.tgci` to the recipient. They import it (setting a new local
passphrase for their own copy) and mount:

```bash
teagarden share import grant.tgci
teagarden volume mount <volume-id> ~/archive
```

**Honest limits.** The grant is an **irrevocable bearer capability** — anyone who
holds it has full cryptographic access, and no shipped command takes it back
(`key rotate` advances the block-encryption epoch but not the root, so a grant
holder derives the new epoch keys too). The only eviction is to migrate the data
to a new volume and destroy the old one. `--access read-only` mounts read-only
(accidental-write protection, not a cryptographic wall). For a genuinely different
Telegram account to fetch blocks, that account must also be a member of the
volume's Telegram group/topic.

There is no way to deny a former collaborator who already holds a grant short of
migrating the data to a new volume and destroying the old one — `key rotate` does
not evict a grant holder.

---

## 4. Exposing a volume to legacy tools via the S3 or NFS gateway

**Who it's for:** someone who needs an existing tool — a backup utility that
speaks S3, or a host without FUSE that mounts over NFS — to read and write a
teagarden volume without modification.

**Why teagarden fits:** both gateways front an already-mounted volume, so any
client that speaks S3 or NFSv3 can reach the encrypted store through a familiar
protocol.

### S3 gateway

Mount the volume, then serve it as an S3 bucket:

```bash
teagarden volume mount archive ~/archive

export TEAGARDEN_S3_SECRET='a-long-random-secret'
teagarden s3 serve \
  --volume archive \
  --mountpoint ~/archive \
  --bind 127.0.0.1:9000 \
  --access-key teagarden \
  --region us-east-1
```

Point a client at it. The access key is the configured `--access-key`, the
secret is `TEAGARDEN_S3_SECRET`, and the region **must** match `--region` (it is
checked during SigV4 key derivation):

```bash
aws --endpoint-url http://127.0.0.1:9000 s3 cp report.pdf s3://archive/report.pdf
aws --endpoint-url http://127.0.0.1:9000 s3 ls s3://archive/
```

**S3 caveats:**

- Auth is **SigV4 only**. Pre-signed (query-string) URLs, SigV2, and anonymous
  requests are rejected with 403.
- `head_bucket` and the V1 bucket listing work. **`ListObjectsV2` pagination
  controls — `delimiter`, `max-keys`, `continuation-token` — are not
  implemented**, and **`GetObject` `Range` requests are not implemented.** Tools
  that rely on paginated listings of very large buckets or on byte-range reads
  will not get the behavior they expect. See
  [S3 Compatibility](S3_COMPATIBILITY.md) for the operation matrix.
- Keep the secret out of shell history by setting `TEAGARDEN_S3_SECRET` in the
  environment rather than passing `--secret-key` inline.

### NFS gateway

For a host without FUSE, expose the mounted volume over NFSv3:

```bash
teagarden volume mount archive ~/archive
teagarden nfs serve \
  --volume archive \
  --mountpoint ~/archive \
  --bind 127.0.0.1:2049 \
  --export-path /teagarden
```

Then, from a client:

```bash
sudo mount -t nfs -o vers=3,tcp,port=2049 127.0.0.1:/teagarden /mnt/teagarden
```

**NFS caveats:**

- The shipped server is a thin NFS front over an already-mounted directory, not
  a CryptFs-backed VFS in its own right. The FUSE mount is doing the encryption;
  the NFS layer just re-exports it.
- **`SETATTR` is supported** — chmod, truncate, and utimes work over NFS (the
  gateway is read-write); `uid`/`gid` (chown) changes are not honored.
- **Directory listing does not paginate**: `READDIR`/`READDIRPLUS` always report
  end-of-directory in a single reply, which can be a problem for very large
  directories.
- Symlinks, hard links, and device nodes are unsupported at the protocol level.
- Bind to localhost (or a trusted interface only). The gateway does not add NFS
  authentication on top of the wire protocol. See
  [NFS Compatibility](NFS_COMPATIBILITY.md) for the full procedure matrix.

---

## 5. Browser / WebDAV access via the portal

**Who it's for:** someone who wants to reach an encrypted volume from a browser,
or mount it as a WebDAV drive from a phone or another computer, without
installing teagarden there.

**Why teagarden fits:** the portal serves an RBAC file browser plus a WebDAV
endpoint, with magic-link email login and signed share links, all in front of a
mounted volume.

```bash
teagarden volume mount archive ~/archive
teagarden portal serve \
  --volume archive \
  --mountpoint ~/archive \
  --bind 127.0.0.1:8088 \
  --base-url https://files.example.com \
  --hmac-secret "$(openssl rand -hex 32)"
```

- The browser file UI is served from the bind address.
- WebDAV is mounted under `/dav/` — point a WebDAV client at
  `https://files.example.com/dav/` (OPTIONS, PROPFIND, GET, PUT, DELETE, MKCOL,
  COPY, MOVE are supported).
- Magic-link login is requested via the portal's `POST /auth/magic` endpoint and
  validated through the link emailed to the user.
- **First run**: if no users exist yet, `portal serve` creates one real `admin`
  account with a fresh random password, printed once to stdout — sign in with
  that, then create named accounts for real users (magic-link login only works
  for users that already exist; there's no self-serve signup).

**Caveats:**

- **Always set a real `--hmac-secret`.** The built-in default
  (`change-me-in-production`) is a placeholder; sessions signed with it are not
  secure. Generate a 32-byte secret as shown above.
- The portal binds to localhost by default. To reach it from outside the
  machine, front it with a reverse proxy that terminates TLS (`--base-url`
  should then be the public HTTPS URL), and do not expose the raw bind address.
- Magic-link login requires a working email sender; without one configured,
  email-based auth cannot complete.
- All the throughput caveats apply — the portal is convenient for browsing and
  the occasional file, not for moving large amounts of data over the network.

---

## 6. Mounting on a headless server via tgcfstab + systemd

**Who it's for:** running teagarden on a headless box (a home server, a VPS)
where you want a volume to mount automatically without an interactive password
prompt.

**Why teagarden fits:** `tgcfstab` is an `/etc/fstab`-style mount table. Entries
with a `password_file` can be mounted non-interactively, and a systemd user
service can mount them on boot.

```bash
# Store the password in a file readable only by you.
mkdir -p ~/.config/teagarden/passwords
printf '%s' 'your-volume-password' > ~/.config/teagarden/passwords/archive
chmod 600 ~/.config/teagarden/passwords/archive

# Register the mount in tgcfstab. Entries default to auto=true; pass --auto
# (a bare flag) only if you need to set it explicitly.
teagarden fstab add \
  --volume archive \
  --mountpoint ~/archive \
  --password-file ~/.config/teagarden/passwords/archive

# Mount everything in the table that is auto=true and has a password file.
teagarden fstab mount-all

# List configured entries / unmount everything.
teagarden fstab list
teagarden fstab unmount-all
```

For automatic mounting at login, install the systemd user service (it consumes
the same tgcfstab entry):

```bash
./scripts/service-install.sh "archive" ~/archive
```

**Caveats:**

- A `password_file` trades security for convenience: anyone who can read that
  file can mount the volume. Keep it mode 600, on an encrypted disk, and owned by
  the service user only. If that is unacceptable, omit it and mount
  interactively.
- `fstab mount-all` only mounts entries that are both `auto=true` and have a
  `password_file` — interactive-only entries are skipped.
- A headless mount still needs a valid Telegram session on that machine. The
  session file is as sensitive as the password file; protect it the same way.

---

## A note on what is *not* here

Some surfaces are deliberately left out of this document because they are not yet
ready to build a workflow on:

- **Telegram bot** (`teagarden bot start`) — the long-polling runtime is
  implemented and mutating commands report real API outcomes, but the feature is
  still maturing; treat it as experimental.
- **macOS File Provider** — the Rust XPC daemon is real, but the Swift client and
  the Rust side use incompatible transports, so Finder integration is not
  functional yet.
- **Metrics** — the registry/exporter library is available to source builds, but
  the standalone CLI creates an empty registry and is not connected to a mount.
  It is excluded from default builds and release archives until it provides
  meaningful end-to-end observability.
- **MCP server** — stdio only, with no authentication layer; do not bridge it to
  a socket or untrusted client. Linux file tools require a proven live teagarden
  mount. Agent memory and MCP-local status/audit data are in-memory only,
  neither persisted nor encrypted.

See the [README](../README.md) feature table for the current Stable /
Experimental / Planned breakdown.
