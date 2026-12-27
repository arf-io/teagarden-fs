# teagarden vs teagarden-dev — which one do I want?

This repository ships **two different things** that both store encrypted data in
Telegram. They are not competing implementations and one is not a newer version of
the other. They sit at **different layers of the storage stack**, and picking the
wrong one will cost you a rebuild.

**The one-line answer:**

> **teagarden** gives you a **folder**. **teagarden-dev** gives you a **disk**.

---

## Decide in under a minute

| | **teagarden** | **teagarden-dev** |
|---|---|---|
| What it is | An encrypted **filesystem** | An encrypted **block device** |
| Granularity | Per file | Whole device (LBA extents) |
| Storage mapping | One Telegram document per block | Log-structured segments |
| You get | A mounted directory (FUSE) | A raw device you put a real FS on |
| Access | FUSE, then identity-checked NFS/S3/Web/portal or SMB | NBD → then ext4/xfs/btrfs; iSCSI CLI unavailable |
| Semantics | FUSE file semantics | Real kernel FS semantics (fsync, fallocate, sparse files, …) |
| Sharing | Portal/web file tokens; volume-share roster is not access control | None — it is a disk, share the FS on top |
| **Pick it when** | You want files in the cloud or browser/gateway access | You need a real filesystem, or FUSE isn't enough |

**Choose teagarden if** you think in files: you want a directory you can `cp` into,
browse in a web UI, or expose an already-mounted volume over NFS/S3/WebDAV. The
`teagarden share` volume roster does not grant another operator access.

**Choose teagarden-dev if** you think in disks: you need POSIX behaviour FUSE cannot
give you, an application that demands a real block device, or a specific filesystem
(ext4 with its journal, btrfs with its snapshots, xfs) sitting on top.

**If you are unsure, you want teagarden.** It is the higher-level, more featured,
more proven surface. teagarden-dev is the specialist tool.

---

## What they share

This matters, because it means choosing between them is **not** a security
trade-off:

- The **same crypto core** — XChaCha20-Poly1305 with a fresh 192-bit
  `OsRng` nonce per encryption, Argon2id (256 MiB / t=4 / p=4) for the root key.
- The **same key hierarchy** — credential → Argon2id root → HKDF, domain-separated
  and epoch-scoped. teagarden-dev's device keys are derived from that same hierarchy
  under distinct labels, so they cannot collide with filesystem keys.
- The **same transport** — encrypted blobs as Telegram documents with random
  grammar-generated filenames, in a dedicated forum topic.
- The **same property**: Telegram holds ciphertext only, and never holds keys.

Both bind position into the AEAD's additional authenticated data, so a block cannot
be relocated, replayed elsewhere, or truncated without failing authentication.

---

## What they do NOT share

**teagarden-dev is not a drop-in replacement for teagarden.** It is a different layer
that you can run teagarden-like workloads *on top of*.

Concretely, teagarden-dev has **none** of: portal/web file-token sharing,
post-quantum invite-wrapping primitives, file version history, snapshot restore,
or the Telegram bot interface. The teagarden NFS/S3/Web/portal CLIs currently
require a teagarden FUSE mount and reject ext4-on-teagarden-dev because they cannot
attest that mount's encrypted backing. Samba can still export the mounted guest
filesystem as an operator-managed service.

Conversely, teagarden cannot give you a device node, real `fsync` semantics, or a
filesystem of your choosing.

---

## Worked example — teagarden

```bash
# One-time: authenticate with Telegram
teagarden auth login

# Create an encrypted volume (add --key-protection for real multi-factor)
teagarden volume create --name work --key-protection

# Mount it like any filesystem
teagarden volume mount work ~/work

# ...and just use it
cp ~/report.pdf ~/work/
ls ~/work

# Unmount (waits for queued uploads to drain — do not skip this)
teagarden volume unmount ~/work
```

Expose it to other tools:

```bash
teagarden nfs serve  --volume work --bind 127.0.0.1:2049   # mount -t nfs
teagarden s3  serve  --volume work --bind 127.0.0.1:9000   # rclone / aws-cli
teagarden portal serve --volume work                       # browser + WebDAV
```

## Worked example — teagarden-dev

```bash
teagarden auth login

# Format the device. This is the `cryptsetup luksFormat` step, NOT mkfs:
# it writes the superblock + first head and registers the device locally.
teagarden dev create --name vault --size-gib 20

# Expose it. This is `cryptsetup open`.
teagarden dev serve nbd vault --bind 127.0.0.1:10809 &

# Attach it as a block device (4096-byte blocks matter)
sudo nbd-client -b 4096 127.0.0.1 10809 /dev/nbd0

# NOW make a filesystem — the GUEST filesystem, with ordinary tools
sudo mkfs.ext4 /dev/nbd0
sudo mount /dev/nbd0 /mnt/vault

# Housekeeping
teagarden dev status vault
teagarden dev gc vault          # after GC only the NEWEST head is recoverable
teagarden dev resize vault --size-gib 40   # then grow the guest fs: resize2fs
```

Teardown, in order:

```bash
sudo umount /mnt/vault
sudo nbd-client -d /dev/nbd0
# then Ctrl+C the `dev serve nbd` process
```

### The easier way: `/dev/teagarden-dev/<name>`

Doing the serve + attach + teardown by hand is fiddly, and NBD hands out
`/dev/nbd0`, `/dev/nbd1`, … in attach order — so the number is **not stable across
reboots and must never go in `/etc/fstab`**.

`teagarden-dev-attach` does the whole dance and gives you a stable, name-based path:

```bash
sudo teagarden-dev-attach vault              # -> /dev/teagarden-dev/vault
sudo mkfs.ext4 /dev/teagarden-dev/vault      # the GUEST filesystem
sudo mount /dev/teagarden-dev/vault /mnt/vault

sudo umount /mnt/vault
sudo teagarden-dev-attach --detach vault     # refuses while still mounted
```

It picks a free `/dev/nbdN` and a free loopback port, attaches with `-b 4096` (the
engine's logical block size — attaching at the default 512 causes misaligned I/O),
and on detach sends `SIGINT` so the serve path drains and seals rather than being
killed mid-write.

### At boot

```bash
sudo systemctl enable --now teagarden-dev@vault
```

with the credential in a root-only file (a boot-time attach cannot prompt):

```bash
printf '%s' 'your-device-credential' | sudo tee /etc/teagarden-dev/vault.pw >/dev/null
sudo chmod 600 /etc/teagarden-dev/vault.pw
```

and the guest filesystem in `/etc/fstab`, ordered against the unit so it cannot
race the attach:

```
/dev/teagarden-dev/vault  /mnt/vault  ext4  _netdev,nofail,x-systemd.requires=teagarden-dev@vault.service  0 0
```

`_netdev` because the device is Telegram-backed and needs the network; `nofail` so
a transient network problem does not drop the machine into emergency mode.

All of these are installed by `scripts/install.sh`.

---

## "Where is `mkfs.teagarden`?"

**It does not exist, and it should not.** It is a category error, and building it
would actively mislead people.

- On the **teagarden** side, `teagarden volume create` already *is* the mkfs step.
  There is no block device to format and no `-t teagarden` device node to hand to
  `mkfs(8)`, so a `mkfs.teagarden` would be a pure alias for `volume create`.
- On the **teagarden-dev** side, the thing you `mkfs` is the **guest** filesystem, and
  you make it with `mkfs.ext4` / `mkfs.xfs` / `mkfs.btrfs` against `/dev/nbd0`.
  teagarden-dev's own format step — writing the superblock and first head — is
  `cryptsetup luksFormat`, not `mkfs`. Shipping a `mkfs.teagarden` would imply this
  project formats `/dev/nbd0`, which it must **never** do: that is the guest's data
  and destroying it would be catastrophic.

What *does* exist for system integration is `scripts/mount.teagarden`, a real
`mount(8)`/`fstab` helper:

```
# /etc/fstab
work  /home/you/work  teagarden  _netdev,password_file=/etc/teagarden.pw  0 0
```

Install it with `sudo install -m 755 scripts/mount.teagarden /sbin/mount.teagarden`.
Note it **requires** `password_file=` (a boot-time mount cannot prompt) and
**refuses `-o ro`** — teagarden has no read-only mount mode, and mounting
read-write when you asked for read-only would be worse than failing.

---

## Performance, honestly

Both are ultimately limited by Telegram, and this is **cold-archive storage, not
hot storage**. No unsigned legacy number is a 1.0 throughput promise; account and
bot-pool conditions must be measured using the signed benchmark procedure.
Neither is a good place for a database or a build cache.

A caveat specific to teagarden-dev: the figures in `docs/TEAGARDEN_DEV_BENCHMARKS.md` are
**mock-backed**. They isolate the engine + NBD + filesystem to measure that stack in
the absence of network variance — they are **not** live-Telegram throughput. Read
them as "the engine is not the bottleneck", not as "this is how fast your device
will be".

---

## Maturity

**teagarden is the more proven surface.** It has been exercised end to end against
real Telegram across mount, round-trip, key rotation, sharing, and the gateways.

**teagarden-dev is newer.** Its engine, recovery, and opaque on-wire format are
well-tested, and real kernel filesystems (ext4/xfs/btrfs) have been created,
mounted, written, remounted and verified byte-exact over its NBD path. Its
current honest residuals:

- **iSCSI kernel-mount is partial** — NBD is the proven block transport.
- The **benchmarks are mock-backed**, as above.
- `teagarden dev` is new: it is wired to the real Telegram transport, but the
  `create` verb has not yet been exercised against live Telegram at the time of
  writing. Check `CHANGELOG.md` for the current status before relying on it.

See `docs/TEAGARDEN_DEV_TRANSPORTS.md` for the transport detail and
`docs/TEAGARDEN_DEV_THREAT_MODEL.md` for what the wire format does and does not hide.
