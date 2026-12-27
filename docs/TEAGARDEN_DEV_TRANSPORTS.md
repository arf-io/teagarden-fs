# teagarden-dev — access transports

`teagarden-dev` is an encrypted, position-addressed, log-structured **block device**
backed by Telegram. Every uploaded byte is XChaCha20-Poly1305 ciphertext or a
keyed-BLAKE3 MAC (see `docs/TEAGARDEN_DEV_THREAT_MODEL.md` for the wire-opacity
contract). Because it presents as a plain block device, the full stack of
storage transports rides on top of it. This document is the honest, per-transport
status of that matrix.

> **1.0.0 audit status:** the NFS/S3-on-teagarden-dev composition is currently
> release-blocked. Its prior E2E used the shipped gateway CLI, but that CLI
> discarded `--volume` and trusted any host directory. The gateways now require
> an active, identity-matched `teagarden:<volume-uuid>` FUSE mount, so they
> deliberately reject ext4-on-NBD until teagarden-dev mounts have an equally
> trustworthy identity/attestation path. Prior client evidence is retained below
> as historical evidence for the protocol composition, not a currently runnable
> product claim.

## The stack

```
                         teagarden-dev  (encrypted block device on Telegram)
                              │  BlockDevice trait (read_blocks / write_blocks / flush / discard / shutdown)
        ┌─────────────────────┼─────────────────────────────┐
        │ block-level                                        │
   ┌────▼─────┐   ┌───────────▼──────────┐                   │
   │  NBD     │   │  iSCSI               │                   │
   │ /dev/nbd0│   │  /dev/sdX (partial)  │                   │
   └────┬─────┘   └──────────────────────┘                   │
        │ mkfs.{ext4,xfs,btrfs} + mount → /mnt                │
        ├──────────────┬───────────────┬─────────────────────┘
   ┌────▼────┐    ┌─────▼─────┐   ┌─────▼──────┐
   │  NFSv3  │    │    S3     │   │   CIFS     │   (file/object protocols
   │ mount   │    │  aws/boto3│   │  mount.cifs│    export the mounted FS)
   │ -t nfs  │    │  rclone   │   │  (Samba)   │
   └─────────┘    └───────────┘   └────────────┘
```

Two layers:

> **`teagarden dev` is the shipped way to do this.** The CLI ships a `dev`
> subcommand tree — `create`, `list`, `status`, `serve nbd`, `gc`, `resize`,
> `recover` (`commands/dev.rs`). `teagarden dev serve nbd` opens a real
> Telegram-backed device record and serves it over NBD. Where this document
> refers to `teagarden-dev-nbd-serve`, that is the older **test** binary, which used
> `MockTransport` and could never serve real data. Do not read the test binary as
> the only route.

- **Block-level** transports (NBD, iSCSI) expose teagarden-dev *as a raw disk*. Any
  kernel filesystem (ext4/xfs/btrfs) formats and mounts on it directly.
- **File/object** transports (NFS, S3, CIFS) can export a *mounted filesystem*.
  When correctly bound to ext4-on-teagarden-dev, the data path is `client →
  protocol → kernel VFS → ext4 → NBD → teagarden-dev → AEAD → Telegram`. The
  shipped teagarden NFS/S3 CLIs cannot currently attest that binding and now
  fail closed; Samba remains an operator-configured filesystem export.

The NFS and S3 protocol libraries can operate over a local filesystem adapter,
but the shipped `teagarden nfs serve` / `s3 serve` commands accept only a live
teagarden FUSE mount. They do not currently expose a teagarden-dev-backed mount.
CIFS is served by Samba `smbd` over the mount (there is no bespoke Rust SMB
server — see below).

## Status matrix

| Transport | Layer | On teagarden-dev | Real client verified | Notes |
|---|---|---|:--:|---|
| **NBD**  | block  | ✅ real | ✅ `nbd-client` → ext4/xfs/btrfs mkfs+mount+persist+fio | `scripts/test/teagarden-dev-nbd-fs-e2e.sh`, `docs/TEAGARDEN_DEV_BENCHMARKS.md` |
| **NFSv3**| file   | ❌ CLI blocked | Prior evidence only | Protocol round-trip passed before the identity guard; current CLI rejects the teagarden-dev mount because no trustworthy binding exists |
| **S3**   | object | ❌ CLI blocked | Prior evidence only | Protocol round-trip passed before the identity guard; current CLI rejects the teagarden-dev mount because no trustworthy binding exists |
| **CIFS/SMB3** | file | ✅ real (Samba) | ✅ `mount -t cifs` → write→read byte-exact | Samba `smbd` over the mount, **not** a Rust plugin; same script |
| **iSCSI**| block  | ⚠️ partial (library only) | ❌ **CLI refuses to start** — `teagarden iscsi serve` bails unconditionally | the *library* target composes, serves and completes a normal-session login; discovery/LUN-scan interop with open-iscsi is incomplete (P5.4b), so the CLI fails closed and starts no target at all |

### Historical file/object E2E (NFS + S3 + CIFS)

At the audited base commit, `scripts/test/teagarden-dev-fileproto-e2e.sh` brought up
one ext4-on-teagarden-dev mount over NBD and drove each protocol with a **real**
client, asserting the payload
(a) round-trips byte-exact through the protocol **and** (b) lands as a real file
on the teagarden-dev-backed ext4 mount:

```
✅ PASS[nfs]:  3 MiB file written THROUGH NFS reads back byte-exact AND lands on the mount
✅ PASS[s3]:   2 MiB object PUT/GET byte-exact + listed AND lands on the mount
✅ PASS[cifs]: 2 MiB file written THROUGH CIFS/SMB3 reads back byte-exact AND lands on the mount
```

## CIFS is Samba over the mount (honest scope)

There is **no bespoke Rust SMB/CIFS server** in this project. CIFS support means:
format ext4 on teagarden-dev, mount it, and export that directory with the standard
**Samba `smbd`** daemon. The e2e writes a minimal `smb.conf`, starts `smbd`, and
mounts it with the Linux `mount.cifs` client — a genuine SMB3 round-trip onto the
encrypted device, but the SMB implementation is Samba's, not ours. This is the
standard, supported way to serve any Linux filesystem over SMB.

## "teagarden native plugin on teagarden-dev" — interpretation shipped

The teagarden FUSE (`CryptFs`) is a **content-addressed object store**: files are
chunked into keyed, deduplicated blocks (`block_id` derived per CABS spec, block-v2
AEAD binding ciphertext → `block_id`) uploaded as individual Telegram messages.
`teagarden-dev` is a **linear LBA block device** (position-addressed segments). These
are *different storage models that both target Telegram directly* — neither
naturally layers on the other. "Re-backing CryptFs onto teagarden-dev" would require
a filesystem-allocation layer between them (which block → which LBA), which is
exactly what **ext4-on-NBD already provides**.

So the interpretation shipped for 1.0 is:

- The **native filesystem on teagarden-dev** is a real kernel filesystem (ext4/xfs/
  btrfs) on the block device — proven mountable and benchmarked.
- The **teagarden FUSE** remains the direct-to-Telegram object-store frontend
  (its own, separately-tested path). It is *not* re-hosted on teagarden-dev, by
  design — doing so would be redundant double-encryption across an impedance
  mismatch, not a backend swap.

## Reproduce / current expected result

```sh
cargo build --release -p teagarden-cli --bin teagarden
cargo build --release -p teagarden-transport-test --bin teagarden-dev-nbd-serve
./scripts/test/teagarden-dev-nbd-fs-e2e.sh      # block layer: ext4/xfs/btrfs + fio
./scripts/test/teagarden-dev-fileproto-e2e.sh   # currently RED at NFS/S3 identity guard
```

The NBD-only script remains the current supported product path. The file-protocol
script is retained as a regression target and must not be called green until an
authenticated teagarden-dev mount binding is implemented. It needs a Linux host
with: the `nbd` kernel module + `nbd-client`; `mkfs.{ext4,xfs,
btrfs}`; `mount.nfs` (nfs-utils); `mount.cifs` + `smbd` (samba); a Python with
`boto3`; `fio`; and passwordless `sudo`. The backing transport for these scripts
is the in-memory mock (so mkfs's thousands of small I/Os run fast); the live
Telegram transport path is proven separately, byte-exact, by `p3-device-e2e`.

---

## Attestation

**Attestation type: `record-is-true`.**

This signature attests only that the bytes above accurately describe what they
claim to describe, as observed on the commit that carries the signature. It is an
**observation, not an approval**.

It specifically does **not** mean:

- that any design described here is approved for development;
- that any unimplemented part of it should be built;
- that the described behaviour is correct, safe, or complete.

Under the ARF TDD rule, development requires a separate
`approved-for-development` attestation, which may only be requested after an
adversarial third-party review has returned **GO**. No document in this set
carries one.

Verify with:

```bash
bash scripts/check-design-attestations.sh
```
