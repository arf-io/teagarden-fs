# iSCSI Transport — Scope Document

**Status:** Protocol/library implementation only, **not a usable product
target**. `teagarden iscsi serve` fails closed before opening an image or binding
a socket, because SendTargets discovery and LUN enumeration do not yield a device
for a real initiator. The `iscsi` cargo feature is off by default for that reason.
The block-device transports are summarised in `docs/BLOCK_DEVICE.md`.

**Architecture correction (2026-09-01).** This document, like `ISCSI_PLAN.md`,
describes a Linux-kernel **LIO/TCMU** design reached through `bindgen`. That is
**not what was built.** `crates/teagarden-iscsi` is a **pure-Rust TCP target**
with no kernel component, no `libtcmu`, no `bindgen`, and no Linux-only gating.
Specific corrections to the text below:

- **Block size**: the 512-byte option described here does not exist.
  `ISCSI_BLOCK_SIZE` is hardcoded to **4096** (`block.rs:2`).
- **CHAP credentials**: configured through a **TOML config file**, not the volume
  keyring. The secrets serialize in plaintext — a known defect recorded on
  `ChapCredential`.
- **Access control**: enforced by an **initiator IQN + CIDR allow-list**
  (`ip_range`, default `127.0.0.1/32`, `config.rs:121`), not by network-address
  detection.
- **SCSI coverage** is wider than the four core opcodes described here, and
  includes `RESERVE(6)`, `RELEASE(6)` and `WRITE SAME(10)` with zero-fill.
- **Shipped and unmentioned below**: a per-PDU idle timeout (slowloris
  protection, applied before authentication), a `max_connections` cap, and a
  pre-authentication PDU data-segment size cap.

The remainder of this file is a historical design/scope document. Statements
about how an initiator or Telegram-backed LUN would behave describe the intended
completion state, not a shipped capability.

**Priority:** complete discovery and open-iscsi kernel-mount interoperability,
then restore the CLI only after a real initiator observes a usable LUN.
**Complexity:** High

> Historical note: this document was written as a pre-implementation scope. The
> transport was subsequently built. Crypto references below say
> XChaCha20-Poly1305 (the real cipher); an earlier draft said "AES-GCM" — that
> was never the implementation.

---

## What iSCSI Provides

iSCSI (Internet Small Computer Systems Interface, RFC 7143) tunnels SCSI block
commands over a standard TCP connection, typically on port 3260.  From the
perspective of an operating system, an iSCSI target looks identical to a locally
attached disk: the OS obtains a raw block device, partitions it, formats it with
any filesystem it likes, and issues reads/writes at the sector level.

Key properties:

- **Block-level, not file-level** — the guest OS controls the filesystem on top.
- **Any OS** — Linux, Windows, macOS, ESXi, and BSDs all ship iSCSI initiators.
- **No agent on the client** — only the standard initiator is required.
- **Network transparent** — works over LAN or WAN; the LUN appears as a local
  disk regardless of where the target runs.

---

## Mapping to teagarden

Each teagarden volume is a collection of encrypted blocks stored as Telegram
message attachments.  Exposing a volume over iSCSI means:

1. Presenting a virtual block device (a Logical Unit, or LUN) whose size matches
   the configured volume capacity.
2. Translating every SCSI READ(10)/WRITE(10) command into teagarden block
   reads/writes, which in turn perform XChaCha20-Poly1305 decrypt/encrypt and Telegram
   get/put operations.

The initiator mounts the LUN, creates a filesystem, and reads/writes files
exactly as it would on a USB drive — with the Telegram cloud acting as the
backing store and teagarden handling transparent encryption.

---

## Implementation Components

### `teagarden-iscsi` crate

A new binary/library crate in `crates/teagarden-iscsi/` that acts as an iSCSI
target daemon:

- Listens on TCP 3260 (configurable).
- Handles the iSCSI login phase (text negotiation, CHAP authentication).
- Handles the full-feature phase: PDU framing, command sequencing
  (CmdSN/ExpCmdSN/MaxCmdSN), task management.
- Exposes one LUN per teagarden volume.

### Block device layer

Maps LBA (Logical Block Addressing) ranges to teagarden content-addressed
blocks:

```
LBA offset → teagarden block index → Telegram message → XChaCha20-Poly1305 decrypt → data
```

Block size: 512 B (required by iSCSI) or 4096 B (preferred for performance).
An alignment/padding layer handles the mismatch between the SCSI transfer
granularity and the teagarden block size.

### Discovery endpoint

The iSCSI SendTargets discovery mechanism must be supported so that standard
`iscsiadm --mode discovery` commands work without manual IQN configuration:

```
iscsiadm -m discovery -t sendtargets -p <host>:3260
```

The discovery response returns the IQN for each exported volume, e.g.:
`iqn.2024-01.io.teagarden:<volume-id>`.

### CHAP authentication

iSCSI provides CHAP (Challenge-Handshake Authentication Protocol) for
initiator authentication:

- One-way CHAP: target authenticates the initiator.
- Mutual CHAP: initiator also authenticates the target.

teagarden-iscsi should require at least one-way CHAP when the target is
reachable over a network (not just loopback), storing credentials in the
volume keyring.

---

## Dependencies and Implementation Strategy

### Option A — Implement from RFC 7143 (pure Rust)

Full iSCSI target implementation in Rust.  Accurate but extremely complex:
the iSCSI specification is ~250 pages and involves intricate state machines
for login negotiation, error recovery, and task management.

**Estimate:** 3–6 months engineering time, significant test infrastructure
needed.

### Option B — Kernel iSCSI target + custom backstore (recommended)

Use the Linux kernel's in-kernel iSCSI target (`LIO`, accessible via
`targetcli`/`targetd`) or the userspace `tgt` daemon as the iSCSI stack, and
implement only the backstore driver that routes I/O to teagarden:

```
iSCSI initiator
    │  TCP 3260
    ▼
Linux LIO / tgt (kernel or userspace iSCSI target)
    │  SCSI commands via backstore API
    ▼
teagarden backstore driver  (teagarden-iscsi crate)
    │  read/write blocks
    ▼
teagarden-core (XChaCha20-Poly1305 + Telegram storage)
```

For `tgt`, the backstore is a shared library (`libbsdriver.so`) loaded at
runtime.  The teagarden backstore would be a small C-FFI shim (or `cbindgen`
output) wrapping the async Rust block layer.

For LIO, the backstore is exposed via the configfs interface
(`/sys/kernel/config/target/...`) and I/O is delivered over a Unix socket or
TCMU (Target Core Module in Userspace, via `libtcmu`).

**TCMU path** is the cleanest for a userspace Rust implementation:
`libtcmu` delivers SCSI commands to userspace over a shared-memory ring buffer,
and the handler writes back data + status.  A `teagarden-iscsi` crate wraps
`libtcmu` via bindgen and bridges it to the async Rust block layer.

---

## Complexity Rating

**High.**  Even with Option B, the integration involves:

- `libtcmu` bindgen bindings (C interop)
- Shared-memory ring buffer handling
- SCSI command parsing (READ/WRITE/INQUIRY/READ CAPACITY)
- Block alignment between SCSI 512-byte sectors and teagarden variable blocks
- Ensuring crash safety (no torn writes crossing a teagarden block boundary)
- Platform dependency: Linux only (LIO/TCMU are Linux-specific)

macOS and Windows would require a different approach (e.g., a user-space iSCSI
target library like `iscsid` or `wintarget`).

---

## Priority

Lower than NFS and S3.

NFS provides file-level access, which is what most users and backup tools
need.  S3 provides object-level access suitable for cloud-native workloads.
iSCSI's block-level model is valuable for:

- Virtual machine disk images (VMware, QEMU/KVM, Hyper-V)
- Database raw-device configurations
- OS installations onto a teagarden-backed volume

These are valid but niche use cases.  Implement iSCSI after NFS and S3 are
stable and have real-world validation.

---

## Future Considerations

- **NVMe-oF** (NVMe over Fabrics) is the modern successor to iSCSI for
  high-performance block storage.  Once the block device abstraction is in
  place for iSCSI, adding an NVMe-oF TCP target (`nvmet-tcp`) would be
  relatively straightforward.
- **Multi-path I/O** (MPIO): iSCSI supports multiple paths for redundancy.
  Not needed for teagarden since the bottleneck is Telegram API throughput,
  not network bandwidth.
