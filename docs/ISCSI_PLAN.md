# iSCSI Transport — Implementation Plan

**Status: SUPERSEDED BY THE CODE. Read this correction before the plan below.**

**This document plans an architecture that was never built, and it describes the
work as unstarted when a substantial implementation exists.** It is retained as a
historical design record. Where it disagrees with the following, the code wins.

What is actually in the tree — `crates/teagarden-iscsi`, ~3,500 lines:

| This plan says | The code does |
|---|---|
| Build on the Linux kernel **TCMU / LIO** target | A **pure-Rust TCP iSCSI target**. No kernel target involved |
| Requires `libtcmu-dev` and `bindgen`; Linux-gated | Dependencies are `tokio`, `serde`, `toml`, `md5`, `rand`, `zeroize`, `teagarden-blockdev`. **No `libtcmu`, no `bindgen`**, no Linux gating |
| The crate does not parse BHS or Login PDUs itself | `pdu.rs` implements BHS framing and the Login codec directly |
| Integrates through `BlockTransport` in `teagarden-core` | Integrates through the **`BlockDevice`** trait (`server.rs`), with `FileBlockDevice` as a backend; depends on `teagarden-blockdev` |
| CHAP secrets live in the volume keyring | `ChapCredential` is serde-serialized into the **TOML config**. See that type's docs — this is a known defect owing a TDD |
| RESERVE(6)/RELEASE(6) deferred to Phase 4 | Already implemented — `scsi.rs` defines `RESERVE_6 = 0x16`, `RELEASE_6 = 0x17`, and `WRITE_SAME_10 = 0x41` |
| Phase 1 "works with `iscsiadm` discovery and login" | **`teagarden iscsi serve` refuses to start.** SendTargets discovery and LUN enumeration do not interoperate with a real initiator |

Also shipped and unmentioned below: a per-PDU idle timeout, a `max_connections`
cap, and an initiator CIDR allow-list defaulting to `127.0.0.1/32`
(`config.rs`), plus the file-backed device backend.

**Estimated effort figures below (18–26 engineer-weeks) are meaningless now** —
they were written as though nothing existed.

**Supersedes:** `ISCSI_SCOPE.md` (scope document; keep for reference)  
**Priority:** Low (after NFS and S3 are stable in production)

---

## Architecture Choice

The implementation follows **Option B from the scope document** — the Linux
kernel's TCMU (Target Core Module in Userspace) path:

```
iSCSI initiator (Linux / Windows / macOS / ESXi)
    │  TCP port 3260
    ▼
Linux LIO (in-kernel iSCSI target, `target_core_mod`)
    │  TCMU ring-buffer interface (/dev/tcmu*)
    ▼
teagarden-iscsi userspace handler   [Rust — new crate]
    │  async block I/O
    ▼
BlockTransport trait                [teagarden-core]
    │
AES-GCM encryption + Telegram block store
```

This architecture avoids re-implementing the full iSCSI state machine (estimated
at 3–6 months for a from-scratch RFC 7143 implementation). LIO handles TCP
framing, login negotiation, CHAP, and PDU sequencing; the `teagarden-iscsi`
handler is only responsible for translating SCSI READ/WRITE commands into
teagarden block operations.

**Scope note:** Linux is the primary target for Phase 1–2. Windows (Phase 3)
uses a different iSCSI target stack. macOS iSCSI is not planned — the
FileProvider extension is the macOS integration path.

---

## New Crate: `teagarden-iscsi`

Located at `crates/teagarden-iscsi/`. A binary crate that runs as the TCMU
userspace handler and exposes teagarden volumes as iSCSI LUNs.

```
crates/teagarden-iscsi/
├── Cargo.toml
├── build.rs                # bindgen: generate libtcmu bindings
├── src/
│   ├── main.rs             # entry point: parse config, register LUNs, run loop
│   ├── tcmu.rs             # libtcmu bindings wrapper (safe Rust API over bindgen output)
│   ├── handler.rs          # SCSI command dispatch (READ10, WRITE10, INQUIRY, etc.)
│   ├── block.rs            # LBA ↔ teagarden block index translation
│   ├── configfs.rs         # write LIO configfs entries at startup
│   ├── chap.rs             # CHAP credential store + verification helpers
│   └── discovery.rs        # SendTargets response builder
└── tests/
    └── integration.rs      # requires Linux + LIO loaded; gated behind feature flag
```

---

## iSCSI Packet Structure (BHS Overview)

The Basic Header Segment (BHS) is a fixed 48-byte header at the start of every
iSCSI PDU. This crate does not parse BHS directly — LIO handles framing — but
understanding the layout is essential for debugging.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|I|  Opcode    |F|         Opcode-specific fields               |  0
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               TotalAHSLength  |   DataSegmentLength           |  4
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        LUN or reserved                        |  8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Initiator Task Tag                        | 16
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        CmdSN                                  | 20
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        ExpStatSN                              | 24
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|              Opcode-specific fields (CDB etc.)                | 28
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Key opcodes the handler sees:
- `0x01` SCSI Command (carries CDB — READ/WRITE/INQUIRY/READ CAPACITY)
- `0x05` Task Management Request (LUN reset, abort task)
- `0x06` Login Request (handled by LIO, not passed to TCMU)
- `0x04` Logout Request (handled by LIO)

---

## Phase 1 — iSCSI Protocol Basics via TCMU (weeks 1–6)

Goal: a single teagarden volume exposed as a LUN; `iscsiadm` discovery and
login work; `dd if=/dev/sdX` reads correct data.

### 1.1  `libtcmu` bindgen bindings

`libtcmu` ships with the Linux Target Core Module userspace library. Generate
bindings at build time:

```toml
# Cargo.toml
[build-dependencies]
bindgen = "0.69"

[dependencies]
libc = "0.2"
tokio = { workspace = true }
```

`build.rs` runs `bindgen` against `/usr/include/libtcmu/libtcmu.h` and emits
`src/bindings.rs`. Wrap the unsafe C API in `src/tcmu.rs` with a safe Rust
interface:

```rust
pub struct TcmuDevice { /* opaque wrapper */ }

impl TcmuDevice {
    pub fn register(cfg: &DeviceConfig) -> Result<Self, TcmuError>;
    pub fn run_event_loop(&mut self, handler: &dyn BlockHandler) -> Result<(), TcmuError>;
}

pub trait BlockHandler: Send + Sync {
    fn handle_read(&self, lba: u64, blocks: u32, buf: &mut [u8]) -> Result<(), SenseCode>;
    fn handle_write(&self, lba: u64, blocks: u32, data: &[u8]) -> Result<(), SenseCode>;
    fn capacity(&self) -> (u64, u32); // (block_count, block_size_bytes)
}
```

### 1.2  configfs setup (`src/configfs.rs`)

At startup, the daemon writes LIO configfs entries to register the TCMU
backstores and create iSCSI target/LUN mappings:

```
/sys/kernel/config/target/core/user_1/<volume_id>/
    control        ← write "dev_config=teagarden/<volume_id>"
    attrib/hw_block_size
    attrib/dev_size
/sys/kernel/config/target/iscsi/<iqn>/
    tpgt_1/lun/lun_0/
        <symlink> → /sys/kernel/config/target/core/user_1/<volume_id>
    tpgt_1/enable   ← write "1"
    tpgt_1/np/<host>:3260/
```

The IQN format used is:
```
iqn.2024-01.io.teagarden:<volume-id>
```

The `configfs.rs` module abstracts this to a `setup_lun(volume_id, iqn, bind_addr)`
function.

### 1.3  SCSI command handler (`src/handler.rs`)

Commands received from LIO via the TCMU ring buffer:

| CDB opcode | SCSI command | Handler action |
|---|---|---|
| `0x12` | INQUIRY | Return device type (direct-access block device, SPC-4) |
| `0x25` | READ CAPACITY (10) | Return `(block_count - 1, block_size)` |
| `0x9E / 0x10` | READ CAPACITY (16) | Same but 64-bit LBA |
| `0x28` | READ (10) | Translate LBA → teagarden block, decrypt, return data |
| `0x2A` | WRITE (10) | Encrypt data, write teagarden block at LBA offset |
| `0x35` | SYNCHRONIZE CACHE (10) | Flush write cache (no-op for Telegram — writes are synchronous) |
| `0x00` | TEST UNIT READY | Return GOOD status unconditionally |

Unsupported commands return SENSE KEY = ILLEGAL REQUEST, ASC = INVALID COMMAND
OPERATION CODE (0x20, 0x00).

### 1.4  LBA ↔ block index translation (`src/block.rs`)

teagarden uses 512 KB blocks internally; iSCSI presents 4096-byte logical
blocks to the initiator (4K sector mode, LBA512 = false).

```
LBA_start × 4096  =  byte_offset_within_volume
byte_offset / 524288  =  teagarden_block_index  (= 512 * 1024)
byte_offset % 524288  =  offset_within_teagarden_block
```

A read that spans two teagarden blocks requires two separate decrypt operations;
the handler assembles the output buffer from both.

**Write alignment requirement:** teagarden encrypts at the block level —
writing a partial block requires a read-modify-write (RMW) cycle:
1. Read the full teagarden block containing the target LBA range.
2. Decrypt it.
3. Overwrite the target bytes.
4. Re-encrypt the entire teagarden block.
5. Write back.

RMW is expensive. The initiator OS should be configured with `rq_affinity=2`
and a queue depth aligned with the teagarden block size to minimise RMW
occurrences. Document this in the setup guide.

### 1.5  Discovery endpoint (`src/discovery.rs`)

```
iscsiadm -m discovery -t sendtargets -p <host>:3260
```

LIO handles SendTargets discovery natively once the configfs entries are in
place. The `discovery.rs` module only needs to ensure the target portal group
is configured with `discovery_auth_optional=0` (no auth for discovery phase).

### 1.6  Tokio integration

`libtcmu` uses a C event loop (`tcmulib_main_loop`). Run it in a
`tokio::task::spawn_blocking` thread so it does not block the async runtime.
The `BlockHandler::handle_read` / `handle_write` implementations dispatch
to the async teagarden block layer using `Handle::current().block_on(...)`.

### Deliverable

`iscsiadm -m discovery` returns the IQN; `iscsiadm -m node -T <iqn> --login`
succeeds; `lsblk` shows the device; `dd` reads teagarden data correctly.

---

## Phase 2 — TCMU Kernel Integration and Performance (weeks 7–11)

Goal: sustained read throughput of at least 50 MB/s on localhost (limited by
Telegram download speed in production; this target is for the local TCMU path).

### 2.1  Zero-copy ring buffer I/O

The TCMU ring buffer supports in-place I/O: the kernel writes the iSCSI payload
directly into a shared-memory region that the userspace handler can read without
a `memcpy`. Enable this in `tcmu.rs`:

```c
// C equivalent (wrapped by tcmu.rs)
tcmulib_cmd->iov = /* direct ring buffer pointer */;
```

For writes, copy from the ring buffer into a `bytes::Bytes` wrapper that avoids
an additional allocation before passing to the teagarden block layer.

### 2.2  Async command queue

Instead of processing SCSI commands synchronously in the TCMU callback, dispatch
each command as a `tokio::spawn` task. The TCMU library supports deferred
completion — the handler returns `TCMU_STS_ASYNC` and calls
`tcmulib_command_complete` from any thread when the async operation finishes.

```rust
unsafe extern "C" fn handle_cmd(dev: *mut tcmu_device, cmd: *mut tcmulib_cmd) -> c_int {
    let ctx = get_ctx(dev);  // Arc<TgcryptfsHandler>
    let cmd_id = (*cmd).tag;
    ctx.runtime.spawn(async move {
        let result = ctx.process_command(cmd_id).await;
        // Safe to call from async context because tcmulib is thread-safe for completion.
        complete_command(dev, cmd_id, result);
    });
    TCMU_STS_ASYNC
}
```

Target concurrency: 32 outstanding SCSI commands per LUN.

### 2.3  Write-back cache

Add an optional write-back cache for teagarden blocks: incoming writes are
acknowledged immediately to the initiator and applied to Telegram asynchronously.
The cache is bounded (default 64 MB) and flushed on `SYNCHRONIZE CACHE` commands
and on daemon shutdown.

**Safety note:** write-back caching means data acknowledged to the initiator
has not yet been persisted to Telegram. Document this trade-off explicitly. The
option is disabled by default; enable with `--write-back-cache` flag.

### 2.4  INQUIRY response improvements

Implement a proper VPD (Vital Product Data) INQUIRY response (page 0x80 — Unit
Serial Number, page 0x83 — Device Identification) so initiators can correlate
LUNs across reconnections:

```
VPD 0x83: T10 Vendor Identification
    Identifier: "teagarden." + volume_id[0..12]
```

### Deliverable

`fio --ioengine=libaio --bs=4k --rw=randread --numjobs=4` achieves at least
50 MB/s over the loopback interface. `mkfs.ext4 /dev/sdX` and `mount` work.

---

## Phase 3 — Windows iSCSI Initiator Compatibility (weeks 12–16)

Goal: a Windows Server 2019+ host can connect to the `teagarden-iscsi` daemon
running on Linux and mount the LUN as a Windows disk.

### 3.1  Windows iSCSI Initiator requirements

The Windows iSCSI Initiator (`iscsicli` / iSCSI Initiator MMC snap-in) expects:
- CHAP authentication for non-localhost targets.
- `READ CAPACITY (16)` support (8-byte LBA).
- `REPORT LUNS` command (opcode `0xA0`).
- `MODE SENSE (10)` (opcode `0x5A`) — return caching page (08h) and
  geometry page (04h).
- Correct handling of `WRITE SAME (10)` (opcode `0x41`) used by Windows disk
  initialisation — map to repeated single-block writes or a fast-path that
  writes teagarden zero-blocks.

### 3.2  SCSI additions for Windows

Add to `handler.rs`:

```rust
0xA0 => handle_report_luns(cmd, num_luns),    // LIO normally handles this,
                                               // but verify pass-through works
0x5A => handle_mode_sense_10(cmd),
0x41 => handle_write_same(cmd, &block_layer),
```

### 3.3  CHAP configuration for remote access

When the daemon binds to a non-loopback address, CHAP must be enforced.
`src/chap.rs` implements one-way and mutual CHAP:

```rust
pub struct ChapConfig {
    pub initiator_name: String,
    pub initiator_secret: [u8; 16],  // MD5-based per RFC 1994
    pub target_secret: Option<[u8; 16]>,  // For mutual CHAP
}
```

CHAP secrets are stored in the teagarden volume keyring (same mechanism as
the Telegram API credentials), not in a plaintext config file.

### 3.4  IP allowlisting

The daemon binds on a specific address but also maintains an initiator allowlist:

```toml
[iscsi.allowed_initiators]
"iqn.1991-05.com.microsoft:win-server-01" = { chap = "required", ip = "10.0.1.5" }
```

Connections from IQNs not in the allowlist are rejected during the login phase.
LIO enforces this via `tpgt_1/acls/<initiator_iqn>/`.

### Deliverable

Windows Server Disk Management shows the teagarden volume as an online disk;
NTFS format and basic file I/O work.

---

## Phase 4 — Multi-Initiator Locking (weeks 17–22)

Goal: two hosts can connect to the same teagarden volume over iSCSI without
data corruption. Initial mode: single-writer (one host has write access at a
time).

### 4.1  Problem statement

iSCSI itself provides no distributed locking. If two initiators write to
overlapping LBA ranges simultaneously, the resulting blocks in Telegram will
contain interleaved data from both writers — undefined behaviour from the
filesystem's perspective.

teagarden compounds this: each teagarden block is independently encrypted with
a per-block nonce. If two writers both read, modify, and write back the same
block, one will silently lose its changes.

### 4.2  Single-writer mode (Phase 4 initial)

Enforce that only one initiator has write access at any time. The target
maintains a write-lease token:

```rust
pub struct WriteLease {
    pub holder_iqn: String,
    pub holder_ip: SocketAddr,
    pub acquired_at: Instant,
    pub expires_at: Instant,   // renewed by heartbeat PDU
}
```

A second initiator requesting write access receives RESERVATION CONFLICT
(SCSI sense: 0x18, 0x00). It may request read-only access unconditionally.

Lease expiry: if the holder does not renew within 30 seconds (configurable),
the lease is revoked and any initiator may claim it.

### 4.3  SCSI-2 Reservations

Implement `RESERVE (6)` (opcode `0x16`) and `RELEASE (6)` (opcode `0x17`) so
initiators can use the standard SCSI reservation mechanism:

```rust
0x16 => handle_reserve(cmd, &lease),
0x17 => handle_release(cmd, &lease),
0x55 => handle_persistent_reserve_out(cmd, &lease),   // PR OUT (Phase 4 future)
0x5E => handle_persistent_reserve_in(cmd, &lease),    // PR IN
```

Full SCSI-3 Persistent Reservations (`PR OUT` / `PR IN`) for active-active
multi-writer mode are deferred beyond Phase 4 — they require a distributed
lock manager (e.g., DLM on Linux cluster) or a coordination service.

### 4.4  Coordination over Telegram

For a future active-active mode, the coordination channel can use a dedicated
Telegram channel as a distributed lock broker: each initiator posts a lock
request message and waits for a quorum reply. This is architecturally consistent
with teagarden's use of Telegram as the primary storage medium.

This approach is not implemented in Phase 4 but the lock protocol design should
be written up before Phase 4 ends, so the wire format can be reserved.

### Deliverable

Two hosts can mount the LUN read-only simultaneously without corruption. One
host holds the write lease at a time; lease handover takes under 60 seconds.
Documentation covers the single-writer constraint clearly.

---

## Integration with teagarden Core

### `BlockTransport` trait

The iSCSI handler integrates with the existing block layer through the
`BlockTransport` trait in `teagarden-core`. The handler calls:

```rust
// Read a 512 KB block by index
let block = volume.read_block(block_index).await?;

// Write a 512 KB block by index
volume.write_block(block_index, &ciphertext).await?;
```

The RMW path (partial-block write) uses:
```rust
let mut block = volume.read_block(block_index).await?;
let plaintext = volume.decrypt_block(&block)?;
plaintext[inner_offset..inner_offset + len].copy_from_slice(data);
let ciphertext = volume.encrypt_block(block_index, &plaintext)?;
volume.write_block(block_index, &ciphertext).await?;
```

### Block size alignment

teagarden internal block size: 512 KB (524 288 bytes).  
iSCSI logical block size presented to initiator: 4096 bytes.  
Ratio: 128 iSCSI blocks per teagarden block.

For best performance, the initiator OS should use filesystem block sizes that
are a multiple of 4096 and prefer I/O aligned to 512 KB boundaries. Document
`mkfs.ext4 -b 4096 -E stride=128,stripe-width=128` as the recommended format
command.

---

## Security

### CHAP

- One-way CHAP is the minimum for any non-loopback binding.
- Mutual CHAP is recommended when the target is reachable over a routed network.
- CHAP secrets are stored in the teagarden volume keyring (same as Telegram
  credentials) so they are encrypted at rest and inaccessible without the
  volume password.

### IP allowlisting

Configured in `teagarden-iscsi.toml`:
```toml
[iscsi]
bind = "0.0.0.0:3260"

[[iscsi.allowed_initiators]]
iqn = "iqn.1994-05.com.redhat:backup-server"
ip_range = "10.0.1.0/24"
chap = "required"
access = "read-write"

[[iscsi.allowed_initiators]]
iqn = "*"
ip_range = "127.0.0.1/32"
chap = "optional"
access = "read-write"
```

### Encryption at rest

All data is encrypted by `teagarden-core` before reaching Telegram. The iSCSI
path carries plaintext between the initiator and the `teagarden-iscsi` daemon —
the TCP connection is not additionally encrypted. For WAN deployments, run the
iSCSI connection through an IPsec or WireGuard tunnel.

---

## Performance Targets

| Metric | Target | Notes |
|---|---|---|
| Sequential read (loopback) | 200 MB/s | TCMU ring buffer, no Telegram |
| Sequential read (Telegram) | ~30 MB/s | Limited by MTProto download |
| Sequential write (Telegram) | ~10 MB/s | Limited by MTProto upload |
| IOPS 4K random read | 1 000 IOPS | Telegram latency ~100 ms per block |
| RMW latency | < 200 ms | Two Telegram round-trips |
| SCSI command queue depth | 32 | Configurable |

Telegram's rate limits dominate production performance. The TCMU path itself
contributes negligible overhead on localhost.

---

## Crate Dependencies

The `teagarden-iscsi` crate introduces no new external crates beyond those
already in the workspace:

| Dependency | Already in workspace | Usage |
|---|---|---|
| `tokio` | yes | Async runtime |
| `libc` | yes | TCMU C bindings |
| `bindgen` (build-dep) | no | Generate libtcmu bindings at build time |
| `bytes` | yes | Zero-copy buffer management |
| `tracing` | yes | Structured logging |
| `serde` + `toml` | yes | Config file parsing |
| `anyhow` | yes | Error propagation |

`bindgen` is a build-time dependency only and does not appear in the runtime
binary. Add it to `Cargo.toml`:
```toml
[build-dependencies]
bindgen = "0.69"
```

System requirement: `libtcmu-dev` package must be installed on the build host.
The crate is gated behind `#[cfg(target_os = "linux")]` — it will not compile
on macOS or Windows.

---

## References

- RFC 7143 — Internet Small Computer Systems Interface (iSCSI)
  (`https://www.rfc-editor.org/rfc/rfc7143`)
- RFC 3720 — iSCSI (original specification, largely superseded by RFC 7143 but
  widely referenced)
  (`https://www.rfc-editor.org/rfc/rfc3720`)
- RFC 7143 Errata and iSCSI Extensions for RDMA — RFC 7145
  (`https://www.rfc-editor.org/rfc/rfc7145`)
- Linux SCSI Target Framework (LIO) documentation:
  `https://linux-iscsi.org/wiki/LIO`
- TCMU (Target Core Module in Userspace):
  `https://www.kernel.org/doc/html/latest/target/tcmu-design.html`
- `libtcmu` source and headers:
  `https://github.com/open-iscsi/tcmu-runner`
- SCSI Commands Reference Manual — Seagate (useful for CDB opcode tables)
- `iscsiadm` man page (`man 8 iscsiadm`) for discovery and login procedures
