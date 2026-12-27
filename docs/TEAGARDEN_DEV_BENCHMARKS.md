# teagarden-dev — filesystem benchmarks

Real kernel filesystems (**ext4, xfs, btrfs**) formatted and mounted on a
`teagarden-dev` encrypted block device exported over **NBD**, then benchmarked with
`fio`. Every block is XChaCha20-Poly1305–sealed by the teagarden-dev engine and
mapped through its in-RAM FTL; the kernel sees an ordinary `/dev/nbd0`.

## How to reproduce

```sh
cargo build --release -p teagarden-transport-test --bin teagarden-dev-nbd-serve
./scripts/test/teagarden-dev-nbd-fs-e2e.sh          # ext4 xfs btrfs, 512 MiB device
```

Needs a Linux host with the `nbd` kernel module, `nbd-client`, `mkfs.{ext4,xfs,btrfs}`,
`fio`, and passwordless `sudo`. The script for each filesystem: `nbd-client -b 4096`
→ `mkfs` → mount → write a 32 MiB random file + a 200-file tree → **unmount →
remount → verify byte-exact** (data survives the filesystem *and* the encrypted
block device) → `fio` sequential-write / sequential-read / random-read.

## Results (512 MiB device, 4 MiB segments)

| Filesystem | seq write | seq read | 4 KiB rand read | persistence |
|---|---:|---:|---:|:--:|
| ext4  | 991 MB/s  | 125 MB/s | 173 IOPS | ✅ byte-exact after remount |
| xfs   | 2251 MB/s | 179 MB/s | 204 IOPS | ✅ byte-exact after remount |
| btrfs | 126 MB/s  | 102 MB/s | 240 IOPS | ✅ byte-exact after remount |

## What these numbers are — and are not

- **Backing transport is the in-memory mock**, so these measure the **engine +
  NBD + kernel-filesystem** path *without* Telegram round-trips. That is the point:
  it isolates the block-device layer's own throughput. mkfs performs thousands of
  small I/Os, which is why a fast local backing store is used for the benchmark.
- **Live Telegram is proven separately.** `p3-device-e2e` drives the *same engine*
  over the *real* `TelegramClient` and verifies write → seal + upload → same-machine
  recovery (cold download + decrypt) → fresh-machine recovery (rebuild from the cloud
  head alone), all **byte-exact**. Telegram's latency/throttle characteristics
  were measured in the pre-build feasibility spike: cold-read p50 swung from
  ~0.4 s to ~20 s between runs under sustained download (Telegram soft-throttles
  without an error), which is why the persistent local cache is load-bearing.
- **`seq write` is the D8 local-fast path** (buffered write-back to the durable
  staging log; no Telegram round-trip on the hot path), hence the high, variable
  numbers. Offsite durability is finalized on flush/close/checkpoint.
- **Random-read IOPS reflect the current single-writer serialization**: the async
  adapter serializes all device access through one mutex (correct for the engine's
  single-writer scope, matching the archival positioning). A per-reader read
  snapshot is planned (plan P1.6/G19).

## Cold reads over live Telegram — ranged vs whole-segment (P3.1, measured 2026-07-02)

Before P3.1, ANY cold read downloaded its whole segment (~45 MiB in production).
The engine now serves cold misses with **ranged reads** (`upload.GetFile` byte
ranges): one tail fetch bootstraps the segment's encrypted record index, then
each read fetches ≈ one sealed record; a locality gate promotes a segment to one
whole-segment fetch + cache only after repeated cold reads (default 3).

Live measurement (`p3-device-e2e` phase 4 — real Telegram, 2 MiB segments,
single-block scattered records, one cold 4 KiB logical read):

| path | wire bytes | latency |
|---|---:|---:|
| ranged, first touch (index bootstrap + record) | 16,384 B | 354 ms |
| ranged, index cached (record only)             |  8,192 B | 177 ms |
| whole-segment (pre-P3.1 behavior)              | 2,097,152 B | 935 ms |

That is a **128× / 256× wire-amplification reduction** at 2 MiB segment size —
at the production 45 MiB segment size the same read shape is a ~2,800–5,500×
reduction. Byte-exact throughout, including ranged record fetches that straddle
Telegram's 1 MiB `GetFile` boundary (stitched from ≤512 KiB aligned chunks).
Reproduce: `cargo run -p teagarden-transport-test --bin p3-device-e2e --release`
(needs live creds).

## Positioning

`teagarden-dev` targets **archival, non-critical** storage (logs, camera footage,
backups, media) — *fast when warm, slower/variable on cold Telegram misses*. It is
not a rootfs or a write-churn subsystem. See `docs/TEAGARDEN_DEV_THREAT_MODEL.md`
for the security contract (including wire opacity); its Availability section
covers the measured live-Telegram cold-read behavior.
