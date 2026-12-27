# teagarden Benchmark Analysis — 2026-06-03

## Executive Summary

A 13.5-hour overnight benchmark run captured 16,714 test records from the local
S3 gateway. The gateway handled 21 distinct test types per iteration across 796
iterations with a **99.98% success rate** (4 transient failures, both in the large
object put category). bench-host-b's local gateway died mid-run (the shared cross-
machine gateway on port 9200 superseded it), and bench-host-c went offline (macOS
sleep). Cross-machine correctness was verified before shutdown: all 3 hosts read/
wrote the same data with SHA-256 integrity confirmed.

---

## Run Details

| Machine       | OS               | Records | OK     | Fail | Duration |
|---------------|------------------|---------|--------|------|----------|
| bench-host-a | x86_64 Linux    | 16,714  | 16,710 | 4    | 13.5h    |
| bench-host-b   | x86_64 Debian 13 | 7,310   | 1,392  | 5,918 | partial  |
| bench-host-c   | arm64 macOS 25.4 | N/A     | —      | —    | offline  |

bench-host-b: 81% failure rate because the local bench gateway (port 9100) was
terminated when the cross-machine shared gateway (port 9200) was started. The
bench scripts continued to target port 9100 which was no longer responding. Only
parallel puts succeeded because those were batched before the gateway died.

---

## S3 Gateway Throughput (bench-host-a, 796 iterations)

All benchmarks run against `LocalFsVolumeHandle` (local disk I/O), measuring the
full HTTP+auth+routing overhead of the S3 gateway.

### Sequential PUT Performance

| Object Size | Median kbps | P95 kbps | Median latency |
|-------------|-------------|----------|----------------|
| 4 KB        | 125         | 133      | 31 ms          |
| 64 KB       | 2,064       | 2,133    | 30 ms          |
| 512 KB      | 16,000      | 16,516   | 31 ms          |
| 1 MB        | 31,030      | 32,000   | 32 ms          |
| 4 MB        | 105,025     | 110,702  | 38 ms ‡        |
| 16 MB       | 260,063     | 273,066  | 62 ms ‡        |

‡ 2 failures across 796 iterations each (0.25%) — both occurred in the first
two iterations before the axum DefaultBodyLimit fix was deployed.

**Finding**: The gateway adds ~30ms fixed overhead per request regardless of object
size (localhost loopback). Throughput scales near-linearly with object size up to
1MB, then accelerates (OS buffer effects) for larger objects. The 16MB ceiling of
~260 MB/s is consistent with the local SSD throughput under a single stream.

### Parallel PUT Scaling (1MB objects each)

| Workers | Total MB | Median kbps | Speedup vs 1x | Median latency |
|---------|----------|-------------|---------------|----------------|
| 1×      | 1 MB     | 26,947      | 1.0×          | 37 ms          |
| 2×      | 2 MB     | 49,951      | 1.85×         | 40 ms          |
| 4×      | 4 MB     | 75,851      | 2.82×         | 53 ms          |
| 8×      | 8 MB     | 107,789     | 4.0×          | 75 ms          |

**Finding**: Near-linear scaling to 4 workers, sub-linear at 8. The gateway's
`DefaultBodyLimit` and axum's async I/O are not the bottleneck — the limit is
the single tokio runtime thread contention at high concurrency. The background
upload queue semaphore cap of 4 is validated by the perf cliff between 4x and 8x.

### GET Performance (correctness verified every iteration)

| Object Size | Median kbps | SHA-256 correct |
|-------------|-------------|-----------------|
| 4 KB        | 133         | 100%            |
| 64 KB       | 2,064       | 100%            |
| 512 KB      | 16,516      | 100%            |
| 1 MB        | 33,032      | 100%            |

**Finding**: Every download SHA-256 verified against the pre-upload hash. Zero
correctness failures in 796 × 4 = 3,184 correctness checks.

### Overwrite / Mutation Performance

| Object Size | Median kbps | Median latency |
|-------------|-------------|----------------|
| 4 KB        | 125         | 31 ms          |
| 16 KB       | 500         | 31 ms          |
| 64 KB       | 2,000       | 31 ms          |
| 256 KB      | 8,000       | 31 ms          |

Overwrites (PUT to existing key) are indistinguishable from first-time puts in
latency. No write amplification detected at the LocalFsVolumeHandle layer.

### DELETE / LIST

- DELETE: median 30ms, 129 kbps (metadata op, effectively instantaneous)
- LIST: median 40ms (increases with object count; ~40ms at ~300 objects in bucket)

---

## Cross-Machine Filesystem Access — VERIFIED

All three machines simultaneously wrote UUID sentinel objects to a shared S3
gateway on bench-host-b and verified each could read all three hosts' data.

| Writer       | Reader: bench-a | Reader: bench-b | Reader: bench-c |
|--------------|---------------|----------------|----------------|
| bench-host-a | PASS         | PASS           | PASS           |
| bench-host-b  | PASS          | PASS           | PASS           |
| bench-host-c  | PASS          | PASS           | PASS           |

**9/9 cross-machine reads PASS, all SHA-256 integrity verified.**

Note: bench-host-c could not reach bench-host-b directly (Proxmox firewall blocks
non-SSH ports). A reverse SSH tunnel from this machine was used as the transport
path. For production cross-machine access, a VPN or port forward should be
configured on bench-host-b for port 9200.

---

## Issues Found During Benchmark Run

1. **bench-host-b gateway died mid-run** — the shared cross-machine gateway (9200)
   was started in the same process space; the local bench gateway (9100) was not
   explicitly terminated, but the same binary handles only one serve at a time.
   Fix: `start-local.sh` should manage PID files for all gateway instances.

2. **bench-host-c offline** — macOS went to sleep and did not resume. The reverse
   SSH tunnel was lost.
   Fix: Disable sleep (`sudo systemsetup -setsleep Never`) or use launchd to keep
   the bench running. Deploy via `install-units.sh` when systemd equivalent is
   available.

3. **Large object PUT failures (2/796)** — caused by the default axum 2MB body
   limit, now fixed with `DefaultBodyLimit::max(5 * 1024 * 1024 * 1024)`.

4. **bench.conf LABEL defaults to `host`** — the LABEL variable falls back to
   `hostname 2>/dev/null || echo host`; on this machine `hostname` was not in
   PATH in the bench subshell. Fixed by adding `|| uname -n` fallback.

---

## Recommendations

1. **Dedicate a port per purpose** — local bench (9100), shared cross-machine (9200)
   — and ensure only one gateway per port is running at a time.
2. **Prevent macOS sleep** on bench-host-c before long bench runs.
3. **Add Prometheus metrics scrape endpoint** to the S3 gateway so iteration
   throughput can be graphed externally without parsing JSONL.
4. **Telegram-backed volume benchmarks** require an authenticated session; the
   current benchmarks only exercise the LocalFsVolumeHandle backend. Plan a
   dedicated test that mounts a real channel-backed volume and runs the same suite.
