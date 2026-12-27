# Legacy Telegram performance observation

**Not 1.0 release evidence.** This page preserves a prior live-run observation,
but its raw result file was not retained in a signed provenance bundle and the
binary was recorded only as a working-tree build rather than an immutable Git
commit. Its number must not be cited in the website, release notes, or a product
claim. Replace this page only with a run whose bundle, signature, checksum, and
permanent URL satisfy [BENCHMARK_PROVENANCE.md](BENCHMARK_PROVENANCE.md).

The operator recorded the observation below as a live Telegram run with
integrity verification, rather than synthetic or loopback output. Because the
provenance defects above prevent independent verification, it is historical
context, not a representative baseline or guarantee.

## Methodology

Measured with [`scripts/bench-telegram.sh`](../scripts/bench-telegram.sh):

- **Upload** = wall-clock time to copy a freshly-generated random file *into* the
  mounted volume and `sync` it — i.e. encrypt, content-chunk, and upload every
  block to Telegram across the bot pool.
- **Download** = wall-clock time to read the file back *after a full
  unmount/remount*, which evicts the on-disk block cache so the read genuinely
  fetches every block from Telegram (not the local 512 MiB cache).
- **Integrity** = SHA-256 of the original source vs. the downloaded copy; every
  reported run matched bit-for-bit.
- Source files are random data (incompressible), so these reflect worst-case
  throughput — dedup and LZ4 compression only help with real-world data.

> **Two harnesses, one caveat.** [`bench-telegram.sh`](../scripts/bench-telegram.sh)
> remounts before every size (the strict cache-eviction method).
> [`bench-telegram-2phase.sh`](../scripts/bench-telegram-2phase.sh) uploads the
> whole ladder in one mount, then remounts **once** to download it. The two-phase
> variant exists because re-authenticating the 5-bot pool on every size triggers
> Telegram flood-waits after a few rapid cycles. Either way, **Telegram throttles
> sustained bot traffic**: a fresh burst moves at ~15–20 MiB/s, but within a busy
> session per-bot flood-waits drag throughput down by an order of magnitude. The
> numbers below therefore bracket a *range*, not a single rate, and small files
> are dominated by fixed per-operation overhead, not bandwidth.

## Test environment

<!-- BENCH_ENV -->
- **teagarden version:** 1.0.0 (built from this session's working tree)
- **Storage bots in pool:** 5 (6 transport sessions = 5 bots + 1 primary)
- **Account type:** standard Telegram bots
- **Date:** 2026-08-20
- **Session load at the time of this run:** heavy — the same 5-bot pool had
  already been driven hard earlier in the same session (a live TPM2 mount
  test, a demo-volume portal test). The 1 MiB result below reflects a
  contended pool, not a fresh/idle one; see the note under Results.

## Results

<!-- BENCH_TABLE -->
| Size (MiB) | Upload | Upload rate | Download | Download rate | Integrity |
|---|---|---|---|---|---|
| 1 | 5.36s | 0.19 MiB/s (11.2 MiB/min) | 12.35s | 0.08 MiB/s (4.9 MiB/min) | OK |

**Only the 1 MiB point completed in this run.** The 10 MiB attempt hit a
severe Telegram flood-wait mid-download (the FUSE read blocked in
uninterruptible kernel sleep for 25+ minutes with no sign of returning) and
was aborted rather than left to block indefinitely — this is exactly the
"per-bot flood-waits drag throughput down by an order of magnitude" behavior
this doc's own methodology section already warns about, made worse by this
run following two other live tests that had already been exercising the
same 5-bot pool earlier in the same session. `scripts/bench-telegram.sh` has
since been hardened (bounded `TRANSFER_TIMEOUT`, escalating unmount
recovery) specifically because of this run, so a future attempt fails a
throttled size cleanly and moves on instead of wedging the whole script.

**This was recorded as a live measurement, not a template placeholder, but it
is not independently verifiable release evidence.** It is a single,
contended-pool, small-file data point — dominated by fixed
per-operation overhead exactly as this doc's methodology says small files
are. It is not evidence of teagarden's typical or best-case throughput.
**Re-run `scripts/bench-telegram.sh` on an otherwise-idle bot pool** (no
other live tests running against the same account) to get a representative
range across larger sizes; replace this table with that run's output.

## Interpreting the numbers

- **Telegram is the bottleneck, by design.** teagarden encrypts and chunks
  locally at memory speed; the wall-clock time is dominated by Telegram's
  per-bot upload/download rate limits.
- **More bots = more parallelism.** Each bot in the pool transfers independently
  and blocks are round-robined across them, so throughput scales roughly with the
  number of healthy bots until other limits dominate. Add bots with
  `teagarden volume add-bot <volume> --token-file <file>`, once per bot you created in @BotFather.
- **This is cold/archive storage, not hot storage.** Even parallelized, Telegram
  throughput is far below a local disk or a real object store. teagarden is built
  for private, encrypted, infrequently-changed data — backups, archives,
  documents — not for databases or real-time workloads.
- **Large files stream.** Uploads and downloads move block-by-block with bounded
  memory (O(chunk), not O(file)), so a multi-GiB transfer does not buffer the
  whole file in RAM.

## Reproducing

```bash
# with the Telegram env sourced (TG_API_ID/HASH, TELEGRAM_BOT_TOKEN_*) and a volume created:
scripts/bench-telegram.sh <volume-name> /tmp/bench-mnt <password-file> 1 10 50 100 500 1024 2048
```

Sizes are MiB integers. The script generates random sources in `$SCRATCH`
(default `/tmp`), runs each size through the upload→remount→download→verify
cycle, and writes a TSV to `$RESULTS` (default
`/tmp/teagarden-bench-results.tsv`).
