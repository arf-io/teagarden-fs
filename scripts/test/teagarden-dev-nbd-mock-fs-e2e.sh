#!/usr/bin/env bash
# Kernel end-to-end + benchmark: mount REAL filesystems (ext4/xfs/btrfs) on a
# teagarden-dev encrypted block device exported over NBD, prove data survives a
# remount, and benchmark each filesystem with fio.
#
# The device is mock-backed (in-memory transport) so mkfs's thousands of small
# I/Os run fast; every byte is still AEAD-sealed by the teagarden-dev engine and
# mapped through the FTL. The live-Telegram transport path is proven separately,
# byte-exact, by `p3-device-e2e`.
#
# Needs: passwordless sudo, the nbd kernel module, nbd-client, mkfs.{ext4,xfs,btrfs}, fio.
# Run from the repo root:  ./scripts/test/teagarden-dev-nbd-mock-fs-e2e.sh
set -euo pipefail

# shellcheck source=scripts/test/nbd-device.sh
. "$(dirname "${BASH_SOURCE[0]}")/nbd-device.sh"

NBD_DEV=${NBD_DEV:-/dev/nbd0}
PORT=${PORT:-10809}
CAP_MIB=${CAP_MIB:-512}
FSES=${FSES:-"ext4 xfs btrfs"}
MNT=$(mktemp -d /tmp/teagarden-dev-mnt.XXXXXX)
SERVE_BIN=target/release/teagarden-dev-nbd-serve
SERVE_PID=""
RESULTS=$(mktemp)
RUN_COUNT=0

log() { echo "[$(date +%H:%M:%S)] $*"; }

cleanup() {
  set +e
  mountpoint -q "$MNT" && sudo umount "$MNT" 2>/dev/null
  nbd_detach
  [ -n "$SERVE_PID" ] && kill "$SERVE_PID" 2>/dev/null
  rmdir "$MNT" 2>/dev/null
}
trap cleanup EXIT

command -v fio >/dev/null || { echo "fio not found"; exit 1; }
[ -x "$SERVE_BIN" ] || { echo "build first: cargo build --release -p teagarden-transport-test --features mock-serve --bin teagarden-dev-nbd-serve"; exit 1; }

# A4: the serve binaries derive REAL device keys from a credential and have no
# hardcoded-key fallback, so one must be supplied. This is a throwaway harness
# credential for a mock-backed benchmark device.
export TEAGARDEN_DEV_PASSWORD="${TEAGARDEN_DEV_PASSWORD:-teagarden-dev-e2e-harness-credential}"

sudo modprobe nbd nbds_max=8 2>/dev/null || true
nbd_check_free || exit 1

start_serve() {
  "$SERVE_BIN" "127.0.0.1:$PORT" "$CAP_MIB" 4 >/tmp/teagarden-dev-serve.log 2>&1 &
  SERVE_PID=$!
  # wait for the LISTENING line
  for _ in $(seq 1 50); do grep -q "LISTENING" /tmp/teagarden-dev-serve.log && return 0; sleep 0.2; done
  echo "serve did not come up"; cat /tmp/teagarden-dev-serve.log; return 1
}

echo "===== teagarden-dev NBD filesystem e2e + benchmark (${CAP_MIB} MiB device) ====="
for FS in $FSES; do
  command -v "mkfs.$FS" >/dev/null || { log "mkfs.$FS not found — skipping $FS"; continue; }
  RUN_COUNT=$((RUN_COUNT + 1))
  log "── $FS ──────────────────────────────────────────"

  start_serve
  nbd_attach "$PORT" || exit 1
  log "$FS: nbd-client attached $NBD_DEV"

  sudo "mkfs.$FS" -q "$NBD_DEV" >/dev/null 2>&1 || sudo "mkfs.$FS" -f "$NBD_DEV" >/dev/null 2>&1
  log "$FS: mkfs.$FS ok"
  sudo mount "$NBD_DEV" "$MNT"
  mountpoint -q "$MNT" || { log "$FS: mount did not become active"; exit 1; }
  sudo chown "$(id -u):$(id -g)" "$MNT"
  log "$FS: mounted at $MNT"

  # ── write a verifiable payload: a big random file + a directory tree ──
  dd if=/dev/urandom of="$MNT/big.bin" bs=1M count=32 status=none
  SHA_BIG=$(sha256sum "$MNT/big.bin" | awk '{print $1}')
  mkdir -p "$MNT/tree/a/b"
  for i in $(seq 1 200); do echo "file-$i-$RANDOM" > "$MNT/tree/a/b/f$i.txt"; done
  SHA_TREE=$(find "$MNT/tree" -type f | sort | xargs cat | sha256sum | awk '{print $1}')
  sync

  # ── persistence: unmount, remount, verify byte-exact (data survived the FS + device) ──
  sudo umount "$MNT"
  sudo mount "$NBD_DEV" "$MNT"
  mountpoint -q "$MNT" || { log "$FS: remount did not become active"; exit 1; }
  SHA_BIG2=$(sha256sum "$MNT/big.bin" | awk '{print $1}')
  SHA_TREE2=$(find "$MNT/tree" -type f | sort | xargs cat | sha256sum | awk '{print $1}')
  if [ "$SHA_BIG" = "$SHA_BIG2" ] && [ "$SHA_TREE" = "$SHA_TREE2" ]; then
    log "$FS: PERSISTENCE OK — 32 MiB file + 200-file tree byte-exact after remount"
  else
    log "$FS: PERSISTENCE FAIL"; echo "$FS PERSISTENCE FAIL" >> "$RESULTS"; cleanup; exit 1
  fi

  # ── fio benchmark: sequential write, sequential read, random read ──
  BENCH=$(fio --name=bench --directory="$MNT" --size=48M --direct=0 --numjobs=1 \
      --group_reporting --output-format=terse --minimal --runtime=6 --time_based \
      --rw=write --bs=1M 2>/dev/null | tail -1)
  SEQW=$(echo "$BENCH" | awk -F';' '{printf "%.1f", $48/1024}')  # write bw MB/s (KB/s→MB/s)
  BENCH=$(fio --name=bench --directory="$MNT" --size=48M --direct=0 --numjobs=1 \
      --group_reporting --output-format=terse --minimal --runtime=6 --time_based \
      --rw=read --bs=1M 2>/dev/null | tail -1)
  SEQR=$(echo "$BENCH" | awk -F';' '{printf "%.1f", $7/1024}')   # read bw MB/s
  BENCH=$(fio --name=bench --directory="$MNT" --size=48M --direct=0 --numjobs=1 \
      --group_reporting --output-format=terse --minimal --runtime=6 --time_based \
      --rw=randread --bs=4k 2>/dev/null | tail -1)
  RANDR_IOPS=$(echo "$BENCH" | awk -F';' '{print $8}')          # read IOPS
  printf "%-6s seqwrite=%s MB/s  seqread=%s MB/s  randread(4k)=%s IOPS\n" \
      "$FS" "$SEQW" "$SEQR" "$RANDR_IOPS" >> "$RESULTS"
  log "$FS: fio bench done"

  sudo umount "$MNT"
  nbd_detach
  kill "$SERVE_PID" 2>/dev/null; wait "$SERVE_PID" 2>/dev/null || true; SERVE_PID=""
  log "$FS: torn down"
done

echo ""
echo "===== RESULTS: real filesystems on teagarden-dev (encrypted, NBD-exported) ====="
[ "$RUN_COUNT" -gt 0 ] || { echo "❌ no requested filesystem was available; no E2E was run"; exit 1; }
cat "$RESULTS"
rm -f "$RESULTS"
echo "✅ teagarden-dev NBD filesystem e2e PASSED"
