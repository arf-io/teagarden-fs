#!/usr/bin/env bash
# RED regression target: mount a real ext4 filesystem on a teagarden-dev encrypted
# block device exported through the partial iSCSI library. This is expected to
# fail until SendTargets discovery and LUN enumeration interoperate with
# open-iscsi; it must never continue after a failed command or write into an
# unmounted host directory.
#
# Needs: passwordless sudo, open-iscsi (iscsid + iscsiadm), mkfs.ext4.
# Run from the repo root:  ./scripts/test/teagarden-dev-iscsi-mock-fs-e2e.sh
set -euo pipefail

PORT=${PORT:-3260}
CAP_MIB=${CAP_MIB:-512}
IQN="iqn.2026-07.io.arf.teagarden:dev"
PORTAL="127.0.0.1:$PORT"
MNT=$(mktemp -d /tmp/teagarden-dev-iscsi-mnt.XXXXXX)
SERVE_BIN=target/release/teagarden-dev-iscsi-serve
SERVE_PID=""

log() { echo "[$(date +%H:%M:%S)] $*"; }

cleanup() {
  set +e
  mountpoint -q "$MNT" && sudo umount "$MNT" 2>/dev/null
  sudo iscsiadm -m node -T "$IQN" -p "$PORTAL" --logout 2>/dev/null
  sudo iscsiadm -m node -o delete -T "$IQN" -p "$PORTAL" 2>/dev/null
  [ -n "$SERVE_PID" ] && kill "$SERVE_PID" 2>/dev/null
  rmdir "$MNT" 2>/dev/null
}
trap cleanup EXIT

[ -x "$SERVE_BIN" ] || { echo "build: cargo build --release -p teagarden-transport-test --features mock-serve --bin teagarden-dev-iscsi-serve"; exit 1; }

# A4: the serve binaries derive REAL device keys from a credential and have no
# hardcoded-key fallback, so one must be supplied. This is a throwaway harness
# credential for a mock-backed benchmark device.
export TEAGARDEN_DEV_PASSWORD="${TEAGARDEN_DEV_PASSWORD:-teagarden-dev-e2e-harness-credential}"

command -v iscsiadm >/dev/null || { echo "open-iscsi not installed"; exit 1; }

echo "===== teagarden-dev iSCSI filesystem e2e (${CAP_MIB} MiB device) ====="
sudo systemctl start iscsid 2>/dev/null || sudo iscsid 2>/dev/null || true
sleep 1

"$SERVE_BIN" "$PORTAL" "$CAP_MIB" 4 >/tmp/teagarden-dev-iscsi-serve.log 2>&1 &
SERVE_PID=$!
for _ in $(seq 1 50); do grep -q LISTENING /tmp/teagarden-dev-iscsi-serve.log && break; sleep 0.2; done
grep -q LISTENING /tmp/teagarden-dev-iscsi-serve.log || { echo "serve did not start"; cat /tmp/teagarden-dev-iscsi-serve.log; exit 1; }
log "iSCSI target up on $PORTAL"

DISCOVERY=$(sudo iscsiadm -m discovery -t sendtargets -p "$PORTAL")
printf '%s\n' "$DISCOVERY" | sed -n '1,2p'
log "discovery ok"
sudo iscsiadm -m node -T "$IQN" -p "$PORTAL" --login
log "logged in"

# find the LUN's block device via by-path
DEV=""
for _ in $(seq 1 30); do
  DEV=$(readlink -f "/dev/disk/by-path/ip-${PORTAL}-iscsi-${IQN}-lun-0" 2>/dev/null)
  [ -b "$DEV" ] && break
  sleep 0.3
done
[ -b "$DEV" ] || { echo "iSCSI LUN device did not appear"; exit 1; }
log "LUN block device: $DEV"

sudo mkfs.ext4 -q "$DEV"
log "mkfs.ext4 ok"
sudo mount "$DEV" "$MNT"
mountpoint -q "$MNT" || { echo "mount did not become active"; exit 1; }
sudo chown "$(id -u):$(id -g)" "$MNT"
log "mounted at $MNT"

dd if=/dev/urandom of="$MNT/big.bin" bs=1M count=32 status=none
SHA=$(sha256sum "$MNT/big.bin" | awk '{print $1}')
mkdir -p "$MNT/tree"
for i in $(seq 1 200); do echo "file-$i-$RANDOM" > "$MNT/tree/f$i.txt"; done
SHA_TREE=$(find "$MNT/tree" -type f | sort | xargs cat | sha256sum | awk '{print $1}')
sync

sudo umount "$MNT"
sudo mount "$DEV" "$MNT"
mountpoint -q "$MNT" || { echo "remount did not become active"; exit 1; }
SHA2=$(sha256sum "$MNT/big.bin" | awk '{print $1}')
SHA_TREE2=$(find "$MNT/tree" -type f | sort | xargs cat | sha256sum | awk '{print $1}')
sudo umount "$MNT"

if [ "$SHA" = "$SHA2" ] && [ "$SHA_TREE" = "$SHA_TREE2" ]; then
  echo "✅ iSCSI e2e PASSED — ext4 on teagarden-dev over iSCSI: 32 MiB file + 200-file tree byte-exact after remount"
else
  echo "❌ iSCSI e2e FAILED — data mismatch after remount"; exit 1
fi
