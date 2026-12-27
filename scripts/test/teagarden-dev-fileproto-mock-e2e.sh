#!/usr/bin/env bash
# RELEASE-BLOCKING regression test for the FILE/OBJECT transport matrix (NFS,
# S3, CIFS) on top of teagarden-dev, driven by real clients.
#
# The data path for every leg is:
#
#   client (mount.nfs / boto3 / mount.cifs)
#     -> teagarden gateway (nfs serve / s3 serve)  or  Samba smbd
#     -> tokio::fs / kernel VFS
#     -> ext4
#     -> /dev/nbd0  (teagarden-nbd, newstyle NBD)
#     -> teagarden-dev engine  (XChaCha20-Poly1305-sealed records, in-RAM FTL)
#     -> in-memory mock transport in this harness
#
# So a file written THROUGH each protocol lands, byte-exact, on the encrypted
# teagarden-dev block device. This is the same NBD block stack proven for
# ext4/xfs/btrfs (teagarden-dev-nbd-mock-fs-e2e.sh) with real file/object servers on top.
#
# The old gateway path discarded --volume and served any --mountpoint. That was
# not a trustworthy encrypted-backing guarantee. The CLIs now require an
# identity-matched teagarden FUSE mount and deliberately reject this ext4-on-NBD
# mount. NFS/S3 therefore remain RED until teagarden-dev gains an equally
# trustworthy mount-binding mechanism. Do not report historical output from
# this script as a current green result. CIFS is independently operator-wired via
# Samba and does not pass through the teagarden gateway guard.
#
# Needs: passwordless sudo, nbd kernel module + nbd-client, mkfs.ext4,
#        mount.nfs (nfs-utils), mount.cifs + smbd (samba), a python w/ boto3.
# Each protocol leg is independent and prints PASS / FAIL / SKIP. Foundational
# device/mount failures abort immediately, and any skipped leg makes the final
# gate non-green: a partial matrix is not release proof.
#
# Run from the repo root:  ./scripts/test/teagarden-dev-fileproto-mock-e2e.sh
set -euo pipefail

# shellcheck source=scripts/test/nbd-device.sh
. "$(dirname "${BASH_SOURCE[0]}")/nbd-device.sh"

NBD_DEV=${NBD_DEV:-/dev/nbd0}
NBD_PORT=${NBD_PORT:-10820}
CAP_MIB=${CAP_MIB:-512}
NFS_PORT=${NFS_PORT:-12049}
S3_PORT=${S3_PORT:-9020}
SMB_PORT=${SMB_PORT:-4450}
BOTO3_PY=${BOTO3_PY:-/tmp/gwtest-venv/bin/python}
TGBIN=${TGBIN:-target/release/teagarden}
NBD_SERVE=${NBD_SERVE:-target/release/teagarden-dev-nbd-serve}

WORK=$(mktemp -d /tmp/teagarden-dev-fileproto.XXXXXX)
MNT="$WORK/mnt"                 # ext4 on teagarden-dev (the shared backing store)
NFS_MNT="$WORK/nfs_mnt"
CIFS_MNT="$WORK/cifs_mnt"
mkdir -p "$MNT" "$NFS_MNT" "$CIFS_MNT"
NBD_PID=""; GW_PID=""; SMBD_PID=""; SUDO_SMBD_PID=""
FAIL=0; PASSES=""; SKIPS=""

log()  { echo "[$(date +%H:%M:%S)] $*"; }
pass() { echo "  ✅ PASS[$1]: $2"; PASSES="$PASSES $1"; }
fail() { echo "  ❌ FAIL[$1]: $2"; FAIL=1; }
skip() { echo "  ⏭️  SKIP[$1]: $2"; SKIPS="$SKIPS $1"; FAIL=1; }

wait_port() { for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && { exec 3>&-; return 0; }; sleep 0.2; done; return 1; }

stop_gw() { [ -n "$GW_PID" ] && { kill "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null; }; GW_PID=""; }

# shellcheck disable=SC2329 # Invoked by cleanup(), which is registered as a trap.
stop_smbd() {
  # Kill by resolved PID — NOT `pkill -f <pattern>`: a pattern that names the
  # smb.conf path also matches pkill's own `sudo` argv, which self-deadlocks.
  # SMBD_PID is the master smbd (resolved via `pgrep -P` on the sudo wrapper).
  # Reap its worker children first (`pkill -P` matches by ppid — no cmdline
  # self-match), then SIGKILL the master + sudo wrapper. Every sudo call is
  # timeout-guarded so teardown can never wedge the script.
  [ -n "${SMBD_PID:-}" ] && timeout 8 sudo pkill -9 -P "$SMBD_PID" 2>/dev/null
  [ -n "${SMBD_PID:-}" ] && timeout 8 sudo kill -9 "$SMBD_PID" 2>/dev/null
  [ -n "${SUDO_SMBD_PID:-}" ] && timeout 8 sudo kill -9 "$SUDO_SMBD_PID" 2>/dev/null
  SMBD_PID=""; SUDO_SMBD_PID=""
}

# shellcheck disable=SC2329 # Invoked by the EXIT trap below.
cleanup() {
  set +e
  # Lazy-unmount network filesystems: a forced unmount blocks on a dead server.
  mountpoint -q "$NFS_MNT"  && sudo umount -l "$NFS_MNT"  2>/dev/null
  mountpoint -q "$CIFS_MNT" && sudo umount -l "$CIFS_MNT" 2>/dev/null
  stop_gw
  stop_smbd
  # Every kernel/block teardown step is timeout-guarded so a stuck unmount or
  # nbd-client disconnect can never wedge the script (it must always reach the
  # RESULTS summary and exit).
  mountpoint -q "$MNT" && { timeout 15 sudo umount "$MNT" 2>/dev/null || timeout 15 sudo umount -l "$MNT" 2>/dev/null; }
  nbd_detach
  [ -n "$NBD_PID" ] && { kill -9 "$NBD_PID" 2>/dev/null; wait "$NBD_PID" 2>/dev/null; }
  # $WORK holds root-owned Samba state (smbd ran as root), so remove with sudo.
  timeout 15 sudo rm -rf "$WORK" 2>/dev/null
}
trap cleanup EXIT

# Locate a file written through a protocol anywhere under the ext4-on-teagarden-dev
# mount and echo its sha256 (proves the payload is a real file on the device).
landed_sha() {
  local landed
  landed=$(find "$MNT" -type f -name "$1" -print -quit 2>/dev/null)
  [ -n "$landed" ] || return 1
  sha256sum "$landed" 2>/dev/null | awk '{print $1}'
}

echo "===== teagarden-dev file/object protocol e2e (NFS + S3 + CIFS on ${CAP_MIB} MiB device) ====="

# ── prerequisites ──────────────────────────────────────────────────────────
[ -x "$TGBIN" ]     || { echo "build: cargo build --release -p teagarden-cli --bin teagarden"; exit 1; }
[ -x "$NBD_SERVE" ] || { echo "build: cargo build --release -p teagarden-transport-test --features mock-serve --bin teagarden-dev-nbd-serve"; exit 1; }

# A4: the serve binaries derive REAL device keys from a credential and have no
# hardcoded-key fallback, so one must be supplied. This is a throwaway harness
# credential for a mock-backed benchmark device.
export TEAGARDEN_DEV_PASSWORD="${TEAGARDEN_DEV_PASSWORD:-teagarden-dev-e2e-harness-credential}"

command -v nbd-client >/dev/null || { echo "nbd-client not installed"; exit 1; }
sudo modprobe nbd nbds_max=8 2>/dev/null || true
nbd_check_free || exit 1

# ── block stack: teagarden-dev -> NBD -> ext4 -> $MNT ──────────────────────────
"$NBD_SERVE" "127.0.0.1:$NBD_PORT" "$CAP_MIB" 8 >"$WORK/nbd.log" 2>&1 &
NBD_PID=$!
for _ in $(seq 1 50); do grep -q LISTENING "$WORK/nbd.log" && break; sleep 0.2; done
grep -q LISTENING "$WORK/nbd.log" || { echo "nbd serve did not start"; cat "$WORK/nbd.log"; exit 1; }
nbd_attach "$NBD_PORT" || exit 1
log "nbd-client attached $NBD_DEV (teagarden-dev-backed)"
sudo mkfs.ext4 -q -F "$NBD_DEV" >/dev/null 2>&1
sudo mount "$NBD_DEV" "$MNT"
mountpoint -q "$MNT" || { echo "teagarden-dev backing mount did not become active"; exit 1; }
sudo chown "$(id -u):$(id -g)" "$MNT"
log "ext4 on teagarden-dev mounted at $MNT"

# helper: assert a payload written through a protocol also lands in the ext4 mount
verify_landed() { # $1=leg  $2=relpath-in-$MNT  $3=expected-sha
  local got; got=$(sha256sum "$MNT/$2" 2>/dev/null | awk '{print $1}')
  [ "$got" = "$3" ]
}

# ════════════════════════════════════════════════════════════════════════════
# NFS leg — shipped `teagarden nfs serve` over the teagarden-dev-backed mount
# ════════════════════════════════════════════════════════════════════════════
log "── NFS ─────────────────────────────────────────────"
if ! command -v mount.nfs >/dev/null; then
  skip nfs "mount.nfs not installed (nfs-utils)"
else
  "$TGBIN" nfs serve --volume teagarden-dev --mountpoint "$MNT" \
      --bind "127.0.0.1:$NFS_PORT" --export-path /export >"$WORK/nfs.log" 2>&1 &
  GW_PID=$!
  if wait_port "$NFS_PORT"; then
    if sudo mount -t nfs -o "port=$NFS_PORT,mountport=$NFS_PORT,mountproto=tcp,proto=tcp,vers=3,nolock,noacl,soft,timeo=50,retrans=2,actimeo=1" \
         "127.0.0.1:/export" "$NFS_MNT" 2>"$WORK/nfs-mount.err"; then
      log "nfs mounted at $NFS_MNT"
      SRC="$WORK/nfs-src.bin"; head -c $((3*1024*1024)) /dev/urandom > "$SRC"
      SHA=$(sha256sum "$SRC" | awk '{print $1}')
      if cp "$SRC" "$NFS_MNT/via-nfs.bin" 2>"$WORK/nfs-write.err"; then
        sync
        GOT=$(sha256sum "$NFS_MNT/via-nfs.bin" 2>/dev/null | awk '{print $1}')
        if [ "$GOT" = "$SHA" ] && verify_landed nfs via-nfs.bin "$SHA"; then
          pass nfs "3 MiB file written THROUGH NFS reads back byte-exact AND lands on the ext4-on-teagarden-dev mount"
        else
          fail nfs "data mismatch (nfs read=$GOT, backing=$(sha256sum "$MNT/via-nfs.bin" 2>/dev/null | awk '{print $1}'), want=$SHA)"
        fi
      else
        fail nfs "write through NFS failed: $(cat "$WORK/nfs-write.err")"
      fi
      sudo umount -f "$NFS_MNT" 2>/dev/null
    else
      fail nfs "kernel NFS mount failed: $(cat "$WORK/nfs-mount.err"); server log: $(tail -2 "$WORK/nfs.log")"
    fi
  else
    fail nfs "gateway port $NFS_PORT never came up: $(tail -3 "$WORK/nfs.log")"
  fi
  stop_gw
fi

# ════════════════════════════════════════════════════════════════════════════
# S3 leg — shipped `teagarden s3 serve` over the teagarden-dev-backed mount
# ════════════════════════════════════════════════════════════════════════════
log "── S3 ──────────────────────────────────────────────"
if [ ! -x "$BOTO3_PY" ] || ! "$BOTO3_PY" -c "import boto3" 2>/dev/null; then
  skip s3 "no boto3 python at BOTO3_PY=$BOTO3_PY (python3 -m venv /tmp/gwtest-venv && /tmp/gwtest-venv/bin/pip install boto3)"
else
  SECRET="s3secret$$"
  TEAGARDEN_S3_SECRET="$SECRET" "$TGBIN" s3 serve --volume teagarden-dev --mountpoint "$MNT" \
      --bind "127.0.0.1:$S3_PORT" --access-key testkey >"$WORK/s3.log" 2>&1 &
  GW_PID=$!
  if wait_port "$S3_PORT"; then
    SRC="$WORK/s3-src.bin"; head -c $((2*1024*1024)) /dev/urandom > "$SRC"
    SHA=$(sha256sum "$SRC" | awk '{print $1}')
    if AWS_ACCESS_KEY_ID=testkey AWS_SECRET_ACCESS_KEY="$SECRET" S3_ENDPOINT="http://127.0.0.1:$S3_PORT" \
         "$BOTO3_PY" - "$SRC" "$SHA" <<'PY' 2>"$WORK/s3-client.err"
import os, sys, hashlib, boto3
from botocore.config import Config
src_path, want = sys.argv[1], sys.argv[2]
s3 = boto3.client("s3", endpoint_url=os.environ["S3_ENDPOINT"], region_name="us-east-1",
                  config=Config(s3={"addressing_style": "path"}))
body = open(src_path, "rb").read()
s3.create_bucket(Bucket="teagarden")   # a bucket is a top-level directory; it must exist first
s3.put_object(Bucket="teagarden", Key="obj/via-s3.bin", Body=body)
got = s3.get_object(Bucket="teagarden", Key="obj/via-s3.bin")["Body"].read()
keys = [o["Key"] for o in s3.list_objects_v2(Bucket="teagarden", Prefix="obj/").get("Contents", [])]
assert hashlib.sha256(got).hexdigest() == want, "S3 GET != PUT"
assert "obj/via-s3.bin" in keys, f"key not listed: {keys}"
print("client-ok")
PY
    then
      sync
      # the object must have landed on the ext4-on-teagarden-dev mount as a real file
      if [ "$(landed_sha via-s3.bin)" = "$SHA" ]; then
        pass s3 "2 MiB object PUT/GET byte-exact + listed AND lands on the ext4-on-teagarden-dev mount"
      else
        fail s3 "object not byte-exact on backing store (backing=$(landed_sha via-s3.bin), want=$SHA)"
      fi
    else
      fail s3 "boto3 client failed: $(cat "$WORK/s3-client.err" | tail -3)"
    fi
  else
    fail s3 "gateway port $S3_PORT never came up: $(tail -3 "$WORK/s3.log")"
  fi
  stop_gw
fi

# ════════════════════════════════════════════════════════════════════════════
# CIFS leg — Samba smbd exporting the teagarden-dev-backed mount (no Rust plugin)
# ════════════════════════════════════════════════════════════════════════════
log "── CIFS (Samba smbd over the mount) ────────────────"
if ! command -v smbd >/dev/null || ! command -v mount.cifs >/dev/null; then
  skip cifs "smbd/mount.cifs not installed (samba)"
else
  SMBROOT="$WORK/samba"; mkdir -p "$SMBROOT"/{private,lock,state,cache,run,log}
  SMBUSER="$(id -un)"; SMBPW="cifs$$pw"
  cat > "$SMBROOT/smb.conf" <<EOF
[global]
  workgroup = WORKGROUP
  server string = teagarden-dev
  smb ports = $SMB_PORT
  security = user
  passdb backend = tdbsam:$SMBROOT/private/passdb.tdb
  private dir = $SMBROOT/private
  lock directory = $SMBROOT/lock
  state directory = $SMBROOT/state
  cache directory = $SMBROOT/cache
  pid directory = $SMBROOT/run
  log file = $SMBROOT/log/smbd.log
  logging = file
  disable netbios = yes
  smb2 max read = 8388608
  smb2 max write = 8388608

[teagarden-dev]
  path = $MNT
  browseable = yes
  read only = no
  writable = yes
  create mask = 0664
  directory mask = 0775
  force user = $SMBUSER
  valid users = $SMBUSER
EOF
  # Register the SMB user in our private tdbsam (system user already exists).
  printf '%s\n%s\n' "$SMBPW" "$SMBPW" | sudo smbpasswd -c "$SMBROOT/smb.conf" -a -s "$SMBUSER" >/dev/null 2>&1
  # The redirect intentionally runs as the calling user; WORK is user-owned.
  # shellcheck disable=SC2024
  sudo smbd --configfile="$SMBROOT/smb.conf" --foreground --no-process-group >"$WORK/smbd.out" 2>&1 &
  SUDO_SMBD_PID=$!
  # Resolve the real master smbd PID (child of the sudo wrapper) so teardown can
  # signal it directly — `pgrep -P` matches by ppid, so it cannot self-match.
  for _ in $(seq 1 25); do
    SMBD_PID=$(pgrep -P "$SUDO_SMBD_PID" 2>/dev/null | sed -n '1p' || true)
    [ -n "$SMBD_PID" ] && break
    sleep 0.1
  done
  if wait_port "$SMB_PORT"; then
    CREDS="$WORK/cifs.creds"; printf 'username=%s\npassword=%s\n' "$SMBUSER" "$SMBPW" > "$CREDS"; chmod 600 "$CREDS"
    if sudo mount -t cifs "//127.0.0.1/teagarden-dev" "$CIFS_MNT" \
         -o "credentials=$CREDS,vers=3.0,port=$SMB_PORT,uid=$(id -u),gid=$(id -g)" 2>"$WORK/cifs-mount.err"; then
      log "cifs mounted at $CIFS_MNT"
      SRC="$WORK/cifs-src.bin"; head -c $((2*1024*1024)) /dev/urandom > "$SRC"
      SHA=$(sha256sum "$SRC" | awk '{print $1}')
      if cp "$SRC" "$CIFS_MNT/via-cifs.bin" 2>"$WORK/cifs-write.err"; then
        sync
        GOT=$(sha256sum "$CIFS_MNT/via-cifs.bin" 2>/dev/null | awk '{print $1}')
        if [ "$GOT" = "$SHA" ] && [ "$(landed_sha via-cifs.bin)" = "$SHA" ]; then
          pass cifs "2 MiB file written THROUGH CIFS/SMB3 reads back byte-exact AND lands on the ext4-on-teagarden-dev mount"
        else
          fail cifs "data mismatch (cifs read=$GOT, backing=$(landed_sha via-cifs.bin), want=$SHA)"
        fi
      else
        fail cifs "write through CIFS failed: $(cat "$WORK/cifs-write.err")"
      fi
      sudo umount -l "$CIFS_MNT" 2>/dev/null
    else
      fail cifs "kernel CIFS mount failed: $(cat "$WORK/cifs-mount.err"); smbd log: $(tail -3 "$SMBROOT/log/smbd.log" 2>/dev/null)"
    fi
  else
    fail cifs "smbd port $SMB_PORT never came up: $(tail -5 "$WORK/smbd.out")"
  fi
  # smbd teardown is deferred to the timeout-guarded trap so the RESULTS summary
  # below always prints (killing smbd in-line proved able to wedge in some envs).
fi

echo ""
echo "===== RESULTS: file/object protocols on teagarden-dev ====="
echo "  passed:$PASSES"
[ -n "$SKIPS" ] && echo "  skipped:$SKIPS"
if [ "$FAIL" -eq 0 ]; then
  echo "✅ teagarden-dev file/object protocol e2e: all attempted legs PASSED"
else
  echo "❌ teagarden-dev file/object protocol e2e: one or more legs FAILED or SKIPPED (see above)"
fi
exit "$FAIL"
