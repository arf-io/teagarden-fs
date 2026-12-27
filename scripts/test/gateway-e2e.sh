#!/usr/bin/env bash
#
# gateway-e2e.sh — live end-to-end test of the S3 gateway through to Telegram.
#
# Mounts a real volume, starts the S3 gateway on it, drives a REAL client
# (boto3), and verifies a file written THROUGH the gateway round-trips
# (client -> gateway -> FUSE -> Telegram -> back). NFS is covered by its
# workspace protocol tests. The secret is passed through the environment
# (TEAGARDEN_S3_SECRET), never on the command line.
#
# REQUIREMENTS (LIVE): built binary, authenticated session + group, a password
# file. S3 leg also needs boto3 (set BOTO3_PY to a python with boto3, e.g. a venv).
#
# USAGE: scripts/test/gateway-e2e.sh
#        BOTO3_PY=/tmp/gwtest-venv/bin/python scripts/test/gateway-e2e.sh

set -uo pipefail
BIN="${TEAGARDEN_BIN:-./target/release/teagarden}"
PASSFILE="${PASSFILE:-$HOME/.config/teagarden/.bench_pw}"
BOTO3_PY="${BOTO3_PY:-/tmp/gwtest-venv/bin/python}"
WORK="$(mktemp -d)"; MNT="$WORK/mnt"; VOL="gwtest-$$"
FAIL=0; MOUNT_PID=""; GW_PID=""
VOL_CREATED=0
mkdir -p "$MNT"

# shellcheck disable=SC2329 # Invoked by the EXIT trap below.
cleanup() {
  [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null
  "$BIN" volume unmount "$MNT" >/dev/null 2>&1
  [ -n "$MOUNT_PID" ] && kill "$MOUNT_PID" 2>/dev/null
  fusermount3 -u "$MNT" >/dev/null 2>&1 || fusermount -u "$MNT" >/dev/null 2>&1
  if [ "$VOL_CREATED" -eq 1 ]; then
    timeout 180 "$BIN" volume delete "$VOL" --force \
      --password-file "$PASSFILE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

wait_port() { for _ in $(seq 1 60); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && { exec 3>&-; return 0; }; sleep 0.5; done; return 1; }
stop_gw()   { if [ -n "$GW_PID" ]; then kill "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null; fi; GW_PID=""; sleep 1; }

for command in findmnt timeout; do
  command -v "$command" >/dev/null 2>&1 || { echo "FAIL: $command is required" >&2; exit 1; }
done
[ -x "$BIN" ] || { echo "FAIL: release CLI is not executable: $BIN" >&2; exit 1; }
[ -s "$PASSFILE" ] || { echo "FAIL: password file is missing or empty: $PASSFILE" >&2; exit 1; }

echo "== gateway-e2e: vol=$VOL =="
"$BIN" volume create --name "$VOL" --password-file "$PASSFILE" >/dev/null 2>&1 || { echo "FAIL: create"; exit 1; }
VOL_CREATED=1
"$BIN" volume mount "$VOL" "$MNT" --daemonize \
  --password-file "$PASSFILE" >"$WORK/mount.log" 2>&1 \
  || { echo "FAIL: daemonized mount"; cat "$WORK/mount.log"; exit 1; }
for _ in $(seq 1 200); do findmnt "$MNT" >/dev/null 2>&1 && break; sleep 1; done
findmnt "$MNT" >/dev/null 2>&1 || { echo "FAIL: mount"; exit 1; }
echo "mounted OK"

PAYLOAD="gateway-e2e payload $(head -c 32 /dev/urandom | base64 | tr -d '\n')"

# ---- S3 (boto3) -----------------------------------------------------------
if [ -x "$BOTO3_PY" ] && "$BOTO3_PY" -c "import boto3" 2>/dev/null; then
  echo "-- S3 gateway (boto3) --"
  SECRET="testsecret$$"
  TEAGARDEN_S3_SECRET="$SECRET" "$BIN" s3 serve --volume "$VOL" --mountpoint "$MNT" \
      --bind 127.0.0.1:9009 --access-key testkey >"$WORK/s3.log" 2>&1 &
  GW_PID=$!
  if wait_port 9009; then
    printf '%s' "$PAYLOAD" > "$WORK/s3src.txt"
    if AWS_ACCESS_KEY_ID=testkey AWS_SECRET_ACCESS_KEY="$SECRET" "$BOTO3_PY" - "$WORK/s3src.txt" <<'PY'
import sys, boto3
from botocore.config import Config
s3 = boto3.client("s3", endpoint_url="http://127.0.0.1:9009", region_name="us-east-1",
                  config=Config(s3={"addressing_style": "path"}))
src = open(sys.argv[1], "rb").read()
s3.create_bucket(Bucket="teagarden")   # a bucket is a top-level directory of the volume
s3.put_object(Bucket="teagarden", Key="gw/e2e.txt", Body=src)
got = s3.get_object(Bucket="teagarden", Key="gw/e2e.txt")["Body"].read()
keys = [o["Key"] for o in s3.list_objects_v2(Bucket="teagarden", Prefix="gw/").get("Contents", [])]
assert got == src, "S3 GET != PUT"
assert "gw/e2e.txt" in keys, f"key not listed: {keys}"
print("PASS[s3]: put/get round-trip OK, list OK")
PY
    then
      :
    else
      echo "FAIL[s3]: boto3 round-trip"
      FAIL=1
    fi
  else echo "FAIL[s3]: gateway port 9009 never came up"; FAIL=1; cat "$WORK/s3.log" | tail -3; fi
  stop_gw
else
  if [ -n "${TEAGARDEN_REQUIRE_S3:-}" ]; then
    echo "FAIL[s3]: TEAGARDEN_REQUIRE_S3 is set but no boto3 python exists at BOTO3_PY=$BOTO3_PY"
    FAIL=1
  else
    echo "SKIP[s3]: no boto3 python at BOTO3_PY=$BOTO3_PY"
  fi
fi

echo "-- authenticated remote cleanup --"
unmounted=0
if "$BIN" volume unmount "$MNT" >/dev/null 2>&1 \
    && { [ -z "$MOUNT_PID" ] || wait "$MOUNT_PID" 2>/dev/null; }; then
  MOUNT_PID=""
  unmounted=1
else
  echo "FAIL[cleanup]: volume did not unmount cleanly"
  FAIL=1
fi
if [ "$unmounted" -eq 1 ]; then
  delete_output="$(timeout 180 "$BIN" volume delete "$VOL" --force \
    --password-file "$PASSFILE" 2>&1)" && delete_rc=0 || delete_rc=$?
  if [ "$delete_rc" -eq 0 ] \
      && grep -Fq "Volume '$VOL' deleted." <<<"$delete_output"; then
    VOL_CREATED=0
    echo "PASS[cleanup]: Telegram blocks and local volume deleted"
  else
    echo "FAIL[cleanup]: authenticated volume deletion failed (exit=$delete_rc)"
    tail -5 <<<"$delete_output"
    FAIL=1
  fi
fi

[ "$FAIL" -eq 0 ] && echo "== gateway-e2e: ALL PASS ==" || echo "== gateway-e2e: FAILURES ABOVE =="
exit "$FAIL"
