#!/usr/bin/env bash
#
# rotation-e2e.sh — live end-to-end regression for `teagarden key rotate`.
#
# WHAT IT GUARDS
#   `key rotate` advances the block-encryption epoch: it re-encrypts every block
#   under the new epoch key, re-uploads it (new message_id), updates the metadata
#   store, deletes the old message, and re-signs config_integrity. The two bugs the
#   old "disabled" guard flagged were (1) reads trusting the manifest's now-stale
#   (message_id, epoch) — fixed by resolving the current location from the block
#   store — and (2) config_integrity not re-signed on the epoch bump, bricking the
#   volume on open — fixed via save_config_resealed. This proves both end-to-end:
#   the rotated volume re-opens AND a file written before rotation reads back
#   bitwise-identical afterward (its manifest still carries the pre-rotation pointers).
#
# REQUIREMENTS (LIVE — really uploads/deletes on Telegram)
#   - Built binary (default ./target/release/teagarden; override TEAGARDEN_BIN)
#   - Authenticated session + configured storage group
#   - Password file (default ~/.config/teagarden/.bench_pw; override PASSFILE)
#
# USAGE
#   scripts/test/rotation-e2e.sh            # 1 MiB file, one rotation
#   SIZE_MIB=4 ROUNDS=2 scripts/test/rotation-e2e.sh   # bigger file, rotate twice
#
# Non-zero exit on any mismatch / failed re-open / missing rotation completion.

set -uo pipefail

BIN="${TEAGARDEN_BIN:-./target/release/teagarden}"
PASSFILE="${PASSFILE:-$HOME/.config/teagarden/.bench_pw}"
SIZE_MIB="${SIZE_MIB:-1}"
ROUNDS="${ROUNDS:-1}"
WORK="$(mktemp -d)"
# A throwaway volumes directory: never the user's real volumes.
export TEAGARDEN_VOLUMES_DIR="$WORK/volumes"
mkdir -p "$TEAGARDEN_VOLUMES_DIR"
MNT="$WORK/mnt"
VOL="rottest-$$"
SRC="$WORK/src.bin"
DL="$WORK/dl.bin"
FAIL=0
VOL_CREATED=0
mkdir -p "$MNT"

for command in findmnt sha256sum stat timeout; do
  command -v "$command" >/dev/null 2>&1 \
    || { echo "FAIL: $command is required" >&2; exit 1; }
done
[ -x "$BIN" ] || { echo "FAIL: teagarden binary is not executable: $BIN" >&2; exit 1; }
[ -s "$PASSFILE" ] || { echo "FAIL: password file is missing or empty: $PASSFILE" >&2; exit 1; }
case "$SIZE_MIB" in
  ''|*[!0-9]*) echo "FAIL: SIZE_MIB must be a positive integer" >&2; exit 2 ;;
esac
case "$ROUNDS" in
  ''|*[!0-9]*) echo "FAIL: ROUNDS must be a positive integer" >&2; exit 2 ;;
esac
[ "$SIZE_MIB" -gt 0 ] || { echo "FAIL: SIZE_MIB must be greater than zero" >&2; exit 2; }
[ "$ROUNDS" -gt 0 ] || { echo "FAIL: ROUNDS must be greater than zero" >&2; exit 2; }

# shellcheck disable=SC2329 # Invoked by the EXIT trap below.
cleanup() {
  "$BIN" volume unmount "$MNT" >/dev/null 2>&1
  fusermount3 -u "$MNT" >/dev/null 2>&1 || fusermount -u "$MNT" >/dev/null 2>&1
  pkill -f "volume mount $VOL" >/dev/null 2>&1
  if [ "$VOL_CREATED" -eq 1 ]; then
    if ! timeout 180 "$BIN" volume delete "$VOL" --force \
      --password-file "$PASSFILE" >/dev/null 2>&1; then
      echo "WARNING: test volume '$VOL' could not be deleted; its volume directory is kept:" \
        "TEAGARDEN_VOLUMES_DIR=$TEAGARDEN_VOLUMES_DIR $BIN volume delete $VOL --force --password-file $PASSFILE" >&2
      return
    fi
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

wait_mounted()   { for _ in $(seq 1 200); do findmnt "$MNT" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
wait_unmounted() { for _ in $(seq 1 120); do findmnt "$MNT" >/dev/null 2>&1 || return 0; sleep 1; done; return 1; }

readback() {  # remount, copy out, compare; $1 = label
  "$BIN" volume mount "$VOL" "$MNT" --password-file "$PASSFILE" >"$WORK/m.log" 2>&1 &
  local mpid=$!
  wait_mounted || { echo "FAIL[$1]: re-open/remount failed (config_integrity reseal?)"; FAIL=1; return; }
  cp "$MNT/f.bin" "$DL" 2>/dev/null \
    || { echo "FAIL[$1]: copy from mounted volume"; FAIL=1; }
  local sha sz; sha="$(sha256sum "$DL" 2>/dev/null | cut -d' ' -f1)"; sz="$(stat -c%s "$DL" 2>/dev/null || echo 0)"
  if [ "$sha" = "$SRC_SHA" ] && [ "$sz" = "$SRC_SZ" ]; then
    echo "PASS[$1]: re-opened + read back sha=OK size=${sz}/${SRC_SZ}"
  else
    echo "FAIL[$1]: sha=${sha:-none} size=${sz}/${SRC_SZ}"; FAIL=1
  fi
  "$BIN" volume unmount "$MNT" >/dev/null 2>&1
  wait_unmounted || { echo "FAIL[$1]: did not unmount"; FAIL=1; }
  wait "$mpid" 2>/dev/null || { echo "FAIL[$1]: mount process exited unsuccessfully"; FAIL=1; }
  rm -f "$DL"
}

verify_object_layout() { # label
  local raw="$WORK/objects-$1" objects=0 matched=0 object object_size
  "$BIN" volume export-objects "$VOL" --out "$raw" --password-file "$PASSFILE" \
    || { echo "FAIL[$1]: export-objects"; FAIL=1; return; }
  while IFS= read -r -d '' object; do
    objects=$((objects + 1))
    object_size="$(stat -c %s "$object")"
    if [ "$object_size" -ge "$SRC_SZ" ] && [ "$object_size" -le "$((SRC_SZ + 1048576))" ]; then matched=$((matched + 1)); fi
  done < <(find "$raw" -maxdepth 1 -type f -name 'file-*.tgf' -print0)
  [ "$objects" -ge 1 ] && [ "$matched" -ge 1 ] \
    || { echo "FAIL[$1]: expected a complete-file TGFV object (objects=$objects, size-matches=$matched)"; FAIL=1; }
  echo "PASS[$1]: exported $objects file-version object(s); matched $matched object at ${SRC_SZ} bytes"
}

echo "== rotation-e2e: ${SIZE_MIB} MiB, ${ROUNDS} rotation(s), vol=${VOL} =="
"$BIN" volume create --name "$VOL" --password-file "$PASSFILE" >/dev/null 2>&1 || { echo "FAIL: create"; exit 1; }
VOL_CREATED=1
head -c "$((SIZE_MIB * 1024 * 1024))" /dev/urandom > "$SRC"
SRC_SHA="$(sha256sum "$SRC" | cut -d' ' -f1)"; SRC_SZ="$(stat -c%s "$SRC")"

# Write the file, then unmount + drain so all blocks are on Telegram.
"$BIN" volume mount "$VOL" "$MNT" --password-file "$PASSFILE" >"$WORK/m.log" 2>&1 &
MOUNT_PID=$!
wait_mounted || { echo "FAIL: initial mount"; exit 1; }
cp "$SRC" "$MNT/f.bin" || { echo "FAIL: initial write"; exit 1; }
"$BIN" volume unmount "$MNT" >/dev/null 2>&1
wait_unmounted || { echo "FAIL: initial unmount"; exit 1; }
wait "$MOUNT_PID" 2>/dev/null || { echo "FAIL: initial mount process exited unsuccessfully"; exit 1; }
verify_object_layout pre-rotation
echo "wrote ${SIZE_MIB} MiB; baseline read-back before rotation:"
readback "pre-rotation"

for r in $(seq 1 "$ROUNDS"); do
  echo "-- rotation $r/$ROUNDS --"
  out="$("$BIN" key rotate "$VOL" --password-file "$PASSFILE" 2>&1)"
  echo "$out" | grep -qiE "rotation complete" || { echo "FAIL[rot$r]: no 'rotation complete' (got: $(echo "$out" | tail -1))"; FAIL=1; }
  echo "$out" | grep -iE "epoch|rotated|complete" | tail -2 | sed 's/^/   /'
  readback "post-rotation-$r"
done

echo "-- authenticated remote cleanup --"
wait_unmounted || { echo "FAIL[cleanup]: volume is still mounted"; FAIL=1; }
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

[ "$FAIL" -eq 0 ] && echo "== rotation-e2e: ALL PASS ==" || echo "== rotation-e2e: FAILURES ABOVE =="
exit "$FAIL"
