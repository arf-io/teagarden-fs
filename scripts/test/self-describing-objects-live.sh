#!/usr/bin/env bash
# Live single-object TGFV v2 acceptance test. Uses one disposable Telegram topic.
set -euo pipefail

BIN="${TEAGARDEN_BIN:-}"
PASSFILE="${PASSFILE:-}"
[[ -n "$BIN" && -x "$BIN" ]] || { echo "set TEAGARDEN_BIN to an executable" >&2; exit 2; }
[[ -n "$PASSFILE" && -f "$PASSFILE" ]] || { echo "set PASSFILE to the test volume password file" >&2; exit 2; }
for tool in dd cmp sha256sum findmnt fusermount3; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done

WORK="$(mktemp -d)"
export TEAGARDEN_VOLUMES_DIR="$WORK/volumes"
MNT="$WORK/mnt"
SRC="$WORK/source.bin"
VOL="sdo-live-$(date +%s)-$$"
CREATED=0
MOUNTED=0
KEEP_WORK=0
mkdir -p "$TEAGARDEN_VOLUMES_DIR" "$MNT"
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

unmount_if_needed() {
  if [[ "$MOUNTED" == 1 ]]; then
    "$BIN" volume unmount "$MNT" || return 1
    MOUNTED=0
    ! findmnt -n "$MNT" >/dev/null
  fi
}
cleanup() {
  local status=$?
  set +e
  unmount_if_needed || status=1
  if [[ "$CREATED" == 1 ]]; then
    log "deleting disposable Telegram topic for $VOL"
    if ! "$BIN" volume delete "$VOL" --password-file "$PASSFILE" --force; then
      echo "FAILED to delete the disposable volume/topic. Temporary state retained at $WORK" >&2
      echo "Retry with: TEAGARDEN_VOLUMES_DIR=$TEAGARDEN_VOLUMES_DIR $BIN volume delete '$VOL' --password-file '$PASSFILE' --force" >&2
      KEEP_WORK=1
      status=1
    fi
  fi
  if [[ "$KEEP_WORK" == 0 ]]; then rm -rf "$WORK"; fi
  exit "$status"
}
trap cleanup EXIT INT TERM

"$BIN" auth status | grep -qi "not authenticated" && {
  echo "A logged-in Telegram user session is required; run teagarden auth login first." >&2
  exit 2
}
log "creating disposable volume $VOL"
"$BIN" volume create --name "$VOL" --password-file "$PASSFILE"
CREATED=1

# A disposable randomized source exercises the large-object upload path.
dd if=/dev/urandom of="$SRC" bs=1M count=64 status=none
log "mounting and uploading one 64 MiB file object through the user session"
"$BIN" volume mount "$VOL" "$MNT" --password-file "$PASSFILE" --daemonize
MOUNTED=1
findmnt -n "$MNT" >/dev/null
cp "$SRC" "$MNT/large.bin"
unmount_if_needed

# Force the following middle read to come from Telegram through upload.getFile ranges.
VDIR="$(find "$TEAGARDEN_VOLUMES_DIR" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
[[ -n "$VDIR" ]] || { echo "volume directory was not created" >&2; exit 1; }
rm -rf "$VDIR/cache"
mkdir -p "$VDIR/cache"
"$BIN" volume mount "$VOL" "$MNT" --password-file "$PASSFILE" --daemonize
MOUNTED=1
findmnt -n "$MNT" >/dev/null
dd if="$MNT/large.bin" of="$WORK/middle.remote" bs=1M skip=31 count=1 status=none
dd if="$SRC" of="$WORK/middle.local" bs=1M skip=31 count=1 status=none
cmp "$WORK/middle.local" "$WORK/middle.remote"
log "middle 1 MiB range matched source bytes"
unmount_if_needed

RAW="$WORK/raw"
"$BIN" volume export-objects "$VOL" --out "$RAW" --password-file "$PASSFILE"
mapfile -t FILE_OBJECTS < <(find "$RAW" -maxdepth 1 -type f -name 'file-*.tgf' -print)
[[ "${#FILE_OBJECTS[@]}" -ge 1 ]] || {
  echo "expected a TGFV document for the saved file; found none" >&2
  exit 1
}
LARGE_OBJECTS=()
for object in "${FILE_OBJECTS[@]}"; do
  [[ "$(stat -c %s "$object")" -gt $((50 * 1024 * 1024)) ]] && LARGE_OBJECTS+=("$object")
done
[[ "${#LARGE_OBJECTS[@]}" -eq 1 ]] || {
  echo "expected exactly one TGFV document above 50 MiB for the 64 MiB file; found ${#LARGE_OBJECTS[@]}" >&2
  exit 1
}

DECRYPTED="$WORK/decrypted"
"$BIN" decrypt "$RAW" --password-file "$PASSFILE" --out "$DECRYPTED"
cmp "$SRC" "$DECRYPTED/large.bin"
[[ "$(sha256sum "$SRC" | cut -d' ' -f1)" == "$(sha256sum "$DECRYPTED/large.bin" | cut -d' ' -f1)" ]]
log "single >50 MiB TGFV object downloaded, ranged-read, decrypted, and byte-verified"
