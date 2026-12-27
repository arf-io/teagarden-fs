#!/usr/bin/env bash
#
# TeaGarden Telegram benchmark — two-mount variant.
#
# Identical methodology to bench-telegram.sh (upload INTO the mount + sync;
# download AFTER a cache-evicting unmount/remount; sha256 integrity), but it
# performs the whole ladder with only TWO mounts instead of two-per-size:
#
#   mount -> upload every size -> unmount (evict) -> remount -> download every size
#
# Re-authenticating the 5-bot pool on every size triggers Telegram flood-waits
# after ~3-4 rapid cycles; two mounts total stays well under that threshold.
#
# Usage: bench-telegram-2phase.sh <volume> <mnt> <password-file> [sizes_mib...]

set -uo pipefail

VOLUME="${1:?usage: <volume> <mnt> <password-file> [sizes_mib...]}"
MNT="${2:?mountpoint required}"
PASSFILE="${3:?password-file required}"
shift 3
SIZES_MIB=("$@")
[ "${#SIZES_MIB[@]}" -gt 0 ] || SIZES_MIB=(1 10 50 100 500 1024 2048)

SCRATCH="${SCRATCH:-/tmp}"
RESULTS="${RESULTS:-/tmp/teagarden-bench-2phase.tsv}"
MOUNT_WAIT="${MOUNT_WAIT:-300}"
SETTLE="${SETTLE:-3}"

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN{printf "%.2f", b-a}'; }
rate() { awk -v m="$1" -v s="$2" 'BEGIN{ if (s<=0) s=0.001; printf "%.2f", m/s }'; }

cleanup() { teagarden volume unmount "$MNT" >/dev/null 2>&1; fusermount3 -u "$MNT" 2>/dev/null; pkill -9 -x teagarden 2>/dev/null; }
trap cleanup EXIT INT TERM

mount_vol() {
    timeout 7200 teagarden volume mount "$VOLUME" "$MNT" --password-file "$PASSFILE" > /tmp/bench2-mount.log 2>&1 &
    for _ in $(seq 1 "$MOUNT_WAIT"); do findmnt "$MNT" >/dev/null 2>&1 && return 0; sleep 1; done
    echo "ERROR: mount did not come up within ${MOUNT_WAIT}s" >&2; return 1
}
unmount_vol() {
    teagarden volume unmount "$MNT" >/dev/null 2>&1 || fusermount3 -u "$MNT" 2>/dev/null
    for _ in $(seq 1 90); do findmnt "$MNT" >/dev/null 2>&1 || return 0; sleep 1; done; return 1
}

declare -A USEC DSEC SHA INTEG
mkdir -p "$MNT"

echo "=== teagarden 2-phase benchmark ==="
echo "volume=$VOLUME  sizes(MiB)=${SIZES_MIB[*]}  mount_wait=${MOUNT_WAIT}s"

# Pre-generate sources + record their hashes.
for MIB in "${SIZES_MIB[@]}"; do
    head -c "$((MIB*1024*1024))" /dev/urandom > "$SCRATCH/b2_src_${MIB}.bin"
    SHA[$MIB]=$(sha256sum "$SCRATCH/b2_src_${MIB}.bin" | cut -d' ' -f1)
done

# ---- PHASE 1: upload everything in one mount ----
echo "-- phase 1: upload --"
mount_vol || { echo "FATAL: initial mount failed"; exit 1; }
grep -iE "sessions active" /tmp/bench2-mount.log | tail -1 | sed 's/^/  /'
for MIB in "${SIZES_MIB[@]}"; do
    s=$(now); cp "$SCRATCH/b2_src_${MIB}.bin" "$MNT/b2_${MIB}.bin"; sync; sleep "$SETTLE"; e=$(now)
    USEC[$MIB]=$(elapsed "$s" "$e")
    echo "  up ${MIB}MiB: ${USEC[$MIB]}s ($(rate "$MIB" "${USEC[$MIB]}") MiB/s)"
done
unmount_vol

# ---- PHASE 2: download everything in one remount (cache evicted) ----
echo "-- phase 2: download (cache evicted) --"
mount_vol || { echo "FATAL: remount failed"; exit 1; }
for MIB in "${SIZES_MIB[@]}"; do
    s=$(now); cp "$MNT/b2_${MIB}.bin" "$SCRATCH/b2_dl_${MIB}.bin"; e=$(now)
    DSEC[$MIB]=$(elapsed "$s" "$e")
    dlsha=$(sha256sum "$SCRATCH/b2_dl_${MIB}.bin" | cut -d' ' -f1)
    [ "$dlsha" = "${SHA[$MIB]}" ] && INTEG[$MIB]=OK || INTEG[$MIB]=MISMATCH
    echo "  dn ${MIB}MiB: ${DSEC[$MIB]}s ($(rate "$MIB" "${DSEC[$MIB]}") MiB/s) ${INTEG[$MIB]}"
    rm -f "$MNT/b2_${MIB}.bin" "$SCRATCH/b2_dl_${MIB}.bin" "$SCRATCH/b2_src_${MIB}.bin"
done
unmount_vol

printf "size_mib\tupload_s\tupload_mibps\tdownload_s\tdownload_mibps\tintegrity\n" > "$RESULTS"
for MIB in "${SIZES_MIB[@]}"; do
    printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$MIB" "${USEC[$MIB]:-NA}" "$(rate "$MIB" "${USEC[$MIB]:-0}")" \
        "${DSEC[$MIB]:-NA}" "$(rate "$MIB" "${DSEC[$MIB]:-0}")" "${INTEG[$MIB]:-NA}" >> "$RESULTS"
done
echo "=== results ($RESULTS) ==="
column -t -s$'\t' "$RESULTS"
