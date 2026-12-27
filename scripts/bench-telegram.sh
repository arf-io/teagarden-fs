#!/usr/bin/env bash
#
# TeaGarden Telegram transfer benchmark
# Measures real upload and download throughput to Telegram across a range of file
# sizes, with end-to-end integrity verification, through a mounted volume backed by
# a pool of storage bots.
#
# Methodology (honest):
#   - Upload   = wall time to copy a freshly-generated random file INTO the mount
#                and `sync` it, i.e. encrypt + chunk + upload all blocks to Telegram.
#   - Download = wall time to read the file back AFTER a full unmount/remount, which
#                evicts the local block cache so the read genuinely fetches every
#                block from Telegram (not the 512 MiB on-disk cache).
#   - Integrity= sha256 of the source vs the downloaded copy must match.
#
# Usage:
#   scripts/bench-telegram.sh <volume-name> <mountpoint> <password-file> [sizes...]
# Sizes are given as MiB integers; default: 1 10 50 100 500 1024 2048
#
# Requires the Telegram env (TG_API_ID/HASH, TELEGRAM_BOT_TOKEN_*) to be sourced and
# TEAGARDEN_SESSION_PATH set. Stages source files under $SCRATCH (default /tmp).
#
# Recovery: under a severe Telegram flood-wait a transfer can block in
# uninterruptible kernel sleep with no way to signal it loose. Every transfer
# is bounded by TRANSFER_TIMEOUT (default 600s) — a timeout skips that size
# (logged, not silently dropped) rather than hanging the run. Every unmount
# escalates (normal -> lazy unmount -> kill the mount process) so a stuck
# transfer can't leave the mountpoint wedged for whatever runs next.

set -uo pipefail

VOLUME="${1:?usage: bench-telegram.sh <volume> <mnt> <password-file> [sizes_mib...]}"
MNT="${2:?mountpoint required}"
PASSFILE="${3:?password-file required}"
shift 3
SIZES_MIB=("$@")
if [ "${#SIZES_MIB[@]}" -eq 0 ]; then
    SIZES_MIB=(1 10 50 100 500 1024 2048)
fi

SCRATCH="${SCRATCH:-/tmp}"
RESULTS="${RESULTS:-/tmp/teagarden-bench-results.tsv}"
MOUNT_WAIT="${MOUNT_WAIT:-120}"    # seconds to wait for a mount to come up (6-session auth is slow)
DRAIN_SETTLE="${DRAIN_SETTLE:-5}"  # extra seconds after sync for the upload queue to settle
# A severe Telegram flood-wait can block a `cp` in uninterruptible (D-state)
# kernel sleep indefinitely — no signal, including SIGKILL to the shell, frees
# it; only the FUSE server returning an error (or dying) does. Bound every
# transfer so a throttled run fails that one size cleanly instead of wedging
# the whole script (and, if left running unattended, holding the mountpoint
# busy for anyone else on the box).
TRANSFER_TIMEOUT="${TRANSFER_TIMEOUT:-600}"

# Always tear the mount down on exit (incl. SIGTERM/SIGINT) so a killed run
# never leaves an orphaned mount holding the single-writer volume lock or a
# busy mountpoint. Escalates: normal unmount -> lazy unmount (detaches the
# mountpoint even with an in-flight D-state reader under it) -> kill the
# mount process tree (frees the volume lock; any blocked reader under the
# now-detached mountpoint gets ESHUTDOWN/EIO and unblocks on its own).
force_teardown() {
    teagarden volume unmount "$MNT" >/dev/null 2>&1
    if findmnt "$MNT" >/dev/null 2>&1; then
        fusermount3 -uz "$MNT" >/dev/null 2>&1 || fusermount -uz "$MNT" >/dev/null 2>&1
    fi
    pkill -9 -f "teagarden volume mount.*${VOLUME}" >/dev/null 2>&1
}
cleanup() { force_teardown; }
trap cleanup EXIT INT TERM

now() { date +%s.%N; }
# rate in MiB/s and MiB/min from (mib, seconds), via awk (no bc dependency)
rate() { awk -v m="$1" -v s="$2" 'BEGIN{ if (s<=0) s=0.001; printf "%.2f MiB/s  (%.1f MiB/min)", m/s, m*60/s }'; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN{ printf "%.2f", b-a }'; }

mount_vol() {
    timeout 7200 teagarden volume mount "$VOLUME" "$MNT" --password-file "$PASSFILE" \
        > /tmp/bench-mount.log 2>&1 &
    for _ in $(seq 1 "$MOUNT_WAIT"); do
        findmnt "$MNT" >/dev/null 2>&1 && return 0
        sleep 1
    done
    echo "ERROR: mount did not come up within ${MOUNT_WAIT}s" >&2
    return 1
}

# Unmount with escalation. Returns 0 only once the mountpoint is verifiably
# clear — callers must check this before mounting again, since stacking a
# fresh mount attempt on top of a still-busy one is exactly how a stuck
# transfer turns into orphaned, confusing process state.
unmount_vol() {
    teagarden volume unmount "$MNT" >/dev/null 2>&1 || fusermount3 -u "$MNT" 2>/dev/null
    for _ in $(seq 1 60); do
        findmnt "$MNT" >/dev/null 2>&1 || return 0
        sleep 1
    done
    echo "  unmount did not clear in 60s — escalating (lazy unmount + kill the mount process)" >&2
    force_teardown
    for _ in $(seq 1 30); do
        findmnt "$MNT" >/dev/null 2>&1 || return 0
        sleep 1
    done
    echo "  ERROR: ${MNT} is still busy after escalation — giving up on this size" >&2
    return 1
}

# `cp` bounded by TRANSFER_TIMEOUT. A timeout here means Telegram is
# throttling hard enough that this size isn't completing in a reasonable
# window this run — that's a real result (log it), not a bug to paper over.
timed_cp() {
    if ! timeout "$TRANSFER_TIMEOUT" cp "$1" "$2"; then
        echo "  TIMEOUT after ${TRANSFER_TIMEOUT}s copying $(basename "$1") — likely Telegram flood-wait" >&2
        return 1
    fi
}

printf "size_mib\tupload_s\tupload_mibps\tdownload_s\tdownload_mibps\tintegrity\n" > "$RESULTS"

echo "=== teagarden Telegram benchmark ==="
echo "volume=$VOLUME  mount=$MNT  scratch=$SCRATCH"
echo "sizes (MiB): ${SIZES_MIB[*]}"
echo ""

for MIB in "${SIZES_MIB[@]}"; do
    BYTES=$(( MIB * 1024 * 1024 ))
    SRC="$SCRATCH/bench_src_${MIB}.bin"
    NAME="bench_${MIB}mib.bin"

    echo "---- ${MIB} MiB ----"
    echo "  generating random source..."
    if ! head -c "$BYTES" /dev/urandom > "$SRC" 2>/tmp/bench-gen.err; then
        echo "  SKIP ${MIB} MiB: could not generate source ($(cat /tmp/bench-gen.err))"
        continue
    fi
    SRC_SHA=$(sha256sum "$SRC" | cut -d' ' -f1)

    # ---- UPLOAD ----
    if ! mount_vol; then echo "  SKIP: mount failed"; rm -f "$SRC"; continue; fi
    grep -iE "sessions active" /tmp/bench-mount.log | tail -1 | sed 's/^/  /'

    echo "  uploading..."
    U_START=$(now)
    if ! timed_cp "$SRC" "$MNT/$NAME"; then
        echo "  SKIP ${MIB} MiB: upload did not complete within ${TRANSFER_TIMEOUT}s"
        unmount_vol || true
        rm -f "$SRC"
        continue
    fi
    sync
    sleep "$DRAIN_SETTLE"
    U_END=$(now)
    U_S=$(elapsed "$U_START" "$U_END")

    # full unmount evicts the local cache so the download truly hits Telegram
    if ! unmount_vol; then
        echo "  SKIP ${MIB} MiB: could not cleanly unmount to evict cache for the download leg"
        rm -f "$SRC"
        continue
    fi

    # ---- DOWNLOAD ----
    if ! mount_vol; then echo "  SKIP: remount failed"; rm -f "$SRC"; continue; fi
    echo "  downloading (cache evicted; reading from Telegram)..."
    DST="$SCRATCH/bench_dl_${MIB}.bin"
    D_START=$(now)
    if ! timed_cp "$MNT/$NAME" "$DST"; then
        echo "  SKIP ${MIB} MiB: download did not complete within ${TRANSFER_TIMEOUT}s"
        unmount_vol || true
        rm -f "$SRC" "$DST"
        continue
    fi
    D_END=$(now)
    D_S=$(elapsed "$D_START" "$D_END")
    DL_SHA=$(sha256sum "$DST" | cut -d' ' -f1)

    # cleanup the uploaded test file from the volume + local scratch
    rm -f "$MNT/$NAME"
    unmount_vol || true
    rm -f "$SRC" "$DST"

    if [ "$SRC_SHA" = "$DL_SHA" ]; then INTEG="OK"; else INTEG="MISMATCH"; fi
    U_RATE=$(awk -v m="$MIB" -v s="$U_S" 'BEGIN{printf "%.2f", m/(s>0?s:0.001)}')
    D_RATE=$(awk -v m="$MIB" -v s="$D_S" 'BEGIN{printf "%.2f", m/(s>0?s:0.001)}')

    printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$MIB" "$U_S" "$U_RATE" "$D_S" "$D_RATE" "$INTEG" >> "$RESULTS"
    echo "  UPLOAD   ${U_S}s  → $(rate "$MIB" "$U_S")"
    echo "  DOWNLOAD ${D_S}s  → $(rate "$MIB" "$D_S")"
    echo "  INTEGRITY: $INTEG"
    echo ""
done

echo "=== results ($RESULTS) ==="
column -t -s$'\t' "$RESULTS"
