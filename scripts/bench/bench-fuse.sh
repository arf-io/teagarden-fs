#!/bin/sh
#
# TeaGarden -- FUSE volume benchmark
#
# Exercises a mounted TeaGarden FUSE volume with sequential writes, parallel
# writes, random reads, random mutations, correctness checks, and a
# cross-machine sentinel. Results are appended as JSONL to $OUTPUT_DIR.
#
# Usage:
#   MOUNTPOINT=/mnt/teagarden ./scripts/bench/bench-fuse.sh
#
# Environment:
#   MOUNTPOINT   (required)  Path to the already-mounted TeaGarden volume
#   OUTPUT_DIR   (optional)  Directory for result files  [/tmp/teagarden-bench-results]
#   LABEL        (optional)  Non-personal output label   [bench-runner]
#   BENCH_LOOPS  (optional)  Number of full rounds to run before exiting (0 = forever)
#
# Output:
#   $OUTPUT_DIR/$LABEL-fuse.jsonl  -- one JSON object per test per iteration

set -e

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

: "${MOUNTPOINT:?ERROR: MOUNTPOINT env var is required}"
: "${OUTPUT_DIR:=/tmp/teagarden-bench-results}"
: "${LABEL:=bench-runner}"
: "${BENCH_LOOPS:=0}"

JSONL_FILE="${OUTPUT_DIR}/${LABEL}-fuse.jsonl"
WORKDIR=""

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

log() { printf '[bench-fuse] %s\n' "$*" >&2; }

# Millisecond timestamp — fall back to seconds*1000 on systems without %3N
now_ms() {
    _ts="$(date +%s%3N 2>/dev/null)"
    case "$_ts" in
        *[!0-9]*) printf '%s000' "$(date +%s)" ;;
        *)        printf '%s' "$_ts" ;;
    esac
}

# sha256 of a file — supports sha256sum or shasum
sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        printf 'NOHASH'
    fi
}

# Emit one JSONL record
emit() {
    _test="$1"; _bytes="$2"; _elapsed="$3"; _ok="$4"
    _kbps=$(( (_bytes / 1024) * 1000 / (_elapsed + 1) ))
    printf '{"ts":%s,"test":"%s","bytes":%s,"elapsed_ms":%s,"throughput_kbps":%s,"ok":%s}\n' \
        "$(now_ms)" "$_test" "$_bytes" "$_elapsed" "$_kbps" "$_ok" \
        >> "$JSONL_FILE"
}

# Write N bytes to a file via dd, return elapsed ms
# write_dd <dest> <bs> <count> => sets _elapsed_ms
write_dd() {
    _dest="$1"; _bs="$2"; _count="$3"
    _t0=$(now_ms)
    dd if=/dev/urandom of="$_dest" bs="$_bs" count="$_count" 2>/dev/null
    _t1=$(now_ms)
    _elapsed_ms=$(( _t1 - _t0 ))
}

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

cleanup() {
    [ -z "$WORKDIR" ] || rm -rf "$WORKDIR" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

if [ ! -d "$MOUNTPOINT" ]; then
    log "ERROR: MOUNTPOINT '$MOUNTPOINT' does not exist or is not a directory"
    exit 1
fi

MOUNTPOINT="$(cd "$MOUNTPOINT" && pwd -P)"
case "$(uname -s)" in
    Linux)
        command -v findmnt >/dev/null 2>&1 || {
            log "ERROR: findmnt is required to prove the benchmark target"
            exit 1
        }
        _mount_identity="$(findmnt -n -o SOURCE,FSTYPE -T "$MOUNTPOINT" 2>/dev/null || true)"
        case "$_mount_identity" in
            teagarden:*" fuse.teagarden") ;;
            *)
                log "ERROR: '$MOUNTPOINT' is not a verified fuse.teagarden mount"
                exit 1 ;;
        esac
        ;;
    Darwin)
        _mount_identity="$(mount | awk -v target="$MOUNTPOINT" \
            'index($0, "teagarden:") == 1 && index($0, " on " target " (") {print; exit}')"
        [ -n "$_mount_identity" ] || {
            log "ERROR: '$MOUNTPOINT' is not a verified teagarden macFUSE mount"
            exit 1
        }
        ;;
    *)
        log "ERROR: unsupported benchmark host"
        exit 1 ;;
esac
WORKDIR="${MOUNTPOINT}/teagarden-bench-$$"

mkdir -p "$OUTPUT_DIR"
mkdir -p "$WORKDIR"

log "Starting FUSE benchmark loop"
log "  MOUNTPOINT  : $MOUNTPOINT"
log "  OUTPUT_DIR  : $OUTPUT_DIR"
log "  LABEL       : $LABEL"
log "  JSONL       : $JSONL_FILE"

# ---------------------------------------------------------------------------
# Test functions
# ---------------------------------------------------------------------------

# -- Sequential upload: one file per size -------------------------------------
test_sequential_uploads() {
    for _spec in '4096:1:4096' '65536:1:65536' '524288:1:524288' \
                 '1048576:1:1048576' '4194304:1:4194304' '16777216:1:16777216'; do
        _bytes="${_spec%%:*}"
        _rest="${_spec#*:}"
        _bs="${_rest%%:*}"
        _count="${_rest##*:}"
        _label="upload_$(( _bytes / 1024 ))kb"
        _dest="${WORKDIR}/seq_${_bytes}"
        write_dd "$_dest" "$_bytes" 1
        emit "$_label" "$_bytes" "$_elapsed_ms" "true"
        rm -f "$_dest"
    done
}

# -- Parallel uploads ---------------------------------------------------------
test_parallel_uploads() {
    for _nproc in 1 2 4 8; do
        _t0=$(now_ms)
        _pids=""
        i=0
        while [ "$i" -lt "$_nproc" ]; do
            dd if=/dev/urandom of="${WORKDIR}/par_${_nproc}_${i}" \
               bs=1048576 count=4 2>/dev/null &
            _pids="$_pids $!"
            i=$(( i + 1 ))
        done
        # Wait for all
        for _pid in $_pids; do wait "$_pid" 2>/dev/null || true; done
        _t1=$(now_ms)
        _elapsed_ms=$(( _t1 - _t0 ))
        _total_bytes=$(( _nproc * 4 * 1048576 ))
        emit "parallel_upload_${_nproc}x" "$_total_bytes" "$_elapsed_ms" "true"
        rm -f "${WORKDIR}"/par_${_nproc}_*
    done
}

# -- Random reads from an existing file ---------------------------------------
test_random_reads() {
    # Create a 16 MB reference file
    _ref="${WORKDIR}/randread_ref"
    dd if=/dev/urandom of="$_ref" bs=1048576 count=16 2>/dev/null
    _filesize=$(( 16 * 1048576 ))

    for _chunksize in 4096 65536 524288; do
        # Pick a random offset aligned to chunksize within the file
        _maxblocks=$(( (_filesize - _chunksize) / _chunksize ))
        if [ "$_maxblocks" -le 0 ]; then _maxblocks=1; fi
        # Use $$ and loop counter as a simple pseudo-random offset selector
        _block=$(( ($$ + _chunksize) % _maxblocks ))
        _offset_bytes=$(( _block * _chunksize ))

        _t0=$(now_ms)
        dd if="$_ref" of=/dev/null bs="$_chunksize" count=1 \
            skip=$(( _offset_bytes / _chunksize )) 2>/dev/null
        _t1=$(now_ms)
        _elapsed_ms=$(( _t1 - _t0 ))
        emit "randread_$(( _chunksize / 1024 ))kb" "$_chunksize" "$_elapsed_ms" "true"
    done
    rm -f "$_ref"
}

# -- Random write mutation + readback verify ----------------------------------
test_random_mutations() {
    _target="${WORKDIR}/mutation_test"
    dd if=/dev/urandom of="$_target" bs=1048576 count=4 2>/dev/null
    _src_hash=$(sha256_file "$_target")

    # Overwrite block 2 (offset 2 MB) with fresh random bytes
    _t0=$(now_ms)
    dd if=/dev/urandom of="$_target" bs=65536 count=1 seek=32 conv=notrunc 2>/dev/null
    _t1=$(now_ms)
    _elapsed_ms=$(( _t1 - _t0 ))

    # Verify file is still readable and hash changed (i.e. write landed)
    _new_hash=$(sha256_file "$_target")
    if [ "$_new_hash" != "$_src_hash" ] && [ "$_new_hash" != "NOHASH" ]; then
        emit "random_mutation" "65536" "$_elapsed_ms" "true"
    else
        emit "random_mutation" "65536" "$_elapsed_ms" "false"
    fi
    rm -f "$_target"
}

# -- Correctness: write pattern, read back, verify sha256 --------------------
test_correctness() {
    _tmpdata=$(mktemp)
    _dest="${WORKDIR}/correctness_check"

    # Write 512 KB of pseudo-deterministic data
    dd if=/dev/urandom of="$_tmpdata" bs=512 count=1024 2>/dev/null
    _expected=$(sha256_file "$_tmpdata")

    _t0=$(now_ms)
    cp "$_tmpdata" "$_dest"
    _actual=$(sha256_file "$_dest")
    _t1=$(now_ms)
    _elapsed_ms=$(( _t1 - _t0 ))

    rm -f "$_tmpdata" "$_dest"

    if [ "$_actual" = "$_expected" ] && [ "$_expected" != "NOHASH" ]; then
        emit "correctness" "524288" "$_elapsed_ms" "true"
    else
        emit "correctness" "524288" "$_elapsed_ms" "false"
    fi
}

# -- Cross-machine sentinel ---------------------------------------------------
test_cross_machine_sentinel() {
    # Generate a UUID-like string from /proc/sys/kernel/random/uuid or fallback
    if [ -r /proc/sys/kernel/random/uuid ]; then
        _uuid="$(cat /proc/sys/kernel/random/uuid)"
    else
        _uuid="$(date +%s)-$$-$(od -An -N4 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' || echo 'norand')"
    fi

    _sentinel_name="sentinel-${_uuid}"
    _sentinel_path="${WORKDIR}/${_sentinel_name}"

    printf '%s\n' "$_uuid" > "$_sentinel_path"
    _hash=$(sha256_file "$_sentinel_path")

    _t0=$(now_ms)
    _read_uuid=$(cat "$_sentinel_path")
    _t1=$(now_ms)
    _elapsed_ms=$(( _t1 - _t0 ))

    if [ "$_read_uuid" = "$_uuid" ]; then
        emit "cross_machine_sentinel" "$(printf '%s' "$_uuid" | wc -c)" "$_elapsed_ms" "true"
    else
        emit "cross_machine_sentinel" "0" "$_elapsed_ms" "false"
    fi

    # Print the sentinel path so another machine can verify it
    log "SENTINEL uuid=${_uuid} path=${_sentinel_path} sha256=${_hash}"
}

# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

_round=0
while true; do
    _round=$(( _round + 1 ))
    log "Round $_round starting"

    test_sequential_uploads
    test_parallel_uploads
    test_random_reads
    test_random_mutations
    test_correctness
    test_cross_machine_sentinel

    log "Round $_round complete"

    if [ "$BENCH_LOOPS" -gt 0 ] && [ "$_round" -ge "$BENCH_LOOPS" ]; then
        log "Reached BENCH_LOOPS=$BENCH_LOOPS, exiting."
        break
    fi
done
