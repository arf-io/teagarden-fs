#!/bin/sh
#
# teagarden -- NFS mount benchmark
#
# Mirrors bench-fuse.sh but targets an NFS-mounted teagarden volume.
# Exercises sequential writes, parallel writes, random reads, random
# mutations, and correctness checks via the NFS mount path.
#
# Usage:
#   NFS_MOUNTPOINT=/mnt/teagarden-nfs ./scripts/bench/bench-nfs.sh
#
# Environment:
#   NFS_MOUNTPOINT  (required)  Path to the already-mounted NFS export
#   OUTPUT_DIR      (optional)  Directory for result files  [/tmp/teagarden-bench-results]
#   LABEL           (optional)  Tag for output filenames    [hostname]
#   BENCH_LOOPS     (optional)  Rounds before exit (0 = forever) [0]

set -e

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

: "${NFS_MOUNTPOINT:?ERROR: NFS_MOUNTPOINT env var is required}"
: "${OUTPUT_DIR:=/tmp/teagarden-bench-results}"
: "${LABEL:=$(hostname 2>/dev/null || echo host)}"
: "${BENCH_LOOPS:=0}"

JSONL_FILE="${OUTPUT_DIR}/${LABEL}-nfs.jsonl"
WORKDIR="${NFS_MOUNTPOINT}/.bench-nfs-$$"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

log() { printf '[bench-nfs] %s\n' "$*" >&2; }

now_ms() {
    _ts="$(date +%s%3N 2>/dev/null)"
    case "$_ts" in
        *[!0-9]*) printf '%s000' "$(date +%s)" ;;
        *)        printf '%s' "$_ts" ;;
    esac
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        printf 'NOHASH'
    fi
}

emit() {
    _test="$1"; _bytes="$2"; _elapsed="$3"; _ok="$4"
    _kbps=$(( (_bytes / 1024) * 1000 / (_elapsed + 1) ))
    printf '{"ts":%s,"test":"%s","bytes":%s,"elapsed_ms":%s,"throughput_kbps":%s,"ok":%s}\n' \
        "$(now_ms)" "$_test" "$_bytes" "$_elapsed" "$_kbps" "$_ok" \
        >> "$JSONL_FILE"
}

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
    rm -rf "$WORKDIR" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

if [ ! -d "$NFS_MOUNTPOINT" ]; then
    log "ERROR: NFS_MOUNTPOINT '$NFS_MOUNTPOINT' does not exist or is not a directory"
    exit 1
fi

mkdir -p "$OUTPUT_DIR"
mkdir -p "$WORKDIR"

log "Starting NFS benchmark loop"
log "  NFS_MOUNTPOINT : $NFS_MOUNTPOINT"
log "  OUTPUT_DIR     : $OUTPUT_DIR"
log "  LABEL          : $LABEL"
log "  JSONL          : $JSONL_FILE"

# ---------------------------------------------------------------------------
# Test functions
# ---------------------------------------------------------------------------

test_sequential_uploads() {
    for _bytes in 4096 65536 524288 1048576 4194304 16777216; do
        _label="nfs_upload_$(( _bytes / 1024 ))kb"
        _dest="${WORKDIR}/seq_${_bytes}"
        write_dd "$_dest" "$_bytes" 1
        emit "$_label" "$_bytes" "$_elapsed_ms" "true"
        rm -f "$_dest"
    done
}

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
        for _pid in $_pids; do wait "$_pid" 2>/dev/null || true; done
        _t1=$(now_ms)
        _elapsed_ms=$(( _t1 - _t0 ))
        _total_bytes=$(( _nproc * 4 * 1048576 ))
        emit "nfs_parallel_upload_${_nproc}x" "$_total_bytes" "$_elapsed_ms" "true"
        rm -f "${WORKDIR}"/par_${_nproc}_*
    done
}

test_random_reads() {
    _ref="${WORKDIR}/randread_ref"
    dd if=/dev/urandom of="$_ref" bs=1048576 count=16 2>/dev/null
    _filesize=$(( 16 * 1048576 ))

    for _chunksize in 4096 65536 524288; do
        _maxblocks=$(( (_filesize - _chunksize) / _chunksize ))
        if [ "$_maxblocks" -le 0 ]; then _maxblocks=1; fi
        _block=$(( ($$ + _chunksize) % _maxblocks ))

        _t0=$(now_ms)
        dd if="$_ref" of=/dev/null bs="$_chunksize" count=1 \
            skip=$(( _block )) 2>/dev/null
        _t1=$(now_ms)
        _elapsed_ms=$(( _t1 - _t0 ))
        emit "nfs_randread_$(( _chunksize / 1024 ))kb" "$_chunksize" "$_elapsed_ms" "true"
    done
    rm -f "$_ref"
}

test_random_mutations() {
    _target="${WORKDIR}/mutation_test"
    dd if=/dev/urandom of="$_target" bs=1048576 count=4 2>/dev/null
    _src_hash=$(sha256_file "$_target")

    _t0=$(now_ms)
    dd if=/dev/urandom of="$_target" bs=65536 count=1 seek=32 conv=notrunc 2>/dev/null
    _t1=$(now_ms)
    _elapsed_ms=$(( _t1 - _t0 ))

    _new_hash=$(sha256_file "$_target")
    if [ "$_new_hash" != "$_src_hash" ] && [ "$_new_hash" != "NOHASH" ]; then
        emit "nfs_random_mutation" "65536" "$_elapsed_ms" "true"
    else
        emit "nfs_random_mutation" "65536" "$_elapsed_ms" "false"
    fi
    rm -f "$_target"
}

test_correctness() {
    _tmpdata=$(mktemp)
    _dest="${WORKDIR}/correctness_check"
    dd if=/dev/urandom of="$_tmpdata" bs=512 count=1024 2>/dev/null
    _expected=$(sha256_file "$_tmpdata")

    _t0=$(now_ms)
    cp "$_tmpdata" "$_dest"
    _actual=$(sha256_file "$_dest")
    _t1=$(now_ms)
    _elapsed_ms=$(( _t1 - _t0 ))

    rm -f "$_tmpdata" "$_dest"

    if [ "$_actual" = "$_expected" ] && [ "$_expected" != "NOHASH" ]; then
        emit "nfs_correctness" "524288" "$_elapsed_ms" "true"
    else
        emit "nfs_correctness" "524288" "$_elapsed_ms" "false"
    fi
}

test_cross_machine_sentinel() {
    if [ -r /proc/sys/kernel/random/uuid ]; then
        _uuid="$(cat /proc/sys/kernel/random/uuid)"
    else
        _uuid="$(date +%s)-$$-$(od -An -N4 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' || echo 'norand')"
    fi

    _sentinel_path="${WORKDIR}/sentinel-${_uuid}"
    printf '%s\n' "$_uuid" > "$_sentinel_path"
    _hash=$(sha256_file "$_sentinel_path")

    _t0=$(now_ms)
    _read_uuid=$(cat "$_sentinel_path")
    _t1=$(now_ms)
    _elapsed_ms=$(( _t1 - _t0 ))

    if [ "$_read_uuid" = "$_uuid" ]; then
        emit "nfs_cross_machine_sentinel" "$(printf '%s' "$_uuid" | wc -c)" "$_elapsed_ms" "true"
    else
        emit "nfs_cross_machine_sentinel" "0" "$_elapsed_ms" "false"
    fi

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
