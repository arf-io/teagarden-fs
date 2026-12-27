#!/bin/sh
#
# TeaGarden -- cross-machine volume access test
#
# Verifies that multiple machines can read and write through the same
# TeaGarden volume by exchanging UUID sentinel files.
#
# Modes:
#   write   -- writes N sentinel files into MOUNTPOINT, prints each filename
#              and expected SHA256 to stdout (one line per file, TSV)
#   verify  -- reads a sentinel list produced by "write", checks SHA256 of
#              each file, reports pass/fail per file and an overall exit code
#
# Usage:
#   # On machine A (writer):
#   MOUNTPOINT=/mnt/teagarden \
#     ./scripts/bench/cross-machine-test.sh write [N] > sentinels.tsv
#
#   # On machine B (verifier) -- share sentinels.tsv out-of-band:
#   MOUNTPOINT=/mnt/teagarden \
#     ./scripts/bench/cross-machine-test.sh verify sentinels.tsv
#
# Environment:
#   MOUNTPOINT  (required)  Path to the already-mounted TeaGarden volume
#   N           (optional)  Number of sentinel files to write (default: 5)
#
# Output (write mode, one line per sentinel, tab-separated):
#   <filename_on_volume>\t<expected_sha256>\t<uuid>
#
# Exit codes:
#   0  -- all sentinels verified successfully (verify mode) / write succeeded
#   1  -- one or more sentinels failed verification or write error

set -e

: "${MOUNTPOINT:?ERROR: MOUNTPOINT env var is required}"
MODE="${1:-}"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

log() { printf '[cross-machine] %s\n' "$*" >&2; }

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        printf 'NOHASH'
    fi
}

gen_uuid() {
    if [ -r /proc/sys/kernel/random/uuid ]; then
        cat /proc/sys/kernel/random/uuid
    else
        # Portable fallback: hex from /dev/urandom
        _a="$(od -An -N4  -tx1 /dev/urandom | tr -d ' \n')"
        _b="$(od -An -N2  -tx1 /dev/urandom | tr -d ' \n')"
        _c="$(od -An -N2  -tx1 /dev/urandom | tr -d ' \n')"
        _d="$(od -An -N2  -tx1 /dev/urandom | tr -d ' \n')"
        _e="$(od -An -N6  -tx1 /dev/urandom | tr -d ' \n')"
        printf '%s-%s-%s-%s-%s' "$_a" "$_b" "$_c" "$_d" "$_e"
    fi
}

# ---------------------------------------------------------------------------
# Mode: write
# ---------------------------------------------------------------------------

do_write() {
    _n="${2:-5}"

    if [ ! -d "$MOUNTPOINT" ]; then
        log "ERROR: MOUNTPOINT '$MOUNTPOINT' does not exist or is not a directory"
        exit 1
    fi

    _sentinel_dir="${MOUNTPOINT}/.cross-machine-test"
    mkdir -p "$_sentinel_dir"

    _written=0
    while [ "$_written" -lt "$_n" ]; do
        _uuid="$(gen_uuid)"
        _filename="sentinel-${_uuid}"
        _filepath="${_sentinel_dir}/${_filename}"

        # File content: the UUID itself followed by a newline
        printf '%s\n' "$_uuid" > "$_filepath"
        _hash="$(sha256_file "$_filepath")"

        # Print TSV record to stdout so the caller can capture it
        printf '%s\t%s\t%s\n' "$_filepath" "$_hash" "$_uuid"
        log "Wrote sentinel: $_filepath (sha256=$_hash)"

        _written=$(( _written + 1 ))
    done

    log "Wrote $_written sentinel file(s) to $_sentinel_dir"
}

# ---------------------------------------------------------------------------
# Mode: verify
# ---------------------------------------------------------------------------

do_verify() {
    _tsv_file="${2:-}"

    if [ -z "$_tsv_file" ]; then
        log "ERROR: verify mode requires a sentinel TSV file as argument"
        log "Usage: $0 verify <sentinels.tsv>"
        exit 1
    fi

    if [ ! -f "$_tsv_file" ]; then
        log "ERROR: sentinel file '$_tsv_file' not found"
        exit 1
    fi

    _pass=0
    _fail=0

    while IFS="	" read -r _filepath _expected_hash _uuid; do
        # Skip blank lines and comments
        case "$_filepath" in
            ''|\#*) continue ;;
        esac

        if [ ! -f "$_filepath" ]; then
            log "FAIL  missing  $_filepath"
            _fail=$(( _fail + 1 ))
            continue
        fi

        # Verify content matches the UUID
        _content="$(cat "$_filepath")"
        if [ "$_content" != "$_uuid" ]; then
            log "FAIL  content_mismatch  $_filepath  (got='$_content' want='$_uuid')"
            _fail=$(( _fail + 1 ))
            continue
        fi

        # Verify SHA256
        _actual_hash="$(sha256_file "$_filepath")"
        if [ "$_actual_hash" = "NOHASH" ]; then
            log "WARN  no_sha256_tool  $_filepath  (content ok, hash skipped)"
            _pass=$(( _pass + 1 ))
        elif [ "$_actual_hash" = "$_expected_hash" ]; then
            log "PASS  $_filepath  sha256=$_actual_hash"
            _pass=$(( _pass + 1 ))
        else
            log "FAIL  sha256_mismatch  $_filepath  (got=$_actual_hash want=$_expected_hash)"
            _fail=$(( _fail + 1 ))
        fi
    done < "$_tsv_file"

    log "Results: $_pass passed, $_fail failed"

    if [ "$_fail" -gt 0 ]; then
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

case "$MODE" in
    write)
        do_write "$@"
        ;;
    verify)
        do_verify "$@"
        ;;
    *)
        printf 'Usage: %s <write [N] | verify <sentinels.tsv>>\n' "$0" >&2
        printf '\n' >&2
        printf 'Environment:\n' >&2
        printf '  MOUNTPOINT  (required) path to mounted teagarden volume\n' >&2
        printf '\n' >&2
        printf 'Examples:\n' >&2
        printf '  # Machine A -- write 3 sentinels:\n' >&2
        printf '  MOUNTPOINT=/mnt/teagarden %s write 3 > sentinels.tsv\n' "$0" >&2
        printf '\n' >&2
        printf '  # Machine B -- verify them:\n' >&2
        printf '  MOUNTPOINT=/mnt/teagarden %s verify sentinels.tsv\n' "$0" >&2
        exit 1
        ;;
esac
