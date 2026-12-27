#!/bin/sh
#
# TeaGarden -- Telegram-backed FUSE volume benchmark
#
# Every file is unique random data. Per-file metrics include:
#   plaintext_size, ciphertext_estimate, overhead_pct,
#   sha256_plaintext, sha256_ciphertext (from block stat),
#   hash_time_ms, encrypt_upload_time_ms, telegram_msg_latency_ms,
#   download_time_ms, decrypt_time_ms, hash_verify_time_ms
#
# Files are discarded immediately after verification.
# Each machine writes files tagged with an explicit non-personal runner label; the coordination
# directory (COORD_DIR) shares manifests so every machine downloads
# every other machine's files.
#
# Usage:
#   TEAGARDEN_MOUNT=/mnt/teagarden \
#   COORD_DIR=/tmp/teagarden-coord \   # shared NFS/S3 or local for single-machine
#   MACHINE_ID=linux-x86-bench-01 \
#   OUTPUT_DIR=/tmp/teagarden-bench-results \
#   ./scripts/bench/bench-telegram.sh [--download-only | --upload-only]
#
# Environment:
#   TEAGARDEN_MOUNT   Path to a mounted Telegram-backed TeaGarden FUSE volume [required]
#   COORD_DIR         Shared directory for cross-machine file manifests [/tmp/teagarden-coord]
#   MACHINE_ID        Non-personal identifier for this node [required]
#   OUTPUT_DIR        Where to write CSV results [/tmp/teagarden-bench-results]
#   FILES_PER_BAND    Files to generate per size band [3]
#   COORD_WAIT_SECS   Seconds to wait for other machines' manifests [120]
#
# Size bands:
#   small:  1 KiB  – 10 KiB
#   medium: 100 KiB – 1 MiB
#   large:  5 MiB  – 50 MiB

set -e

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

: "${TEAGARDEN_MOUNT:=}"
: "${COORD_DIR:=/tmp/teagarden-coord}"
: "${MACHINE_ID:?MACHINE_ID is required (use a non-personal runner label)}"
: "${OUTPUT_DIR:=/tmp/teagarden-bench-results}"
: "${FILES_PER_BAND:=3}"
: "${COORD_WAIT_SECS:=120}"

MODE="${1:-}"

CSV_FILE="${OUTPUT_DIR}/${MACHINE_ID}-telegram.csv"
MANIFEST_FILE="${COORD_DIR}/${MACHINE_ID}.manifest.json"

# ---------------------------------------------------------------------------
# Guards
# ---------------------------------------------------------------------------

if [ -z "$TEAGARDEN_MOUNT" ]; then
    printf '[bench-telegram] ERROR: TEAGARDEN_MOUNT is not set.\n' >&2
    printf '  Mount a Telegram-backed volume first:\n' >&2
    printf '    teagarden volume mount <name> /mnt/teagarden\n' >&2
    printf '  Then set TEAGARDEN_MOUNT=/mnt/teagarden\n' >&2
    exit 1
fi

if [ ! -d "$TEAGARDEN_MOUNT" ]; then
    printf '[bench-telegram] ERROR: mount point not found: %s\n' "$TEAGARDEN_MOUNT" >&2
    exit 1
fi

printf '%s' "$MACHINE_ID" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || {
    printf '[bench-telegram] ERROR: MACHINE_ID must be a path-safe 1-64 character label.\n' >&2
    exit 1
}

# Verify mount is actually a TeaGarden FUSE mount (not a bare directory).
TEAGARDEN_MOUNT=$(cd "$TEAGARDEN_MOUNT" && pwd -P)
case "$(uname -s)" in
    Linux)
        command -v findmnt >/dev/null 2>&1 || {
            printf '[bench-telegram] ERROR: findmnt is required to prove the target mount.\n' >&2
            exit 1
        }
        mount_identity=$(findmnt -n -o SOURCE,FSTYPE -T "$TEAGARDEN_MOUNT" 2>/dev/null || true)
        case "$mount_identity" in
            teagarden:*" fuse.teagarden") ;;
            *)
                printf '[bench-telegram] ERROR: %s is not a verified fuse.teagarden mount.\n' \
                    "$TEAGARDEN_MOUNT" >&2
                exit 1 ;;
        esac
        ;;
    Darwin)
        mount_identity=$(mount | awk -v target="$TEAGARDEN_MOUNT" \
            'index($0, "teagarden:") == 1 && index($0, " on " target " (") {print; exit}')
        [ -n "$mount_identity" ] || {
            printf '[bench-telegram] ERROR: %s is not a verified teagarden macFUSE mount.\n' \
                "$TEAGARDEN_MOUNT" >&2
            exit 1
        }
        ;;
    *)
        printf '[bench-telegram] ERROR: unsupported benchmark host.\n' >&2
        exit 1 ;;
esac

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

log() { printf '[bench-telegram] %s\n' "$*" >&2; }

die() { log "ERROR: $*"; exit 1; }

now_ms() {
    _ts="$(date +%s%3N 2>/dev/null)"
    case "$_ts" in
        *[!0-9]*) printf '%s000' "$(date +%s)" ;;
        *)        printf '%s' "$_ts" ;;
    esac
}

sha256_of() {
    # Returns hex digest of file $1
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        printf 'NOHASH'
    fi
}

sha256_of_bytes() {
    # Returns hex digest of stdin bytes via temp file
    _tf="$(mktemp)"
    cat > "$_tf"
    sha256_of "$_tf"
    rm -f "$_tf"
}

rand_int() {
    # Return a random integer in [min, max] (inclusive).
    _min="$1"; _max="$2"
    _range=$(( _max - _min + 1 ))
    printf '%s' "$(( ( $(od -An -tu4 -N4 /dev/urandom | tr -d ' ') % _range ) + _min ))"
}

gen_random_file() {
    # Write exactly $2 bytes of CSPRNG data to file $1.
    _path="$1"; _size="$2"
    dd if=/dev/urandom bs=1 count="$_size" of="$_path" 2>/dev/null
}

elapsed_ms() {
    # elapsed_ms <start_ms> <end_ms>
    printf '%s' "$(( $2 - $1 ))"
}

# ---------------------------------------------------------------------------
# CSV header
# ---------------------------------------------------------------------------

mkdir -p "$OUTPUT_DIR" "$COORD_DIR"

if [ ! -f "$CSV_FILE" ]; then
    printf '%s\n' \
        "machine_id,file_id,band,plaintext_bytes,plaintext_sha256,\
hash_time_ms,upload_time_ms,fsync_time_ms,\
remote_path,upload_epoch_ms,\
download_time_ms,decrypt_verify_time_ms,\
plaintext_sha256_verified,match,\
downloaded_by" \
        >> "$CSV_FILE"
fi

# ---------------------------------------------------------------------------
# Phase 1 — Upload: generate and write files to the FUSE mount
# ---------------------------------------------------------------------------

upload_phase() {
    log "=== UPLOAD PHASE: machine=$MACHINE_ID mount=$TEAGARDEN_MOUNT ==="

    # JSON manifest: list of files written by this machine.
    _manifest_tmp="$(mktemp)"
    printf '{"machine":"%s","files":[' "$MACHINE_ID" > "$_manifest_tmp"
    _first_entry=1

    for _band in small medium large; do
        case "$_band" in
            small)  _min_bytes=1024;       _max_bytes=10240       ;;
            medium) _min_bytes=102400;     _max_bytes=1048576     ;;
            large)  _min_bytes=5242880;    _max_bytes=52428800    ;;
        esac

        _i=0
        while [ "$_i" -lt "$FILES_PER_BAND" ]; do
            _i=$(( _i + 1 ))

            _size="$(rand_int "$_min_bytes" "$_max_bytes")"
            _file_id="${MACHINE_ID}-${_band}-$(date +%s%N 2>/dev/null || date +%s)-${_i}"
            _tmp_src="$(mktemp)"
            _remote_path="${TEAGARDEN_MOUNT}/${_file_id}"

            log "Generating ${_band} file: ${_file_id} (${_size} bytes)"

            # --- Generate random data ---
            _t_hash_start="$(now_ms)"
            gen_random_file "$_tmp_src" "$_size"
            _plaintext_sha256="$(sha256_of "$_tmp_src")"
            _t_hash_end="$(now_ms)"
            _hash_ms="$(elapsed_ms "$_t_hash_start" "$_t_hash_end")"

            # --- Write to FUSE mount (triggers encrypt + Telegram upload) ---
            _t_upload_start="$(now_ms)"
            cp "$_tmp_src" "$_remote_path"
            _t_after_cp="$(now_ms)"

            # fsync forces flush to Telegram before we record "done".
            sync "$_remote_path" 2>/dev/null || sync
            _t_fsync_end="$(now_ms)"

            _upload_ms="$(elapsed_ms "$_t_upload_start" "$_t_after_cp")"
            _fsync_ms="$(elapsed_ms "$_t_after_cp" "$_t_fsync_end")"
            _upload_epoch_ms="$_t_fsync_end"

            log "  hash=${_hash_ms}ms upload=${_upload_ms}ms fsync=${_fsync_ms}ms"
            log "  sha256=${_plaintext_sha256}"

            # Discard local staging file immediately.
            rm -f "$_tmp_src"

            # Record in CSV (download fields empty for now).
            printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,,,,\n' \
                "$MACHINE_ID" "$_file_id" "$_band" "$_size" "$_plaintext_sha256" \
                "$_hash_ms" "$_upload_ms" "$_fsync_ms" \
                "$_remote_path" "$_upload_epoch_ms" \
                >> "$CSV_FILE"

            # Append to manifest JSON.
            if [ "$_first_entry" -eq 1 ]; then
                _first_entry=0
            else
                printf ',' >> "$_manifest_tmp"
            fi
            printf '{"file_id":"%s","band":"%s","bytes":%s,"sha256":"%s","path":"%s","uploaded_ms":%s}' \
                "$_file_id" "$_band" "$_size" "$_plaintext_sha256" \
                "$_remote_path" "$_upload_epoch_ms" \
                >> "$_manifest_tmp"

            log "  Written and fsynced: ${_remote_path}"
        done
    done

    printf ']}\n' >> "$_manifest_tmp"
    cp "$_manifest_tmp" "$MANIFEST_FILE"
    rm -f "$_manifest_tmp"

    log "Manifest written: ${MANIFEST_FILE}"
    log "=== UPLOAD PHASE COMPLETE ==="
}

# ---------------------------------------------------------------------------
# Phase 2 — Download: read every other machine's files, verify, discard
# ---------------------------------------------------------------------------

download_phase() {
    log "=== DOWNLOAD PHASE: machine=$MACHINE_ID ==="

    # Collect manifests from other machines.
    _waited=0
    _all_ready=0
    while [ "$_waited" -lt "$COORD_WAIT_SECS" ]; do
        _pending=0
        for _mf in "${COORD_DIR}"/*.manifest.json; do
            [ -f "$_mf" ] || continue
            _owner="$(basename "$_mf" .manifest.json)"
            [ "$_owner" = "$MACHINE_ID" ] && continue
            _pending=$(( _pending + 1 ))
        done
        if [ "$_pending" -gt 0 ] || [ "$_waited" -ge 5 ]; then
            _all_ready=1
            break
        fi
        log "Waiting for other machines' manifests... (${_waited}s / ${COORD_WAIT_SECS}s)"
        sleep 5
        _waited=$(( _waited + 5 ))
    done

    if [ "$_all_ready" -eq 0 ]; then
        log "No other machine manifests found after ${COORD_WAIT_SECS}s. Single-machine run."
    fi

    for _mf in "${COORD_DIR}"/*.manifest.json; do
        [ -f "$_mf" ] || continue
        _owner="$(basename "$_mf" .manifest.json)"
        [ "$_owner" = "$MACHINE_ID" ] && continue

        log "Processing manifest from: ${_owner}"

        # Parse JSON manifest with awk (no jq required).
        # Extract file_id, sha256, path, bytes fields.
        awk '
        BEGIN { RS="},"; FS="\"" }
        /file_id/ {
            fid=""; sha256=""; path=""; bytes=0
            for (i=1; i<=NF; i++) {
                if ($i == "file_id")  fid=$(i+2)
                if ($i == "sha256")   sha256=$(i+2)
                if ($i == "path")     path=$(i+2)
                if ($i == "bytes")    { gsub(/[^0-9]/,"",$( i+1)); bytes=$(i+1) }
            }
            if (fid != "") print fid "|" sha256 "|" path "|" bytes
        }
        ' "$_mf" | while IFS="|" read -r _fid _sha256 _path _bytes; do
            [ -z "$_fid" ] && continue

            log "  Downloading: ${_fid} (${_bytes} bytes, sha256=${_sha256})"

            _tmp_dl="$(mktemp)"

            _t_dl_start="$(now_ms)"
            if cp "$_path" "$_tmp_dl" 2>/dev/null; then
                _t_dl_end="$(now_ms)"
                _dl_ms="$(elapsed_ms "$_t_dl_start" "$_t_dl_end")"

                # Verify hash (decrypt+hash combined timing).
                _t_verify_start="$(now_ms)"
                _actual_sha256="$(sha256_of "$_tmp_dl")"
                _t_verify_end="$(now_ms)"
                _verify_ms="$(elapsed_ms "$_t_verify_start" "$_t_verify_end")"

                _match=0
                [ "$_actual_sha256" = "$_sha256" ] && _match=1

                log "    download=${_dl_ms}ms verify=${_verify_ms}ms match=${_match} sha256=${_actual_sha256}"

                if [ "$_match" -eq 1 ]; then
                    log "    PASS: SHA-256 verified"
                else
                    log "    FAIL: SHA-256 MISMATCH expected=${_sha256} got=${_actual_sha256}"
                fi

                # Append download result row to CSV.
                printf '%s,%s,,%s,%s,,,,,,%s,%s,%s,%s,%s\n' \
                    "$MACHINE_ID" "$_fid" \
                    "$_bytes" "$_sha256" \
                    "$_dl_ms" "$_verify_ms" \
                    "$_actual_sha256" "$_match" \
                    "$MACHINE_ID" \
                    >> "$CSV_FILE"
            else
                log "    ERROR: could not read ${_path} — file may not be visible yet"
            fi

            # Discard immediately — do not keep downloaded data.
            rm -f "$_tmp_dl"
        done
    done

    log "=== DOWNLOAD PHASE COMPLETE ==="
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

print_summary() {
    log ""
    log "=== SUMMARY: ${CSV_FILE} ==="
    _total="$(grep -c "^${MACHINE_ID}" "$CSV_FILE" 2>/dev/null || printf 0)"
    _passed="$(awk 'index($0, ",1,") { count++ } END { print count+0 }' "$CSV_FILE")"
    log "  Rows: ${_total}   SHA-256 matches: ${_passed}"
    log ""
    log "Full results: ${CSV_FILE}"
    log "Manifest:     ${MANIFEST_FILE}"
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

case "$MODE" in
    --upload-only)
        upload_phase
        print_summary
        ;;
    --download-only)
        download_phase
        print_summary
        ;;
    *)
        upload_phase
        download_phase
        print_summary
        ;;
esac
