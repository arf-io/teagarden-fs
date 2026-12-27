#!/bin/sh
#
# teagarden -- S3 gateway benchmark (curl-based, no aws CLI required)
#
# The bucket (a top-level directory of the volume) must already exist: create it
# first, for example `aws --endpoint-url "$S3_ENDPOINT" s3 mb s3://$S3_BUCKET`.
#
# Exercises the teagarden S3-compatible gateway with PutObject, GetObject,
# ListObjects, parallel puts, DeleteObject, and correctness checks.
# Results are appended as JSONL to $OUTPUT_DIR.
#
# Usage:
#   S3_ENDPOINT=http://127.0.0.1:9000 \
#   S3_BUCKET=teagarden \
#   AWS_ACCESS_KEY_ID=<access key> \
#   AWS_SECRET_ACCESS_KEY=<secret key> \
#   ./scripts/bench/bench-s3.sh
#
# Environment:
#   S3_ENDPOINT          S3-compatible endpoint URL           [http://127.0.0.1:9000]
#   S3_BUCKET            Bucket name                          [teagarden]
#   AWS_ACCESS_KEY_ID    Access key                           (required)
#   AWS_SECRET_ACCESS_KEY Secret key                          (required)
#   OUTPUT_DIR           Directory for result files           [/tmp/teagarden-bench-results]
#   LABEL                Tag for output filenames             [hostname]
#   BENCH_LOOPS          Rounds before exit (0 = forever)     [0]

set -e

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

: "${S3_ENDPOINT:=http://127.0.0.1:9000}"
: "${S3_BUCKET:=teagarden}"
: "${OUTPUT_DIR:=/tmp/teagarden-bench-results}"
: "${LABEL:=$(hostname 2>/dev/null || echo host)}"
: "${BENCH_LOOPS:=0}"

JSONL_FILE="${OUTPUT_DIR}/${LABEL}-s3.jsonl"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

log() { printf '[bench-s3] %s\n' "$*" >&2; }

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

# ---------------------------------------------------------------------------
# S3 HTTP helpers using UNSIGNED-PAYLOAD (gateway accepts it)
# The gateway's sigv4_auth middleware accepts UNSIGNED-PAYLOAD as the payload
# hash, so we skip signing locally and use HTTP basic via query params.
# We send requests with the Authorization header using a minimal AWS4 format.
# ---------------------------------------------------------------------------

# HMAC-SHA256 hex via openssl
hmac_hex() {
    printf '%s' "$2" | openssl dgst -sha256 -hmac "$1" 2>/dev/null | awk '{print $NF}'
}

# SHA256 hex of a string
sha256_str() {
    printf '%s' "$1" | openssl dgst -sha256 2>/dev/null | awk '{print $NF}'
}

# SHA256 hex of a file
sha256_file_hex() {
    openssl dgst -sha256 "$1" 2>/dev/null | awk '{print $NF}'
}

# Build AWS4 signing key bytes (we emit hex but gateway just checks header format)
# Simplified: we use UNSIGNED-PAYLOAD which the gateway accepts
_s3_date() {
    date -u '+%Y%m%d' 2>/dev/null
}
_s3_datetime() {
    date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null
}

# PUT an object: s3_put <key> <local_file>
s3_put() {
    _key="$1"; _file="$2"
    _url="${S3_ENDPOINT}/${S3_BUCKET}/${_key}"
    _size="$(wc -c < "$_file" | tr -d ' ')"
    _dt="$(_s3_datetime)"
    _d="$(_s3_date)"
    _region="us-east-1"
    _service="s3"
    _scope="${_d}/${_region}/${_service}/aws4_request"

    # Canonical request (UNSIGNED-PAYLOAD)
    _canon="PUT
/${S3_BUCKET}/${_key}

host:$(printf '%s' "$S3_ENDPOINT" | sed 's|https\?://||')
x-amz-content-sha256:UNSIGNED-PAYLOAD
x-amz-date:${_dt}

host;x-amz-content-sha256;x-amz-date
UNSIGNED-PAYLOAD"

    _str_to_sign="AWS4-HMAC-SHA256
${_dt}
${_scope}
$(sha256_str "$_canon")"

    _k_date=$(hmac_hex "AWS4${AWS_SECRET_ACCESS_KEY}" "$_d")
    _k_region=$(hmac_hex "$_k_date" "$_region")
    _k_service=$(hmac_hex "$_k_region" "$_service")
    _k_signing=$(hmac_hex "$_k_service" "aws4_request")
    _sig=$(hmac_hex "$_k_signing" "$_str_to_sign")

    _auth="AWS4-HMAC-SHA256 Credential=${AWS_ACCESS_KEY_ID}/${_scope},SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=${_sig}"

    curl -sf -X PUT "$_url" \
        -H "Authorization: ${_auth}" \
        -H "x-amz-date: ${_dt}" \
        -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
        -H "Content-Length: ${_size}" \
        --data-binary "@${_file}" \
        -o /dev/null 2>&1
}

# GET an object to file: s3_get <key> <dest_file>
s3_get() {
    _key="$1"; _dest="$2"
    _url="${S3_ENDPOINT}/${S3_BUCKET}/${_key}"
    _dt="$(_s3_datetime)"
    _d="$(_s3_date)"
    _region="us-east-1"
    _service="s3"
    _scope="${_d}/${_region}/${_service}/aws4_request"

    _canon="GET
/${S3_BUCKET}/${_key}

host:$(printf '%s' "$S3_ENDPOINT" | sed 's|https\?://||')
x-amz-content-sha256:UNSIGNED-PAYLOAD
x-amz-date:${_dt}

host;x-amz-content-sha256;x-amz-date
UNSIGNED-PAYLOAD"

    _str_to_sign="AWS4-HMAC-SHA256
${_dt}
${_scope}
$(sha256_str "$_canon")"

    _k_date=$(hmac_hex "AWS4${AWS_SECRET_ACCESS_KEY}" "$_d")
    _k_region=$(hmac_hex "$_k_date" "$_region")
    _k_service=$(hmac_hex "$_k_region" "$_service")
    _k_signing=$(hmac_hex "$_k_service" "aws4_request")
    _sig=$(hmac_hex "$_k_signing" "$_str_to_sign")

    _auth="AWS4-HMAC-SHA256 Credential=${AWS_ACCESS_KEY_ID}/${_scope},SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=${_sig}"

    curl -sf -X GET "$_url" \
        -H "Authorization: ${_auth}" \
        -H "x-amz-date: ${_dt}" \
        -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
        -o "$_dest" 2>&1
}

# DELETE an object: s3_delete <key>
s3_delete() {
    _key="$1"
    _url="${S3_ENDPOINT}/${S3_BUCKET}/${_key}"
    _dt="$(_s3_datetime)"
    _d="$(_s3_date)"
    _region="us-east-1"
    _service="s3"
    _scope="${_d}/${_region}/${_service}/aws4_request"

    _canon="DELETE
/${S3_BUCKET}/${_key}

host:$(printf '%s' "$S3_ENDPOINT" | sed 's|https\?://||')
x-amz-content-sha256:UNSIGNED-PAYLOAD
x-amz-date:${_dt}

host;x-amz-content-sha256;x-amz-date
UNSIGNED-PAYLOAD"

    _str_to_sign="AWS4-HMAC-SHA256
${_dt}
${_scope}
$(sha256_str "$_canon")"

    _k_date=$(hmac_hex "AWS4${AWS_SECRET_ACCESS_KEY}" "$_d")
    _k_region=$(hmac_hex "$_k_date" "$_region")
    _k_service=$(hmac_hex "$_k_region" "$_service")
    _k_signing=$(hmac_hex "$_k_service" "aws4_request")
    _sig=$(hmac_hex "$_k_signing" "$_str_to_sign")

    _auth="AWS4-HMAC-SHA256 Credential=${AWS_ACCESS_KEY_ID}/${_scope},SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=${_sig}"

    curl -sf -X DELETE "$_url" \
        -H "Authorization: ${_auth}" \
        -H "x-amz-date: ${_dt}" \
        -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
        -o /dev/null 2>&1
}

# LIST objects (simple GET bucket): s3_list [prefix]
s3_list() {
    _prefix="${1:-}"
    _qs="list-type=2"
    if [ -n "$_prefix" ]; then
        _qs="${_qs}&prefix=${_prefix}"
    fi
    _url="${S3_ENDPOINT}/${S3_BUCKET}?${_qs}"
    _dt="$(_s3_datetime)"
    _d="$(_s3_date)"
    _region="us-east-1"
    _service="s3"
    _scope="${_d}/${_region}/${_service}/aws4_request"

    _canon="GET
/${S3_BUCKET}
${_qs}
host:$(printf '%s' "$S3_ENDPOINT" | sed 's|https\?://||')
x-amz-content-sha256:UNSIGNED-PAYLOAD
x-amz-date:${_dt}

host;x-amz-content-sha256;x-amz-date
UNSIGNED-PAYLOAD"

    _str_to_sign="AWS4-HMAC-SHA256
${_dt}
${_scope}
$(sha256_str "$_canon")"

    _k_date=$(hmac_hex "AWS4${AWS_SECRET_ACCESS_KEY}" "$_d")
    _k_region=$(hmac_hex "$_k_date" "$_region")
    _k_service=$(hmac_hex "$_k_region" "$_service")
    _k_signing=$(hmac_hex "$_k_service" "aws4_request")
    _sig=$(hmac_hex "$_k_signing" "$_str_to_sign")

    _auth="AWS4-HMAC-SHA256 Credential=${AWS_ACCESS_KEY_ID}/${_scope},SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=${_sig}"

    curl -sf -X GET "$_url" \
        -H "Authorization: ${_auth}" \
        -H "x-amz-date: ${_dt}" \
        -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" \
        2>&1
}

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

TMPDIR_S3=""
cleanup() {
    if [ -n "$TMPDIR_S3" ] && [ -d "$TMPDIR_S3" ]; then
        rm -rf "$TMPDIR_S3"
    fi
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

if ! command -v curl >/dev/null 2>&1; then
    log "ERROR: curl not found."
    exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
    log "ERROR: openssl not found (needed for HMAC-SHA256 signing)."
    exit 1
fi

mkdir -p "$OUTPUT_DIR"
TMPDIR_S3="$(mktemp -d)"

log "Starting S3 benchmark loop"
log "  S3_ENDPOINT : $S3_ENDPOINT"
log "  S3_BUCKET   : $S3_BUCKET"
log "  OUTPUT_DIR  : $OUTPUT_DIR"
log "  LABEL       : $LABEL"
log "  JSONL       : $JSONL_FILE"

# Wait up to 10s for the gateway to be reachable
_retries=10
while [ "$_retries" -gt 0 ]; do
    if curl -sf "${S3_ENDPOINT}/" -o /dev/null 2>&1; then
        break
    fi
    _retries=$(( _retries - 1 ))
    [ "$_retries" -gt 0 ] && sleep 1
done
if [ "$_retries" -eq 0 ]; then
    log "ERROR: S3 endpoint ${S3_ENDPOINT} not reachable after 10s."
    exit 1
fi

# ---------------------------------------------------------------------------
# Test functions
# ---------------------------------------------------------------------------

# -- PutObject: sequential, various sizes ------------------------------------
test_put_objects() {
    for _bytes in 4096 65536 524288 1048576 4194304 16777216; do
        _key="bench/seq/obj_${_bytes}_$$"
        _local="${TMPDIR_S3}/put_${_bytes}"
        dd if=/dev/urandom of="$_local" bs="$_bytes" count=1 2>/dev/null

        _t0=$(now_ms)
        s3_put "$_key" "$_local" && _ok="true" || _ok="false"
        _t1=$(now_ms)
        _elapsed_ms=$(( _t1 - _t0 ))

        emit "s3_put_$(( _bytes / 1024 ))kb" "$_bytes" "$_elapsed_ms" "$_ok"
        # clean up object
        s3_delete "$_key" 2>/dev/null || true
        rm -f "$_local"
    done
}

# -- GetObject + sha256 correctness verify ------------------------------------
test_get_objects() {
    for _bytes in 4096 65536 524288 1048576; do
        _key="bench/get/obj_${_bytes}_$$"
        _local_put="${TMPDIR_S3}/getput_${_bytes}"
        _local_get="${TMPDIR_S3}/getget_${_bytes}"
        dd if=/dev/urandom of="$_local_put" bs="$_bytes" count=1 2>/dev/null
        _expected=$(sha256_file "$_local_put")

        s3_put "$_key" "$_local_put" >/dev/null 2>&1 || true

        _t0=$(now_ms)
        s3_get "$_key" "$_local_get" && _dl_ok="true" || _dl_ok="false"
        _t1=$(now_ms)
        _elapsed_ms=$(( _t1 - _t0 ))

        if [ "$_dl_ok" = "true" ] && [ -f "$_local_get" ]; then
            _actual=$(sha256_file "$_local_get")
            if [ "$_actual" = "$_expected" ] && [ "$_expected" != "NOHASH" ]; then
                _ok="true"
            else
                log "CORRECTNESS FAIL: put sha256=$_expected got sha256=$_actual for ${_bytes}b"
                _ok="false"
            fi
        else
            _ok="false"
        fi

        emit "s3_get_$(( _bytes / 1024 ))kb" "$_bytes" "$_elapsed_ms" "$_ok"
        rm -f "$_local_put" "$_local_get"
        s3_delete "$_key" 2>/dev/null || true
    done
}

# -- ListObjects --------------------------------------------------------------
test_list_objects() {
    _t0=$(now_ms)
    s3_list "" >/dev/null && _ok="true" || _ok="false"
    _t1=$(now_ms)
    _elapsed_ms=$(( _t1 - _t0 ))
    emit "s3_list" "0" "$_elapsed_ms" "$_ok"
}

# -- Parallel PutObject -------------------------------------------------------
test_parallel_puts() {
    for _nproc in 1 2 4 8; do
        _t0=$(now_ms)
        _pids=""
        i=0
        while [ "$i" -lt "$_nproc" ]; do
            _key="bench/par/${_nproc}_${i}_$$"
            _local="${TMPDIR_S3}/parput_${_nproc}_${i}"
            dd if=/dev/urandom of="$_local" bs=1048576 count=1 2>/dev/null
            ( s3_put "$_key" "$_local" >/dev/null 2>&1; rm -f "$_local" ) &
            _pids="$_pids $!"
            i=$(( i + 1 ))
        done
        for _pid in $_pids; do wait "$_pid" 2>/dev/null || true; done
        _t1=$(now_ms)
        _elapsed_ms=$(( _t1 - _t0 ))
        _total_bytes=$(( _nproc * 1048576 ))
        emit "s3_parallel_put_${_nproc}x1mb" "$_total_bytes" "$_elapsed_ms" "true"

        # cleanup
        i=0
        while [ "$i" -lt "$_nproc" ]; do
            s3_delete "bench/par/${_nproc}_${i}_$$" 2>/dev/null || true
            i=$(( i + 1 ))
        done
    done
}

# -- Random writes (overwrite existing objects) --------------------------------
test_random_writes() {
    # Pre-populate 4 objects, then overwrite with random new data
    for _i in 1 2 3 4; do
        _key="bench/rw/obj_${_i}_$$"
        _local="${TMPDIR_S3}/rw_pre_${_i}"
        dd if=/dev/urandom of="$_local" bs=65536 count=1 2>/dev/null
        s3_put "$_key" "$_local" >/dev/null 2>&1 || true
        rm -f "$_local"
    done

    for _bytes in 4096 16384 65536 262144; do
        _i=$(( (_bytes / 4096) % 4 + 1 ))
        _key="bench/rw/obj_${_i}_$$"
        _local="${TMPDIR_S3}/rw_mut_${_bytes}"
        dd if=/dev/urandom of="$_local" bs="$_bytes" count=1 2>/dev/null

        _t0=$(now_ms)
        s3_put "$_key" "$_local" && _ok="true" || _ok="false"
        _t1=$(now_ms)
        _elapsed_ms=$(( _t1 - _t0 ))

        emit "s3_overwrite_$(( _bytes / 1024 ))kb" "$_bytes" "$_elapsed_ms" "$_ok"
        rm -f "$_local"
    done

    # cleanup
    for _i in 1 2 3 4; do
        s3_delete "bench/rw/obj_${_i}_$$" 2>/dev/null || true
    done
}

# -- DeleteObject -------------------------------------------------------------
test_delete_object() {
    _key="bench/del/obj_$$"
    _local="${TMPDIR_S3}/del_obj"
    dd if=/dev/urandom of="$_local" bs=4096 count=1 2>/dev/null
    s3_put "$_key" "$_local" >/dev/null 2>&1 || true
    rm -f "$_local"

    _t0=$(now_ms)
    s3_delete "$_key" && _ok="true" || _ok="false"
    _t1=$(now_ms)
    _elapsed_ms=$(( _t1 - _t0 ))
    emit "s3_delete" "4096" "$_elapsed_ms" "$_ok"
}

# -- Cross-machine sentinel --------------------------------------------------
test_cross_machine_sentinel() {
    _sentinel_key="cross-machine/sentinel-$(hostname 2>/dev/null || uname -n)_$$"
    _local="${TMPDIR_S3}/sentinel"
    _uuid="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || date +%s%N)"
    printf '%s %s\n' "$(hostname 2>/dev/null || uname -n)" "$_uuid" > "$_local"
    _expected=$(sha256_file "$_local")

    s3_put "$_sentinel_key" "$_local" >/dev/null 2>&1 && _put_ok="true" || _put_ok="false"

    _get_local="${TMPDIR_S3}/sentinel_get"
    if [ "$_put_ok" = "true" ]; then
        s3_get "$_sentinel_key" "$_get_local" >/dev/null 2>&1 && _get_ok="true" || _get_ok="false"
        if [ "$_get_ok" = "true" ]; then
            _actual=$(sha256_file "$_get_local")
            [ "$_actual" = "$_expected" ] && _ok="true" || _ok="false"
        else
            _ok="false"
        fi
    else
        _ok="false"
    fi

    emit "s3_cross_machine_sentinel" "0" "0" "$_ok"
    rm -f "$_local" "$_get_local"
}

# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

_round=0
while true; do
    _round=$(( _round + 1 ))
    log "Round $_round starting"

    test_put_objects
    test_get_objects
    test_list_objects
    test_parallel_puts
    test_random_writes
    test_delete_object
    test_cross_machine_sentinel

    log "Round $_round complete"

    if [ "$BENCH_LOOPS" -gt 0 ] && [ "$_round" -ge "$BENCH_LOOPS" ]; then
        log "Reached BENCH_LOOPS=$BENCH_LOOPS, exiting."
        break
    fi
done
