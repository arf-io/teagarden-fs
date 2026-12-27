#!/bin/sh
#
# TeaGarden -- benchmark orchestrator
#
# Sources bench.conf (if present), launches bench-fuse.sh in the background and
# bench-telegram.sh in the foreground, waits for one round from each, writes a
# combined summary.json, sleeps 60 seconds, then repeats forever.
#
# Usage:
#   ./scripts/bench/run-all.sh
#   BENCH_SLEEP=120 ./scripts/bench/run-all.sh
#
# Environment (sourced from bench.conf if present):
#   MOUNTPOINT, TEAGARDEN_MOUNT, OUTPUT_DIR, LABEL, BENCH_SLEEP
#
# Each benchmark child is run with BENCH_LOOPS=1 so it completes one round
# per orchestrator iteration.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF_FILE="${SCRIPT_DIR}/bench.conf"

# ---------------------------------------------------------------------------
# Load config
# ---------------------------------------------------------------------------

if [ -f "$CONF_FILE" ]; then
    # shellcheck disable=SC1090
    . "$CONF_FILE"
    printf '[run-all] Loaded config from %s\n' "$CONF_FILE" >&2
fi

: "${OUTPUT_DIR:=/tmp/teagarden-bench-results}"
: "${LABEL:=$(hostname 2>/dev/null || echo host)}"
: "${BENCH_SLEEP:=60}"

SUMMARY_FILE="${OUTPUT_DIR}/summary.json"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

log() { printf '[run-all] %s\n' "$*" >&2; }

now_ms() {
    _ts="$(date +%s%3N 2>/dev/null)"
    case "$_ts" in
        *[!0-9]*) printf '%s000' "$(date +%s)" ;;
        *)        printf '%s' "$_ts" ;;
    esac
}

# Count lines in a JSONL file (= number of records emitted this round)
count_records() {
    _f="$1"
    if [ -f "$_f" ]; then
        wc -l < "$_f" | tr -d ' '
    else
        printf '0'
    fi
}

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

CHILD_PIDS=""
cleanup() {
    if [ -n "$CHILD_PIDS" ]; then
        for _p in $CHILD_PIDS; do
            kill "$_p" 2>/dev/null || true
        done
    fi
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

mkdir -p "$OUTPUT_DIR"

log "teagarden benchmark orchestrator starting"
log "  OUTPUT_DIR  : $OUTPUT_DIR"
log "  LABEL       : $LABEL"
log "  BENCH_SLEEP : ${BENCH_SLEEP}s"
log "  SUMMARY     : $SUMMARY_FILE"

# Determine which benchmarks are runnable
RUN_FUSE=false
RUN_TELEGRAM=false

if [ -n "${MOUNTPOINT:-}" ] && [ -d "${MOUNTPOINT:-}" ]; then
    RUN_FUSE=true
    log "  FUSE bench  : enabled (MOUNTPOINT=$MOUNTPOINT)"
else
    log "  FUSE bench  : skipped (MOUNTPOINT not set or not a directory)"
fi

if [ -n "${TEAGARDEN_MOUNT:-}" ] && [ -d "${TEAGARDEN_MOUNT:-}" ]; then
    RUN_TELEGRAM=true
    log "  Telegram bench: enabled (TEAGARDEN_MOUNT=$TEAGARDEN_MOUNT)"
else
    log "  Telegram bench: skipped (TEAGARDEN_MOUNT not set or not mounted)"
fi

# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

_iteration=0

while true; do
    _iteration=$(( _iteration + 1 ))
    _round_start=$(now_ms)

    log "--- Iteration $_iteration starting at $(date -u '+%Y-%m-%dT%H:%M:%SZ') ---"
    CHILD_PIDS=""

    # Snapshot record counts before this round so we can diff after
    _fuse_before=$(count_records "${OUTPUT_DIR}/${LABEL}-fuse.jsonl")
    _tg_before=$(count_records "${OUTPUT_DIR}/${LABEL}-telegram.csv")

    # Launch benchmarks in background (each does exactly 1 round)
    if [ "$RUN_FUSE" = "true" ]; then
        MOUNTPOINT="$MOUNTPOINT" OUTPUT_DIR="$OUTPUT_DIR" LABEL="$LABEL" \
        BENCH_LOOPS=1 sh "${SCRIPT_DIR}/bench-fuse.sh" &
        _fuse_pid=$!
        CHILD_PIDS="$CHILD_PIDS $_fuse_pid"
    fi

    # Telegram bench runs sequentially (upload then download); not parallelised
    # with other benches because it is the primary real-Telegram test.
    if [ "$RUN_TELEGRAM" = "true" ]; then
        TEAGARDEN_MOUNT="$TEAGARDEN_MOUNT" \
        MACHINE_ID="$LABEL" \
        OUTPUT_DIR="$OUTPUT_DIR" \
        COORD_DIR="${COORD_DIR:-/tmp/teagarden-coord}" \
        sh "${SCRIPT_DIR}/bench-telegram.sh"
    fi

    # Wait for all children
    for _pid in $CHILD_PIDS; do
        wait "$_pid" 2>/dev/null || true
    done
    CHILD_PIDS=""

    _round_end=$(now_ms)
    _round_elapsed=$(( _round_end - _round_start ))

    # Count new records
    _fuse_after=$(count_records "${OUTPUT_DIR}/${LABEL}-fuse.jsonl")
    _tg_after=$(count_records "${OUTPUT_DIR}/${LABEL}-telegram.csv")
    _new_fuse=$(( _fuse_after - _fuse_before ))
    _new_tg=$(( _tg_after - _tg_before ))

    # Write summary JSON
    printf '{"ts":%s,"iteration":%s,"elapsed_ms":%s,"new_records":{"fuse":%s,"telegram":%s},"total_records":{"fuse":%s,"telegram":%s}}\n' \
        "$(now_ms)" "$_iteration" "$_round_elapsed" \
        "$_new_fuse" "$_new_tg" \
        "$_fuse_after" "$_tg_after" \
        > "$SUMMARY_FILE"

    # Human-readable status line
    printf '[run-all] iter=%s elapsed=%dms  fuse=+%s telegram=+%s  next in %ss\n' \
        "$_iteration" "$_round_elapsed" \
        "$_new_fuse" "$_new_tg" \
        "$BENCH_SLEEP"

    sleep "$BENCH_SLEEP"
done
