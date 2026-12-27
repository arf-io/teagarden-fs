#!/usr/bin/env bash
# Real-client S3 interop test: starts the S3 gateway over a scratch directory and
# drives it with boto3 (a real AWS SDK) to prove bucket handling, ListObjectsV2
# pagination, delimiters, SigV4, ranges and multipart are wire-compatible.
#
# The gateway under test is the library's `serve_dir` example, NOT
# `teagarden s3 serve`: the CLI refuses any directory that is not the live FUSE
# mount of a teagarden volume, and this test needs a plain one. So it covers the
# gateway (HTTP, SigV4, buckets, objects), not the mount check, and no Telegram.
#
# Linux only (the gateway's path safety is built on openat2).
#
# Requires: cargo, python3 with boto3.
# Env: PYTHON  (interpreter with boto3; default: python3)
#      SERVE_DIR_BIN  (a built serve_dir example; default: built with cargo)
set -euo pipefail

[ "$(uname -s)" = Linux ] || { echo "s3-interop-test.sh needs Linux" >&2; exit 2; }

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
BIND="127.0.0.1:9011"
ENDPOINT="http://${BIND}"
ACCESS_KEY="interopkey"
# Test-only credential for a loopback listener over a scratch directory.
SECRET_KEY="interopsecret0123456789"
REGION="us-east-1"

WORKDIR="$(mktemp -d)"
SERVED="${WORKDIR}/vault"
mkdir -p "$SERVED"
trap 'kill "${GW_PID:-}" 2>/dev/null || true; rm -rf "$WORKDIR"' EXIT

if [[ -n "${SERVE_DIR_BIN:-}" ]]; then
    GW_CMD=("$SERVE_DIR_BIN")
else
    echo "Building the serve_dir example (release)..."
    cargo build --release --locked -p teagarden-s3 --example serve_dir --quiet \
        --manifest-path "$REPO/Cargo.toml"
    GW_CMD=("${CARGO_TARGET_DIR:-$REPO/target}/release/examples/serve_dir")
fi

echo "Starting the S3 gateway on ${BIND}..."
TEAGARDEN_S3_SECRET="$SECRET_KEY" "${GW_CMD[@]}" "$SERVED" "$BIND" "$ACCESS_KEY" "$REGION" &
GW_PID=$!

# Wait for the gateway to accept connections.
up=0
for _ in $(seq 1 50); do
    if "$PYTHON" -c "import socket,sys; s=socket.socket(); s.settimeout(0.3);
sys.exit(0 if s.connect_ex(('127.0.0.1', 9011))==0 else 1)" 2>/dev/null; then
        up=1
        break
    fi
    sleep 0.2
done
[ "$up" = 1 ] || { echo "the gateway did not start" >&2; exit 1; }

"$PYTHON" "$REPO/scripts/s3_interop_test.py" "$ENDPOINT" "$ACCESS_KEY" "$SECRET_KEY" "$REGION"
echo "S3 interop test succeeded."
