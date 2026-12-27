#!/usr/bin/env bash
# Tests of nbd-device.sh and of the two mock-backed scripts that format an NBD device.
#
# No device is touched and no administrator rights are used: sudo, nbd-client, mkfs
# and mount are small fakes that come first on PATH and write down how they were called.
# Runs on Linux and macOS:  bash scripts/test/nbd-device-tests.sh
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1

WORK="$(mktemp -d "${TMPDIR:-/tmp}/nbd-device-tests.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
CALLS="$WORK/calls"
FAKES="$WORK/bin"
mkdir -p "$FAKES"
FAILED=0
RUN=0

fake() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"$FAKES/$1"; chmod +x "$FAKES/$1"; }
# shellcheck disable=SC2016 # expanded by the fakes
{
  fake sudo 'exec "$@"'
  # -c DEVICE: is it connected? The file "connected" says yes.
  fake nbd-client 'echo "nbd-client $*" >>"$CALLS"
if [ "$1" = -c ]; then [ -e "$WORK/connected" ]; exit; fi
if [ "$1" != -d ] && [ -e "$WORK/attach-fails" ]; then exit 1; fi'
  for tool in mkfs.ext4 mkfs.xfs mkfs.btrfs mount umount modprobe; do
    fake "$tool" 'echo "$(basename "$0") $*" >>"$CALLS"'
  done
  fake mountpoint 'exit 1'
  fake fio 'exit 0'
  # Says that it listens, and stays until it is ended.
  fake serve 'echo LISTENING; exec sleep 30'
}
export WORK CALLS
export PATH="$FAKES:$PATH"

begin() { RUN=$((RUN + 1)); NAME="$1"; : >"$CALLS"; rm -f "$WORK/connected" "$WORK/attach-fails"; }
bad() { echo "FAILED: $NAME: $1"; sed 's/^/    /' "$CALLS"; FAILED=$((FAILED + 1)); }
no_harm() { if grep -Eq '^mkfs|^nbd-client -d|^mount ' "$CALLS"; then bad "a device was formatted, mounted or disconnected"; fi; }

# ── the functions ────────────────────────────────────────────────────────────
# shellcheck source=scripts/test/nbd-device.sh
. scripts/test/nbd-device.sh
is_block_device() { [ ! -e "$WORK/no-device" ]; }

begin "a free device is attached, and given back once"
( NBD_DEV=/dev/nbd3; nbd_check_free && nbd_attach 1234 && nbd_detach && nbd_detach ) || bad "a step failed"
[ "$(grep -c '^nbd-client -d /dev/nbd3$' "$CALLS")" = 1 ] || bad "not disconnected exactly once"
grep -q '^nbd-client -b 4096 -N  127.0.0.1 1234 /dev/nbd3$' "$CALLS" || bad "not attached"

for device in /dev/sda /dev/nvme0n1 /dev/nbd0p1 /dev/nbd /dev/nbd0/../sda "" ; do
  begin "'$device' is refused"
  if ( NBD_DEV="$device"; nbd_check_free ) 2>/dev/null; then bad "accepted"; fi
  no_harm
done

begin "a device that somebody uses is refused"
touch "$WORK/connected"
if ( NBD_DEV=/dev/nbd0; nbd_check_free ) 2>/dev/null; then bad "accepted"; fi
no_harm

begin "a device that is not there is refused"
touch "$WORK/no-device"
if ( NBD_DEV=/dev/nbd0; nbd_check_free ) 2>/dev/null; then bad "accepted"; fi
rm -f "$WORK/no-device"
no_harm

begin "a device that could not be attached is not disconnected"
touch "$WORK/attach-fails"
if ( NBD_DEV=/dev/nbd0; nbd_attach 1234 ) 2>/dev/null; then bad "accepted"; fi
( NBD_DEV=/dev/nbd0; nbd_attach 1234; nbd_detach ) 2>/dev/null
no_harm

# ── the scripts: whatever stops them, a device they did not attach stays as it is ──
# Copies whose server is the fake, in a folder of their own.
TREE="$WORK/tree"
mkdir -p "$TREE/scripts/test" "$TREE/target/release"
cp scripts/test/nbd-device.sh scripts/test/teagarden-dev-nbd-mock-fs-e2e.sh \
  scripts/test/teagarden-dev-fileproto-mock-e2e.sh "$TREE/scripts/test/"
for script in teagarden-dev-nbd-mock-fs-e2e teagarden-dev-fileproto-mock-e2e; do
  run() { ( cd "$TREE" && env "$@" bash "scripts/test/$script.sh" ) >"$WORK/out" 2>&1; }

  begin "$script: ends early, because nothing is built"
  rm -f "$TREE"/target/release/*
  if run NBD_DEV=/dev/nbd0; then bad "succeeded without its programs"; fi
  no_harm

  for program in teagarden teagarden-dev-nbd-serve; do cp "$FAKES/serve" "$TREE/target/release/$program"; done

  begin "$script: the device is in use"
  touch "$WORK/connected"
  if run NBD_DEV=/dev/nbd0; then bad "succeeded on a device in use"; fi
  no_harm

  begin "$script: the device is a disk"
  if run NBD_DEV=/dev/sda; then bad "succeeded on a disk"; fi
  no_harm
done

if [ "$FAILED" != 0 ]; then echo "$FAILED failures in $RUN tests"; exit 1; fi
echo "$RUN tests passed"
