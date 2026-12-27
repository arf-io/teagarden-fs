#!/usr/bin/env bash
# Real operator-attended FIDO2 enrollment and unlock through the shipped CLI,
# in the verification mode you choose.
#
# RUN THIS YOURSELF, in a terminal: it asks for the key's PIN and for touches.
#
#     bash scripts/test/mfa-fido2-cli-attended.sh            # asks for the mode
#     TEAGARDEN_FIDO2_MODE=up bash scripts/test/mfa-fido2-cli-attended.sh
#
# MODES: pin-up (the key's PIN and a touch) or up (a touch). TeaGarden refuses
# pin, pin-uv and uv with the reason, so they are not offered here.
#
# PROMPTS, in order. The binary announces each one on the terminal first:
#   ">>> Enter the PIN of your security key now <<<" before every PIN entry,
#   ">>> Touch your security key now (touch N of M: ...) <<<" before every touch,
#   then "  ✓ key confirmed".
#
#   pin-up  enroll: PIN, touch 1 of 2, touch 2 of 2      unlock: PIN, touch 1 of 1
#   up      enroll: PIN (only if the key has one; it is   unlock: touch 1 of 1
#                   needed to create the key's new entry),
#                   touch 1 of 2, touch 2 of 2
#
# TOUCHES: 3 in total in either mode (enroll 2 + unlock 1).

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1

command -v fido2-token >/dev/null 2>&1 || {
    echo "FATAL: fido2-token is required" >&2
    exit 1
}
command -v age-plugin-fido2-hmac >/dev/null 2>&1 || {
    echo "FATAL: age-plugin-fido2-hmac is required" >&2
    exit 1
}

device="${TEAGARDEN_FIDO2_DEVICE:-}"
if [ -z "$device" ]; then
    devices=()
    # `fido2-token -L` prints "<path>: <description>"; the path itself may contain
    # a colon (macOS: ioreg://NNN), so split on the first ": " only.
    while IFS= read -r line; do
        path="${line%%: *}"
        [ -n "$path" ] && devices+=("$path")
    done < <(fido2-token -L)
    [ "${#devices[@]}" -eq 1 ] || {
        echo "FATAL: expected exactly one FIDO2 device; set TEAGARDEN_FIDO2_DEVICE" >&2
        exit 1
    }
    device="${devices[0]}"
fi
case "$device" in
    /dev/*) [ -c "$device" ] || { echo "FATAL: FIDO2 device is not a character device: $device" >&2; exit 1; } ;;
esac

# The remaining PIN attempts, or "unknown" when the key does not report them.
pin_retries() {
    local n
    n="$(fido2-token -I "$device" 2>/dev/null | sed -n 's/^pin retries: *//p' | head -1)"
    printf '%s' "${n:-unknown}"
}

mode="${TEAGARDEN_FIDO2_MODE:-}"
if [ -z "$mode" ]; then
    echo "Which FIDO2 mode do you want to test?"
    echo "  1) pin-up  PIN + UP: the key's PIN and a touch"
    echo "  2) up      UP only:  a touch"
    printf 'Mode [1-2]: '
    read -r answer
    case "$answer" in
        1|pin-up) mode=pin-up ;;
        2|up) mode=up ;;
        *) echo "FATAL: choose 1 or 2" >&2; exit 1 ;;
    esac
fi
case "$mode" in
    pin-up)
        enroll_steps="PIN, touch 1 of 2, touch 2 of 2"
        unlock_steps="PIN, touch 1 of 1" ;;
    up)
        enroll_steps="PIN only if the key has one, touch 1 of 2, touch 2 of 2"
        unlock_steps="touch 1 of 1, no PIN" ;;
    *) echo "FATAL: TEAGARDEN_FIDO2_MODE must be pin-up or up" >&2; exit 1 ;;
esac

retries_before="$(pin_retries)"
cat <<EOF
FIDO2 ATTENDED TEST
  device         : $device
  mode           : $mode
  enroll asks    : $enroll_steps
  unlock asks    : $unlock_steps
  PIN retries    : $retries_before (before)
  key reports    :
$(fido2-token -I "$device" 2>/dev/null | grep -E '^(options|extension strings):' | sed 's/^/    /')
Answer the PIN prompts in this terminal. Touch the key only when a
">>> Touch your security key now ... <<<" banner appears.

EOF

export TEAGARDEN_FIDO2_MODE="$mode"
export FIDO2_TOKEN="$device"
export TEAGARDEN_REQUIRE_FIDO2=1
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export RUSTFLAGS="${RUSTFLAGS:--D warnings}"

cargo test --locked -p teagarden-cli --test cli_integration \
    mfa_enroll_and_unlock_fido2_through_the_real_cli -- --exact --nocapture
status=$?

retries_after="$(pin_retries)"
if [ "$status" -eq 0 ]; then
    result=PASS
else
    result="FAIL (exit $status)"
fi
cat <<EOF

=========================================
RESULT: $result (mode $mode)
  PIN retries  : $retries_before before, $retries_after after
EOF
if [ "$status" -ne 0 ]; then
    echo "  If a wrong PIN was entered, check the retries above before trying again."
fi
echo "========================================="
exit "$status"
