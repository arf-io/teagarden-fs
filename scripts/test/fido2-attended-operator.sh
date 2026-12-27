#!/usr/bin/env bash
# Drive the FIDO2 enroll + unlock path through the SHIPPED TeaGarden binary,
# against the real authenticator, on a real terminal, in the verification mode
# you choose.
#
# RUN THIS YOURSELF. TeaGarden reads the authenticator PIN from the controlling
# terminal, and the PIN must not be given to any other program:
#
#     bash scripts/test/fido2-attended-operator.sh
#
# WHY THIS EXISTS ALONGSIDE mfa-fido2-cli-attended.sh
#   That script runs the gated integration test, which builds a throwaway volume
#   inside the test process. This one drives the *installed binary* against a
#   volume that already exists on disk, so what you observe is exactly what a
#   user does — and if it fails, the volume is still there to inspect. It is the
#   `fido2_fixture` helper's intended companion.
#
# MODES (asked below, or set FIDO2_MODE=pin-up|up)
#   pin-up  PIN + UP: every unlock needs the key's PIN and a touch.
#   up      UP only:  every unlock needs a touch and no PIN.
#   pin, pin-uv and uv are refused by TeaGarden with the reason; this script
#   shows that refusal too (it touches nothing).
#
# WHAT IT PROVES
#   enroll: a FIDO2 slot is added in the chosen mode, and the mode is recorded.
#           Enrollment does NOT test-unlock the new slot; step 2 is that test.
#   unlock: the volume opens with the key alone, with the recorded mode's prompts.
#
# PROMPTS, in order. Each is announced on the terminal before it is needed:
#   ">>> Enter the PIN of your security key now <<<" before every PIN entry, and
#   ">>> Touch your security key now (touch N of M: ...) <<<" before every touch,
#   followed by "  ✓ key confirmed". Touch only when a touch banner appears.
#
#   pin-up  enroll: PIN, touch 1 of 2, touch 2 of 2      unlock: PIN, touch 1 of 1
#   up      enroll: PIN (only if the key has one; it is   unlock: touch 1 of 1
#                   needed to create the credential),
#                   touch 1 of 2, touch 2 of 2
#
# A key whose options include alwaysUv verifies its user on every use. In mode
# up such a key reads a fingerprint during each touch, and refuses if none is
# enrolled; TeaGarden then says so and suggests pin-up.

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1

BIN="${TEAGARDEN_BIN:-target/release/teagarden}"
FIXTURE="${TEAGARDEN_FIDO2_FIXTURE:-}"

if [ -z "$FIXTURE" ]; then
    echo "FATAL: set TEAGARDEN_FIDO2_FIXTURE to a fixture directory." >&2
    echo "Create one with:" >&2
    echo "  TEAGARDEN_FIDO2_FIXTURE=/tmp/fido2-fixture \\" >&2
    echo "    cargo test --release -p teagarden-cli --test cli_integration \\" >&2
    echo "    fido2_fixture -- --exact --nocapture" >&2
    exit 1
fi

[ -x "$BIN" ] || {
    echo "FATAL: no teagarden binary at $BIN" >&2
    echo "Build it: cargo build --release -p teagarden-cli" >&2
    echo "A DEBUG build looks hung for minutes — Argon2 defaults are 256 MiB/t=4." >&2
    exit 1
}
[ -d "$FIXTURE" ] || { echo "FATAL: fixture dir not found: $FIXTURE" >&2; exit 1; }

# The volume id is the one directory in the fixture that is a UUID.
VOL="$(find "$FIXTURE" -maxdepth 1 -mindepth 1 -type d -exec basename {} \; | head -1)"
REC="$FIXTURE/recovery.txt"
[ -n "$VOL" ] || { echo "FATAL: no volume directory inside $FIXTURE" >&2; exit 1; }
[ -s "$REC" ] || { echo "FATAL: no recovery.txt inside $FIXTURE" >&2; exit 1; }

command -v age-plugin-fido2-hmac >/dev/null 2>&1 || {
    echo "FATAL: age-plugin-fido2-hmac is not on PATH" >&2; exit 1
}
command -v fido2-token >/dev/null 2>&1 || {
    echo "FATAL: fido2-token is not on PATH" >&2; exit 1
}

TOKEN_PATH="$(fido2-token -L 2>/dev/null | head -1)"; TOKEN_PATH="${TOKEN_PATH%%: *}"

# Device information needs no PIN and no touch.
token_info() { fido2-token -I "$TOKEN_PATH" 2>/dev/null; }

# The remaining PIN attempts, or "unknown" when the key does not report them.
pin_retries() {
    local n
    n="$(token_info | sed -n 's/^pin retries: *//p' | head -1)"
    printf '%s' "${n:-unknown}"
}

MODE="${FIDO2_MODE:-}"
if [ -z "$MODE" ]; then
    echo "Which FIDO2 mode do you want to test?"
    echo "  1) pin-up  PIN + UP: the key's PIN and a touch"
    echo "  2) up      UP only:  a touch"
    printf 'Mode [1-2]: '
    read -r answer
    case "$answer" in
        1|pin-up) MODE=pin-up ;;
        2|up) MODE=up ;;
        *) echo "FATAL: choose 1 or 2" >&2; exit 1 ;;
    esac
fi
case "$MODE" in
    pin-up)
        ENROLL_STEPS="PIN, touch 1 of 2 (creating the credential), touch 2 of 2 (deriving the key)"
        UNLOCK_STEPS="PIN, touch 1 of 1" ;;
    up)
        ENROLL_STEPS="PIN only if the key has one (to create the credential), touch 1 of 2, touch 2 of 2"
        UNLOCK_STEPS="touch 1 of 1, no PIN" ;;
    *) echo "FATAL: FIDO2_MODE must be pin-up or up (TeaGarden refuses pin, pin-uv and uv)" >&2; exit 1 ;;
esac

RETRIES_BEFORE="$(pin_retries)"
echo "FIDO2 ATTENDED TEST (installed binary)"
echo "  binary       : $BIN"
echo "  volume       : $VOL"
echo "  fixture      : $FIXTURE"
echo "  token        : ${TOKEN_PATH:-NONE DETECTED — plug it in}"
echo "  mode         : $MODE"
echo "  enroll asks  : $ENROLL_STEPS"
echo "  unlock asks  : $UNLOCK_STEPS"
echo "  PIN retries  : $RETRIES_BEFORE (before)"
echo "  key reports  :"
token_info | grep -E '^(options|extension strings):' | sed 's/^/    /'
if [ "$MODE" = up ] && token_info | grep -E '^options:' | grep -Eq '(^|[ ,])alwaysUv(,|$)'; then
    echo "  NOTE: this key reports alwaysUv. In mode up it will read your fingerprint"
    echo "        during each touch, and refuse if it has none enrolled."
fi
echo
echo "Answer the PIN prompts in this terminal. Touch the key only when a"
echo '">>> Touch your security key now ... <<<" banner appears.'

# Print the PASS/FAIL summary, with the PIN-retry counter before and after.
summary() {
    local result="$1" detail="${2:-}"
    echo
    echo "========================================="
    echo "RESULT: $result (mode $MODE)"
    [ -n "$detail" ] && echo "  $detail"
    echo "  PIN retries  : $RETRIES_BEFORE before, $(pin_retries) after"
    echo "  Fixture kept : $FIXTURE"
    echo "========================================="
}

echo
echo "=== STEP 0/2: a mode that cannot be enforced is refused (touches nothing) ==="
TEAGARDEN_VOLUMES_DIR="$FIXTURE" "$BIN" keyslot enroll "$VOL" --fido2 --fido2-mode uv \
    --recovery-file "$REC" && { summary "FAIL (step 0)" "mode uv was accepted"; exit 1; }

echo
echo "=== STEP 1/2: enroll a FIDO2 slot in mode $MODE ($ENROLL_STEPS) ==="
if ! TEAGARDEN_VOLUMES_DIR="$FIXTURE" "$BIN" keyslot enroll "$VOL" --fido2 --fido2-mode "$MODE" \
    --recovery-file "$REC"; then
    summary "FAIL (step 1, enroll)" \
        "The error above says why. If it was a wrong PIN, check the retries below before trying again; the volume is intact."
    exit 1
fi

echo
echo "=== STEP 2/2: unlock with the key alone, no password ($UNLOCK_STEPS) ==="
if ! TEAGARDEN_VOLUMES_DIR="$FIXTURE" "$BIN" keyslot unlock "$VOL" --fido2; then
    summary "FAIL (step 2, unlock)" \
        "The slot was created but does not unlock. Keep the fixture and report it."
    exit 1
fi

summary "PASS" "FIDO2 enroll and unlock both completed through the shipped binary."
echo "Record this in docs/TEST_REPORT.md as the physical FIDO2 observation."
