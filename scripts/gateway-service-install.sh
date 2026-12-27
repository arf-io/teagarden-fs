#!/usr/bin/env bash
# shellcheck disable=SC2059 # ANSI colour variables are intentional format fragments.
#
# teagarden gateway service installer
#
# Generates and installs a systemd unit that runs a teagarden *gateway*
# (nfs / s3) as a long-lived service. The unit is ordered after
# the volume's auto-mount unit
# (created by scripts/service-install.sh), so the gateway only starts once the
# encrypted volume is mounted.
#
# Usage:
#   gateway-service-install.sh [--system|--user] <gateway> <volume> <mountpoint> [options]
#
# Options:
#   --system            Install a system unit in /etc/systemd/system (needs root).
#   --user              Install a user unit in ~/.config/systemd/user (default).
#   --bind ADDR         host:port to bind (default: 127.0.0.1 on the gateway's port).
#                       The NFS gateway admits only 127.0.0.1 clients owned by the
#                       user it runs as, so run it as a --user unit. The S3 gateway
#                       speaks plain HTTP: bind a non-loopback address only behind TLS.
#   --env-file PATH     EnvironmentFile for secrets (e.g. TEAGARDEN_S3_SECRET).
#                       Recommended for s3.
#   --image PATH        Reserved; iSCSI service installation is unavailable.
#   --size-gib N        Reserved; iSCSI service installation is unavailable.
#   --no-start          Install and enable but do not start now.
#   --                  Everything after is appended verbatim to the serve command.
#
# Examples:
#   gateway-service-install.sh s3 personal ~/private \
#       --bind 127.0.0.1:9000 --env-file ~/.config/teagarden/s3.env -- --access-key teagarden
#   gateway-service-install.sh nfs media /srv/media --bind 127.0.0.1:2049

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; BOLD='\033[1m'; RESET='\033[0m'
info()    { printf "${BLUE}  [info]${RESET}  %s\n" "$*"; }
success() { printf "${GREEN}  [ok]${RESET}    %s\n" "$*"; }
warn()    { printf "${YELLOW}  [warn]${RESET}  %s\n" "$*"; }
fatal()   { printf "${RED}  [fail]${RESET}  %s\n" "$*" >&2; exit 1; }

SCOPE="user"
BIND=""
ENV_FILE=""
START=1
EXTRA=()

POS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --system) SCOPE="system"; shift ;;
        --user)   SCOPE="user"; shift ;;
        --bind)   BIND="$2"; shift 2 ;;
        --env-file) ENV_FILE="$2"; shift 2 ;;
        --image|--size-gib) fatal "$1 is reserved for the unavailable iSCSI service" ;;
        --no-start) START=0; shift ;;
        --) shift; EXTRA=("$@"); break ;;
        -h|--help) sed -n '2,31p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) fatal "Unknown option: $1" ;;
        *) POS+=("$1"); shift ;;
    esac
done

[ "${#POS[@]}" -ge 1 ] || fatal "Usage: gateway-service-install.sh [--system|--user] <gateway> <volume> <mountpoint> [options]"
GATEWAY="${POS[0]}"
VOLUME="${POS[1]:-}"
MOUNTPOINT="${POS[2]:-}"
MOUNTPOINT="${MOUNTPOINT/#\~/$HOME}"

case "$GATEWAY" in
    nfs|s3) ;;
    iscsi) fatal "iSCSI service installation is unavailable because the CLI target fails closed." ;;
    *) fatal "Unknown gateway '$GATEWAY'. One of: nfs s3" ;;
esac

command -v teagarden >/dev/null 2>&1 || fatal "teagarden not found on PATH."
TEAGARDEN_BIN="$(command -v teagarden)"

# Default bind per gateway.
default_bind() {
    case "$1" in
        nfs) echo "127.0.0.1:2049" ;;
        s3) echo "127.0.0.1:9000" ;;
    esac
}
[ -n "$BIND" ] || BIND="$(default_bind "$GATEWAY")"

# Every supported gateway is volume-backed and orders after the mount unit.
VOL_SLUG=""
[ -n "$VOLUME" ] && [ -n "$MOUNTPOINT" ] || fatal "$GATEWAY needs <volume> and <mountpoint>."
VOL_SLUG="$(printf '%s' "$VOLUME" | tr '[:upper:] ' '[:lower:]-' | tr -cd 'a-z0-9-')"
[ -n "$VOL_SLUG" ] || fatal "Volume name must contain at least one ASCII letter or digit."

# Build the serve command for this gateway.
build_exec() {
    local q
    printf -v q '%q' "$TEAGARDEN_BIN"
    case "$GATEWAY" in
        nfs)     printf '%s nfs serve --volume %q --mountpoint %q --bind %q' "$q" "$VOLUME" "$MOUNTPOINT" "$BIND" ;;
        s3)      printf '%s s3 serve --volume %q --mountpoint %q --bind %q' "$q" "$VOLUME" "$MOUNTPOINT" "$BIND" ;;
    esac
    for a in "${EXTRA[@]:-}"; do
        if [ -n "$a" ]; then printf ' %q' "$a"; fi
    done
    return 0
}
EXEC_START="$(build_exec)"

UNIT_NAME="teagarden-${GATEWAY}-${VOL_SLUG:-standalone}"
if [ "$SCOPE" = "system" ]; then
    UNIT_DIR="/etc/systemd/system"
    SYSTEMCTL=(systemctl)
    [ "$(id -u)" -eq 0 ] || SYSTEMCTL=(sudo systemctl)
    WANTED_BY="multi-user.target"
else
    UNIT_DIR="${HOME}/.config/systemd/user"
    SYSTEMCTL=(systemctl --user)
    WANTED_BY="default.target"
fi
UNIT_FILE="${UNIT_DIR}/${UNIT_NAME}.service"

printf "\n${BOLD}teagarden gateway service installer${RESET}\n"
printf "  Gateway:  %s\n  Bind:     %s\n  Scope:    %s\n  Unit:     %s\n\n" \
    "$GATEWAY" "$BIND" "$SCOPE" "$UNIT_NAME"

# Order after the volume's mount unit when one is in play.
ORDER=""
if [ -n "$VOL_SLUG" ]; then
    ORDER=$'After=teagarden-'"${VOL_SLUG}"$'.service network-online.target\nWants=teagarden-'"${VOL_SLUG}"$'.service network-online.target'
else
    ORDER=$'After=network-online.target\nWants=network-online.target'
fi

ENV_LINE=""
[ -n "$ENV_FILE" ] && ENV_LINE="EnvironmentFile=${ENV_FILE/#\~/$HOME}"

mkdir -p "$UNIT_DIR" 2>/dev/null || { [ "$SCOPE" = "system" ] && sudo mkdir -p "$UNIT_DIR"; }

UNIT_CONTENT="[Unit]
Description=teagarden ${GATEWAY} gateway (${VOL_SLUG:-standalone})
${ORDER}

[Service]
Type=simple
${ENV_LINE}
ExecStart=${EXEC_START}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=${WANTED_BY}
"

if [ "$SCOPE" = "system" ] && [ ! -w "$UNIT_DIR" ]; then
    printf '%s' "$UNIT_CONTENT" | sudo tee "$UNIT_FILE" >/dev/null
else
    printf '%s' "$UNIT_CONTENT" > "$UNIT_FILE"
fi
success "Wrote ${UNIT_FILE}"

# Best-effort validation.
if command -v systemd-analyze >/dev/null 2>&1; then
    VERIFY_OUTPUT="$(mktemp)"
    if systemd-analyze verify "$UNIT_FILE" 2>"$VERIFY_OUTPUT"; then
        success "systemd-analyze verify passed"
    else
        warn "systemd-analyze reported:"
        sed 's/^/      /' "$VERIFY_OUTPUT" || true
    fi
    rm -f "$VERIFY_OUTPUT"
fi

"${SYSTEMCTL[@]}" daemon-reload
"${SYSTEMCTL[@]}" enable "${UNIT_NAME}.service" >/dev/null 2>&1 || true
success "Enabled ${UNIT_NAME}.service"

if [ "$START" -eq 1 ]; then
    if "${SYSTEMCTL[@]}" start "${UNIT_NAME}.service"; then
        if "${SYSTEMCTL[@]}" is-active --quiet "${UNIT_NAME}.service"; then
            success "Started ${UNIT_NAME}.service"
        else
            warn "Service did not stay active — check: ${SYSTEMCTL[*]} status ${UNIT_NAME}"
        fi
    fi
fi

printf "\n  Manage it with:\n"
printf "    %s status  %s\n" "${SYSTEMCTL[*]}" "$UNIT_NAME"
printf "    %s restart %s\n" "${SYSTEMCTL[*]}" "$UNIT_NAME"
printf "    %s disable --now %s\n\n" "${SYSTEMCTL[*]}" "$UNIT_NAME"
