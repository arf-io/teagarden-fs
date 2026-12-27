#!/usr/bin/env bash
# shellcheck disable=SC2059 # ANSI colour variables are intentional format fragments.
#
# TeaGarden service installer
#
# Sets up a systemd user service that mounts a TeaGarden volume automatically
# when you log in and unmounts it cleanly when you log out.
#
# Usage:
#   ./scripts/service-install.sh <volume-name> <mountpoint>
#
# Example:
#   ./scripts/service-install.sh "ember pulses swiftly" ~/vault
#
# What it does:
#   1. Stores the volume password in your user keyring (secret-service / GNOME Keyring)
#      with a plaintext fallback at ~/.config/teagarden/passwords/<slug> (mode 600)
#   2. Installs a systemd user service unit
#   3. Enables and starts the service
#
# To remove a service:
#   systemctl --user disable --now teagarden-<slug>.service
#   rm ~/.config/systemd/user/teagarden-<slug>.service

set -euo pipefail

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
RESET='\033[0m'

info()    { printf "${BLUE}  [info]${RESET}  %s\n" "$*"; }
success() { printf "${GREEN}  [ok]${RESET}    %s\n" "$*"; }
warn()    { printf "${YELLOW}  [warn]${RESET}  %s\n" "$*"; }
fatal()   { printf "${RED}  [fail]${RESET}  %s\n" "$*" >&2; exit 1; }
ask()     { printf "${BOLD}  %s${RESET} " "$*"; }

# ---------------------------------------------------------------------------
# Args
# ---------------------------------------------------------------------------

[ $# -ge 2 ] || fatal "Usage: service-install.sh <volume-name-or-id> <mountpoint>"

VOLUME_NAME="$1"
MOUNTPOINT="$2"

# Expand ~ in mountpoint
MOUNTPOINT="${MOUNTPOINT/#\~/$HOME}"

# Derive a safe slug for file/unit names from the volume name
SLUG="$(printf '%s' "$VOLUME_NAME" | tr '[:upper:] ' '[:lower:]-' | tr -cd 'a-z0-9-')"
[ -n "$SLUG" ] || fatal "Could not derive a service slug from volume name: '$VOLUME_NAME'"

UNIT_NAME="teagarden-${SLUG}"
UNIT_DIR="${HOME}/.config/systemd/user"
UNIT_FILE="${UNIT_DIR}/${UNIT_NAME}.service"
PASSWORD_DIR="${HOME}/.config/teagarden/passwords"
PASSWORD_FILE="${PASSWORD_DIR}/${SLUG}"

printf "\n${BOLD}teagarden service installer${RESET}\n"
printf "  Volume:     %s\n" "$VOLUME_NAME"
printf "  Mountpoint: %s\n" "$MOUNTPOINT"
printf "  Unit name:  %s\n\n" "$UNIT_NAME"

# ---------------------------------------------------------------------------
# Verify TeaGarden binary
# ---------------------------------------------------------------------------

command -v teagarden >/dev/null 2>&1 || fatal "teagarden not found on PATH. Run setup.sh first."
TEAGARDEN_BIN="$(command -v teagarden)"
info "Binary: $TEAGARDEN_BIN"

# ---------------------------------------------------------------------------
# Verify volume exists
# ---------------------------------------------------------------------------

info "Verifying volume '$VOLUME_NAME' exists..."
teagarden volume info "$VOLUME_NAME" >/dev/null 2>&1 \
    || fatal "Volume '$VOLUME_NAME' not found. Run 'teagarden volume list' to see available volumes."
success "Volume found"

# ---------------------------------------------------------------------------
# Store password
# ---------------------------------------------------------------------------

printf "\n${BOLD}Password storage${RESET}\n"

USE_KEYRING=false
if command -v secret-tool >/dev/null 2>&1; then
    info "secret-tool found — storing password in system keyring (recommended)"
    USE_KEYRING=true
else
    warn "secret-tool not found; password will be stored in a mode-600 file"
    warn "Install libsecret-tools for keyring-backed storage:"
    warn "  Arch:          sudo pacman -S libsecret"
    warn "  Debian/Ubuntu: sudo apt-get install libsecret-tools"
fi

ask "Volume password:"
read -rs VOLUME_PASSWORD
printf "\n"

if [ -z "$VOLUME_PASSWORD" ]; then
    fatal "Password cannot be empty."
fi

if [ "$USE_KEYRING" = true ]; then
    printf '%s' "$VOLUME_PASSWORD" | secret-tool store \
        --label="teagarden: ${VOLUME_NAME}" \
        service teagarden \
        volume "$SLUG"
    success "Password stored in system keyring"
    PASSWORD_SOURCE="keyring"
else
    mkdir -p "$PASSWORD_DIR"
    chmod 700 "$PASSWORD_DIR"
    printf '%s' "$VOLUME_PASSWORD" > "$PASSWORD_FILE"
    chmod 600 "$PASSWORD_FILE"
    success "Password saved to $PASSWORD_FILE (mode 600)"
    PASSWORD_SOURCE="file"
fi

unset VOLUME_PASSWORD

# ---------------------------------------------------------------------------
# Create mountpoint
# ---------------------------------------------------------------------------

mkdir -p "$MOUNTPOINT"
info "Mountpoint: $MOUNTPOINT"

# ---------------------------------------------------------------------------
# Write wrapper script
# ---------------------------------------------------------------------------

WRAPPER_DIR="${HOME}/.local/bin"
mkdir -p "$WRAPPER_DIR"
WRAPPER="${WRAPPER_DIR}/teagarden-mount-${SLUG}.sh"

if [ "$PASSWORD_SOURCE" = "keyring" ]; then
    cat > "$WRAPPER" <<WRAPPER_EOF
#!/usr/bin/env bash
# Auto-generated by TeaGarden service-install.sh
set -euo pipefail
TMPPASS="\$(mktemp)"
trap 'rm -f "\$TMPPASS"' EXIT
secret-tool lookup service teagarden volume ${SLUG} > "\$TMPPASS"
exec ${TEAGARDEN_BIN} volume mount ${VOLUME_NAME@Q} ${MOUNTPOINT@Q} --password-file "\$TMPPASS"
WRAPPER_EOF
else
    cat > "$WRAPPER" <<WRAPPER_EOF
#!/usr/bin/env bash
# Auto-generated by TeaGarden service-install.sh
set -euo pipefail
exec ${TEAGARDEN_BIN} volume mount ${VOLUME_NAME@Q} ${MOUNTPOINT@Q} --password-file ${PASSWORD_FILE@Q}
WRAPPER_EOF
fi

chmod 700 "$WRAPPER"
success "Wrapper script: $WRAPPER"

# ---------------------------------------------------------------------------
# Write systemd user unit
# ---------------------------------------------------------------------------

mkdir -p "$UNIT_DIR"

cat > "$UNIT_FILE" <<UNIT_EOF
[Unit]
Description=teagarden encrypted volume: ${VOLUME_NAME}
Documentation=https://github.com/OWNER/teagarden
# network-online.target is a system unit and is NOT available in user mode.
# Retry logic handles the case where the network or Telegram is not yet ready.
Before=umount.target
StartLimitBurst=10
StartLimitIntervalSec=120s

[Service]
Type=simple
ExecStart=${WRAPPER}
ExecStop=/usr/bin/fusermount3 -u ${MOUNTPOINT}
Restart=on-failure
RestartSec=10s
TimeoutStartSec=60s
# Unmount drains queued block uploads to Telegram before the process exits (a
# multi-GiB file under Telegram's rate limit can take many minutes). Give the
# drain plenty of time so systemd never SIGKILLs it mid-flush and loses blocks.
TimeoutStopSec=3600s

# Logging — view with: journalctl --user -u ${UNIT_NAME} -f
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${UNIT_NAME}

[Install]
WantedBy=default.target
UNIT_EOF

success "Unit file: $UNIT_FILE"

# ---------------------------------------------------------------------------
# Enable and start
# ---------------------------------------------------------------------------

printf "\n${BOLD}Enabling service${RESET}\n"

systemctl --user daemon-reload

systemctl --user enable "${UNIT_NAME}.service"
success "Service enabled (starts at login)"

ask "Start the service now? [Y/n]:"
read -r start_now
if [[ "${start_now,,}" != "n" ]]; then
    systemctl --user start "${UNIT_NAME}.service"
    sleep 1
    if systemctl --user is-active --quiet "${UNIT_NAME}.service"; then
        success "Service is running"
        info "Mount: $MOUNTPOINT"
    else
        warn "Service may have failed. Check logs:"
        warn "  journalctl --user -u ${UNIT_NAME} -n 30"
    fi
fi

# ---------------------------------------------------------------------------
# Linger (keep service alive even without a desktop session — optional)
# ---------------------------------------------------------------------------

printf "\n${BOLD}Linger (optional)${RESET}\n"
info "Linger lets the service survive when you have no active graphical session"
info "(e.g. SSH-only login or headless server). Not needed for desktop use."
ask "Enable linger for your user? [y/N]:"
read -r enable_linger
if [[ "${enable_linger,,}" = "y" ]]; then
    loginctl enable-linger "$USER"
    success "Linger enabled"
fi

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

printf "\n${GREEN}${BOLD}Done!${RESET}\n\n"
printf "  The volume will mount automatically at login.\n\n"
printf "  Useful commands:\n"
printf "    journalctl --user -u %-36s # logs\n" "${UNIT_NAME} -f"
printf "    systemctl --user status %-33s # status\n" "${UNIT_NAME}"
printf "    systemctl --user restart %-32s # remount\n" "${UNIT_NAME}"
printf "    systemctl --user disable --now %-26s # remove\n" "${UNIT_NAME}"
printf "\n"
