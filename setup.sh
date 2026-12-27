#!/usr/bin/env bash
#
# TeaGarden one-and-done setup
#
# Installs prerequisites, builds from source, and walks through Telegram
# API credential setup and authentication in a single run.
#
# Usage:
#   ./setup.sh              # Full setup (build + configure + login)
#   ./setup.sh --skip-auth  # Build and configure credentials only
#   ./setup.sh --skip-build # Configure and login only (binary already installed)

set -euo pipefail

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

info()    { printf "${BLUE}  [info]${RESET}  %s\n" "$*"; }
success() { printf "${GREEN}  [ok]${RESET}    %s\n" "$*"; }
warn()    { printf "${YELLOW}  [warn]${RESET}  %s\n" "$*"; }
fatal()   { printf "${RED}  [fail]${RESET}  %s\n" "$*" >&2; exit 1; }
step()    { printf "\n${BOLD}${CYAN}▶ %s${RESET}\n" "$*"; }
ask()     { printf "${BOLD}  %s${RESET} " "$*"; }

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

SKIP_AUTH=false
SKIP_BUILD=false
SKIP_TESTS=true

while [ $# -gt 0 ]; do
    case "$1" in
        --skip-auth)   SKIP_AUTH=true;  shift ;;
        --skip-build)  SKIP_BUILD=true; shift ;;
        --run-tests)   SKIP_TESTS=false; shift ;;
        --help|-h)
            printf "Usage: setup.sh [OPTIONS]\n\n"
            printf "  --skip-auth     Skip teagarden auth login at the end\n"
            printf "  --skip-build    Skip build step (binary already installed)\n"
            printf "  --run-tests     Run the full test suite during build\n"
            exit 0
            ;;
        *) fatal "Unknown argument: $1" ;;
    esac
done

# A sourced QNX SDK must not select qcc, target libraries, or cross-target
# flags for this native Linux/macOS setup. The cleanup is process-local.
strip_qnx_entries() {
    local input="$1" result="" entry
    local -a entries
    IFS=: read -r -a entries <<< "$input"
    for entry in "${entries[@]}"; do
        [ -n "$entry" ] || continue
        case "$entry" in *[qQ][nN][xX]*) continue ;; esac
        [ -z "$result" ] || result+=:
        result+="$entry"
    done
    printf '%s' "$result"
}
PATH="$(strip_qnx_entries "$PATH")"
LD_LIBRARY_PATH="$(strip_qnx_entries "${LD_LIBRARY_PATH:-}")"
PKG_CONFIG_PATH="$(strip_qnx_entries "${PKG_CONFIG_PATH:-}")"
[ -n "$PATH" ] || fatal "Sanitized native PATH is empty."
export PATH
if [ -n "$LD_LIBRARY_PATH" ]; then export LD_LIBRARY_PATH; else unset LD_LIBRARY_PATH; fi
if [ -n "$PKG_CONFIG_PATH" ]; then export PKG_CONFIG_PATH; else unset PKG_CONFIG_PATH; fi
unset QNX_HOST QNX_TARGET QNX_CONFIGURATION QCONF_OVERRIDE
unset MAKEFLAGS MFLAGS CC CXX AR AS LD NM OBJCOPY OBJDUMP RANLIB READELF SIZE STRIP
unset CFLAGS CPPFLAGS CXXFLAGS LDFLAGS CARGO_ENCODED_RUSTFLAGS
unset LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH
unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER
unset CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER
export RUSTFLAGS='-D warnings'

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

printf "\n"
printf '%s%s' "$BOLD" "$CYAN"
printf "  ╔══════════════════════════════════════════════╗\n"
printf "  ║          teagarden  ·  setup wizard          ║\n"
printf "  ║   post-quantum encrypted filesystem for TG   ║\n"
printf "  ╚══════════════════════════════════════════════╝\n"
printf '%s\n' "$RESET"

OS="$(uname -s)"
ARCH="$(uname -m)"
info "Platform: ${OS}/${ARCH}"

if [ "$SKIP_BUILD" = false ]; then
    case "$OS/$ARCH" in
        Linux/x86_64|Darwin/arm64|Darwin/aarch64) ;;
        *) fatal "teagarden 1.0 setup supports Linux x86-64 or Apple-silicon macOS; found $OS/$ARCH." ;;
    esac
fi

# ---------------------------------------------------------------------------
# Locate project root (works whether run as ./setup.sh or bash setup.sh)
# ---------------------------------------------------------------------------

SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
PROJECT_ROOT="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"

if [ ! -f "${PROJECT_ROOT}/Cargo.toml" ]; then
    fatal "Cannot locate Cargo.toml. Run this script from the project root."
fi

# ---------------------------------------------------------------------------
# Step 1 — Rust toolchain
# ---------------------------------------------------------------------------

if [ "$SKIP_BUILD" = false ]; then
    step "Rust toolchain"

    MIN_RUST="1.89.0"

    version_ge() {
        local IFS=.
        local i
        # shellcheck disable=SC2206
        local v1=($1) v2=($2)
        for ((i=0; i<${#v2[@]}; i++)); do
            local a="${v1[i]:-0}" b="${v2[i]:-0}"
            ((a > b)) && return 0
            ((a < b)) && return 1
        done
        return 0
    }

    if ! command -v rustc >/dev/null 2>&1; then
        info "Rust not found — installing via rustup..."
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
        # shellcheck disable=SC1091
        source "${HOME}/.cargo/env"
    fi

    RUST_VER="$(rustc --version | sed 's/rustc \([0-9.]*\).*/\1/')"
    if version_ge "$RUST_VER" "$MIN_RUST"; then
        success "Rust ${RUST_VER}"
    else
        info "Updating Rust (have ${RUST_VER}, need ${MIN_RUST})..."
        rustup update stable
        rustup default stable
    fi

    # Ensure cargo env is on PATH for the rest of this script
    if [ -f "${HOME}/.cargo/env" ]; then
        # shellcheck disable=SC1091
        source "${HOME}/.cargo/env"
    fi
    RUST_VER="$(rustc --version | sed 's/rustc \([0-9.]*\).*/\1/')"
    version_ge "$RUST_VER" "$MIN_RUST" \
        || fatal "Rust ${MIN_RUST} or newer is required; found ${RUST_VER}."
fi

# ---------------------------------------------------------------------------
# Step 2 — Native build, install, and optional tests
# ---------------------------------------------------------------------------

if [ "$SKIP_BUILD" = false ]; then
    step "Building and installing the supported teagarden target"
    cd "$PROJECT_ROOT"
    # The universal installer owns the actual platform matrix, native
    # prerequisites, locked feature set, helpers, completions, man page, QNX
    # containment, and post-install version check. Keeping one implementation
    # prevents the setup wizard from drifting into a third release target.
    bash scripts/install.sh --from-source --full

    if [ "$SKIP_TESTS" = false ]; then
        step "Running supported-platform tests"
        if [ "$OS" = "Darwin" ]; then
            cargo test --locked \
                -p teagarden-core -p teagarden-store -p teagarden-cache \
                -p teagarden-sharing -p teagarden-api
            cargo test --locked -p teagarden-cli --no-run
        else
            cargo test --workspace --locked --no-fail-fast
        fi
        success "Supported-platform tests passed"
    fi
fi

# Verify binary is reachable
if ! command -v teagarden >/dev/null 2>&1; then
    # Last-resort: try known locations
    for candidate in "/usr/local/bin/teagarden" "${HOME}/.local/bin/teagarden" "${PROJECT_ROOT}/target/release/teagarden"; do
        if [ -x "$candidate" ]; then
            CANDIDATE_DIR="$(dirname "$candidate")"
            export PATH="${CANDIDATE_DIR}:${PATH}"
            break
        fi
    done
fi

command -v teagarden >/dev/null 2>&1 || fatal "teagarden not found on PATH after install."

# ---------------------------------------------------------------------------
# Step 3 — Telegram API credentials
# ---------------------------------------------------------------------------

step "Telegram API credentials"

CONFIG_DIR="${HOME}/.config/teagarden"
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"

ENV_FILE="${CONFIG_DIR}/.env"

if [ -f "$ENV_FILE" ]; then
    ask "Existing credentials found. Re-configure? [y/N]:"
    read -r reconfigure
    if [[ "$(printf '%s' "$reconfigure" | tr '[:upper:]' '[:lower:]')" != "y" ]]; then
        success "Keeping existing credentials"
    else
        rm -f "$ENV_FILE"
    fi
fi

if [ ! -f "$ENV_FILE" ]; then
    printf "\n"
    printf '  %sYou need Telegram API credentials from my.telegram.org%s\n' "$BOLD" "$RESET"
    printf "\n"
    printf "  Steps:\n"
    printf '    1. Go to  %shttps://my.telegram.org%s\n' "$CYAN" "$RESET"
    printf "    2. Log in with your phone number\n"
    printf '    3. Click  %sAPI development tools%s\n' "$BOLD" "$RESET"
    printf "    4. Fill in any app name (e.g. 'My App') — it does not matter\n"
    printf '    5. Copy   %sApp api_id%s  and  %sApp api_hash%s\n' "$BOLD" "$RESET" "$BOLD" "$RESET"
    printf "\n"

    # Attempt to open browser
    if [ "$OS" = "Darwin" ]; then
        open "https://my.telegram.org" 2>/dev/null || true
    elif command -v xdg-open >/dev/null 2>&1; then
        xdg-open "https://my.telegram.org" 2>/dev/null || true
    fi

    ask "Press Enter once you have your api_id and api_hash ready..."
    read -r _

    printf "\n"

    while true; do
        ask "  api_id   (numbers only):"
        read -r TG_API_ID
        [[ "$TG_API_ID" =~ ^[0-9]+$ ]] && break
        warn "api_id must be a positive integer."
    done

    while true; do
        ask "  api_hash (32-char hex):"
        read -r TG_API_HASH
        [ "${#TG_API_HASH}" -ge 16 ] && break
        warn "api_hash looks too short (should be 32 hex characters)."
    done

    # Write credentials file (mode 600 — owner read/write only)
    cat > "$ENV_FILE" <<EOF
# TeaGarden configuration — DO NOT share this file
# Generated by setup.sh on $(date -u +"%Y-%m-%dT%H:%M:%SZ")

TG_API_ID=${TG_API_ID}
TG_API_HASH=${TG_API_HASH}
EOF
    chmod 600 "$ENV_FILE"
    success "Credentials saved → ${ENV_FILE} (mode 600)"
fi

# ---------------------------------------------------------------------------
# Step 4 — Telegram authentication
# ---------------------------------------------------------------------------

if [ "$SKIP_AUTH" = false ]; then
    step "Authenticate with Telegram"
    printf "\n"
    info "Launching interactive Telegram login..."
    info "You will be asked for your phone number, then a verification code."
    printf "\n"
    teagarden auth login
fi

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

printf "\n"
printf '%s%s' "$BOLD" "$GREEN"
printf "  ╔══════════════════════════════════════════════╗\n"
printf "  ║             Setup complete!                  ║\n"
printf "  ╚══════════════════════════════════════════════╝\n"
printf '%s\n' "$RESET"
printf '  %sQuick start:%s\n' "$BOLD" "$RESET"
printf "\n"
printf '    %steagarden volume create%s            # create an encrypted volume\n' "$CYAN" "$RESET"
printf '    %smkdir ~/vault && teagarden volume mount <name> ~/vault%s\n' "$CYAN" "$RESET"
printf "\n"
printf '  Credentials: %s\n' "$ENV_FILE"
printf "  Volumes:     ~/.local/share/teagarden/volumes/\n"
printf "\n"
