#!/usr/bin/env bash
# build-musl-libudev.sh — provide a musl-linkable libudev for the optional
# development-only direct CTAP diagnostic.
#
# WHY THIS EXISTS
# ---------------
# The shipped FIDO2 factor uses `age-plugin-fido2-hmac` at runtime and does not
# use this script. The optional `fido2-ctap-diagnostics` feature pulls
# `ctap-hid-fido2` -> `hidapi`, pinned to hidapi's `linux-static-hidraw`
# backend. That backend's build.rs does:
#
#     pkg_config::probe_library("libudev").expect("Unable to find libudev")
#
# A musl cross-build has no musl-side libudev, so the build fails with
# "Unable to find libudev: pkg-config has not been configured to support
# cross-compilation." That is a MISSING LIBRARY, not a fundamental limitation:
# The diagnostic links once a musl libudev exists.
#
# We use libudev-zero (https://github.com/illiliti/libudev-zero) — a daemonless,
# ISC-licensed libudev replacement that builds against musl and ships a static
# archive. It is a BUILD-TIME dependency only; nothing of it is required at
# runtime beyond what gets statically linked in.
#
# USAGE
#   scripts/build-musl-libudev.sh [PREFIX]        # default PREFIX: build/musl-libudev
#
# Evaluate the printed exports before building the diagnostic feature. The 1.0
# release builder has no musl target and never calls this helper.
#
# REQUIREMENTS
#   - musl-gcc            (Arch: `musl`, Debian/Ubuntu: `musl-tools`, Alpine: native)
#   - linux kernel headers in /usr/include/linux (Arch: `linux-api-headers`,
#     Debian/Ubuntu: `linux-libc-dev`)
#   - git, make, ar
#
# IDEMPOTENT: re-running with an existing, complete PREFIX is a no-op.

set -euo pipefail

PREFIX="${1:-$(pwd)/build/musl-libudev}"
WORK="${PREFIX}/.src"
REPO="https://github.com/illiliti/libudev-zero.git"
# Pinned to an UPSTREAM libudev-zero release tag so release builds are
# reproducible. This is libudev-zero's own versioning and has NOTHING to do with
# the TeaGarden version — do not "sync" it to ours.
REF="${LIBUDEV_ZERO_REF:-1.0.4}"

log() { printf '  %s\n' "$*" >&2; }

# --- already built? -----------------------------------------------------------
if [ -f "$PREFIX/lib/libudev.a" ] && [ -f "$PREFIX/include/libudev.h" ] \
   && [ -f "$PREFIX/lib/pkgconfig/libudev.pc" ]; then
    log "libudev-zero already present at $PREFIX (skipping build)"
else
    # --- prerequisites --------------------------------------------------------
    command -v musl-gcc >/dev/null 2>&1 || {
        echo "ERROR: musl-gcc not found." >&2
        echo "  Arch:   sudo pacman -S musl" >&2
        echo "  Debian: sudo apt-get install musl-tools" >&2
        exit 1
    }
    [ -d /usr/include/linux ] || {
        echo "ERROR: linux kernel headers not found at /usr/include/linux." >&2
        echo "  Arch:   sudo pacman -S linux-api-headers" >&2
        echo "  Debian: sudo apt-get install linux-libc-dev" >&2
        exit 1
    }

    mkdir -p "$PREFIX" "$WORK"

    # --- kernel headers on a clean include path -------------------------------
    # musl-gcc's sysroot has no linux/*.h. Kernel UAPI headers are libc-agnostic,
    # so exposing ONLY those is correct. Do NOT add all of /usr/include — that
    # drags in glibc headers and they collide with musl's.
    KINC="$WORK/kernel-include"
    mkdir -p "$KINC"
    for h in linux asm asm-generic; do
        [ -e "$KINC/$h" ] || ln -sf "/usr/include/$h" "$KINC/$h"
    done

    # --- fetch ----------------------------------------------------------------
    if [ ! -d "$WORK/libudev-zero/.git" ]; then
        log "fetching libudev-zero $REF"
        rm -rf "$WORK/libudev-zero"
        git clone --quiet --depth 1 --branch "$REF" "$REPO" "$WORK/libudev-zero" 2>/dev/null \
            || git clone --quiet --depth 1 "$REPO" "$WORK/libudev-zero"
    fi

    # --- build ----------------------------------------------------------------
    # Remove any stale objects first: this Makefile's `ar` step will happily
    # archive leftovers from a previous failed run and produce a bogus .a.
    cd "$WORK/libudev-zero"
    rm -f ./*.o ./*.a ./*.so*
    log "building libudev-zero against musl"
    # The Makefile appends its own -Wpedantic after ours, and the kernel UAPI
    # headers legitimately use __int128 / unnamed unions / variadic macros, so
    # the build is noisy with warnings from headers we do not own. Capture the
    # log and surface it only if something actually fails.
    BUILD_LOG="$WORK/build.log"
    if ! { make CC=musl-gcc \
                CFLAGS="-O2 -fPIC -D_XOPEN_SOURCE=700 -I$KINC" \
                PREFIX="$PREFIX" \
           && make install PREFIX="$PREFIX"; } >"$BUILD_LOG" 2>&1; then
        echo "ERROR: libudev-zero build failed. Full log:" >&2
        cat "$BUILD_LOG" >&2
        exit 1
    fi
    cd - >/dev/null

    # --- verify (do not trust the build; check the artifact) ------------------
    [ -f "$PREFIX/lib/libudev.a" ]            || { echo "ERROR: libudev.a missing" >&2; exit 1; }
    [ -f "$PREFIX/include/libudev.h" ]        || { echo "ERROR: libudev.h missing" >&2; exit 1; }
    [ -f "$PREFIX/lib/pkgconfig/libudev.pc" ] || { echo "ERROR: libudev.pc missing" >&2; exit 1; }
    for obj in udev.o udev_list.o udev_device.o udev_monitor.o udev_enumerate.o; do
        ar t "$PREFIX/lib/libudev.a" | grep -x "$obj" >/dev/null \
            || { echo "ERROR: $obj missing from libudev.a (incomplete build)" >&2; exit 1; }
    done
    log "libudev-zero built and verified at $PREFIX"
fi

# --- emit the environment a musl+FIDO2 cargo build needs ----------------------
# hidapi's build.rs probes libudev via pkg-config but does NOT feed the resulting
# include path into its cc::Build, so the include dir must also be passed through
# CFLAGS_<target> explicitly.
KINC="$WORK/kernel-include"
cat <<EOF
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"
export PKG_CONFIG_LIBDIR="$PREFIX/lib/pkgconfig"
export CC_x86_64_unknown_linux_musl=musl-gcc
export CFLAGS_x86_64_unknown_linux_musl="-I$KINC -I$PREFIX/include"
export CFLAGS_aarch64_unknown_linux_musl="-I$KINC -I$PREFIX/include"
export LIBUDEV_MUSL_PREFIX="$PREFIX"
EOF
