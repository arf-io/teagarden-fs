#!/usr/bin/env bash
#
# Publish the TeaGarden workspace to crates.io in dependency order.
#
# crates.io requires every crate to be published before anything that depends on
# it, and to be indexed before the next `cargo publish` can resolve it. This
# script publishes the 15 publishable crates in a valid topological order and
# waits for each to appear in the index before continuing.
#
# The test-only crate teagarden-transport-test is marked `publish = false` and
# is intentionally excluded.
#
# Usage:
#   scripts/publish-crates.sh --staging-rehearsal # verify all 15 in a disposable registry
#   scripts/publish-crates.sh --dry-run     # crates.io-only check; fails at first unpublished dep
#   scripts/publish-crates.sh               # real publish (needs `cargo login`)
#   scripts/publish-crates.sh --start-at teagarden-api  # resume after a failure
#
# Notes:
#   * --staging-rehearsal performs real Cargo uploads to a loopback-only,
#     disposable registry, verifies every packaged crate in dependency order,
#     and installs the final CLI from that registry. It never contacts the
#     crates.io publish API.
#   * --dry-run uses crates.io resolution. Before the first publication it will
#     fail at the first unpublished internal dependency; that is an honest
#     partial check, not the complete pre-publication rehearsal.
#   * Real publication runs a crates.io dry-run immediately before each upload,
#     after that crate's internal dependencies have been observed in the index.
#   * Requires a clean-ish tree; pass CARGO_PUBLISH_ALLOW_DIRTY=1 to add
#     --allow-dirty (handy for dry runs).

set -euo pipefail

# Dependency-ordered publish list. Each crate's internal deps appear earlier.
ORDER=(
    teagarden-core
    teagarden-telegram
    teagarden-blockdev
    teagarden-bot
    teagarden-nzb
    teagarden-mfa
    teagarden-sharing
    teagarden-cache
    teagarden-store
    teagarden-fuse
    teagarden-dev
    teagarden-nbd
    teagarden-mcp
    teagarden-api
    teagarden-cli
)

"$(dirname "${BASH_SOURCE[0]}")/check-publish-order.sh" "${ORDER[@]}"

DRY_RUN=0
STAGING_REHEARSAL=0
START_AT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --staging-rehearsal) STAGING_REHEARSAL=1; shift ;;
        --start-at) START_AT="$2"; shift 2 ;;
        --start-at=*) START_AT="${1#*=}"; shift ;;
        -h|--help)
            sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "Unknown arg: $1" >&2; exit 1 ;;
    esac
done

[ "$DRY_RUN" -eq 0 ] || [ "$STAGING_REHEARSAL" -eq 0 ] || {
    echo "--dry-run and --staging-rehearsal are mutually exclusive" >&2
    exit 2
}
[ "$STAGING_REHEARSAL" -eq 0 ] || [ -z "$START_AT" ] || {
    echo "--start-at is not valid for a fresh staging rehearsal" >&2
    exit 2
}

ALLOW_DIRTY=""
[ "${CARGO_PUBLISH_ALLOW_DIRTY:-0}" = "1" ] && ALLOW_DIRTY="--allow-dirty"

VERSION="$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"(.*)".*/\1/')"
REPO_ROOT="$PWD"
PUBLISH_SOURCE="$REPO_ROOT"
SOURCE_EXPORT=""

if [ -n "$START_AT" ] && ! printf '%s\n' "${ORDER[@]}" | grep -Fxq "$START_AT"; then
    echo "Unknown --start-at crate: $START_AT" >&2
    exit 1
fi

# Publication and rehearsal always run outside the VCS checkout. This prevents
# Cargo from injecting the hidden `.cargo_vcs_info.json` file, so the no-dotfile
# policy also holds for .crate payloads. Final runs require an exact clean
# archive; the explicitly development-only allow-dirty mode overlays the current
# tracked/untracked, non-ignored files onto a HEAD archive.
if [ -z "$ALLOW_DIRTY" ]; then
    [ -z "$(git status --porcelain)" ] || {
        echo "FATAL: Cargo release rehearsal/publication requires a clean tree" >&2
        exit 1
    }
    source_ref="${SOURCE_REF:-HEAD}"
    source_commit="$(git rev-parse "${source_ref}^{commit}")"
    [ "$(git rev-parse HEAD)" = "$source_commit" ] || {
        echo "FATAL: SOURCE_REF must identify the checked-out release commit" >&2
        exit 1
    }
else
    source_commit="$(git rev-parse HEAD)"
fi
SOURCE_EXPORT="$(mktemp -d "${TMPDIR:-/tmp}/teagarden-publish-source.XXXXXX")"
# shellcheck disable=SC2329 # Invoked by the EXIT trap below.
cleanup_source_export() {
    rm -rf -- "$SOURCE_EXPORT"
}
trap cleanup_source_export EXIT
git archive "$source_commit" | tar -x -C "$SOURCE_EXPORT"
if [ -n "$ALLOW_DIRTY" ]; then
    git ls-files --cached --others --exclude-standard -z \
        | tar --null -T - -cf - \
        | tar -xf - -C "$SOURCE_EXPORT"
    while IFS= read -r -d '' deleted; do
        rm -f -- "$SOURCE_EXPORT/$deleted"
    done < <(git ls-files --deleted -z)
fi
PUBLISH_SOURCE="$SOURCE_EXPORT"
cd "$PUBLISH_SOURCE"
[ "$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -1)" = "$VERSION" ] || {
    echo "FATAL: source export version differs from v$VERSION" >&2
    exit 1
}
printf 'Cargo source export: %s (%s%s)\n' "$source_commit" "$PUBLISH_SOURCE" \
    "$([ -z "$ALLOW_DIRTY" ] || printf ', dirty development overlay')"

verify_package_file_policy() {
    local crate="$1" package_list
    package_list="$(cargo package --locked --list -p "$crate" $ALLOW_DIRTY)"
    if printf '%s\n' "$package_list" | awk -F/ '
        {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^\./) bad = 1
            }
        }
        END { exit bad ? 0 : 1 }
    '; then
        echo "FATAL: Cargo package $crate contains a dot path" >&2
        printf '%s\n' "$package_list" | awk -F/ '
            {
                for (i = 1; i <= NF; i++) {
                    if ($i ~ /^\./) print
                }
            }
        ' >&2
        return 1
    fi
}

staging_rehearsal() (
    local registry_tool registry_version registry_dir install_root registry_log
    local registry_pid="" api index crate crate_count
    local registry_name=teagarden-staging

    registry_tool="$(command -v cargo-http-registry || true)"
    [ -n "$registry_tool" ] || {
        echo "FATAL: cargo-http-registry 0.1.8 is required" >&2
        echo "Install it with: cargo install --locked --version 0.1.8 cargo-http-registry" >&2
        return 1
    }
    registry_version="$($registry_tool --version)"
    [ "$registry_version" = "cargo-http-registry 0.1.8" ] || {
        echo "FATAL: expected cargo-http-registry 0.1.8, found: $registry_version" >&2
        return 1
    }

    registry_dir="$(mktemp -d "${TMPDIR:-/tmp}/teagarden-staging-registry.XXXXXX")"
    install_root="$(mktemp -d "${TMPDIR:-/tmp}/teagarden-staging-install.XXXXXX")"
    registry_log="$registry_dir/server.log"
    # shellcheck disable=SC2329 # Invoked by the EXIT trap in this subshell.
    cleanup_staging() {
        if [ -n "$registry_pid" ]; then
            kill "$registry_pid" >/dev/null 2>&1 || true
            wait "$registry_pid" >/dev/null 2>&1 || true
        fi
        rm -rf -- "$registry_dir" "$install_root"
    }
    trap cleanup_staging EXIT

    "$registry_tool" "$registry_dir" >"$registry_log" 2>&1 &
    registry_pid=$!
    for _ in $(seq 1 100); do
        [ -s "$registry_dir/config.json" ] && break
        kill -0 "$registry_pid" >/dev/null 2>&1 || {
            echo "FATAL: staging registry exited during startup" >&2
            tail -20 "$registry_log" >&2
            return 1
        }
        sleep 0.1
    done
    [ -s "$registry_dir/config.json" ] || {
        echo "FATAL: staging registry did not become ready" >&2
        return 1
    }
    api="$(jq -er .api "$registry_dir/config.json")"
    case "$api" in
        http://127.0.0.1:[0-9]*) ;;
        *) echo "FATAL: staging registry is not loopback-only: $api" >&2; return 1 ;;
    esac
    index="$api/git"

    printf 'staging registry: %s (disposable, loopback only)\n' "$index"
    printf 'source commit: %s\n' "$(git rev-parse HEAD)"
    printf 'cargo: %s\n' "$(cargo --version)"
    printf 'registry tool: %s\n' "$registry_version"

    for crate in "${ORDER[@]}"; do
        echo "=== staging $crate v$VERSION ==="
        verify_package_file_policy "$crate"
        CARGO_NET_GIT_FETCH_WITH_CLI=true cargo publish --locked \
            -p "$crate" $ALLOW_DIRTY --registry "$registry_name" \
            --token local-loopback-rehearsal \
            --config "registries.${registry_name}.index=\"${index}\""
        "$PUBLISH_SOURCE/scripts/release/verify-no-dotfiles.sh" \
            "$registry_dir/${crate}-${VERSION}.crate"
    done

    crate_count="$(find "$registry_dir" -maxdepth 1 -type f -name '*.crate' | wc -l)"
    [ "$crate_count" -eq "${#ORDER[@]}" ] || {
        echo "FATAL: staging registry contains $crate_count crates, expected ${#ORDER[@]}" >&2
        return 1
    }
    for crate in "${ORDER[@]}"; do
        [ -s "$registry_dir/${crate}-${VERSION}.crate" ] || {
            echo "FATAL: staging registry is missing ${crate}-${VERSION}.crate" >&2
            return 1
        }
    done

    CARGO_NET_GIT_FETCH_WITH_CLI=true cargo install --locked \
        --root "$install_root" --version "$VERSION" \
        --registry "$registry_name" \
        --config "registries.${registry_name}.index=\"${index}\"" \
        teagarden-cli
    [ -x "$install_root/bin/teagarden" ] || {
        echo "FATAL: staging install did not produce teagarden" >&2
        return 1
    }
    [ "$("$install_root/bin/teagarden" --version)" = "teagarden $VERSION" ] || {
        echo "FATAL: staging-installed CLI reports the wrong version" >&2
        return 1
    }

    echo "staging package SHA-256 values:"
    sha256sum "$registry_dir"/*.crate | LC_ALL=C sort
    printf 'Staging registry rehearsal: PASS (%s packages; installed teagarden %s)\n' \
        "$crate_count" "$VERSION"
)

if [ "$STAGING_REHEARSAL" -eq 1 ]; then
    staging_rehearsal
    exit 0
fi

# Wait until `crate@version` is resolvable from the crates.io index (or time out).
wait_for_index() {
    local crate="$1" tries=0
    printf '   waiting for %s@%s to index' "$crate" "$VERSION"
    while [ $tries -lt 60 ]; do
        if cargo search "$crate" 2>/dev/null | grep "^$crate = \"$VERSION\"" >/dev/null; then
            printf ' ok\n'; return 0
        fi
        printf '.'; sleep 5; tries=$((tries + 1))
    done
    printf '\n   (index wait timed out; refusing to continue)\n' >&2
    return 1
}

started=0
[ -z "$START_AT" ] && started=1

for crate in "${ORDER[@]}"; do
    [ "$crate" = "$START_AT" ] && started=1
    [ "$started" -eq 1 ] || { echo "skip $crate (before --start-at)"; continue; }

    echo "=== $crate v$VERSION ==="
    verify_package_file_policy "$crate"
    if [ "$DRY_RUN" -eq 1 ]; then
        out="$(cargo publish --locked --dry-run -p "$crate" $ALLOW_DIRTY 2>&1)" && rc=0 || rc=$?
        if [ "$rc" -eq 0 ]; then
            echo "   dry-run verified"
        elif echo "$out" | grep -q "no matching package named"; then
            echo "$out" | tail -8 >&2
            echo "   FAILED: deferred internal dependency; a dry run cannot claim release readiness" >&2
            exit 1
        else
            echo "$out" | tail -8
            echo "   FAILED (not a missing-internal-dep issue) — fix before publishing" >&2
            exit 1
        fi
    else
        cargo publish --locked --dry-run -p "$crate" $ALLOW_DIRTY
        echo "   crates.io dry-run verified"
        cargo publish --locked -p "$crate" $ALLOW_DIRTY
        wait_for_index "$crate"
    fi
done

echo "All done."
