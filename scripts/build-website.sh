#!/usr/bin/env bash
# Build an explicit, no-dotfile static website bundle.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
output="${1:-website-dist}"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
source_epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
printf '%s' "$source_epoch" | grep -Eq '^[0-9]+$' || {
    echo "FATAL: SOURCE_DATE_EPOCH must be an unsigned integer" >&2
    exit 1
}

checksum_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1"
    else
        echo "FATAL: sha256sum or shasum is required" >&2
        return 1
    fi
}

checksum_verify() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "$1"
    else
        shasum -a 256 -c "$1"
    fi
}

tar_version="$(tar --version 2>/dev/null | head -1 || true)"
if [[ "$tar_version" == *"GNU tar"* ]]; then
    archive_tar=tar
elif command -v gtar >/dev/null 2>&1 \
    && [[ "$(gtar --version 2>/dev/null | head -1 || true)" == *"GNU tar"* ]]; then
    archive_tar=gtar
else
    echo "FATAL: GNU tar is required for normalized website bundles (install gtar on macOS)" >&2
    exit 1
fi

install -m 0644 website/index.html "$stage/index.html"
install -m 0644 website/styles.css "$stage/styles.css"
install -m 0644 docs/screenshots/portal-file-browser.png "$stage/portal-file-browser.png"
scripts/release/verify-no-dotfiles.sh "$stage"

mkdir -p "$output"
archive="$output/teagarden-website.tar.gz"
checksum="$archive.sha256"
[ ! -e "$archive" ] && [ ! -e "$checksum" ] || {
    echo "FATAL: refusing to overwrite an existing website bundle" >&2
    exit 1
}
"$archive_tar" --sort=name --format=ustar --mtime="@${source_epoch}" \
    --owner=0 --group=0 --numeric-owner -cf - -C "$stage" \
    index.html styles.css portal-file-browser.png \
    | gzip -n > "$archive"
scripts/release/verify-no-dotfiles.sh "$archive"
(
    cd "$output"
    checksum_file teagarden-website.tar.gz > teagarden-website.tar.gz.sha256
    checksum_verify teagarden-website.tar.gz.sha256
)
printf 'website bundle: %s\n' "$archive"
