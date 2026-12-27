#!/usr/bin/env bash
# Build an explicit no-dotfile Wiki.js publication bundle.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
output="${1:-wiki-dist}"
manifest="wiki/manifest.json"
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
    echo "FATAL: GNU tar is required for normalized wiki bundles (install gtar on macOS)" >&2
    exit 1
fi

command -v jq >/dev/null 2>&1 || { echo "FATAL: jq is required" >&2; exit 1; }
jq -e '. as $items |
  type == "array" and length > 0 and all(.[];
    (.source | type == "string") and (.path | test("^teagarden(?:/[a-z0-9-]+)*$")) and
    (.title | type == "string") and (.description | type == "string")) and
  (($items | map(.source) | unique | length) == ($items | length)) and
  (($items | map(.path) | unique | length) == ($items | length))' \
  "$manifest" >/dev/null

install -d -m 0755 "$stage/pages"
mkdir -p "$output"
install -m 0644 "$manifest" "$stage/manifest.json"
while IFS= read -r source; do
    [ -f "$source" ] || { echo "FATAL: wiki source missing: $source" >&2; exit 1; }
    destination="pages/${source//\//--}"
    install -m 0644 "$source" "$stage/$destination"
done < <(jq -r '.[].source' "$manifest")

archive="$output/teagarden-wiki.tar.gz"
checksum="$archive.sha256"
[ ! -e "$archive" ] && [ ! -e "$checksum" ] || {
    echo "FATAL: refusing to overwrite an existing wiki bundle" >&2
    exit 1
}
"$archive_tar" --sort=name --format=ustar --mtime="@${source_epoch}" \
    --owner=0 --group=0 --numeric-owner -cf - -C "$stage" \
    manifest.json pages | gzip -n > "$archive"
scripts/release/verify-no-dotfiles.sh "$archive"
(
    cd "$output"
    checksum_file teagarden-wiki.tar.gz > teagarden-wiki.tar.gz.sha256
    checksum_verify teagarden-wiki.tar.gz.sha256
)
printf 'wiki bundle: %s\n' "$archive"
