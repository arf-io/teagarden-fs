#!/usr/bin/env bash
# Sign release payloads with an SSH signing key. The private key is supplied by
# path and is never copied into the repository or release directory.

set -euo pipefail

[ "$#" -ge 2 ] || { echo "usage: sign-assets.sh PRIVATE_KEY DIST_DIR" >&2; exit 2; }
key="$1"
dist="$2"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
version="$(sed -nE 's/^version = "([^"]+)"/\1/p' "$repo/Cargo.toml" | head -1)"
[ -f "$key" ] || { echo "FATAL: signing key not found: $key" >&2; exit 1; }
[ -d "$dist" ] || { echo "FATAL: release directory not found: $dist" >&2; exit 1; }

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "FATAL: sha256sum or shasum is required" >&2
        return 1
    fi
}

manifest="$dist/checksums-sha256.txt"
"$(dirname "${BASH_SOURCE[0]}")/verify-no-dotfiles.sh" "$dist"
[ ! -e "$manifest" ] && [ ! -e "$manifest.sig" ] || {
    echo "FATAL: refusing to overwrite an existing checksum manifest/signature" >&2
    exit 1
}
if find "$dist" -maxdepth 1 -type f -name '*.sig' -print -quit | grep . >/dev/null; then
    echo "FATAL: refusing to overwrite existing release signatures" >&2
    exit 1
fi

payload_names=(
    "teagarden-v${version}-x86_64-linux-gnu.tar.gz"
    "teagarden-v${version}-x86_64-linux-gnu.tar.gz.sha256"
    "teagarden-v${version}-arm64-macos.tar.gz"
    "teagarden-v${version}-arm64-macos.tar.gz.sha256"
    "teagarden-v${version}.cdx.json"
    "teagarden-v${version}.intoto.jsonl"
    RELEASE_NOTES.md
    install.sh
    upgrade.sh
)
payloads=()
for name in "${payload_names[@]}"; do
    [ -s "$dist/$name" ] || { echo "FATAL: required release payload missing: $dist/$name" >&2; exit 1; }
    payloads+=("$dist/$name")
done
actual_payload_names=()
for entry in "$dist"/*; do
    [ -f "$entry" ] || { echo "FATAL: unexpected non-file release entry: $entry" >&2; exit 1; }
    name="$(basename "$entry")"
    case "$name" in *.sig|checksums-sha256.txt) continue ;; esac
    actual_payload_names+=("$name")
done
actual_payload_names_sorted="$(printf '%s\n' "${actual_payload_names[@]}" | LC_ALL=C sort)"
expected_payload_names_sorted="$(printf '%s\n' "${payload_names[@]}" | LC_ALL=C sort)"
[ "$actual_payload_names_sorted" = "$expected_payload_names_sorted" ] || {
    echo "FATAL: release directory contains a missing or unexpected payload" >&2
    diff -u <(printf '%s\n' "$expected_payload_names_sorted") \
        <(printf '%s\n' "$actual_payload_names_sorted") >&2 || true
    exit 1
}
"$(dirname "${BASH_SOURCE[0]}")/verify-payload-metadata.sh" "$dist"
for file in "${payloads[@]}"; do
    [ ! -e "$file.sig" ] || {
        echo "FATAL: refusing to overwrite signature: $file.sig" >&2
        exit 1
    }
done

(
    cd "$dist"
    for file in "${payloads[@]}"; do
        printf '%s  %s\n' "$(sha256_file "$(basename "$file")")" "$(basename "$file")" \
            >> "$(basename "$manifest")"
    done
)

for file in "${payloads[@]}" "$manifest"; do
    ssh-keygen -Y sign -f "$key" -n teagarden-release "$file" >/dev/null
    [ -s "$file.sig" ] || { echo "FATAL: signature missing for $file" >&2; exit 1; }
done

printf 'signed %s payloads plus checksum manifest\n' "${#payloads[@]}"
