#!/usr/bin/env bash

set -euo pipefail

invocation_dir="$PWD"
[ "$#" -eq 1 ] || { echo "usage: verify-assets.sh DIST_DIR" >&2; exit 2; }
case "$1" in
    /*) dist="$1" ;;
    *) dist="$invocation_dir/$1" ;;
esac
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
allowed_signers="$PWD/release/allowed_signers"
principal="${TEAGARDEN_RELEASE_PRINCIPAL:?set TEAGARDEN_RELEASE_PRINCIPAL to the release signing principal in release/allowed_signers}"
manifest="$dist/checksums-sha256.txt"
version="$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -1)"

if command -v sha256sum >/dev/null 2>&1; then
    checksum_command=(sha256sum -c)
elif command -v shasum >/dev/null 2>&1; then
    checksum_command=(shasum -a 256 -c)
else
    echo "FATAL: sha256sum or shasum is required" >&2
    exit 1
fi

[ -s "$manifest" ] || { echo "FATAL: checksum manifest is missing" >&2; exit 1; }
[ -s "$manifest.sig" ] || { echo "FATAL: checksum signature is missing" >&2; exit 1; }
"$PWD/scripts/release/verify-no-dotfiles.sh" "$dist"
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
expected_names=(checksums-sha256.txt checksums-sha256.txt.sig)
for name in "${payload_names[@]}"; do
    [ -s "$dist/$name" ] || { echo "FATAL: required release payload missing: $dist/$name" >&2; exit 1; }
    [ -s "$dist/$name.sig" ] || { echo "FATAL: signature missing for $dist/$name" >&2; exit 1; }
    expected_names+=("$name" "$name.sig")
done
actual_names=()
for entry in "$dist"/*; do
    [ -f "$entry" ] || { echo "FATAL: unexpected non-file release entry: $entry" >&2; exit 1; }
    actual_names+=("$(basename "$entry")")
done
actual_names_sorted="$(printf '%s\n' "${actual_names[@]}" | LC_ALL=C sort)"
expected_names_sorted="$(printf '%s\n' "${expected_names[@]}" | LC_ALL=C sort)"
[ "$actual_names_sorted" = "$expected_names_sorted" ] || {
    echo "FATAL: release asset set is not the exact supported allowlist" >&2
    diff -u <(printf '%s\n' "$expected_names_sorted") \
        <(printf '%s\n' "$actual_names_sorted") >&2 || true
    exit 1
}

# Authenticate every exact-allowlist payload before parsing any manifest,
# archive, SBOM, or provenance content. The verifier treats dist as untrusted
# input until this loop has completed.
while IFS= read -r file; do
    [ -s "$file.sig" ] || { echo "FATAL: signature missing for $file" >&2; exit 1; }
    ssh-keygen -Y verify -f "$allowed_signers" -I "$principal" \
        -n teagarden-release -s "$file.sig" < "$file" >/dev/null
done < <(find "$dist" -maxdepth 1 -type f ! -name '*.sig' | sort)

"$PWD/scripts/release/verify-payload-metadata.sh" "$dist"
manifest_names_sorted="$(awk '{name=$2; sub(/^\*/, "", name); print name}' \
    "$manifest" | LC_ALL=C sort)"
payload_names_sorted="$(printf '%s\n' "${payload_names[@]}" | LC_ALL=C sort)"
[ "$manifest_names_sorted" = "$payload_names_sorted" ] || {
    echo "FATAL: combined checksum manifest does not enumerate exactly the release payloads" >&2
    exit 1
}
(
    cd "$dist"
    "${checksum_command[@]}" "$(basename "$manifest")"
    for checksum in ./*.tar.gz.sha256; do
        "${checksum_command[@]}" "$(basename "$checksum")"
    done
)

for archive in "$dist"/*.tar.gz; do
    [ -e "$archive" ] || continue
    "$PWD/scripts/release/verify-no-dotfiles.sh" "$archive"
done
printf 'release verification: PASS\n'
