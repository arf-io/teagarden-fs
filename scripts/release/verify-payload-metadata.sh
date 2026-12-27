#!/usr/bin/env bash
# Verify that an unsigned or signed release payload is internally consistent
# with this exact checkout. Signature verification remains the caller's job.

set -euo pipefail

invocation_dir="$PWD"
[ "$#" -eq 1 ] || { echo "usage: verify-payload-metadata.sh DIST_DIR" >&2; exit 2; }
case "$1" in
    /*) dist="$1" ;;
    *) dist="$invocation_dir/$1" ;;
esac
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo"

command -v jq >/dev/null 2>&1 || { echo "FATAL: jq is required" >&2; exit 1; }
[ -d "$dist" ] || { echo "FATAL: release directory not found: $dist" >&2; exit 1; }
version="$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -1)"
source_ref="${SOURCE_REF:-HEAD}"
commit="$(git rev-parse "${source_ref}^{commit}")"
[ "$(git rev-parse HEAD)" = "$commit" ] || {
    echo "FATAL: payload checkout HEAD is not source commit $commit" >&2
    exit 1
}
git diff --quiet "$commit" -- || {
    echo "FATAL: tracked checkout differs from payload source commit $commit" >&2
    exit 1
}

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

archives=(
    "teagarden-v${version}-x86_64-linux-gnu.tar.gz"
    "teagarden-v${version}-arm64-macos.tar.gz"
)
for archive_name in "${archives[@]}"; do
    archive="$dist/$archive_name"
    checksum="$archive.sha256"
    [ -s "$archive" ] && [ -s "$checksum" ] || {
        echo "FATAL: archive/checksum pair is incomplete: $archive_name" >&2
        exit 1
    }
    expected="$(awk -v name="$archive_name" \
        '$2 == name || $2 == "*" name {print $1}' "$checksum")"
    [ "$(printf '%s\n' "$expected" | grep -Ecx '[0-9a-f]{64}')" -eq 1 ] \
        && [ "$(sha256_file "$archive")" = "$expected" ] || {
        echo "FATAL: checksum does not verify uniquely for $archive_name" >&2
        exit 1
    }
    [ "$(tar -tzf "$archive" | grep -Fxc 'BUILD-INFO.txt')" -eq 1 ] || {
        echo "FATAL: $archive_name has no unique BUILD-INFO.txt" >&2
        exit 1
    }
    build_info="$(tar -xOzf "$archive" BUILD-INFO.txt)"
    archive_commit="$(sed -n 's/^source_commit=//p' <<<"$build_info")"
    archive_version="$(sed -n 's/^version=//p' <<<"$build_info")"
    archive_target="$(sed -n 's/^target=//p' <<<"$build_info")"
    archive_features="$(sed -n 's/^features=//p' <<<"$build_info")"
    [ "$archive_commit" = "$commit" ] && [ "$archive_version" = "$version" ] || {
        echo "FATAL: $archive_name does not bind exact commit/version" >&2
        exit 1
    }
    case "$archive_name:$archive_target:$archive_features" in
        "teagarden-v${version}-x86_64-linux-gnu.tar.gz:x86_64-unknown-linux-gnu:full") ;;
        "teagarden-v${version}-arm64-macos.tar.gz:aarch64-apple-darwin:full") ;;
        *) echo "FATAL: $archive_name is outside the supported target/features matrix" >&2; exit 1 ;;
    esac
    scripts/release/verify-no-dotfiles.sh "$archive" >/dev/null
done

sbom="$dist/teagarden-v${version}.cdx.json"
provenance="$dist/teagarden-v${version}.intoto.jsonl"
[ -s "$sbom" ] && [ -s "$provenance" ] || {
    echo "FATAL: SBOM or provenance is missing" >&2
    exit 1
}
jq -e --arg version "$version" --arg commit "$commit" '
  .bomFormat == "CycloneDX" and .specVersion == "1.5" and
  .metadata.component.version == $version and
  any(.metadata.component.properties[]?;
    .name == "teagarden:gitCommit" and .value == $commit)
' "$sbom" >/dev/null || { echo "FATAL: SBOM source identity mismatch" >&2; exit 1; }
jq -e --arg commit "$commit" '
  ._type == "https://in-toto.io/Statement/v1" and
  .predicateType == "https://slsa.dev/provenance/v1" and
  .predicate.buildDefinition.externalParameters.commit == $commit and
  .predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit == $commit
' "$provenance" >/dev/null || {
    echo "FATAL: provenance source identity mismatch" >&2
    exit 1
}

cmp RELEASE_NOTES.md "$dist/RELEASE_NOTES.md" >/dev/null || {
    echo "FATAL: release notes payload differs from this checkout" >&2
    exit 1
}
cmp scripts/install.sh "$dist/install.sh" >/dev/null || {
    echo "FATAL: installer payload differs from this checkout" >&2
    exit 1
}
cmp scripts/upgrade.sh "$dist/upgrade.sh" >/dev/null || {
    echo "FATAL: upgrader payload differs from this checkout" >&2
    exit 1
}

provenance_subjects=(
    "${archives[@]}"
    "teagarden-v${version}.cdx.json"
    RELEASE_NOTES.md
    install.sh
    upgrade.sh
)
actual_subject_names="$(jq -r '.subject[].name' "$provenance" | LC_ALL=C sort)"
expected_subject_names="$(printf '%s\n' "${provenance_subjects[@]}" | LC_ALL=C sort)"
[ "$actual_subject_names" = "$expected_subject_names" ] || {
    echo "FATAL: provenance subject allowlist mismatch" >&2
    exit 1
}
for name in "${provenance_subjects[@]}"; do
    [ -s "$dist/$name" ] || { echo "FATAL: provenance subject missing: $name" >&2; exit 1; }
    recorded="$(jq -r --arg name "$name" \
        '[.subject[] | select(.name == $name) | .digest.sha256] | if length == 1 then .[0] else "" end' \
        "$provenance")"
    [ "$recorded" = "$(sha256_file "$dist/$name")" ] || {
        echo "FATAL: provenance digest mismatch for $name" >&2
        exit 1
    }
done

printf 'release payload metadata: PASS (%s at %s)\n' "$version" "$commit"
