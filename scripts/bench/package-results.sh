#!/usr/bin/env bash
# Package, sign, and optionally upload a flat directory of benchmark results.

set -euo pipefail

upload=0
if [ "${1:-}" = "--upload" ]; then
    upload=1
    shift
fi
[ "$#" -eq 2 ] || {
    echo "usage: package-results.sh [--upload] RESULTS_DIR OUTPUT_DIR" >&2
    exit 2
}

invocation_dir="$PWD"
resolve_input_path() {
    case "$1" in
        "") printf '' ;;
        /*) printf '%s' "$1" ;;
        *) printf '%s/%s' "$invocation_dir" "$1" ;;
    esac
}
results="$(resolve_input_path "$1")"
output="$(resolve_input_path "$2")"
binary="$(resolve_input_path "${BENCH_BINARY:-}")"
signing_key="$(resolve_input_path "${BENCH_SIGNING_KEY:-}")"
release_archive="$(resolve_input_path "${BENCH_RELEASE_ARCHIVE:-}")"
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
repo="$PWD"
runner_id="${BENCH_RUNNER_ID:-}"
allowed_signers="$repo/release/allowed_signers"
release_principal="${TEAGARDEN_RELEASE_PRINCIPAL:?set TEAGARDEN_RELEASE_PRINCIPAL to the release signing principal in release/allowed_signers}"
signature_namespace="teagarden-release"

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

[ -n "$runner_id" ] || { echo "FATAL: BENCH_RUNNER_ID is required" >&2; exit 1; }
printf '%s' "$runner_id" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || {
    echo "FATAL: BENCH_RUNNER_ID must be a non-personal 1-64 character label" >&2
    exit 1
}
[ -d "$results" ] || { echo "FATAL: results directory not found: $results" >&2; exit 1; }
[ -x "$binary" ] || { echo "FATAL: BENCH_BINARY is not executable: $binary" >&2; exit 1; }
[ -f "$signing_key" ] || { echo "FATAL: BENCH_SIGNING_KEY not found" >&2; exit 1; }
[ -s "$allowed_signers" ] || { echo "FATAL: pinned release signer policy is missing" >&2; exit 1; }
[ -f "$release_archive" ] || {
    echo "FATAL: BENCH_RELEASE_ARCHIVE is required to bind the binary to audited source" >&2
    exit 1
}
[ -s "$release_archive.sha256" ] && [ -s "$release_archive.sig" ] || {
    echo "FATAL: release archive checksum/signature siblings are required" >&2
    exit 1
}
[ -z "$(git status --porcelain)" ] || {
    echo "FATAL: working tree contains tracked or untracked changes" >&2
    exit 1
}
[ -z "$(find "$results" -mindepth 2 -print -quit)" ] || {
    echo "FATAL: benchmark results must be a flat directory" >&2
    exit 1
}
"$repo/scripts/release/verify-no-dotfiles.sh" "$results"

version="$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -1)"
"$binary" --version | grep -Fx "teagarden $version" >/dev/null || {
    echo "FATAL: benchmark binary version does not match workspace v$version" >&2
    exit 1
}
commit="$(git rev-parse HEAD)"
binary_sha="$(sha256_file "$binary")"
archive_name="$(basename "$release_archive")"
archive_sha="$(sha256_file "$release_archive")"
expected_archive_sha="$(awk -v name="$archive_name" \
    '$2 == name || $2 == "*" name {print $1}' "$release_archive.sha256")"
[ "$(printf '%s\n' "$expected_archive_sha" | grep -Ecx '[0-9a-f]{64}')" -eq 1 ] \
    && [ "$archive_sha" = "$expected_archive_sha" ] || {
    echo "FATAL: release archive checksum does not verify" >&2
    exit 1
}
ssh-keygen -Y verify -f "$allowed_signers" -I "$release_principal" \
    -n "$signature_namespace" -s "$release_archive.sig" < "$release_archive" >/dev/null
[ "$(tar -tzf "$release_archive" | grep -Fxc 'teagarden')" -eq 1 ] || {
    echo "FATAL: release archive has no unique teagarden binary" >&2
    exit 1
}
[ "$(tar -tzf "$release_archive" | grep -Fxc 'BUILD-INFO.txt')" -eq 1 ] || {
    echo "FATAL: release archive has no unique BUILD-INFO.txt" >&2
    exit 1
}
archive_binary_sha="$(tar -xOzf "$release_archive" teagarden | sha256_file /dev/stdin)"
[ "$archive_binary_sha" = "$binary_sha" ] || {
    echo "FATAL: BENCH_BINARY does not match the signed release archive" >&2
    exit 1
}
build_info="$(tar -xOzf "$release_archive" BUILD-INFO.txt)"
build_commit="$(printf '%s\n' "$build_info" | sed -n 's/^source_commit=//p')"
build_version="$(printf '%s\n' "$build_info" | sed -n 's/^version=//p')"
build_target="$(printf '%s\n' "$build_info" | sed -n 's/^target=//p')"
build_features="$(printf '%s\n' "$build_info" | sed -n 's/^features=//p')"
build_schema="$(printf '%s\n' "$build_info" | sed -n 's/^schema=//p')"
[ "$build_commit" = "$commit" ] && [ "$build_version" = "$version" ] || {
    echo "FATAL: signed release archive does not identify this exact source commit/version" >&2
    exit 1
}
[ "$build_schema" = "https://teagarden.arf.io/release-build-info/v1" ] || {
    echo "FATAL: signed release archive has an unsupported build-info schema" >&2
    exit 1
}
case "$build_target:$build_features:$archive_name" in
    "x86_64-unknown-linux-gnu:full:teagarden-v${version}-x86_64-linux-gnu.tar.gz") ;;
    "aarch64-apple-darwin:full:teagarden-v${version}-arm64-macos.tar.gz") ;;
    *)
        echo "FATAL: signed archive is outside the supported release matrix" >&2
        exit 1 ;;
esac
run_id="${BENCH_RUN_ID:-${commit:0:12}-$(date -u +%Y%m%dT%H%M%SZ)}"
printf '%s' "$run_id" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$' || {
    echo "FATAL: BENCH_RUN_ID must be a non-hidden 1-96 character path-safe label" >&2
    exit 1
}
stage="$(mktemp -d)"
upload_config=""
download_check=""
trap 'rm -rf "$stage"; [ -z "$upload_config" ] || rm -f "$upload_config"; [ -z "$download_check" ] || rm -f "$download_check"' EXIT
mkdir -p "$stage/results" "$output"

files_json='[]'
while IFS= read -r file; do
    name="$(basename "$file")"
    printf '%s' "$name" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' || {
        echo "FATAL: benchmark result filename is not a non-hidden path-safe label: $name" >&2
        exit 1
    }
    [ -s "$file" ] || { echo "FATAL: empty benchmark result: $file" >&2; exit 1; }
    install -m 0644 "$file" "$stage/results/$name"
    digest="$(sha256_file "$file")"
    size="$(wc -c < "$file" | tr -d ' ')"
    files_json="$(jq -cn --argjson old "$files_json" --arg name "$name" \
        --arg sha "$digest" --argjson size "$size" \
        '$old + [{name: $name, bytes: $size, sha256: $sha}]')"
done < <(find "$results" -maxdepth 1 -type f | sort)
[ "$(jq -r length <<< "$files_json")" -gt 0 ] || {
    echo "FATAL: results directory contains no files" >&2
    exit 1
}

jq -n \
    --arg schema "https://teagarden.arf.io/benchmark-provenance/v1" \
    --arg run_id "$run_id" --arg runner_id "$runner_id" \
    --arg commit "$commit" --arg version "$version" \
    --arg binary_sha256 "$binary_sha" \
    --arg binary_version "$($binary --version)" \
    --arg release_archive "$archive_name" --arg release_archive_sha256 "$archive_sha" \
    --arg release_target "$build_target" --arg release_features "$build_features" \
    --arg signature_principal "$release_principal" \
    --arg signature_namespace "$signature_namespace" \
    --arg allowed_signers_sha256 "$(sha256_file "$allowed_signers")" \
    --arg generated_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg os "$(uname -srm)" --arg rustc "$(rustc --version)" \
    --arg cargo "$(cargo --version)" --argjson files "$files_json" \
    '{schema: $schema, run_id: $run_id, runner_id: $runner_id,
      source: {git_commit: $commit, workspace_version: $version},
      binary: {version_output: $binary_version, sha256: $binary_sha256},
      release_archive: {name: $release_archive, sha256: $release_archive_sha256,
        target: $release_target, features: $release_features},
      signature: {principal: $signature_principal, namespace: $signature_namespace,
        allowed_signers_sha256: $allowed_signers_sha256},
      environment: {os: $os, rustc: $rustc, cargo: $cargo},
      generated_at: $generated_at, results: $files}' > "$stage/provenance.json"

archive="$output/teagarden-benchmark-${run_id}.tar.gz"
[ ! -e "$archive" ] && [ ! -e "$archive.sig" ] && [ ! -e "$archive.sha256" ] || {
    echo "FATAL: refusing to overwrite an existing benchmark bundle" >&2
    exit 1
}
tar -cf - -C "$stage" provenance.json results | gzip -n > "$archive"
"$repo/scripts/release/verify-no-dotfiles.sh" "$archive"
printf '%s  %s\n' "$(sha256_file "$archive")" "$(basename "$archive")" \
    > "$archive.sha256"
ssh-keygen -Y sign -f "$signing_key" -n teagarden-release "$archive" >/dev/null
[ -s "$archive.sig" ] || { echo "FATAL: benchmark signature was not created" >&2; exit 1; }
archive_digest="$(sha256_file "$archive")"
[ "$(awk -v name="$(basename "$archive")" '$2 == name {print $1}' "$archive.sha256")" \
    = "$archive_digest" ] || { echo "FATAL: benchmark checksum self-check failed" >&2; exit 1; }
ssh-keygen -Y verify -f "$allowed_signers" -I "$release_principal" \
    -n "$signature_namespace" -s "$archive.sig" < "$archive" >/dev/null

if [ "$upload" -eq 1 ]; then
    : "${BENCH_UPLOAD_BASE:?BENCH_UPLOAD_BASE is required with --upload}"
    : "${BENCH_UPLOAD_TOKEN_FILE:?BENCH_UPLOAD_TOKEN_FILE is required with --upload}"
    [ -s "$BENCH_UPLOAD_TOKEN_FILE" ] || { echo "FATAL: upload token file is empty" >&2; exit 1; }
    upload_config="$(mktemp)"
    chmod 600 "$upload_config"
    printf 'header = "Authorization: token %s"\nfail-with-body\nsilent\nshow-error\n' \
        "$(tr -d '\r\n' < "$BENCH_UPLOAD_TOKEN_FILE")" > "$upload_config"
    # Publish verification metadata first and the archive last. Consumers can
    # use archive visibility as the completion marker; a failed partial upload
    # never exposes an apparently complete bundle.
    for file in "$archive.sha256" "$archive.sig" "$archive"; do
        url="${BENCH_UPLOAD_BASE%/}/$(basename "$file")"
        curl --config "$upload_config" -H 'If-None-Match: *' --upload-file "$file" "$url"
        download_check="$(mktemp)"
        curl --config "$upload_config" --output "$download_check" "$url"
        cmp "$file" "$download_check" || {
            echo "FATAL: uploaded benchmark object differs from local payload: $url" >&2
            exit 1
        }
        rm -f "$download_check"
        download_check=""
        printf 'uploaded and read-back verified %s\n' "$(basename "$file")"
    done
fi

printf 'benchmark bundle: %s\n' "$archive"
printf 'benchmark signature: %s\n' "$archive.sig"
printf 'benchmark checksum: %s\n' "$archive.sha256"
