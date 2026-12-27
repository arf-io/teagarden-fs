#!/usr/bin/env bash
# Generate an in-toto Statement carrying SLSA v1 build provenance for every
# unsigned release payload in a directory.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
source_ref="${SOURCE_REF:-HEAD}"
version="${1:-$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -1)}"
dist="${2:-dist}"
output="$dist/teagarden-v${version}.intoto.jsonl"
subjects="$(mktemp)"
trap 'rm -f "$subjects" "$subjects.next"' EXIT

[ ! -e "$output" ] || {
    echo "FATAL: refusing to overwrite existing provenance: $output" >&2
    exit 1
}

command -v jq >/dev/null 2>&1 || { echo "FATAL: jq is required" >&2; exit 1; }
commit="$(git rev-parse "${source_ref}^{commit}")"
[ "$(git rev-parse HEAD)" = "$commit" ] || {
    echo "FATAL: provenance checkout HEAD is not source commit $commit" >&2
    exit 1
}
source_uri="${SOURCE_URI:-$(git config --get remote.forgejo.url || true)}"
builder_uri="${BUILDER_URI:-}"
[ -n "$source_uri" ] || {
    echo "FATAL: SOURCE_URI is required when remote.forgejo.url is unavailable" >&2
    exit 1
}
[ -n "$builder_uri" ] || {
    echo "FATAL: BUILDER_URI must identify the exact workflow or build procedure" >&2
    exit 1
}
git diff --quiet "$commit" -- || {
    echo "FATAL: tracked working tree differs from source commit $commit" >&2
    exit 1
}

printf '[]' > "$subjects"
while IFS= read -r file; do
    name="$(basename "$file")"
    digest="$(sha256sum "$file" | awk '{print $1}')"
    jq --arg name "$name" --arg digest "$digest" \
        '. + [{name: $name, digest: {sha256: $digest}}]' "$subjects" > "$subjects.next"
    mv "$subjects.next" "$subjects"
done < <(find "$dist" -maxdepth 1 -type f \
    \( -name '*.tar.gz' -o -name '*.cdx.json' -o -name 'RELEASE_NOTES.md' \
       -o -name 'install.sh' -o -name 'upgrade.sh' \) | sort)

[ "$(jq length "$subjects")" -gt 0 ] || {
    echo "FATAL: no release payloads found in $dist" >&2
    exit 1
}
for required in \
    "$dist/teagarden-v${version}-x86_64-linux-gnu.tar.gz" \
    "$dist/teagarden-v${version}-arm64-macos.tar.gz" \
    "$dist/teagarden-v${version}.cdx.json" \
    "$dist/RELEASE_NOTES.md" \
    "$dist/install.sh" \
    "$dist/upgrade.sh"; do
    [ -s "$required" ] || {
        echo "FATAL: required release payload missing: $required" >&2
        exit 1
    }
done

while IFS= read -r archive; do
    [ "$(tar -tzf "$archive" | grep -Fxc 'BUILD-INFO.txt')" -eq 1 ] || {
        echo "FATAL: $archive has no unique BUILD-INFO.txt" >&2
        exit 1
    }
    build_info="$(tar -xOzf "$archive" BUILD-INFO.txt)"
    archive_commit="$(printf '%s\n' "$build_info" | sed -n 's/^source_commit=//p')"
    archive_version="$(printf '%s\n' "$build_info" | sed -n 's/^version=//p')"
    archive_target="$(printf '%s\n' "$build_info" | sed -n 's/^target=//p')"
    archive_features="$(printf '%s\n' "$build_info" | sed -n 's/^features=//p')"
    [ "$archive_commit" = "$commit" ] || {
        echo "FATAL: $archive was built from $archive_commit, not $commit" >&2
        exit 1
    }
    [ "$archive_version" = "$version" ] || {
        echo "FATAL: $archive records v$archive_version, not v$version" >&2
        exit 1
    }
    case "$(basename "$archive")" in
        "teagarden-v${version}-x86_64-linux-gnu.tar.gz")
            expected_target=x86_64-unknown-linux-gnu
            expected_features=full
            ;;
        "teagarden-v${version}-arm64-macos.tar.gz")
            expected_target=aarch64-apple-darwin
            expected_features=full
            ;;
        *)
            echo "FATAL: unexpected release archive: $archive" >&2
            exit 1
            ;;
    esac
    [ "$archive_target" = "$expected_target" ] || {
        echo "FATAL: $archive records target $archive_target, not $expected_target" >&2
        exit 1
    }
    [ "$archive_features" = "$expected_features" ] || {
        echo "FATAL: $archive records features $archive_features, not $expected_features" >&2
        exit 1
    }
done < <(find "$dist" -maxdepth 1 -type f -name '*.tar.gz' | sort)

while IFS= read -r sbom; do
    jq -e --arg commit "$commit" '
      any(.metadata.component.properties[]?;
        .name == "teagarden:gitCommit" and .value == $commit)
    ' "$sbom" >/dev/null || {
        echo "FATAL: $sbom does not identify source commit $commit" >&2
        exit 1
    }
done < <(find "$dist" -maxdepth 1 -type f -name '*.cdx.json' | sort)

jq -cn \
    --arg commit "$commit" \
    --arg source "$source_uri" \
    --arg builder "$builder_uri" \
    --arg invocation "${FORGEJO_RUN_ID:-local-$(date -u +%Y%m%dT%H%M%SZ)}" \
    --arg started "${BUILD_STARTED_ON:-}" \
    --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --slurpfile subjects "$subjects" '
    {
      _type: "https://in-toto.io/Statement/v1",
      subject: $subjects[0],
      predicateType: "https://slsa.dev/provenance/v1",
      predicate: {
        buildDefinition: {
          buildType: "https://teagarden.arf.io/release-build/v1",
          externalParameters: {source: $source, commit: $commit},
          internalParameters: {},
          resolvedDependencies: [{uri: ("git+" + $source), digest: {gitCommit: $commit}}]
        },
        runDetails: {
          builder: {id: $builder},
          metadata: ({invocationId: $invocation, finishedOn: $finished}
            + (if $started == "" then {} else {startedOn: $started} end))
        }
      }
    }
  ' > "$output"

jq -e '._type == "https://in-toto.io/Statement/v1" and (.subject | length > 0)' "$output" >/dev/null
printf 'provenance: %s (%s subjects)\n' "$output" "$(jq '.subject | length' "$output")"
