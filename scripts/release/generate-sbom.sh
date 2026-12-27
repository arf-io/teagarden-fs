#!/usr/bin/env bash
# Generate a CycloneDX 1.5 JSON SBOM from Cargo's exact locked resolution.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
version="${1:-$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -1)}"
output="${2:-dist/teagarden-v${version}.cdx.json}"
source_ref="${SOURCE_REF:-HEAD}"
metadata="$(mktemp)"
trap 'rm -f "$metadata"' EXIT

[ ! -e "$output" ] || {
    echo "FATAL: refusing to overwrite existing SBOM: $output" >&2
    exit 1
}

command -v jq >/dev/null 2>&1 || { echo "FATAL: jq is required" >&2; exit 1; }
commit="$(git rev-parse "${source_ref}^{commit}")"
[ "$(git rev-parse HEAD)" = "$commit" ] || {
    echo "FATAL: SBOM checkout HEAD is not source commit $commit" >&2
    exit 1
}
git diff --quiet "$commit" -- || {
    echo "FATAL: tracked working tree differs from source commit $commit" >&2
    exit 1
}
cargo metadata --locked --format-version 1 > "$metadata"
mkdir -p "$(dirname "$output")"

jq --arg version "$version" \
   --arg commit "$commit" \
   --arg cargo_version "$(cargo --version | awk '{print $2}')" \
   --arg generated "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '
  def ref: "pkg:cargo/" + .name + "@" + .version;
  . as $m |
  {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    metadata: {
      timestamp: $generated,
      tools: {components: [{type: "application", name: "cargo", version: $cargo_version}]},
      component: {
        type: "application", "bom-ref": ("pkg:cargo/teagarden-cli@" + $version),
        name: "teagarden-cli", version: $version,
        purl: ("pkg:cargo/teagarden-cli@" + $version),
        properties: [{name: "teagarden:gitCommit", value: $commit}]
      }
    },
    components: [
      $m.packages[] |
      {
        type: "library", "bom-ref": ref, name, version, purl: ref
      }
      + (if .license then {licenses: [{expression: .license}]} else {} end)
    ] | unique_by(."bom-ref"),
    dependencies: [
      $m.resolve.nodes[] as $node |
      ($m.packages[] | select(.id == $node.id)) as $pkg |
      {
        ref: ($pkg | ref),
        dependsOn: [
          $node.deps[].pkg as $dep |
          ($m.packages[] | select(.id == $dep) | ref)
        ] | unique | sort
      }
    ] | sort_by(.ref)
  }
' "$metadata" > "$output"

jq -e '.bomFormat == "CycloneDX" and .specVersion == "1.5" and (.components | length > 0)' \
    "$output" >/dev/null
printf 'SBOM: %s (%s components)\n' "$output" "$(jq '.components | length' "$output")"
