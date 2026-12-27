#!/usr/bin/env bash
# Verify that every publishable workspace crate appears exactly once and only
# after each publishable internal dependency.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v jq >/dev/null 2>&1 || { echo "FATAL: jq is required" >&2; exit 1; }

ORDER=("$@")
[ "${#ORDER[@]}" -gt 0 ] || {
    echo "usage: check-publish-order.sh CRATE..." >&2
    exit 2
}

metadata="$(mktemp)"
trap 'rm -f "$metadata"' EXIT
cargo metadata --locked --no-deps --format-version 1 > "$metadata"
mapfile -t expected < <(jq -r '.packages[] | select(.publish != []) | .name' "$metadata" | sort)
mapfile -t actual < <(printf '%s\n' "${ORDER[@]}" | sort)

if [ "${#expected[@]}" -ne "${#actual[@]}" ] ||
   [ "$(printf '%s\n' "${expected[@]}")" != "$(printf '%s\n' "${actual[@]}")" ]; then
    echo "FATAL: publish order does not list every publishable crate exactly once" >&2
    diff -u <(printf '%s\n' "${expected[@]}") <(printf '%s\n' "${actual[@]}") >&2 || true
    exit 1
fi

declare -A position
for index in "${!ORDER[@]}"; do
    [ -z "${position[${ORDER[$index]}]+present}" ] || {
        echo "FATAL: duplicate crate in publish order: ${ORDER[$index]}" >&2
        exit 1
    }
    position["${ORDER[$index]}"]="$index"
done

while IFS=$'\t' read -r package dependency; do
    [ "$package" != "$dependency" ] || continue
    if [ "${position[$dependency]}" -ge "${position[$package]}" ]; then
        echo "FATAL: $package is ordered before internal dependency $dependency" >&2
        exit 1
    fi
done < <(jq -r '
  [.packages[] | select(.publish != []) | .name] as $published |
  .packages[] | select(.name as $name | $published | index($name)) |
  .name as $package |
  .dependencies[] |
  select(.kind != "dev" and (.name as $dependency | $published | index($dependency))) |
  [$package, .name] | @tsv
' "$metadata")

printf 'publish order: PASS (%s crates)\n' "${#ORDER[@]}"
