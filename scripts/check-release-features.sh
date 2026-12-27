#!/usr/bin/env bash
# What is released is the program with its default features, on every system.
# This fails when a script that builds, records or checks a release archive names a
# smaller set. The Mac archive once left out the REST server, the dead man's switch,
# the policy for several factors and the opening of older volumes that way.
# Usage: scripts/check-release-features.sh [FOLDER OF THE SOURCE]
set -u
cd "${1:-$(dirname "$0")/..}" || exit 1

status=0
for f in setup.sh scripts/build-release.sh scripts/bench/package-results.sh scripts/release/*.sh .github/workflows/release.yml; do
  if [ ! -f "$f" ]; then echo "::error::$f is gone; correct the list in this check"; status=1; continue; fi
  if grep -n -E -- '--no-default-features|--features|dev,share' "$f"; then
    echo "::error::$f names a set of features of its own for a release"
    status=1
  fi
done
# Each archive says which features it has, and three scripts hold it to that.
for want in 'scripts/build-release.sh:"features=full"' \
  'scripts/release/generate-provenance.sh:expected_features=full' \
  'scripts/release/verify-payload-metadata.sh:aarch64-apple-darwin:full' \
  'scripts/bench/package-results.sh:aarch64-apple-darwin:full:'; do
  if ! grep -q -F -- "${want#*:}" "${want%%:*}" 2>/dev/null; then
    echo "::error::${want%%:*} no longer has ${want#*:}"
    status=1
  fi
done
[ "$status" = 0 ] && echo "every release archive has the default features"
exit "$status"
