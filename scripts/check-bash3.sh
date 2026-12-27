#!/usr/bin/env bash
# The scripts a person runs on their own computer must work with the bash that
# macOS ships (3.2), and the Rust minimum they check must be the one Cargo.toml
# declares. Scripts that only make sense on Linux (systemd units, the mount
# helpers, the gateway service) and the dev, CI and test scripts are not covered.
set -u
cd "$(dirname "$0")/.."

user_scripts=(setup.sh scripts/install.sh scripts/uninstall.sh scripts/setup-telegram.sh)
# Constructs that need bash 4 or newer.
pattern='\$\{[A-Za-z_][A-Za-z0-9_]*(,,|\^\^|,|\^)\}|declare +-A|local +-A|typeset +-A|mapfile|readarray|\$\{[A-Za-z_][A-Za-z0-9_]*@[A-Za-z]\}|&>>|;;&|;&'

status=0
for f in "${user_scripts[@]}"; do
  [ -f "$f" ] || continue
  if grep -n -E "$pattern" "$f" | grep -v '^[0-9]*:[[:space:]]*#'; then
    echo "::error::$f uses a bash 4 construct (macOS ships bash 3.2)"
    status=1
  fi
done

cargo_min="$(sed -n 's/^rust-version *= *"\([0-9.]*\)".*/\1/p' Cargo.toml | head -1)"
setup_min="$(sed -n 's/^ *MIN_RUST="\([0-9.]*\)".*/\1/p' setup.sh | head -1)"
case "$cargo_min" in *.*.*) ;; *) cargo_min="$cargo_min.0" ;; esac
if [ "$cargo_min" != "$setup_min" ]; then
  echo "::error::setup.sh checks for Rust $setup_min but Cargo.toml declares $cargo_min"
  status=1
fi
[ "$status" = 0 ] && echo "user scripts are bash 3.2 clean; Rust minimum is $cargo_min in both places"
exit "$status"
