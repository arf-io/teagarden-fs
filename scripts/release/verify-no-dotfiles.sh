#!/usr/bin/env bash
# Release, website, and benchmark bundles must never contain a dotfile or a
# directory component whose name starts with a dot.

set -euo pipefail

[ "$#" -eq 1 ] || { echo "usage: verify-no-dotfiles.sh PATH" >&2; exit 2; }
input="$1"

check_names() {
    awk -F/ '
        {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^\./) {
                    print "forbidden dot path: " $0 > "/dev/stderr"
                    bad = 1
                }
            }
        }
        END { exit bad ? 1 : 0 }
    '
}

if [ -d "$input" ]; then
    (
        cd "$input"
        find . -print | sed '1d; s#^\./##' | check_names
    )
elif [ -f "$input" ]; then
    case "$input" in
        *.tar.gz|*.tgz|*.crate) tar -tzf "$input" | check_names ;;
        *.tar) tar -tf "$input" | check_names ;;
        *) echo "FATAL: unsupported bundle type: $input" >&2; exit 2 ;;
    esac
else
    echo "FATAL: path does not exist: $input" >&2
    exit 2
fi

printf 'dotfile policy: PASS (%s)\n' "$input"
