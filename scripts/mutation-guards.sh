#!/usr/bin/env bash
# Mutation guards for the wire seal and the traffic shape.
#
# Runs cargo-mutants (https://mutants.rs) on the guard and shape functions
# listed in .cargo/mutants.toml and fails when a mutant survives: a change to
# one of those functions that no test notices. The conformance suite
# (crates/teagarden-cli/src/commands/volume/conformance_tests.rs) pins the
# behaviour end to end; this script checks that the tests that pin it are
# strong enough that changing the code changes a result.
#
# Groups (a cargo-mutants run each, with the package's own tests):
#   core      teagarden-core      wire.rs, volume/names.rs, volume/description.rs
#   telegram  teagarden-telegram  wire.rs, upload_topics.rs, topic_poller.rs,
#                                 topic_watch.rs, client_profile.rs,
#                                 bot_identity.rs, client.rs
#   cli       teagarden-cli       commands/wire_seal.rs (the refusal guards)
#
# After the package's own tests, a mutant in core or telegram that survived is
# run again against the conformance suite (`conformance_tests` in
# teagarden-cli), which exercises the same code through a whole volume. Only a
# mutant that survives both counts as missed. Set MUTANTS_E2E=0 to skip that.
#
# Usage
#   scripts/mutation-guards.sh [core|telegram|cli ...]   default: all groups
#
# CI (a disposable checkout; --in-place reuses the build and avoids a copy):
#   export CARGO_TARGET_DIR=...        # a cache off the NFS pool
#   MUTANTS_IN_PLACE=1 MUTANTS_JOBS=2 scripts/mutation-guards.sh
# Split across machines with MUTANTS_SHARD=k/n (for example 1/4); every shard
# must pass.
#
# Expected runtime, measured on this repository's mutant counts (see the
# --list lines below) with one job on a 10-core Mac: about 1.5 to 3 minutes
# per mutant for core and telegram (rebuild and run the package's tests) and
# about 6 to 8 minutes per mutant for cli (the whole unit suite). Run
# `scripts/mutation-guards.sh --list` for the current counts; multiply. A full
# run is hours, so CI runs it on a schedule or by hand, sharded, and not on
# every push.
#
# Exit status: 0 when every viable mutant was caught. Non-zero when one was
# missed (cargo-mutants exit 2), when a test run timed out (3; a mutant that
# hangs may hide a missed one, so it fails the run), when the unmutated tests
# fail (4), or on any other error. The status is the worst of the groups'.
#
# Environment
#   MUTANTS_JOBS        parallel builds (default 1; keep it low, each is a
#                       full cargo build and test)
#   MUTANTS_IN_PLACE    1 = mutate this tree instead of a copy. Use only in a
#                       disposable checkout: an interrupted run leaves a
#                       mutated file (marker "changed by cargo-mutants").
#                       Needs MUTANTS_JOBS=1.
#   MUTANTS_FILES       space-separated files replacing the group's file list
#                       (to run one small file)
#   MUTANTS_CARGO_PROFILE  name of a cargo profile to build with (inheriting
#                       "dev"), for example rtc, so a shared target directory
#                       is not locked by other builds of the dev profile
#   MUTANTS_SHARD       k/n, passed to --shard
#   MUTANTS_E2E         0 = skip the second pass against the conformance suite
#   MUTANTS_OUT         directory for results (default mutation-guards.out)
#   MUTANTS_MIN_FREE_GIB  refuse to start with less free space (default 8)
#   CARGO_TARGET_DIR    honoured as it is; set it to a shared cache

set -euo pipefail

cd "$(dirname "$0")/.."

JOBS="${MUTANTS_JOBS:-1}"
OUT="${MUTANTS_OUT:-mutation-guards.out}"
E2E="${MUTANTS_E2E:-1}"
MIN_FREE_GIB="${MUTANTS_MIN_FREE_GIB:-8}"

if ! cargo mutants --version >/dev/null 2>&1; then
  echo "cargo-mutants is missing; installing it into ~/.cargo/bin" >&2
  cargo install --locked cargo-mutants
fi

LIST_ONLY=0
GROUPS_WANTED=""
for arg in "$@"; do
  case "$arg" in
    --list) LIST_ONLY=1 ;;
    core|telegram|cli) GROUPS_WANTED="$GROUPS_WANTED $arg" ;;
    *) echo "unknown argument: $arg (groups: core telegram cli, or --list)" >&2; exit 1 ;;
  esac
done
[ -n "$GROUPS_WANTED" ] || GROUPS_WANTED="core telegram cli"

if [ "${MUTANTS_IN_PLACE:-0}" = 1 ] && [ "$JOBS" != 1 ]; then
  echo "MUTANTS_IN_PLACE=1 needs MUTANTS_JOBS=1 (cargo-mutants limitation)" >&2
  exit 1
fi

# Free space, in GiB, where cargo builds (the target directory, else here).
free_gib() {
  df -Pk "${CARGO_TARGET_DIR:-.}" 2>/dev/null | awk 'NR==2 { printf "%d", $4 / 1048576 }'
}
if [ "$LIST_ONLY" = 0 ]; then
  free="$(free_gib || true)"
  if [ -n "${free:-}" ] && [ "$free" -lt "$MIN_FREE_GIB" ]; then
    echo "only ${free} GiB free; need ${MIN_FREE_GIB} (MUTANTS_MIN_FREE_GIB)" >&2
    exit 1
  fi
fi

# group_package group, group_features group, group_files group
group_package() {
  case "$1" in
    core) echo teagarden-core ;;
    telegram) echo teagarden-telegram ;;
    cli) echo teagarden-cli ;;
  esac
}
group_features() {
  case "$1" in
    telegram) echo test-util ;;
    cli) echo teagarden-telegram/test-util ;;
    *) echo "" ;;
  esac
}
# Features for the second pass, which builds the mutated package and the cli
# together: `--features test-util` would name a feature the cli lacks.
group_e2e_features() {
  case "$1" in
    telegram) echo teagarden-telegram/test-util ;;
    *) echo "" ;;
  esac
}
group_files() {
  if [ -n "${MUTANTS_FILES:-}" ]; then
    echo "$MUTANTS_FILES"
    return
  fi
  case "$1" in
    core)
      echo "crates/teagarden-core/src/wire.rs crates/teagarden-core/src/volume/names.rs crates/teagarden-core/src/volume/description.rs" ;;
    telegram)
      echo "crates/teagarden-telegram/src/wire.rs crates/teagarden-telegram/src/upload_topics.rs crates/teagarden-telegram/src/topic_poller.rs crates/teagarden-telegram/src/topic_watch.rs crates/teagarden-telegram/src/client_profile.rs crates/teagarden-telegram/src/bot_identity.rs crates/teagarden-telegram/src/client.rs" ;;
    cli)
      echo "crates/teagarden-cli/src/commands/wire_seal.rs" ;;
  esac
}

count() { # count lines of a result file, 0 when absent
  if [ -f "$1" ]; then wc -l < "$1" | tr -d ' '; else echo 0; fi
}

# Arguments common to every cargo-mutants call of a group.
common_args() { # group [e2e]
  local group="$1" f features
  features="$(group_features "$group")"
  if [ "${2:-}" = e2e ]; then features="$(group_e2e_features "$group")"; fi
  printf '%s\n' --package "$(group_package "$group")" --jobs "$JOBS"
  if [ -n "$features" ]; then
    printf '%s\n' --features "$features"
  fi
  for f in $(group_files "$group"); do
    printf '%s\n' --file "$f"
  done
  if [ -n "${MUTANTS_CARGO_PROFILE:-}" ]; then
    # Build into a profile of our own, so a shared CARGO_TARGET_DIR is not
    # locked by (or locking) other builds of the dev profile.
    printf '%s\n' --profile "$MUTANTS_CARGO_PROFILE" \
      "--cargo-arg=--config" \
      "--cargo-arg=profile.${MUTANTS_CARGO_PROFILE}.inherits=\"dev\""
  fi
  if [ "${MUTANTS_IN_PLACE:-0}" = 1 ]; then printf '%s\n' --in-place; fi
  if [ -n "${MUTANTS_SHARD:-}" ]; then printf '%s\n' --shard "$MUTANTS_SHARD"; fi
}

worst=0
note_status() {
  if [ "$1" -ne 0 ] && [ "$worst" -eq 0 ]; then worst="$1"; fi
}

summary="" # one line per group

for group in $GROUPS_WANTED; do
  dir="$OUT/$group"
  mkdir -p "$dir"
  args=()
  while IFS= read -r line; do args+=("$line"); done < <(common_args "$group")

  if [ "$LIST_ONLY" = 1 ]; then
    echo "== $group: mutants that would run"
    cargo mutants --list --no-times ${args[@]+"${args[@]}"}
    continue
  fi

  echo "== $group: package tests ($(date +%H:%M:%S))"
  status=0
  cargo mutants --output "$dir" ${args[@]+"${args[@]}"} || status=$?
  result="$dir/mutants.out"

  if [ "$status" -eq 2 ] && [ "$E2E" = 1 ] && [ "$group" != cli ]; then
    # Survivors of the package's own tests: try the conformance suite, which
    # drives the same code through a whole volume. --iterate skips what was
    # caught or unviable, so only the survivors are rebuilt.
    cp "$result/missed.txt" "$dir/missed-package-tests.txt"
    e2e_args=()
    while IFS= read -r line; do e2e_args+=("$line"); done < <(common_args "$group" e2e)
    echo "== $group: surviving mutants against the conformance suite ($(date +%H:%M:%S))"
    status=0
    cargo mutants --output "$dir" --iterate --test-package teagarden-cli \
      --cargo-test-arg conformance_tests \
      ${e2e_args[@]+"${e2e_args[@]}"} || status=$?
    # A survivor counts as caught only if this pass reports it caught; one that
    # failed to build here (unviable) or timed out is still missed.
    : > "$dir/still-missed.txt"
    while IFS= read -r line; do
      if ! grep -qxF -- "$line" "$result/caught.txt" 2>/dev/null; then
        echo "$line" >> "$dir/still-missed.txt"
      fi
    done < "$dir/missed-package-tests.txt"
    if [ -s "$dir/still-missed.txt" ]; then
      cp "$dir/still-missed.txt" "$result/missed.txt"
      if [ "$status" -eq 0 ]; then status=2; fi
    fi
  fi

  caught="$(count "$result/caught.txt")"
  prev="$(count "$result/previously_caught.txt")"
  missed="$(count "$result/missed.txt")"
  timeout="$(count "$result/timeout.txt")"
  unviable="$(count "$result/unviable.txt")"
  summary="$summary
$group: caught $caught (earlier pass: $prev), missed $missed, timeout $timeout, unviable $unviable, exit $status"
  if [ "$missed" -gt 0 ]; then
    echo "== $group: missed mutants" >&2
    cat "$result/missed.txt" >&2
  fi
  if [ "$timeout" -gt 0 ]; then
    echo "== $group: timed out" >&2
    cat "$result/timeout.txt" >&2
  fi
  note_status "$status"
done

if [ "$LIST_ONLY" = 0 ]; then
  echo "== summary (results in $OUT/<group>/mutants.out)$summary"
  if [ "$worst" -eq 0 ]; then
    echo "every viable mutant was caught"
  else
    echo "mutation guards FAILED (exit $worst): see missed.txt and timeout.txt" >&2
  fi
fi
exit "$worst"
