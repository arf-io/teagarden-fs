# Benchmark provenance and upload

Published benchmark numbers are accepted only with a signed bundle created by
`scripts/bench/package-results.sh`. The bundle records the exact Git commit,
the measured binary's SHA-256 digest and reported version, a caller-supplied
non-personal runner identifier, operating-system and toolchain versions, and a
digest for every raw result file.

The measured binary must byte-match the `teagarden` member of a release archive
whose adjacent checksum and SSH signature verify against the pinned release
identity. The archive's `BUILD-INFO.txt` must identify the clean checkout's exact
commit and workspace version. This closes the gap where an arbitrary
same-version binary could otherwise be paired with unrelated source.

The packager refuses any tracked or untracked working-tree change, nested result
directories, hidden or path-unsafe result names, an unexecutable binary, an
archive outside the supported release matrix, or a binary whose reported
version does not match the workspace version. Existing local bundles are
immutable and are never overwritten. It signs the bundle with the same SSH
signature namespace as release assets and verifies the no-dotfile policy before
upload.

```bash
BENCH_RUNNER_ID=linux-x86-bench-01 \
BENCH_BINARY=target/release/teagarden \
BENCH_RELEASE_ARCHIVE=release-dist/teagarden-v1.0.0-x86_64-linux-gnu.tar.gz \
BENCH_SIGNING_KEY=/secure/path/to/release-key \
scripts/bench/package-results.sh /tmp/teagarden-bench-results benchmark-dist
```

To upload through a repository or object-store endpoint that accepts HTTP PUT,
add `--upload` and provide an upload base plus a token file:

```bash
BENCH_UPLOAD_BASE=https://packages.example/api/teagarden-benchmarks/run-id \
BENCH_UPLOAD_TOKEN_FILE=/secure/path/to/upload-token \
scripts/bench/package-results.sh --upload RESULTS_DIR OUTPUT_DIR
```

The token is read from a file and is not stored in the result bundle. Each PUT
uses `If-None-Match: *` to request create-only behavior, then the object is read
back through the same authenticated endpoint and byte-compared. The checksum and
signature publish first and the archive publishes last, so archive visibility is
the completion marker. The upload is complete only after all three objects pass
that check. The project website and release notes may cite a benchmark only
after the bundle, detached signature, and SHA-256 file are reachable from the
permanent provenance URL.

Mock-backed, local-filesystem, live-Telegram, FUSE, NFS, S3, and block-device
results must remain separate data series. Provenance makes a run attributable;
it does not turn one backend into evidence for another.

The FUSE benchmark refuses an ordinary directory: on Linux it requires a
`teagarden:<uuid>` source with filesystem type `fuse.teagarden`, and on macOS it
requires the corresponding teagarden macFUSE mount identity. Its temporary work
directory is not hidden and no hostname is used as a default result label.
