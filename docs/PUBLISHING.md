# Publishing teagarden to crates.io

teagarden is a Cargo workspace of 24 publishable crates (plus two `publish =
false` test binaries). The user-facing tool is the `teagarden` binary from
**`teagarden-cli`**; everything else is a library it depends on. All crates share
one version (`workspace.package.version`) and are published together.

## One-time setup

1. Reserve the namespace / confirm availability — every `teagarden-*` name and
   the top-level `teagarden` name were free as of the last check.
2. `cargo login <token>` with a crates.io API token that owns (or will own) the
   `teagarden-*` names.
3. Install the pinned, loopback-only staging registry used by the complete
   pre-publication rehearsal:

   ```bash
   cargo install --locked --version 0.1.8 cargo-http-registry
   ```

## Publish

```bash
# Complete rehearsal: real uploads to a disposable loopback registry, followed
# by a fresh install of the final CLI from that registry. crates.io is untouched.
scripts/publish-crates.sh --staging-rehearsal

# Real publish. Each crate gets a crates.io dry-run immediately before its
# upload, in dependency order, and the script waits for indexing between crates:
scripts/publish-crates.sh

# Resume after a mid-run failure:
scripts/publish-crates.sh --start-at teagarden-s3
```

The rehearsal publishes in the same topological order to an unauthenticated
server bound to a kernel-assigned `127.0.0.1` port. The script verifies the
server identity, verifies and uploads every extracted package through Cargo's
real registry protocol, checks the registry contains exactly all 24 expected
archives, and installs and runs `teagarden --version` from that registry. The
registry and install root are deleted when the command exits.

The production path performs the same ordering so each crate's dependencies are
already on crates.io when it goes up, and polls the index between crates. A
crates.io dry-run must pass immediately before each irreversible upload.

### Publish order

```
core → telegram → blockdev
     → bot, metrics, nzb (leaves)
     → iscsi (needs blockdev), mfa → sharing
     → cache → store
     → deadman, fuse → nfs, s3
     → teagarden-dev (needs core+telegram+blockdev) → nbd
     → portal, web, xpc, fuse-t
     → mcp → api → cli (needs teagarden-dev + nbd)
```

## Release gates

- **Internal deps carry a version.** crates.io ignores `path` and resolves by
  version, so every internal dependency in `[workspace.dependencies]` is
  `{ path = "...", version = "1.0.0" }`. A bare `path` dep is rejected.
- **Every published crate has `description` + inherited `repository`,
  `homepage`, `keywords`, `categories`, `license`.** Missing `description` or
  `repository`/`homepage` is a `cargo publish` warning.
- **No git or external path dependencies.** Grammers comes from crates.io
  (`grammers-client`, `grammers-session`, `grammers-tl-types`, and
  `grammers-mtsender` 0.10). `grammers-session` has default features disabled;
  teagarden implements its public `Session` trait over the workspace's existing
  rusqlite build so the final executable contains one SQLite implementation.
- **Test-only crates are `publish = false`** (`teagarden-transport-test`,
  `teagarden-stack-test`).

The staging rehearsal is a hard gate, not a package-list check. It must print a
successful Cargo verification/upload for every crate, then `Staging registry
rehearsal: PASS (24 packages; installed teagarden 1.0.0)`, and exit zero. A
standalone `--dry-run` still targets crates.io and therefore honestly fails at
the first unpublished internal dependency; it is useful for diagnosing the
initial leaves, but it is not the complete release rehearsal. Do not publish a
permanent version merely to use crates.io as an integration-test registry;
crates.io versions cannot be replaced.

All rehearsal and production packages are built from an exported source tree
outside `.git`. That makes Cargo omit `.cargo_vcs_info.json`; the script rejects
any dot path in every package file list and in every staged `.crate` payload.

Publication is intentionally split into an online build and an offline signing
step. Forgejo's exact-tag workflow verifies the SSH-signed tag, builds the Linux
x86-64 and Apple-silicon macOS archives on matching native runners, and produces
the CycloneDX SBOM plus in-toto/SLSA provenance. It uploads an **unsigned workflow
artifact**; it does not possess the release private key and cannot publish a
release by itself.

After all mandatory CI jobs have succeeded on the same tag, download the exact
workflow artifact and sign every payload plus the combined checksum manifest:

```bash
scripts/release/sign-assets.sh /secure/path/to/release-key dist
scripts/release/verify-assets.sh dist
```

The release uses the SSH signing namespace `teagarden-release`; trusted
principals and the public key are in `release/allowed_signers`. The installer
pins that key and refuses unsigned archives. Upload archives, per-archive
checksums, SBOM, provenance, `RELEASE_NOTES.md`, `install.sh`, `upgrade.sh`,
combined checksums, and every detached `.sig` file together. The installer and
upgrader are first-class signed payloads, not unauthenticated bootstrap text
from a moving branch. Never upload a partial set.

The provenance generator has no hard-coded repository owner. The exact-tag
workflow supplies `SOURCE_URI`, `BUILDER_URI`, the tag commit, and the real run
identifier from Forgejo. Manual reproductions must supply the first two values
explicitly; the generator fails closed rather than recording a guessed builder.

The exact binary matrix is defined in
[`SUPPORTED_PLATFORMS.md`](SUPPORTED_PLATFORMS.md). Windows is a core-library CI
target, not a release artifact. Adding a target requires a native runner, a
successful installer test on a clean host, and an update to the single source of
truth before the target can enter the release workflow.

Native archive builders require Rust/Cargo 1.98.0 and GNU tar (`gtar` on
macOS). The builder discards inherited compiler/linker selectors and flags,
sets warnings denied itself, normalizes archive metadata to the tag commit's
epoch, and refuses an unsupported host/target pair.

Release bundles are explicit allowlists and must pass
`scripts/release/verify-no-dotfiles.sh`; see
[`DISTRIBUTION_POLICY.md`](DISTRIBUTION_POLICY.md).
SBOM, provenance, checksum-manifest, and signature generation refuse to
overwrite an existing output. Use a new empty staging directory for every exact
tag attempt; signed release evidence is immutable rather than silently replaced.

## Website and Wiki.js staging

Build the public documentation only from the frozen release checkout. Both
builders default `SOURCE_DATE_EPOCH` to that checkout's commit timestamp,
normalize tar metadata, generate an adjacent SHA-256 file, refuse overwrite,
and enforce the no-dotfile policy. They require GNU tar (`gtar` on macOS), just
like the native archive builder:

```bash
scripts/build-website.sh website-dist
scripts/build-wiki.sh wiki-dist
```

The website output is a static three-file archive ready for the operator's
authenticated deployment channel. No website deployment endpoint or credential
is stored in this repository, so building the archive does not claim it was
published.

Wiki publication uses the scoped Wiki.js editor key from a file, never argv.
Unpack the verified bundle into a new empty directory and publish only after all
exact-tag gates have passed:

```bash
mkdir wiki-upload
tar -xzf wiki-dist/teagarden-wiki.tar.gz -C wiki-upload
scripts/publish-wiki.sh wiki-upload /secure/path/to/wiki-api-key
```

The publisher creates or updates only the manifest's `teagarden` pages. It can
partially apply if Wiki.js fails between page mutations, so its per-page output
must be retained and the complete manifest rerun until every page reports
success. Do not interpret an authenticated read or a built bundle as publication.

## Notes / gotchas

- `cargo publish --dry-run` resolves every dependency against the selected
  registry. The complete pre-publication proof therefore uses the disposable
  loopback registry. During production, the script repeats a crates.io dry-run
  immediately before each upload, after all of that crate's internal
  dependencies have been observed in the real index.
- crates.io is **append-only**: a version can be yanked but never re-uploaded.
  Get the dry run clean before the real run.
- `teagarden-cli` defaults to the complete supported 1.0 feature set (`default =
  ["full"]`). The incomplete iSCSI target is deliberately not part of `full`.
  Users wanting a slim build use `cargo install teagarden-cli
  --no-default-features --features s3`.
