# Verifying teagarden

Every security claim this project makes should be checkable by someone who does not
trust us. This page is the list of commands that check them, what each one proves,
and — just as importantly — **what it does not prove**.

If any command here does not behave as described, that is a bug and we want to hear
about it. See `docs/SECURITY.md`.

---

## The 60-second version

```bash
bash scripts/check-stubs.sh                           # no unclassified stubs
cargo deny check advisories licenses bans sources     # dependency posture
cargo test --workspace --locked --no-fail-fast        # the whole suite
! rg -n '#\[ignore([=(]|\])' crates --glob '*.rs'  # no ignored Rust tests
```

Expected: `exit 0`, `advisories ok, bans ok, licenses ok, sources ok`, zero
failing test binaries, and no ignored-test match. Runtime hardware/service skips
are still not factor evidence; use the require flags below.

---

## 1. Is the encryption real?

```bash
cargo test -p teagarden-core --lib crypto::
cargo test -p teagarden-dev  --lib sector_crypto
```

**Proves:** tampered ciphertext, a truncated tag, a wrong key, and wrong AAD all
return `Err` rather than plaintext; that a block cannot be relocated to another
LBA/epoch/device (each AAD field is tested independently); and that rewriting the
same LBA draws a **fresh nonce** rather than reusing one — the classic failure of
position-addressed encryption.

Read the primitives yourself:

| Property | Where |
|---|---|
| XChaCha20-Poly1305, fresh 192-bit `OsRng` nonce per call | `crates/teagarden-core/src/crypto/aead.rs` |
| Argon2id, 256 MiB / t=4 / p=4 | `crates/teagarden-core/src/crypto/keys.rs` |
| HKDF hierarchy, domain-separated and epoch-scoped | `crates/teagarden-core/src/crypto/kdf.rs` |
| ML-KEM-768 (FIPS 203) | `crates/teagarden-core/src/crypto/mlkem.rs` |
| AAD binds `device_uuid‖epoch‖segment‖offset‖lba‖len` | `crates/teagarden-dev/src/sector_crypto.rs` |

## 2. Does Telegram actually only ever receive ciphertext?

This is the headline claim, so it gets its own test rather than resting on code
reading:

```bash
TEAGARDEN_REQUIRE_FUSE=1 cargo test -p teagarden-fuse --test real_mount uploaded_
```

**Proves:** a plaintext canary written through a **real kernel FUSE mount** never
appears in the bytes handed to the transport, and uploaded document *filenames* do
not leak the user's filename.

**Check that the check works.** A test that cannot fail proves nothing — invert the
assertion in `uploaded_bytes_never_contain_the_plaintext` and confirm it FAILS. We
do this ourselves; you should not take our word for it.

**Does not prove:** anything about Telegram's own handling of what it receives, or
about traffic analysis (size and timing are documented residuals — see
`docs/TEAGARDEN_DEV_THREAT_MODEL.md`).

## 3. Do the multi-factor unlock paths actually enforce anything?

The important part is the require-flags: **without them these tests skip silently**,
so "the suite is green" and "the factors work" would be different statements.

```bash
# Library level, against real software tokens
TEAGARDEN_REQUIRE_TPM=1 TEAGARDEN_REQUIRE_HSM=1 TEAGARDEN_REQUIRE_TANG=1 \
  cargo test -p teagarden-mfa --features tpm2,factor-pkcs11 --release

# Through the SHIPPED BINARY — enroll and unlock a real volume
TEAGARDEN_REQUIRE_TANG=1 TEAGARDEN_REQUIRE_HSM=1 \
  cargo test --release -p teagarden-cli --test cli_integration -- --test-threads=1
```

Needs `swtpm`, `softhsm2-util` + `opensc`, and `tang` + `clevis` + `socat`
installed. With the flags set, a missing tool is a **hard failure**, not a skip.

**Proves:** the TPM2, PKCS#11 and Tang protectors round-trip a master key, that a
changed TPM PCR is rejected, that `k-1` shares do not reconstruct a threshold
secret (a library-level proof — threshold policies are not reachable from the
CLI), and that enroll→unlock works through the actual CLI a user runs.

**Does not prove FIDO2.** That needs a physical authenticator and a human touch
(and, for a PIN-protected key, a typed PIN) — which CI cannot represent. The
FIDO2 protector was rewritten to delegate PIN-protocol/`alwaysUv`/biometric
negotiation to libfido2 via the external `age-plugin-fido2-hmac` v0.5.0+ binary
(which must be on `PATH` and pass a required-capability check), after the earlier CTAP-direct implementation silently locked
out FIDO2.1 `alwaysUv`/biometric users. Enrollment now re-derives the key
through the real unlock path and refuses to persist a slot that cannot
reproduce it — but the rewrite has **not** been verified by a hardware
round-trip. Hardware verification is operator-driven and labelled as such; it
is never inherited from a previous run. The attended proof must exercise an
operator-selected PIN-required answer and separate-identity answer; the harness
must not pre-answer either question. Repeat it for any recipient/algorithm
variant claimed for a particular authenticator.

## 4. Does key protection actually fail closed?

```bash
cargo test -p teagarden-mfa --test k0b_enforcement
```

**Proves:** a bare password against a key-protected volume is refused at the core
chokepoint; a swapped vault is refused; a stale (rolled-back) vault generation is
refused; and legacy password volumes still open.

## 5. Is anything faked, stubbed, or unreachable?

```bash
bash scripts/check-stubs.sh
rg -n 'todo!\(|unimplemented!\(' crates/          # expect: no hits
rg -n 'CLI-pending|not yet implemented' crates/   # expect: only classified markers
```

Then check the product surface rather than the source, because *"compiles"* and
*"a user can reach it"* are different claims:

```bash
teagarden keyslot enroll --help # every factor flag should be present
teagarden dev --help            # the block-device verbs
```

## 6. Dependency and supply-chain posture

```bash
cargo deny check advisories licenses bans sources
```

**Read `deny.toml` rather than trusting the exit code.** Every exemption carries a
stated reason, and you should judge those reasons. In particular:

- `RUSTSEC-2023-0071` (RSA Marvin) is exempted because `ssh-rsa` recipients are
  **refused at enrollment** — verify with
  `cargo test -p teagarden-mfa ssh_rsa_recipients_are_rejected` and read
  `kslot/protectors/keypair.rs`.

The MCP server has no HTTP transport (the subject of `RUSTSEC-2026-0189`, fixed
in the `rmcp` it uses). Verify:
`rg 'transport-sse|SseServer|transport-streamable-http' crates/teagarden-mcp/`
should return nothing.

`Cargo.lock` is committed, so a build is reproducible from a known dependency set.

## 7. Reproduce the release artifacts

```bash
git archive --format=tar HEAD | tar -t | head     # what actually ships
SOURCE_REF=v1.0.0 bash scripts/build-release.sh   # native Linux x86-64
(cd dist && sha256sum -c ./*.sha256)                # Linux
# or on macOS: (cd dist && shasum -a 256 -c ./*.sha256)
scripts/release/verify-no-dotfiles.sh dist/teagarden-v1.0.0-x86_64-linux-gnu.tar.gz
scripts/release/verify-assets.sh dist              # after offline signing
```

Artifacts are built from `git archive`, **never** the working tree. Untracked or
ignored local state therefore cannot enter an archive.

The 1.0 release matrix is Linux x86-64/glibc plus Apple-silicon macOS. It does
not publish a musl, ARM Linux, Intel macOS, or Windows CLI archive. The macOS
archive must be built natively with `TARGETS=aarch64-apple-darwin`; the build
script rejects cross-host packaging because it executes the binary to generate
the matching man page and completions. See
[`SUPPORTED_PLATFORMS.md`](SUPPORTED_PLATFORMS.md).

---

## What we have NOT verified

Stated here so an auditor does not waste time discovering it, and so no reader
infers more than the evidence supports:

1. **No independent third-party cryptographic audit has been performed.** This is
   the single most important gap. Everything above is self-verification.
2. **The rewritten FIDO2 protector has not been verified against physical
   hardware.** The earlier CTAP-direct implementation was broken on FIDO2.1
   `alwaysUv`/biometric authenticators — enroll succeeded, unlock derived a
   different key and could not open the volume; reproduced against physical
   hardware. It was rewritten to delegate to libfido2 via the external
   `age-plugin-fido2-hmac` binary, and enrollment now performs a mandatory
   pre-persist round-trip that re-derives the key through the real unlock path
   and refuses to save a slot that cannot reproduce it, so that silent-lockout
   class is structurally prevented. No hardware round-trip has been run since
   the rewrite; legacy CTAP-direct slots are refused with re-enroll guidance.
   Tang, TPM2 and PKCS#11 are proven end-to-end through the shipped binary;
   FIDO2 is not.
3. **macOS**: the `fs_safe` module is gated `#[cfg(target_os = "linux")]` at its
   declaration (`crates/teagarden-core/src/lib.rs:17`), so the race-free
   `openat2(RESOLVE_BENEATH)` path resolution that closes the TOCTOU for the NFS,
   S3 and MCP gateways **does not exist on macOS**. Verify:
   `rg -B2 'mod fs_safe' crates/teagarden-core/src/lib.rs`
4. **`docs/TEAGARDEN_DEV_BENCHMARKS.md` numbers are mock-backed** — they isolate
   engine + NBD + filesystem and are *not* live-Telegram throughput.
5. **iSCSI kernel-mount is partial.** NBD is the proven block transport.
6. **Traffic analysis** — size and timing are documented residuals, not defended.
   Defence is opt-in and not built.
7. **Telegram itself is trusted** for availability and for not being compromised in
   ways that matter to metadata. It is not trusted with your data: it holds
   ciphertext only, which is what §2 checks.
