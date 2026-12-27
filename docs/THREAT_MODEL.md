# TeaGarden Threat Model

## Scope

This document covers the attack surface of TeaGarden v1.0.0: the CLI, FUSE
filesystem driver, REST API server, Telegram transport layer, SQLite metadata
store, and the key-slot MFA vault.  It follows the STRIDE taxonomy.

**Known scope gap — `teagarden-mcp` is not analysed below.** It is a shipped
workspace crate serving the Model Context Protocol over stdio to AI assistants,
with filesystem reach into a mounted volume. Its transport is stdio rather than a
socket, and its file access is constrained by `openat2`/`RESOLVE_BENEATH`
beneath a proven encrypted FUSE mount (`fs_safe.rs`, `mcp/src/tools/files.rs`) —
but **no STRIDE analysis of it appears in this document**, and the sentence above
should not be read as saying it has none to answer for. Recorded 2026-09-01 as an
open gap rather than silently left out.

Throughout, "MFA vault" means the **enforcing key-slot vault**
(`crates/teagarden-mfa/src/kslot/` + `unlock.rs`, file `slot_vault.json`), which
`open_volume` consults fail-closed. The legacy v1 `MfaVault` (`vault.rs` +
`factors/`, file `mfa_vault.json`) was a non-enforcing dead end — volume open
never consulted it — and is retained only so `teagarden keyslot` (formerly `mfa`) can report and
delete leftover legacy state. No threat row below credits it with anything.

> **Block device:** the encrypted `teagarden-dev` block device (position-addressed,
> log-structured storage on Telegram, with local write-back staging and a
> persistent cache) has its own trust model — including the passive-vs-active
> attacker split, the two durability tiers, and the cloud-consistent recovery
> watermark. See **[TEAGARDEN_DEV_THREAT_MODEL.md](./TEAGARDEN_DEV_THREAT_MODEL.md)**.

---

## Trust Boundaries

```
┌─────────────────────────────────────────────────────────┐
│  User process (teagarden)                               │
│  ┌───────────────┐  ┌──────────────────┐               │
│  │  FUSE mount   │  │  REST API server │ ← localhost only
│  │  (uid-owned)  │  │  (bearer token)  │               │
│  └───────┬───────┘  └────────┬─────────┘               │
│          │  key hierarchy     │                          │
│          ▼                    ▼                          │
│    ┌──────────────────────────────────┐                 │
│    │  metadata.db (encrypted rows)    │                 │
│    │  volume.json     (salts + HMAC)  │                 │
│    │  slot_vault.json (wrapped MK)    │                 │
│    └─────────────────┬────────────────┘                 │
└──────────────────────┼──────────────────────────────────┘
                       │  encrypted blocks
                       ▼
             Telegram API (external, untrusted)
```

---

## STRIDE Analysis

### S — Spoofing

| ID | Threat | Current mitigation | Residual risk |
|----|--------|--------------------|---------------|
| S1 | Stolen Telegram session file (`~/.config/teagarden/teagarden.session`) lets attacker read/write Telegram channel | Session file created with mode 0600; user must protect home dir | Medium — physical access to user session |
| S2 | API bearer token intercepted | Token is per-process, ephemeral, never written to disk | Low — token lives only in memory |
| S3 | Password read via shoulder-surfing / terminal log | `rpassword` suppresses echo; TTY input is not logged | Low |
| S4 | Key-slot vault replayed at an older generation | Vault generation + state digest are HMAC-anchored into the volume config and re-sealed on every slot change; a stale vault is refused at open. `keyslot enroll` / `keyslot remove-slot` check the anchor against the vault **before** mutating it and refuse a rolled-back vault, so a slot change cannot re-anchor (and thereby authenticate) a resurrected slot (mfa-H1) | Low |
| S5 | Attacker encrypts a forged sharing grant to a recipient's public key and claims to be the owner | Grant v2/v3 binds all grant metadata (and, since v3, the format version) into its AEAD; `share import` requires the exact BLAKE3 artifact fingerprint printed at creation, which must be obtained from the owner over a separate authenticated channel | Medium if the recipient accepts the grant and fingerprint through the same unauthenticated channel; ML-KEM recipient binding is not issuer authentication |

| S6 | Attacker who obtains ANY ONE enrolled slot's factor (passphrase, recovery sentence, TPM2-equipped machine, …) | None by design: the slot vault is **any-one-of, like LUKS** — every slot opens the volume on its own, and enrolling a device never makes it required. `keyslot status` says so; `keyslot remove-slot` removes slots the operator no longer wants (authorised by a different remaining slot; the last durable slot cannot be removed). There is no N-of-M CLI | Equal to the weakest enrolled slot. A hierarchy-root sentence from `key export` and any issued share grant bypass every slot and cannot be revoked |

**Open items**: S1 could be improved by encrypting the session file under the
OS keychain (macOS SEP or Linux Secret Service).

---

### T — Tampering

| ID | Threat | Current mitigation | Residual risk |
|----|--------|--------------------|---------------|
| T1 | Attacker reduces Argon2id parameters or lowers another security field in `volume.json` | Both the password-verification hash and config HMAC are mandatory at every 1.0 open; stripping either anchor fails closed. The HMAC is BLAKE3-keyed over canonical config with `hierarchy.integrity`; mismatch aborts open. Code that re-signs the config after a slot change verifies hash + HMAC first (`manager::verify_config_anchors`) and refuses a tampered config instead of laundering it into an authentic one (mfa-H1). `kdf_params` are read before authentication, so they are bounds-checked (memory ≤ 4 GiB, t ≤ 16, p ≤ 16, output 32–1024 bytes) and refused with an error rather than aborting or panicking (core-L1) | Low — an attacker without the key can cause denial of service but cannot authenticate a downgrade |
| T2 | Attacker modifies encrypted Telegram blocks | XChaCha20-Poly1305 AEAD; any bit-flip causes authentication failure | Very low |
| T3 | Attacker modifies SQLite `metadata.db` | Sensitive structured row payloads are XChaCha20-Poly1305 encrypted with context AAD. Block rows additionally carry expected ciphertext/plaintext hashes and block-v2 binds epoch and keyed block id in AEAD AAD | Medium — some operational indices remain queryable and arbitrary local writes can cause denial of service; the database is not whole-file encrypted |
| T4 | Key-slot vault file (`slot_vault.json`) tampered | Each slot payload is XChaCha20-Poly1305 AEAD-bound with AAD = vault uuid ‖ slot id ‖ slot type ‖ share generation ‖ payload kind; the unlock policy carries a keyed-BLAKE3 MAC and a recovered master key must match the vault's BLAKE3 commitment (constant-time); vault generation + state digest are anchored under the config HMAC (S4) | Very low |
| T5 | Deadman audit log modified, forked by concurrent writers, truncated, or entries deleted | The CLI uses a keyed, domain-separated v1 BLAKE3 chain binding timestamp, device ID, event, and `prev_hash`; append verifies the complete existing chain while holding an inter-process lock; `teagarden deadman audit` uses the same required key | Medium — an attacker can truncate from the tail; a same-uid attacker who can read the adjacent key can forge a replacement chain |
| T6 | Device-slot key material substituted (e.g. the TPM2-sealed KEK blob stored in the key-slot vault) | A substituted blob yields a different KEK, so the slot payload fails AEAD decryption; a recovered master key must also match the vault's BLAKE3 MK commitment (constant-time) | Low |

**T5 recommendation**: Consider a remote append-only log (e.g. appending
signed entries to a Telegram channel) for higher assurance.

**T6 note — SEP/Keychain**: the macOS SEP/Keychain factor existed only in the
removed non-enforcing legacy `MfaVault`. The enforcing key-slot layer ships no
SEP protector (its protectors are fido2, keypair, passphrase, pkcs11, recovery,
tang, tpm2), so there is no Keychain entry to substitute — that threat no longer
exists rather than being mitigated.

---

### R — Repudiation

| ID | Threat | Current mitigation | Residual risk |
|----|--------|--------------------|---------------|
| R1 | No record of when volume was opened / closed | REST API request log (`request_logger` middleware) records method, path, status | Medium — in-memory log, not persistent |
| R2 | Deadman trigger events denied | Keyed v1 BLAKE3 hash-chained audit log at `deadman-audit.jsonl`; corrupt/broad-permission keys and legacy chains are refused | Medium — the local key and log share the same endpoint trust boundary, and tail truncation is not externally anchored |
| R3 | Key rotation not logged | `teagarden key rotate` prints progress to **stdout** (`println!`, `commands/key.rs`); there is no audit record | Medium |

**Recommendation**: Persist the API request log to a file for forensic use.

---

### I — Information Disclosure

| ID | Threat | Current mitigation | Residual risk |
|----|--------|--------------------|---------------|
| I1 | Key material in swap / pagefile | **mlockall(MCL_CURRENT\|MCL_FUTURE)** after key derivation — **CLI volume commands only** | Medium — not applied by the API/portal daemons (see note below); may also fail without CAP_IPC_LOCK |
| I2 | Key material in core dump | **PR_SET_DUMPABLE=0** after key derivation on Linux — **CLI volume commands only** | Medium — not applied by the API/portal daemons (see note below) |
| I3 | Key material in debug log | `KeyHierarchy` implements `Debug` with `[REDACTED]` for all key fields | Very low |
| I4 | Slot metadata readable in the vault file | Slot descriptors carry no secret material — each slot stores only AEAD-wrapped key material (the master key or a Shamir share, sealed under the slot's KEK) plus public parameters | Low |
| I5 | TPM2 subprocess working files on disk | The key-slot TPM2 protector runs `tpm2-tools` inside a `tempfile::tempdir()` that is removed on drop, including on panic unwind; the cleartext KEK is passed over stdin and never written to a file, so the on-disk artifacts are only sealed blobs and policy digests | Low — a SIGKILL mid-operation could leave a tempdir of non-secret sealed blobs |
| I6 | Volume password remains in process memory after use | Interactive and file/stdin volume-password inputs are held in `Zeroizing<String>` and overwritten on drop; KDF and unlock paths borrow the bytes rather than making an application-level copy | Low — allocators, OS crash capture, and lower-level libraries are outside this best-effort guarantee |
| I7 | Telegram session accessible to other processes | 0600 permissions; no encryption at rest | Medium |
| I8 | Telegram itself (or anyone with read access to the storage group/channel) as a passive metadata observer | Every uploaded document is ciphertext; blocks and metadata snapshots use fresh random UUID filenames without extensions and an empty MIME type | High and **not closed**: Telegram still sees the account and IP, group/topic structure, number and size of documents, total stored volume, and upload/download timing. Fixed-size chunking also exposes the final remainder. These signals can identify bulk encrypted storage; teagarden provides no plausible deniability or traffic padding |

| I9 | Share grant file seen by a third party (relay, mailbox, chat history) used as an offline password oracle | Since grant format v3 the shipped config carries neither `password_verification_hash` nor `config_integrity` (each is keyed by the password-derived hierarchy, so either one confirmed guesses); the recipient recomputes them from the unwrapped root (sharing-M1) | For a **password-rooted** volume the **recipient** still receives Argon2id(password, salt) and can grind the password offline — `share grant` warns. v2 grants issued earlier still carry both anchors. A key-protected volume's root is random, so neither applies |
| I10 | Storage-bot token written to logs via HTTP error text | Bot API errors are formatted with `reqwest::Error::without_url()` and the token is additionally scrubbed from the message, so `MultiTransport` warnings and the FUSE upload-worker errors carry no token (telegram-H3) | Low |
| I11 | A mistyped recovery word echoed in an error | Sentence decode errors report the word position only (mfa-L4) | Low |
| I12 | `--help` printing a credential read from the environment / config `.env` | Every clap argument that reads a secret from the environment sets `hide_env_values` (`TG_API_ID`, `TG_API_HASH`, `TEAGARDEN_S3_SECRET`) | Low |

**I5 history**: earlier releases shipped legacy SEP/TPM2 factors that wrote
helper scripts to `/tmp` with no panic-safe cleanup. That code path was part of
the removed non-enforcing `MfaVault`; the enforcing key-slot TPM2 protector uses
RAII temp directories instead, so the old "panic leaves a script in `/tmp`"
residual is gone.

---

### D — Denial of Service

| ID | Threat | Current mitigation | Residual risk |
|----|--------|--------------------|---------------|
| D1 | Brute-force password via REST API | **AuthRateLimiter**: per-key exponential lockout from the **first** failure — 1 s, then doubling, capped at 3600 s (`lockout_duration`, `volume/lockout.rs`) → 429 with Retry-After | Low for automated attack |
| D1a | Local tampering with `auth_lockout.json` to reset the password backoff | The core lockout file **fails closed**: an unreadable or unparsable file refuses the open (naming the file) instead of reading as "never failed"; it is written atomically (unique 0600 temp → fsync → rename → directory fsync) so a crash or two concurrent failures cannot leave a torn file (core-M6) | A local attacker can still delete the file. The backoff only slows guessing through `open_volume` |
| D2 | Telegram rate limiting causes block upload failures | Exponential back-off in Telegram client; errors propagated to user | Low |
| D3 | Disk exhaustion prevents snapshot writes | No quota enforcement; OS disk full error propagates | Medium |
| D4 | Deadman false trigger from network blip | Grace period before destruction + heartbeat semantics; `disarm` (honored cross-process, incl. during grace) aborts a false fire | Medium — tune the trigger and grace period to your environment |
| D5a | Telegram session survives a deadman trigger | `key_material_files()` (`deadman/src/daemon.rs:76`) shreds the volume's **openability** files — `slot_vault.json`, `volume.json`, `shared_origin.json`, `auth_lockout.json`, `journal_head.json`. It does **not** shred the Telegram session database, which holds the account auth key under `0600` only. After a trigger the stored ciphertext is cryptographically unrecoverable (the key wrapping is gone), but **whoever holds the machine still has the Telegram account** — they can enumerate, download and delete the ciphertext, and use the account. Documented as a residual: the function's stated scope is volume openability, and it does not claim otherwise | Medium — data confidentiality holds; account access does not. Log out (`teagarden auth logout`, which removes the session file) if account access must also be revoked |
| D5 | Deadman destroy triggered by attacker with local access | Arming is explicit (`arm --volume`/`--all`, shown before arming) and destruction targets only the named volumes; but a local attacker who can arm the switch or satisfy a trigger can cause real, irreversible destruction | High consequence — a compromised local account is out of scope (same as holding the password); do not arm on a shared machine you do not trust |

---

### E — Elevation of Privilege

| ID | Threat | Current mitigation | Residual risk |
|----|--------|--------------------|---------------|
| E1 | FUSE escape: malicious filename tricks kernel into traversing `..` | FUSE kernel module enforces mount isolation; `lookup` returns ENOENT for `..` escapes | Very low |
| E2 | SQLite injection via filename stored in DB | Filenames passed as bind parameters (never interpolated) | Very low |
| E3 | API handler allows unauthenticated access | `BearerAuth` middleware rejects all requests without valid token | Low |
| E4 | Attacker reads `/proc/<pid>/mem` to extract keys | PR_SET_DUMPABLE=0 prevents unprivileged `ptrace`/`/proc/mem` access (Linux) — **CLI volume commands only** | Medium — root can still read, and the long-lived daemons are not hardened at all |
| E5 | Volume opened by different Unix user via shared API | REST API bind address is `127.0.0.1`; bearer token required | Low |
| E6 | TPM2-sealed KEK recovered without the TPM | The KEK is sealed via `tpm2-tools` as a keyedhash object under the owner-hierarchy SRK, whose private part never leaves the TPM; unsealing requires that physical TPM and, when a PCR policy was chosen at enroll, the recorded boot state. (No NV storage is used — the NV/HMAC-session design belonged to the removed legacy factor.) | Low |

---

## Implemented Mitigations

| Change | File(s) | Defense against |
|--------|---------|-----------------|
| `PR_SET_DUMPABLE=0` after key derivation (CLI only) | `commands/volume.rs` | I2, E4 |
| `mlockall(MCL_CURRENT\|MCL_FUTURE)` after key derivation (CLI only) | `commands/volume.rs` | I1 |

> **Process hardening is narrower than it reads.** `harden_process()` is defined
> in `teagarden-cli/src/commands/volume.rs` and called from exactly four places,
> all of them CLI volume commands. **The long-running daemons that hold key
> material — the REST API server (`teagarden-api`) and the portal
> (`teagarden-portal`) — never call it**, so neither `PR_SET_DUMPABLE=0` nor
> `mlockall` applies to them. The processes that live longest with keys in
> memory are the ones without this mitigation. I1, I2 and E4 are rated on that
> basis.
| `AuthRateLimiter` — exponential lockout, 1 s doubling to 3600 s | `server/rate_limit.rs`, `server/state.rs`, `handlers/volume.rs`, `volume/lockout.rs` | D1 |
| Config HMAC integrity (`config_integrity` field) | `volume/config.rs`, `volume/manager.rs` | T1 |
| Device factor slots (TPM2 / FIDO2 / PKCS#11 / Tang) | `kslot/protectors/` | S3 |
| Key-slot vault MK commitment + policy MAC | `kslot/vault.rs`, `kslot/aad.rs` | T6, S4 |

---

## Residual High-Priority Risks

1. **I7 — Unencrypted Telegram session**: The session file gives full access to
   the Telegram account.  Short of OS-keychain integration, the best defence is
   operator awareness and file system permissions.

2. **T5 — Audit log endpoint and tail truncation**: An attacker with write access
   can delete the last N entries. A same-uid attacker able to read
   `deadman_audit.key` can also forge a replacement chain. A remote append-only
   log with independent key custody would close this gap. Pre-v1 local chains
   are rejected because their hash did not bind `device_id`; preserve the old
   JSONL as historical evidence and move it aside before beginning a v1 chain.

3. **R1 — Non-persistent API log**: Pipe API logs to a file or syslog with
   `teagarden serve --log-file`.

4. **T7 — Block substitution / rollback on untrusted transport** (block-v2 and
   metadata-hash substitution defenses complete for current volumes; legacy and
   snapshot-version residuals remain): Current volumes authenticate epoch and
   keyed block identity in block-v2 AAD. Legacy block-v1 volumes use constant AAD
   for format readability and rely on per-block `ciphertext_sha256` /
   `plaintext_sha256` records in the metadata store.

   **Part 1 (done, v0.3.0):** that check is now **fail-closed** for volumes
   created at v0.3.0+ (`VolumeConfig.require_block_integrity`, default on). A
   block whose store record is missing or whose hashes are zero is **refused**,
   and the FUSE read maps the refusal to `EIO` rather than silently returning
   truncated/zeroed data. The flag is covered by the config-integrity HMAC, so it
   cannot be flipped off without invalidating the (locally-stored) config. Legacy
   SRB1 volumes keep the field absent and remain fail-open for readability.

   **Part 2 (done, v0.4.1):** the AEAD AAD now binds `block_id`+epoch
   (`block-v2`, via the per-volume `block_v2_from_epoch` threshold, set to 0 on
   new volumes) so a substituted ciphertext is rejected at the cipher layer, not
   just by the metadata hash records. Legacy volumes keep `block_v2_from_epoch`
   absent and stay block-v1 for readability.

   **Part 3 — anti-rollback (done, v0.4.2):** the metadata snapshot published to
   the channel on unmount now embeds a **monotonic `metadata_version`** inside the
   AEAD plaintext (`metadata-snapshot-v2` AAD), and the same version is recorded
   in the volume config under the `config_integrity` HMAC. `teagarden volume
   restore` fetches a snapshot, authenticates it, and **refuses any snapshot whose
   embedded version is older than the locally-known version** before it will
   overwrite the DB (atomic swap; stale WAL/journal sidecars removed). Because the
   floor is HMAC-covered, a transport attacker cannot lower it, and because the
   version is inside the AEAD plaintext they cannot forge a newer one. So a
   malicious recovery snapshot can no longer downgrade integrity (e.g. supply
   zero-hash records from an older epoch).

   **Residual (documented, not fixed):**
   - **Same-version rollback window:** the floor advances only when an unmount
     both *publishes* a snapshot (version N) **and** *persists* the bumped config.
     If the persist step fails for any reason — a crash, but also a disk error or
     any failure after the publish succeeds — the floor stays at N−1 while a
     snapshot exists at N. The next clean unmount then republishes a *different*
     DB at the same version N, so two distinct, validly-authenticated snapshots
     share version N. A transport attacker who captured the earlier one can serve
     it during a later `volume restore`; `check_not_rolled_back(N, N)` passes
     (the gate is `>=`), rolling the metadata back to that earlier same-version
     state. Blast radius is bounded: the attacker can only replay one of the
     user's *own* prior authenticated snapshots at the duplicated version — they
     cannot forge content or serve a strictly-older version.
   - **The window is not purely transient.** Because the floor only advances on a
     successful publish *and* persist, a transport attacker who **suppresses
     snapshot uploads** (they control the channel) can stop the floor from ever
     advancing past a duplicated version, holding this same-version window open
     indefinitely rather than for one crash. Likewise, reaching and *holding* the
     "no duplicated version" steady state depends on the transport cooperating, so
     it is itself deniable by the attacker.
   - **Restore is fail-closed against its own crash window:** `volume restore`
     raises the HMAC-covered floor to the snapshot's version *before* the atomic
     DB swap, so a crash mid-restore can only leave the floor *ahead* of the DB
     (which merely refuses future older snapshots — recoverable by re-running
     restore), never behind it (which would reopen a multi-version rollback).
   - **Auto-reconcile on mount adds no rollback surface.** `volume mount`
     auto-restores only when the local DB is missing/empty, and goes through the
     same gate: the floor lives in `volume.json` under `config_integrity` (which
     `open_volume` verifies fail-closed), and `check_not_rolled_back` still gates
     the fetched snapshot. So an attacker who zeroes/deletes the local DB to force
     a fetch can at most make the volume re-adopt the *current* (≥ floor) snapshot
     they already hold — no downgrade. And anyone able to truncate the local DB is
     already outside the transport threat model (they have local filesystem write).

   **Closed in v0.4.3.** The metadata durability journal (`docs/V2_ROADMAP.md` §5
   phase 0) replaces the reusable snapshot counter with an append-only, MAC'd
   delta log: every metadata version is now a delta with a unique authenticated
   `seq` chained to its base, and recovery refuses any chain that is truncated,
   gapped, reordered, or does not reach the HMAC-covered HEAD floor
   (`verify_chain_contiguous`). A transport attacker can no longer replay an
   earlier same-version state — the only move against an append-only log is
   truncation, which is rejected. The snapshot-restore path of v0.4.2 remains for
   pre-journal volumes; journaled volumes (v0.4.3+) recover through the log.

   **Scope of the closure (single-writer).** This holds because a journaled volume
   is single-writer: exactly one authority appends to the MAC'd chain, so "the
   user's own authenticated history" is a total order and any replay/truncation is
   detectable. The deferred **multi-device** feature (concurrent writes from several
   devices — see README "Planned" and `docs/V2_ROADMAP.md` §2–4) reopens this:
   two devices could author divergent deltas at the same `seq`, which a single
   linear chain cannot reconcile. Keeping the residual closed under multi-device
   requires the planned per-device-signed / merged log (the CABS DAG manifest), and
   is explicitly out of scope until that lands. For the single-user, single-writer
   model teagarden targets today, the same-version-rollback residual is closed.

5. **Single-writer enforcement across local surfaces** (mitigated for the CLI;
   hardening in progress, v0.4.8): A journaled volume is a **single-writer** store —
   two writers mutating it concurrently interleave the journal's changeset
   before-image chain, which aborts crash recovery (a correctness, not a transport,
   property; the writer is local and trusted, but accidental concurrency corrupts
   durable state). As of v0.4.8 the CLI `volume mount`, `volume revert`, and `volume
   restore` each hold a cross-process exclusive advisory lock
   (`manager::VolumeLock`, a non-blocking OS advisory lock on `volume.lock`) for their whole
   lifetime, so those three serialize on every platform — closing the audit-found
   windows where two offline mutators, or a `revert` racing a `restore` that renames
   the DB under its open handle, could diverge the DB from the journal.

   **Residual (documented, not fixed):**
   - **The API/portal daemon does not yet acquire `VolumeLock`.** On Linux it is
     still excluded by the `active_fuse_mounts()` heuristic (the API mount now tags
     its device `teagarden:<volume_id>`, so an offline `revert`/`restore` sees it and
     refuses); but on a platform without `/proc/mounts` (macOS) a daemon-served mount
     is invisible to that heuristic and the lock is the only backstop. Making every
     daemon surface acquire the shared lock is the **single-writer hardening**
     milestone (`docs/V2_ROADMAP.md` §5).
   - This is an availability/integrity gap under *concurrent local operator error*,
     not a transport-attacker capability; the transport cannot induce it.

---

## Out of Scope

- **Telegram server compromise**: TeaGarden assumes Telegram correctly stores
  and delivers the opaque binary documents.  Key material never leaves the
  local machine.
- **Hardware keyloggers**: Outside any software security model.
- **Malicious FUSE kernel module**: Root-level attacker; outside software
  trust boundary.
- **Side-channel attacks on Argon2id**: Standard academic concern; mitigated
  by the default `memory_cost = 262144 KiB` (256 MiB, `iterations = 4`,
  `parallelism = 4`) which makes parallel attacks expensive.

---

## Attestation

**Attestation type: `record-is-true`.**

This signature attests only that the bytes above accurately describe what they
claim to describe, as observed on the commit that carries the signature. It is an
**observation, not an approval**.

It specifically does **not** mean:

- that any design described here is approved for development;
- that any unimplemented part of it should be built;
- that the described behaviour is correct, safe, or complete.

Under the ARF TDD rule, development requires a separate
`approved-for-development` attestation, which may only be requested after an
adversarial third-party review has returned **GO**. No document in this set
carries one.

Verify with:

```bash
bash scripts/check-design-attestations.sh
```
