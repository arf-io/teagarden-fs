# TDD — at-rest secret inventory, and what to do about each one

Solution-Design: docs/SECURITY_MODEL.md

**Status: SUPERSEDED BY ITS OWN INVENTORY. Do not revise; retire or rewrite.**

The inventory this TDD demanded as C1 now exists:
`docs/audits/AT_REST_SECRET_INVENTORY_2026-09-01.md` (an internal audit record, not in this tree).
**It dissolves the premise.** Twelve at-rest secrets: one needed removing and is
removed (`ChapCredential`), one is already the reference pattern (the key-slot
vault), nine are correctly `0600` or never persisted, and one has a real gap
(the Telegram session surviving a deadman trigger). What remains is one
recommended code change, one decision, and a documentation sweep — **none of
which needs a credential-storage framework**, which is what this TDD was for.

The round-2 review said this document was "a plan, not a design". Producing the
plan's output showed the design was unnecessary. That is the TDD process
working, and the correct disposition is **retirement**, not revision 3.

The round-2 record is kept below because the reasoning is worth preserving.

---

**Round 2 verdict: NO-GO.**
Round 2 (`secure-credential-storage.rereview-2.md` (internal review record, not in this tree)): the re-scope was
judged **legitimate, not evasion**, and two revision-1 defects are RESOLVED — but
one is **EVADED**, one PARTIAL, and four blocking defects stand:

1. **It is a plan, not a design.** C1 says the inventory does not exist yet, so
   this document contains neither the inventory nor the decisions. An
   inventory-first TDD cannot be *approved for development* when the thing to be
   developed is still unknown. **Produce the inventory first, then bring back a
   design.** That is the correct order and it means this document should not be
   re-reviewed again until the inventory is attached.
2. **Headless boot is still unanswered.** §2 forbids unencrypted secrets on disk
   while C5 rejects both blanket fail-closed and a local identity file, and the
   document names no mechanism that resolves it — `systemd LoadCredential=`, IPC
   injection and OS keyrings are all unconsidered.
3. **The `0600` residual has no destruction path.** Secrets given the "accept
   `0600`" disposition — the Telegram session store among them — are **not** in
   `DeadmanDaemon::key_material_files()` (`daemon.rs:78`), so a deadman trigger
   leaves them. *(Verified against the code and recorded independently as
   `THREAT_MODEL.md` **D5a**: the function's scope is volume openability, which
   it does not overclaim, but the account session genuinely survives a trigger.)*
4. **C7's four dispositions are a Catch-22 for daemons.** Wrapping needs
   interactive entry at boot, which breaks daemons; `0600` is demoted by §2 as
   not being storage security. So no valid disposition exists for `web`,
   `portal` or `iscsi`.

Revision 3 must start from the **inventory as a completed artifact**, and must
answer defect 2 with a named mechanism before proposing any disposition rules.
Revision 1 was reviewed 2026-09-01 and returned **NO-GO** with four blocking
defects (`secure-credential-storage.review.md` (internal review record, not in this tree)). **It has been re-scoped
rather than patched**, because the reviewer's fourth defect was that the scope
itself was wrong.

| # | Revision-1 defect | Resolution |
|---|---|---|
| R1 | Externalising secrets breaks the deadman switch — `shred_file_sync` cannot erase TPM2 NVRAM or a keychain | **Design constraint, not an afterthought**: no backend may be adopted unless the deadman switch can destroy what it holds. New **C4** — §1 |
| R2 | Fail-closed with no prompt breaks headless boot; an age identity file is itself a cleartext secret | Fail-closed is **narrowed** to secrets whose absence should stop a daemon, and the identity-file regress is named as a rejection criterion — new **C5** |
| R3 | No atomic commit across backends during `key rotate`; desync means unrecoverable loss | **Out of scope by construction** — this revision does not move any *key-slot* material. §3 |
| R4 | Scope misdirected: a vault framework for CHAP secrets in a target that cannot start | **Done separately and at its own weight**: `ChapCredential` no longer implements `Serialize`, so writing it is now impossible by construction (commit `7d80086`). The vault framework is **removed from this TDD** |

**What this TDD is now.** Revision 1 tried to specify a pluggable credential
backend. It could not survive contact with the deadman switch, headless boot, or
rotation atomicity — three problems it had not thought about, any one of which
would make the product worse. So this revision does the part nobody disputed and
nothing else: **produce the inventory**, and decide per secret.

An inventory is not a stalling tactic. The single known plaintext case was found
only because a reviewer happened to read that file. Until the list exists, any
credential store is guesswork about what it needs to cover.

*Authority: operator directive 2026-09-01 — "nothing should be stored in plain
text that is a secret. It needs to use a secure age vault, keychain, tpm2, or
some other secure credential storage". ARF TDD rule (2026-09-02).*

## 0. Why this exists — one confirmed case, and an unaudited surface

**The confirmed case.** `ChapCredential` (`teagarden-iscsi/src/chap.rs`) holds two
16-byte CHAP secrets and derives `Serialize`/`Deserialize`. It is embedded in
`IscsiConfig`, which is a **TOML document** — so the secrets are written to and
read from a plaintext file.

Found alongside it, and worse in the short term: the type also derived `Debug`,
printing both secrets as byte arrays. A single `tracing::debug!("{config:?}")`
would have put CHAP shared secrets in the logs. **That half is already fixed**
(2026-09-01) — `Debug` redacts, secrets zeroize on drop, two tests assert on the
rendered string. The plaintext-TOML storage is not fixed, and is what this TDD
addresses.

**Reachability, stated so this is not overclaimed:** `teagarden iscsi serve`
fails closed and starts no target, so no shipped path writes such a config today.
This is a latent defect in code that is not user-reachable in 1.0.0 — **not** a
live key-disclosure bug.

**The unaudited surface is the real reason for this TDD.** One instance was found
because a reviewer happened to read that file. Nothing in the repository
systematically answers *"where else does a secret get written to disk?"*. Known
adjacent facts, none of them yet audited to this standard:

- volume passwords, recovery material and PKCS#11 PINs are held in
  `Zeroizing<String>` in the CLI — good in memory, and says nothing about disk;
- the MFA key-slot vault (`slot_vault.json`) stores **wrapped** key material,
  which is the correct pattern and the model to generalise;
- the Telegram session store is a `0600` SQLite file holding an auth key — file
  permissions, not encryption;
- `teagarden-web` holds an `admin_password` in its config;
- a sentence reference printed by `key export` is a full-strength credential the
  operator is told to store somewhere.

## 1. Capabilities and their cases

| # | Capability | Positive case | Negative case |
|---|---|---|---|
| C1 | **An inventory of every at-rest secret exists** | A document enumerates each secret the product writes to disk, its file, its current protection, and its owner | The inventory is derived by **auditing the code**, not by memory. Anything found later that is not on it means the method failed, and the method is then the defect |
| C2 | **A secret is never serialized in cleartext** | Every inventoried secret is wrapped by a key that lives in a real credential store, or is `0600` **and** documented as such with the residual stated | A test asserts that serializing a config containing a secret produces bytes that do **not** contain the secret. This is the test that would have caught `ChapCredential` |
| C3 | **`Debug`/`Display` never render a secret** | Every secret-bearing type has a redacting `Debug`; the test asserts on the **rendered string**, so restoring `#[derive(Debug)]` fails it | Follows the pattern already proven for `ChapCredential` |
| C4 | **[R1] Destroyability is a precondition, not a feature** | For every secret, the inventory records **whether the deadman switch can destroy it**. A local file it can (`shred_file_sync`, `deadman/src/daemon.rs:74-85`) | A backend whose contents the shredder **cannot** reach — TPM2 NVRAM, an OS keychain — may not be adopted for any secret the deadman switch is expected to destroy, unless a destruction path for it is designed and proven first. Revision 1 would have silently disarmed the switch |
| C5 | **[R2] Availability failure modes are stated per secret, before any backend is chosen** | Each inventory row records what should happen when the secret cannot be unlocked: refuse to start, start degraded, or prompt | Blanket fail-closed is rejected: a headless server with no TPM2 and no D-Bus keychain must still be able to run whatever does not genuinely need the secret. And an age **identity file** on the same disk is **not** a solution — it is the original defect with an extra step, and any proposal reaching for it is rejected on sight |
| C6 | **Secrets are zeroized on drop** | Every inventoried in-memory secret is `Zeroizing`/`ZeroizeOnDrop` | A type holding raw secret bytes without either is a review failure |
| C7 | **Each row ends in a decision, not a plan** | Every inventoried secret gets one of exactly four dispositions: **remove** the ability to persist it (the `ChapCredential` answer), **wrap** it with the existing `kslot` vault, **accept** `0600` with the residual written into the threat model, or **defer** with a named blocker | "Needs a credential store" is not a disposition. It is what revision 1 said about everything, and it is how a list of six secrets becomes a framework nobody can build |

## 2. The rule this exists to enforce, stated once

**A secret written to disk must be unreadable without a key held somewhere
else.** File permissions are not storage security — they are an access-control
convenience on a machine that is already trusted. Where `0600` is genuinely all
that is available, it must be *documented as the residual*, not counted as a
mitigation.

## 3. Explicitly NOT in scope

- **Protecting against a compromised unlocked host.** Same boundary as LUKS: if
  an attacker has the running machine and the keys are unlocked, this design does
  not save you, and must not claim to.
- **Rewriting the MFA key-slot vault.** It is the reference pattern, not a target.
- **[R3] Moving any key-slot material.** The rotation-atomicity defect — a
  failure part-way through updating external wrappings desynchronising them from
  `slot_vault.json`, with unrecoverable data loss — is avoided by **not touching
  that path at all** in this design. Any future proposal that does must specify
  its commit/rollback protocol before anything else.
- **[R4] A pluggable credential-backend framework.** Removed. It was revision 1's
  centrepiece and it did not survive review. If the inventory shows enough
  secrets genuinely needing one, that is a **separate TDD** with its own review,
  and it starts from the constraints in C4 and C5.
- **Hardware attestation.** TPM2 as a *store* is in scope; remote attestation of
  platform state is not.
- **Re-encrypting existing volumes.** Volume data is already encrypted; this is
  about credential files beside it.
- **The iSCSI target's usability.** `iscsi serve` stays fail-closed on its own
  merits; fixing its credential storage does not make it shippable.

## 4. Verification — how each will be observed

- **C1 is the first deliverable and gates the rest.** No implementation may start
  before the inventory exists, because a credential store that covers four of six
  secrets is a false sense of security. The audit is a grep-and-read sweep for
  `Serialize` on secret-bearing types, every `write`/`save`/`to_string` on a
  config path, and every type holding raw key bytes.
- **C2, C3, C5** by unit tests per type, each asserting on **serialized bytes** or
  **rendered strings** rather than on the presence of an impl — the form already
  proven by `debug_redacts_both_secrets`.
- **C4** by a **planted-defect proof**: make the configured backend unavailable
  and assert the operation fails closed with a message naming it. Then remove the
  fail-closed branch and confirm the test fails. Both observations recorded.
- **C6** on a real config written by the previous version, not a synthetic one.
- **Docs to sweep on landing**: `THREAT_MODEL.md` (I-series rows),
  `ISCSI_SCOPE.md` and `ISCSI_PLAN.md` (both currently say CHAP secrets live in
  the volume keyring — they do not), `chap.rs`'s own doc-comment, and
  `BEST_PRACTICES.md`.

**Open questions the reviewer should press on:**

1. Which backend is the **default**, and what happens on a machine with none of
   them? "Fail closed" is easy to write and painful when it means a headless
   server cannot start.
2. Does an age-vault backend need a passphrase at every start? If so, does that
   break daemon use — and does the answer quietly push everyone back to a
   plaintext file, defeating the design?
3. Is `ChapCredential` worth fixing at all, given `iscsi serve` is fail-closed
   and may stay that way? Removing the plaintext-serializing derives, or removing
   the CHAP config surface entirely, may be the cheaper honest answer than
   plumbing a vault into a target nobody can start.
4. What is the interaction with the deadman switch, which must be able to
   **destroy** credentials? A TPM2-sealed secret and a shredder have opinions
   about each other.
