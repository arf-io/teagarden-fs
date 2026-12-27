# Multi-device sync

## Status

**Not implemented in teagarden 1.0.** This document records the product boundary
and minimum security requirements for any future design. It does not specify a
shipping command, wire protocol, or compatibility promise.

There is currently:

- no device registry or per-device identity;
- no `SyncEvent` producer, consumer, or replay loop;
- no `volume sync`, `volume devices`, `volume conflicts`, or `device add`
  command;
- no cross-device conflict detector or merge policy;
- no tombstone protocol for multi-device deletion;
- no per-device signing key or event-signature verification.

Do not point two writers at one volume. The supported 1.0 model is a single
writer with explicit offline maintenance operations.

## Existing 1.0 foundations

The following components are real, but do not add up to multi-device sync:

- keyed, epoch-scoped block identifiers and fixed-size FUSE chunking;
- encrypted immutable manifest bodies with keyed manifest identifiers;
- persistent version history and parent edges;
- `volume history`, `volume diff`, and journaled `volume revert`;
- encrypted metadata changesets and authenticated snapshots through the
  configured Telegram transport;
- ML-KEM-encrypted sharing grants which transfer a hierarchy root to a named
  recipient identity.

The local `metadata.db` uses keyed schema names and encrypts sensitive record
payloads. It is not a whole-file encrypted SQLite container. Some operational
indices, row counts, layout, and access patterns remain observable locally.

## Required properties for a future design

Any multi-device implementation must be designed and audited as a new security
protocol. At minimum it must provide all of the following.

### Device identity and authorization

- Each writer has a stable device identifier and a signing key.
- Every event is authenticated to an authorized device and bound to the volume,
  event version, sequence, and causal parents.
- Device removal has defined behavior for already-signed events and for future
  writes from a revoked key.
- A sharing grant is not silently treated as permission to write; access level
  and cryptographic write authority must agree.

### Confidential, uniform transport

- Event payloads are AEAD-encrypted with explicit domain-separated AAD.
- Blocks, snapshots, and sync events use the same fresh UUID filename and empty
  MIME-type convention. A plaintext `sync-*` prefix or distinct extension would
  reintroduce the traffic fingerprint removed before 1.0.
- The design must state that Telegram still observes account/IP identity,
  group/topic structure, message counts and sizes, total volume, and timing.
  Multi-device sync cannot claim plausible deniability or traffic-analysis
  resistance without a separately implemented padding/cover-traffic protocol.

### Ordering, replay, and rollback

- Per-device sequence numbers prevent replay and make gaps visible.
- Causal parent identifiers define concurrency; Telegram message order alone is
  not treated as causality.
- Authenticated local watermarks and an external monotonic anchor define what
  happens after whole-directory rollback. The 1.0 local-only floor cannot
  detect a mutually consistent rollback of the entire volume directory.
- Event application is crash-consistent and idempotent.

### Conflict and deletion semantics

- Concurrent writes preserve both histories and produce a deterministic,
  user-visible conflict result; no branch may disappear silently.
- Rename, directory mutation, permission, and policy conflicts have explicit
  rules rather than inheriting file-content behavior accidentally.
- Deletion uses authenticated tombstones. Remote block garbage collection is
  safe only after every authorized device has acknowledged the relevant
  history, or after an explicit revocation/retention rule makes that impossible.

### Recovery and interoperability

- A new device can bootstrap from Telegram without trusting an unauthenticated
  local database supplied by another device.
- Protocol versions fail closed, have test vectors, and define migration and
  downgrade behavior.
- Live multi-device E2E must exercise two independent processes, conflicting
  offline writes, replay, reordering, dropped events, device revocation,
  deletion, crash recovery, and a clean rebuild from the transport.

## Release rule

Until those properties exist end to end and pass independent protocol and
cryptographic review, multi-device sync remains planned work. Documentation,
help text, installers, and release notes must not describe it as available.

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
