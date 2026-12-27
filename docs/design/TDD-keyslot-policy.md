# TDD: key-slot policy, setup, rotate and old-volume compatibility

Solution-Design: docs/SECURITY_MODEL.md

Status: implemented on `restore/keyslots-mfa` (December 2026). The project has
no separate Solution Design Document; `docs/SECURITY_MODEL.md` ("Key slots and
unlock policy") is the whole-system description this TDD extends.

## Problem

The 1.0 cut removed the ways to make unlocking require more than one factor,
and the two guided commands (`keyslot setup`, `keyslot rotate`) were shown as
"REMOVED (was fake security)". Volumes written under the earlier HKDF labels
could no longer be opened. The operator's rule is that nothing is trimmed from a
release: finished features come back on by default, and anything fake becomes
real or stays off with its reason.

## What existed, and what was real

Two sources were read: the pre-release tree that became 1.0.0 (D) and the
earlier tgcryptfs line (A).

| Capability | Real? | Evidence |
| --- | --- | --- |
| k-of-n threshold groups in the slot vault (`add_threshold_group`, Shamir over GF(256)) | real, in the library, never reachable from any CLI in either source | A b986b4b, 9370c22; D c845abd ("No threshold (N-of-M) CLI was added") |
| Durable-opener rule: a slot change may not leave only hardware that can be lost | real for standalone slots; did not cover groups | A 045fec9, 9370c22 |
| Device-factor `volume mount` flags | real, still present | A b275abd |
| `keyslot remove-slot` | real, still present | D c845abd |
| `keyslot setup` (TOTP, "hardware key", Secure Enclave, TPM2-NV) | fake: wrote an `MfaVault` file that opening a volume never read | A e68b5a6, e82c2e1; hidden in D 26d05e5 |
| `keyslot rotate` | fake: re-wrapped that same unused vault | same |
| Old HKDF labels (`SentenceRefs.v1:*`, `tgcryptfs.v1:*`) | real: volumes on disk use them | D cd8ed08, 8af4a97 |

## Design

### Policy

The vault's rule is "any one entry opens it". An entry is a standalone slot or a
k-of-n group of slots whose members each wrap a Shamir share of the master key.
`keyslot policy VOLUME --require A --require B [--threshold N]` builds one group
from the named factors:

1. Every required factor is enrolled as a new group member (a passphrase gets a
   new passphrase, asked for twice or read from `--new-password-file`).
2. Each member is proved by opening exactly that slot with exactly that factor
   (`SlotVault::prove_slot`), and the group is proved by opening it with the
   members' factors together (`prove_group`). Any failure aborts before anything
   is written.
3. Standalone slots that would open the volume without the group are removed.
   Recovery slots and slots named with `--keep` stay.
4. The changed header is published like every other slot change.

`--threshold` defaults to all members (AND). With three factors, `--threshold 2`
is 2-of-3. A volume with no group says so ("No requirement is set").

### Durable-opener invariant

A volume is never left openable only by hardware that can be lost. The vault
counts an entry as a durable opener when it is a standalone durable slot
(passphrase, recovery) or a group with at least `k` durable members
(`group_has_durable_quorum`). `remove_slot` and `set_group_policy` refuse a
result with no durable opener, before any hardware is touched. A recovery slot
is never removed by a policy, so the volume cannot be locked out by it.

### The recovery slot is a standing exception

A recovery sentence opens the volume by itself and stays after a policy is set.
That is deliberate: it is the way in that survives a lost key. The consequence
is that "require the passphrase and the key" holds for everyone who does not
have the sentence. `keyslot policy` and `keyslot status` print which slots still
open the volume alone, and never describe a factor as required while a
standalone slot bypasses it.

### Unlocking a policy volume

`volume mount`, `keyslot unlock` and `keyslot remove-slot` accept a passphrase
or recovery file together with any device flags. They were mutually exclusive.
Presenting factors together does not prove each was needed, so `keyslot unlock`
checks whether the passphrase or sentence alone opens the volume and says "did
NOT prove the device factor" when it does.

### setup

`keyslot setup VOLUME --tpm2 --tang URL ...` (or answers on a terminal) enrolls
each factor through the real enroll path, then opens exactly the new slot with
exactly that factor. A slot that does not open is removed again and reported;
the command exits with an error. `--totp`, `--hardware` and `--sep` are refused
by name with the reason (they protected nothing).

### rotate

`keyslot rotate VOLUME SLOT` enrolls a replacement of the same kind, proves the
new slot opens by itself, then removes the old one, in one transaction; on any
failure the old slot stays. It is authorised by a different slot. Refused, with
the reason, before authorisation:

* passphrase and recovery slots: the wire seal derives its password opener `P`
  from the creation password and its recovery opener `S` from the recovery
  sentence (TDD-wire-seal "Keys" and "Known limitations"), so a replaced
  credential could not open earlier sealed headers on a fresh computer.
  `key rotate` replaces the password and sentence together with the seal;
* members of a group (run `keyslot policy` again);
* a replacement of another kind.

Publication of the new header uses the volume opened with the master key after
the change, because the slot that authorised the change may be the one removed.

### Old volumes (`legacy-volumes`)

Hierarchy keys come from HKDF labels. Three label sets are known: the current
one, the set used between the 15 November rename and cd8ed08 (`SentenceRefs.v1`
five labels with `teagarden.*` for the rest), and the tgcryptfs set
(`SentenceRefs.v1` five labels, `tgcryptfs.v1.*`, `tgcryptfs.v2` master-key
root). The volume's stored verification hash says which one derives the volume's
keys. `manager::derive_matching_hierarchy` tries the current set first and
falls back to the legacy sets only when the hash does not match; when none
matches it returns the current hierarchy, so wrong-password and lockout handling
is unchanged. The fallback is behind the `legacy-volumes` cargo feature (core,
mfa and cli; default on). Cargo unifies features, so a build that also depends
on `teagarden-core` with default features keeps the fallback.

Restored fixtures and tests: `old_legacy_volume_opens_with_its_password`
(mfa, from 293a40d^), `volume_written_by_debb93b_opens_restores_and_republishes`
(cli, from 86d9f5b^), and known-answer vectors for every label set
(`legacy_hierarchy_kat`).

## Not restored

* FIDO2 `--fido2-identity-file`, `--fido2-symmetric`, `--fido2-algorithm`: D
  fff1485 removed them because the plugin's data-less path cannot honour them;
  they cannot be tested without hardware.
* TOTP, "hardware key" and Secure Enclave factors, and TPM2-NV of the legacy
  `MfaVault`: fake in both sources; they stay off with their message.
* tgcryptfs-era slot-vault contexts (`tgcryptfs.v2` MAC, wrap and KEK labels):
  only password-rooted volumes of that era open; a key-protected volume of that
  era does not.
* Offline `decrypt` and the volume attach flows derive under the current
  labels only.
* Rotating passphrase and recovery slots (wire seal, above).

## Tests

`crates/teagarden-mfa/tests/slot_policy.rs` (library, software device
protectors), `keyslot_policy::tests` (command flow on a mock transport),
`cli_integration::keyslot_policy_setup_rotate_and_combined_factors_through_the_binary`
(the shipped binary). No FIDO2 key, TPM, HSM or Tang server is used by them.
Each guard was removed in turn and its test failed; the list is in the commit
messages.
