# Security Design

## Reporting a vulnerability

**Contact: use GitHub's "Report a vulnerability" button** on the repository's
Security tab (private vulnerability reporting); see [../SECURITY.md](../SECURITY.md).
Please include a description, the affected version or commit, and a reproduction
if you have one.

Please report privately first and give a reasonable window to fix before
publishing. There is no bug bounty — this is an independent project, so what is
offered in return is credit (or deliberate anonymity, your choice) and a
straight, public account of the fix.

### Third-party audits are actively wanted

This is a cryptographic storage system written largely with AI assistance (see
[`SECURITY.md`](../SECURITY.md) and the [security model](SECURITY_MODEL.md)). It has received internal and cross-model
adversarial review, but **no independent professional cryptographic audit has
been completed.** That is the single most important thing to know before
trusting it with data. Adversarial review, fuzzing, and attempts to break the
format are welcome and will be credited.

Start with [`FORMAT.md`](FORMAT.md) (the frozen on-disk/on-wire format, written
from the source) and [`VERIFYING.md`](VERIFYING.md) (literal commands to re-derive
every claim rather than take one on trust).

### In scope

Anything that breaks a claim this document or [`THREAT_MODEL.md`](THREAT_MODEL.md)
makes. Particularly: recovering plaintext or key material without the
password/factor; forging, substituting, replaying or rolling back a block, record,
segment, head or superblock; nonce reuse; escaping the fail-closed paths; and a
protector that appears enrolled but does not actually gate `open`. Telegram is
already assumed to observe account and network identity, group/topic structure,
document counts and sizes, total volume, and access timing; a way to recover
additional content or secret structure from that view is in scope.

### Known residuals — please don't spend time rediscovering these

These are documented gaps, not findings. They are listed so an auditor's time goes
somewhere useful:

- **Device factors are proven against software tokens** (swtpm, SoftHSM2, local
  tangd), not physical hardware. TPM2/HSM/Tang physical validation is an open
  residual.
- **FIDO2** requires `age-plugin-fido2-hmac` v0.5.0+ plus a physical
  authenticator and a human to type a PIN, so it is not exercised in CI; its
  hardware round-trip is not part of the automated proof. The command surface
  is checked before use, but that is not a substitute for the hardware gate.
- **Size and timing are not hidden.** Traffic-analysis defence is opt-in and no
  co-location machinery is built. See `TEAGARDEN_DEV_THREAT_MODEL.md`.
- **The local ML-KEM identity private key and Telegram session are not encrypted
  at rest.** They are stored with owner-only permissions and must be protected as
  credentials. Volume master keys/shares in a key-slot vault are AEAD-wrapped.
- **iSCSI kernel-mount is partial** (SendTargets discovery / LUN enumeration); the
  block seam is proven via NBD instead.
- **After a GC pass, only the newest teagarden-dev head is a viable recovery point.**
  See [`FORMAT.md`](FORMAT.md) §7.
- Historical benchmark documents include mock-backed engine measurements. No
  number is a 1.0 performance claim unless it links to the signed raw-result
  bundle required by `BENCHMARK_PROVENANCE.md`.

## Threat Model

TeaGarden protects against:

1. **Server-side compromise**: Telegram cannot read file contents (encrypted before upload)
2. **Database theft**: Sensitive SQLite row payloads are encrypted and logical
   identifiers are keyed; database layout, row counts, operational indices, and
   access patterns remain visible to a local reader
3. **Block substitution**: Current volumes bind keyed block identity and epoch in
   block-v2 AAD; authenticated metadata also records ciphertext/plaintext hashes
4. **Password guessing**: Argon2id at 256 MiB, 4 iterations, 4 lanes (the shipped
   `Argon2Params::default()`, `crypto/keys.rs:104`)
5. **Harvest-now/decrypt-later attacks on sharing grants**: ML-KEM-768 protects
   the recipient key exchange; this is ML-KEM-only, not a classical/PQ hybrid,
   and does not make the symmetric volume cipher a public-key construction
6. **Key compromise propagation**: Separate keys for data, metadata, schema, integrity, wrapping, and deadman
7. **Missed operator check-ins**: An optional deadman daemon can destroy named
   local key-bearing targets; it is not general protection against physical seizure

TeaGarden does NOT protect against:

1. **Active endpoint compromise**: A compromised device with the password can read all data
2. **Rubber-hose cryptanalysis**: The password holder can always decrypt
3. **Traffic analysis**: Telegram can observe upload/download patterns and block sizes
4. **Telegram account seizure**: If the Telegram account is compromised, encrypted blocks can be deleted

## Cryptographic Primitives

| Primitive | Algorithm | Purpose |
|-----------|-----------|---------|
| AEAD | XChaCha20-Poly1305 | All data encryption |
| KDF (password) | Argon2id | Password to root key |
| KDF (hierarchy) | HKDF-SHA256 | Root key to sub-keys |
| Hash | BLAKE3 | Content addressing, integrity |
| KEM | ML-KEM-768 | Post-quantum key exchange |
| MAC | BLAKE3 keyed | Integrity verification |

## Key Material Lifecycle

### Derivation
```
Password (user input, not persisted by teagarden)
  + Salt (random 32 bytes, stored in volume config)
  |
  v [Argon2id: 256 MiB memory, 4 iterations, 4 lanes]
  |
Root Key (32 bytes)
  |
  +-- HKDF(root, "SentenceRefs.v1:data")    -> Kdata
  +-- HKDF(root, "SentenceRefs.v1:meta")    -> Kmeta
  +-- HKDF(root, "SentenceRefs.v1:schema")  -> Kschema
  +-- HKDF(root, "SentenceRefs.v1:ih")      -> Kih
  +-- HKDF(root, "SentenceRefs.v1:wrapping")-> Kwrap
  +-- HKDF(root, "SentenceRefs.v1:deadman") -> Kdeadman
  +-- HKDF(root, "teagarden.v1:block-id")    -> Kblock_id
  +-- HKDF(root, "teagarden.v1:filename")    -> Kfilename
  +-- HKDF(root, "teagarden.v1:manifest-id") -> Kmanifest
```

Key-protected volumes replace the password-derived root with a random master key
recovered from the local key-slot vault. Shared-volume grants carry the same
hierarchy root encrypted to the recipient's ML-KEM identity.

### Zeroization and persistence

Zeroization is an application-level best effort, not a claim about allocator,
kernel, crash-dump, or dependency-internal copies:

- `SymmetricKey`, `KeyHierarchy`, epoch keys, ML-KEM decapsulation keys, grant
  unwrap buffers, returned grant roots, CLI passwords/recovery text, and MFA
  passphrases/PINs are zeroized on drop.
- Public keys, salts, verification hashes, and config HMACs are not secret.
- `slot_vault.json` persists only AEAD-wrapped master keys or Shamir shares plus
  public policy/protector data; protector-specific sealed objects can also live
  on disk.
- `identity.keypair` stores the ML-KEM decapsulation key as owner-readable JSON
  (`0600` on Unix), and the Telegram session is likewise an unencrypted local
  credential. Filesystem permissions and endpoint security are required.

### Epoch Keys — what rotation does and does NOT give you

Data encryption uses epoch-scoped keys:
```
Kdata + epoch_number -> HKDF -> Kepoch
```

`key rotate` re-encrypts every block under a new epoch key and **deletes the old
Telegram messages**, so the previous ciphertext is removed from the channel.

**This is NOT forward secrecy against compromise of your root key or password.**
`Kepoch` is derived *deterministically* from `Kdata`, which is derived from the
root — so anyone who holds the root (or the password/factor that yields it) can
re-derive **any** epoch key, old or new. An old epoch key cannot be "destroyed"
while the root exists; it is a pure function of it. Do not rely on rotation to
make old data unreadable to someone who has your root.

What rotation *does* give you:
1. It bounds the blast radius of a **leaked individual epoch key**: that one
   derived key no longer decrypts current data after rotation.
2. Combined with old-message deletion, it removes the old ciphertext from
   Telegram, so an adversary who did not already copy it cannot fetch it later.

Genuine forward secrecy against root compromise would require discarding key
material the root cannot reproduce; the epoch scheme is not that, and this
document does not claim it is.

## AAD Binding

Metadata and key-material AEAD encryptions include Additional Authenticated Data
(AAD) that binds the ciphertext to its logical context:

| Context | AAD Format |
|---------|------------|
| Inode metadata | `inode:{ino}` |
| Policy row | `policy:{policy_id}` |
| Volume-store row | `volume:{volume_id}` |
| Snapshot row | `snapshot:ino:{ino}` |
| User row | `user:{user_id}` |
| Local share row | `share:{user_id}` |
| Recipient grant root | binary `teagarden-share-root:v1` plus volume UUID, access level, and derivation |

This prevents swapping metadata between inodes and replaying encrypted records in
a different context.

### File blocks are content-addressed, not position-bound

Current volumes use block-v2 AAD:

```
"block-v2" || epoch_le || keyed_block_id
```

The keyed block ID is derived from plaintext, so identical deduplicated content
has the same logical identity wherever it is referenced without binding a block
to one inode/offset. Volumes created before block-v2 can retain the constant
`block-v1` AAD for format readability. Block integrity has two layers:

- **Identity** — `block_id = BLAKE3_keyed(K_blocks_epoch, plaintext)`. The
  metadata store maps each logical `(inode, offset)` to a `block_id`, and the
  metadata records carry their own context AAD (above).
- **Cipher-layer identity (block-v2)** — epoch and expected keyed block ID are
  AEAD-authenticated, so substituting another valid ciphertext fails authentication.
- **Transit/decryption integrity** — for each block the metadata store records
  `ciphertext_sha256` and `plaintext_sha256`. On download, the ciphertext hash
  is checked before decryption and the plaintext hash after, so a substituted or
  rolled-back block is rejected.

**Integrity enforcement (T7).** On volumes created at v0.3.0+
(`VolumeConfig.require_block_integrity`, on by default) these checks are
**fail-closed**: a block whose metadata record is absent or whose hashes are
all-zero is refused at read time (mapped to `EIO`), not served unverified. The
flag is covered by the config-integrity HMAC. Legacy SRB1 volumes can leave the
flag absent and remain fail-open for readability. New volume configurations set
`block_v2_from_epoch = 0`; legacy configurations can omit the threshold and stay
block-v1. Metadata snapshots carry an authenticated monotonic version floor,
with the same-version crash/suppression residual documented in
`THREAT_MODEL.md` (T7).

## Opaque Schema

SQLite table and column names are derived deterministically:
```
opaque_name = hex(BLAKE3(Kschema || domain || ":" || logical_name))
```

Example:
- Logical: `inodes.ino` -> Opaque: `a7f3c2...4e.b91d0e...82`
- Without Kschema, the logical table, column, and index names are not
  recoverable. SQLite layout, row counts, access patterns, and other operational
  shape can still be observed by a local database reader.

## Multi-User Key Exchange

ML-KEM-768 (Module Lattice Key Encapsulation Mechanism):
1. NIST post-quantum standard (FIPS 203)
2. NIST security category 3 parameter set
3. Resistant to Shor's algorithm on quantum computers

The sharing construction is ML-KEM-only, not a hybrid with X25519 or another
classical KEM. It therefore has no classical fallback if ML-KEM or this
implementation is broken. ML-KEM protects sharing grants; volume data encryption
remains symmetric XChaCha20-Poly1305.

Flow:
```
Recipient: generate(ML-KEM-768) -> (dk, ek)
           send ek to Owner

Owner:     encapsulate(ek) -> (shared_secret, ciphertext)
           encrypt(shared_secret, hierarchy_root) -> wrapped_root
           fingerprint(exact_grant_artifact) -> b3:...
           send grant and fingerprint over separate channels

Recipient: decapsulate(dk, ciphertext) -> shared_secret
           require exact fingerprint received over an authenticated channel
           decrypt(shared_secret, wrapped_root) -> hierarchy_root
```

ML-KEM binds confidentiality to the recipient; it does **not** authenticate the
issuer because anyone can encrypt to a public recipient key. Grant v2 AEAD-binds
the complete config, access level, derivation, and claimed creator so a relay
cannot alter them. The required `b3:...` artifact fingerprint supplies issuer
authentication only to the extent that the recipient obtains it from the owner
over a separate authenticated channel. `granted_by` is a claim, not an identity
credential by itself.
