# TDD: NFS and S3 gateways over a mounted volume

Solution-Design: docs/SECURITY_MODEL.md

Status: implemented on `restore/gateways` (December 2026). The project has no
separate Solution Design Document; `docs/SECURITY_MODEL.md` is the closest
whole-system description. This TDD covers the two re-exports of a mounted
volume, `teagarden nfs serve` and `teagarden s3 serve`, restored after the 1.0
scope cut and the defects found in them before that cut.

## Where the defects come from

The 1.0 scope cut (commit `0de3aba`, 14 November 2026) removed both gateways
after "an independent audit" found, in its own words: "a local-uid bypass and
forgeable, unauthenticated file handles in NFS, and fake-success operations plus
a printed access key in S3". The audit text is not in the repository history
that was available; only that sentence is. The findings below are therefore this
change's reading of each phrase, each with a test that failed on the restored
code before the fix. Where the reading may differ from the auditor's, it says
so.

## What the gateways are

Both operate on a directory that is already a live teagarden FUSE mount.
`require_active_teagarden_mount` refuses to start unless the named volume is
mounted at the given path, so a gateway cannot present an arbitrary plaintext
directory as an encrypted volume. Every file operation goes through
`teagarden_core::fs_safe` (Linux `openat2` with `RESOLVE_BENEATH` on a
descriptor pinned to the root), so a name or a symlink cannot leave the volume
even when the directory changes during a request. That is why both are Linux
only.

## NFS

### Forgeable, unauthenticated file handles

Restored code: a file handle was the inode number (8 bytes). Anyone who could
guess an inode could build a handle; a handle for an inode the server did not
know was mapped to the export root; two servers issued the same handles.

Fix (`crates/teagarden-nfs/src/handle.rs`): a handle is 48 bytes, the inode
(8, little endian), a random per-process boot id (8) and an HMAC-SHA256 tag
(32) under a random per-process key that is never stored.

| Handle presented | Reply |
| --- | --- |
| tag does not verify (forged, flipped byte, legacy 8-byte handle) | `NFS3ERR_BADHANDLE` |
| tag verifies but the boot id is another process's | `NFS3ERR_STALE` |
| authentic, inode not known to this server | `NFS3ERR_STALE` (never the root) |

Consequence, documented for operators: handles do not survive a gateway
restart; clients must remount.

Tests: `crates/teagarden-nfs/tests/nfs_handles.rs` (5). On the restored code 4
of 5 failed: a hand-built legacy handle was accepted, two servers issued
identical root handles, any inode resolved to the export root, a flipped byte
was accepted.

### The local-uid bypass (this change's reading)

Restored code: `allowed_clients` defaulted to `127.0.0.1/32`. FUSE keeps a mount
private to the user who mounted it, but the gateway re-exports it to every
local user, so any other account on the host could read the volume through
loopback. "Local-uid bypass" is read as exactly that.

Fix (`peer.rs`, `ServerConfig::allowed_local_uid`, default the gateway's own
effective uid): the owner of the client's socket is read from the kernel table
(`/proc/net/tcp`, `/proc/net/tcp6`), not from the AUTH_SYS credential the
client chooses. A client on this machine must be owned by the allowed uid; a
loopback client that cannot be found in the table is refused (fail closed);
remote clients, which cannot be identified this way, are held only by
`allowed_clients`. RPC credential flavors other than `AUTH_NULL` and `AUTH_SYS`
(RPCSEC_GSS in particular) are answered `MSG_DENIED / AUTH_ERROR` instead of
being served.

Tests: `tests/nfs_local_uid.rs` (5), 3 of 5 failed before: a client owned by
uid 1000 was served with only uid 1001 allowed; an AUTH_SYS claim of the right
uid made no difference; RPCSEC_GSS was accepted.

Not tested: a client owned by a genuinely different uid (needs root), and a
kernel NFS mount. The kernel client's socket is probably owned by uid 0, which
the default check would refuse unless the gateway runs as root. That is an
inference; `docs/NFS_COMPATIBILITY.md` says so under "Known limits".

## S3

### Operations that reported success without doing the work

What the restored gateway's own compatibility document recorded, and what the
new tests then showed:

| Request | Restored behaviour |
| --- | --- |
| `GET /` | listed one synthetic bucket named after the access key, not the volume's directories |
| `PUT /bucket` | answered 200 for any name, without the S3 naming rules |
| `DELETE /bucket` | answered 204 for an empty bucket and left the directory, so the bucket was still there |
| `GET` with `Range` | ignored it and returned the whole object with 200 |
| `PUT` with `x-amz-copy-source`, `x-amz-meta-*`, ACL, tagging, storage class, SSE or `If-*` headers | no test exercised them; the handlers did not look at the headers, so the request was served as a plain `PUT` |
| multi-object `POST ?delete` | always failed: the SigV4 layer spools the request body and hands the handler an empty one (found while writing the test; fixed by passing the spooled body on) |
| multipart | the nine multipart tests (bucket and key binding, part validation, abort of an unknown id) all failed |

All 31 new S3 tests failed on the restored code (10, 12 and 9 in the three
files named below).

Fix: a bucket is a top-level directory of the volume. `VolumeHandle` gained
`list_buckets`, `bucket_exists`, `create_bucket`, `delete_bucket` and ranged
reads. Every operation now either does what was asked or answers an S3 error:
`InvalidBucketName`, `BucketNotEmpty` (409), `NoSuchUpload` (404),
`MalformedXML`, `InvalidPart`, `InvalidPartOrder`, `InvalidRange` (416),
`PreconditionFailed` (412), and 501 for the headers and operations it cannot
honor (copy, user metadata, ACL, tagging, storage class, encryption headers,
object lock, website redirect, expected bucket owner, and `If-*` on writes).
`GET` and `HEAD` honor `Range` and the conditional headers. `PUT` returns an
ETag. Keys that are empty, contain `.` or `..` segments, or end in `/` are
refused. Multipart is tied to its bucket and key; `Complete` validates the part
list (non-empty, ascending, uploaded, ETags match) before it consumes the
upload. Error messages are XML-escaped.

Tests: `tests/s3_buckets.rs` (10), `tests/s3_objects.rs` (12),
`tests/s3_multipart.rs` (9). All 31 failed on the restored code.
`scripts/s3-interop-test.sh` drives the same gateway with boto3.

### The printed access key

Restored code: `s3 serve` printed `aws configure set aws_secret_access_key
<the secret>` and the access key in its start-up banner. The banner now prints
neither (unit test in `commands/s3.rs`), `GatewayConfig`'s `Debug` redacts the
secret, the secret is read from `--secret-key-file` or `TEAGARDEN_S3_SECRET`
(an empty secret is refused), and a secret given as a flag value is accepted
with a warning that `ps` shows it.

## Not covered

- FUSE-over-Telegram end to end: the tests run the gateways over a plain
  directory on a Linux host. `scripts/test/gateway-e2e.sh` is the live test and
  needs a Telegram session; it was not run.
- Multipart state is in memory, so a gateway restart discards open uploads.
- The S3 gateway speaks plain HTTP; TLS belongs in front of it.
