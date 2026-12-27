# S3 Gateway Compatibility

teagarden includes an S3-compatible gateway (`teagarden s3 serve`) that exposes a
mounted teagarden volume as an S3 object store. This document defines the
compatibility target, lists every implemented and unimplemented operation, and
describes authentication.

> **Build and platform.** Cargo feature `s3` of `teagarden-cli` (crate
> `teagarden-s3`). On by default on Linux; the feature compiles nothing on other
> targets, because path safety is built on `openat2(2)`.
>
> **What it serves.** The gateway operates on an **already-mounted directory**.
> `teagarden s3 serve --volume V --mountpoint DIR` refuses to start unless `V` is
> a live teagarden FUSE mount at `DIR`; it does not encrypt or decrypt itself.
> Every file operation goes through `openat2(RESOLVE_BENEATH)` on a descriptor
> pinned to the root, so a key or a symlink cannot reach outside the volume. A
> **bucket is a top-level directory** of the volume; an object is a file below it.

## Compatibility Target

- **aws-cli**: `aws s3 cp`, `aws s3 sync`, `aws s3 ls`, `aws s3 rb`, `aws s3 mb`,
  single-part and multipart transfers.
- **rclone**: `rclone copy`, `rclone sync`, `rclone ls`, using the S3 backend.

The gateway implements the subset of the S3 REST API those tools need. A request
for anything else, and any request that carries a parameter or header the gateway
would otherwise ignore (see below), is refused with `501 NotImplemented` and a
valid S3 XML error body. **An operation either does what was asked or fails.**

## Authentication

The gateway uses **AWS Signature Version 4** exclusively.

| Auth variant          | Status        | Notes |
|-----------------------|---------------|-------|
| SigV4 (HMAC-SHA256)   | Supported     | `Authorization` header flow. |
| SigV4 query-string    | Not supported | Pre-signed URLs (`X-Amz-Signature`) return 403. |
| SigV2 (legacy)        | Not supported | Returns 403. |
| Anonymous / unsigned  | Not supported | Returns 403. |

- **Access key ID**: `--access-key` (default `teagarden`).
- **Secret access key**: from `--secret-key-file PATH` (recommended), the
  `TEAGARDEN_S3_SECRET` environment variable, or `--secret-key` (works, with a
  warning: the value is visible in `ps` and shell history). An empty secret is
  refused.
- **Region**: `--region` (default `us-east-1`); a request signed for another
  region is rejected.
- **The secret is never printed.** The start-up banner shows neither the secret
  key nor the access key, and the gateway's `Debug` output redacts the secret.
- The gateway speaks plain HTTP and warns when asked to bind a non-loopback
  address. Put TLS in front of it before exposing it.

## Supported Operations

### Bucket Operations

| Operation           | Method / Path                      | Status      | Notes |
|---------------------|------------------------------------|-------------|-------|
| ListBuckets         | `GET /`                            | Supported   | One bucket per top-level directory of the volume. The creation date is the directory's modification time. Files and symlinks at the root are not buckets. |
| ListObjectsV2       | `GET /{bucket}?list-type=2`        | Supported   | `prefix`, `delimiter` (rolls up `CommonPrefixes`), `max-keys` (default/cap 1000), `continuation-token`, `start-after`, and `encoding-type=url`. Keys are returned in lexicographic order; truncated pages carry a `NextContinuationToken`. This is the default list format. |
| ListObjectsV1       | `GET /{bucket}?list-type=1`        | Supported   | `prefix`, `delimiter`, `max-keys`, `marker`. |
| HeadBucket          | `HEAD /{bucket}`                   | Supported   | 200 if the bucket exists, 404 otherwise. |
| CreateBucket        | `PUT /{bucket}`                    | Supported   | Creates the directory. The name must follow the S3 naming rules (3 to 63 lower-case letters, digits, dots and hyphens, no IP-address shape), otherwise `InvalidBucketName`. Creating an existing bucket is 200. |
| DeleteBucket        | `DELETE /{bucket}`                 | Supported   | Removes the directory and answers 204 when the bucket holds no objects; empty sub-directories left behind by deleted objects do not count and are removed with it. 404 if it is not there, 409 `BucketNotEmpty` if it holds any file. |
| GetBucketLocation   | `GET /{bucket}?location`           | Supported   | Returns the configured region. |
| ListMultipartUploads | `GET /{bucket}?uploads`           | Supported   | Lists the in-progress uploads of that bucket, with their real initiation time. |
| DeleteObjects (batch) | `POST /{bucket}?delete`          | Supported   | Parses the `<Delete>` body (XML-escaped keys are unescaped) and deletes each key. |

### Object Operations

| Operation            | Method / Path                                         | Status      | Notes |
|----------------------|-------------------------------------------------------|-------------|-------|
| PutObject            | `PUT /{bucket}/{key}`                                 | Supported   | The bucket must exist. The reply carries the object's `ETag`. |
| GetObject            | `GET /{bucket}/{key}`                                 | Supported   | A single `Range` is honored (206, or 416 when unsatisfiable); a multi-range request is answered with the whole object (200). `If-Match`, `If-None-Match`, `If-Modified-Since` and `If-Unmodified-Since` are honored (304 / 412). |
| HeadObject           | `HEAD /{bucket}/{key}`                                | Supported   | Same ranges and conditionals, no body. |
| DeleteObject         | `DELETE /{bucket}/{key}`                              | Supported   | 204. |
| InitiateMultipartUpload | `POST /{bucket}/{key}?uploads`                    | Supported   | Returns an `uploadId` tied to that bucket and key. |
| UploadPart           | `PUT /{bucket}/{key}?partNumber=N&uploadId=X`         | Supported   | The upload must belong to that bucket and key. |
| CompleteMultipartUpload | `POST /{bucket}/{key}?uploadId=X`                 | Supported   | The listed parts must be non-empty, in ascending order, uploaded, and match their ETags; otherwise `InvalidPart`, `InvalidPartOrder` or `MalformedXML`, and the upload stays as it was. |
| AbortMultipartUpload | `DELETE /{bucket}/{key}?uploadId=X`                   | Supported   | An unknown id is 404 `NoSuchUpload`. |
| ListParts            | `GET /{bucket}/{key}?uploadId=X`                      | Supported   | Lists the uploaded parts. |

## What is refused instead of ignored

- **Unknown query sub-resources** (on GET, PUT, DELETE and POST, bucket and
  object level) answer `501 NotImplemented`. Without this, `PUT /{bucket}/{key}?acl`
  would run PutObject and overwrite the object with the ACL XML, and
  `DELETE /{bucket}/{key}?tagging` would delete the object.
- **Write headers the gateway cannot honor** answer `501` on PUT, POST and
  DELETE: `x-amz-copy-source` (CopyObject), `x-amz-meta-*`, ACL and grant headers,
  `x-amz-tagging`, `x-amz-storage-class` other than `STANDARD`, server-side
  encryption, object-lock headers, `x-amz-website-redirect-location`,
  `x-amz-expected-bucket-owner`, and the `If-*` conditions on writes. Before
  this, a client that sent one received a success reply for something that had
  not happened.
- **Keys** that are empty, contain a `.` or `..` segment, or end in `/` are
  refused (a `/`-suffixed "folder marker" key cannot be stored as a file).

## Unsupported Operations

| Operation             | Notes |
|-----------------------|-------|
| CopyObject            | `x-amz-copy-source` is refused with 501. |
| SelectObjectContent   | Not in scope. |
| ACLs / policies       | No access-control surface; auth is one credential. |
| Versioning, tagging, replication, lifecycle, notifications | Not supported (501 on the sub-resource). |
| Pre-signed URLs       | Not supported; see Authentication. |
| Virtual-hosted bucket URLs | Use path-style addressing only. |

## Client Configuration Examples

### aws-cli

```bash
# put the keys in the profile with your editor or `aws configure`; do not paste
# the secret on a command line
aws --endpoint-url http://127.0.0.1:9000 --region us-east-1 s3 mb s3://photos
aws --endpoint-url http://127.0.0.1:9000 --region us-east-1 s3 cp local-file.txt s3://photos/key
aws --endpoint-url http://127.0.0.1:9000 --region us-east-1 s3 sync ./local-dir s3://photos/prefix/
```

### rclone

```ini
[teagarden]
type = s3
provider = Other
access_key_id = teagarden
secret_access_key = <your secret>
region = us-east-1
endpoint = http://127.0.0.1:9000
force_path_style = true
```

`force_path_style = true` is required: the gateway uses path-style routing
(`/{bucket}/{key}`).

## Operational limits and known limitations

- **Multipart upload state is in memory only.** Active upload ids and their
  parts live on the gateway, not on the volume. Restarting the gateway discards
  every in-progress upload; later `UploadPart` and `CompleteMultipartUpload`
  calls fail with `NoSuchUpload`. Completed objects are unaffected. A
  `CompleteMultipartUpload` that fails after validation succeeded discards the
  upload.
- **Request concurrency is capped at 16 in flight.** When the cap stays
  saturated for 30 seconds the gateway replies `503` with `<Code>SlowDown</Code>`.
- **ETag is the SHA-256 of the content (hex), not an MD5.** Clients that compare
  an ETag against a local MD5 will see a mismatch; the multipart ETag likewise
  is not the S3 `md5-N` form.
- **Only the SigV4 payload hash is verified.** A signed `x-amz-content-sha256`
  that does not match the body is rejected; `Content-MD5` and `x-amz-checksum-*`
  are not checked.
- **Content-Type and user metadata are not stored.** Objects are plain files;
  `GetObject` reports a Content-Type guessed from the key's extension. (User
  metadata headers are refused on write, not silently dropped.)
- **Bucket creation date** is the directory's modification time, so it moves when
  objects are added or removed at the top level of the bucket.
- **Listing cost on very large buckets.** Each list page walks the prefix's
  directory tree. ETags are cached (keyed by mtime and size, bounded at 100k
  objects) so listing is normally metadata only, but a cold cache or a larger
  bucket re-reads object bodies to recompute ETags. Suited to archival buckets,
  not hot, high-cardinality workloads.
- **Object keys must be valid UTF-8.** Keys come from file names by lossy
  conversion. Keys containing XML-1.0-invalid control bytes are listed with those
  bytes dropped unless `encoding-type=url` is requested.
- **Not exercised against a live volume.** The tests run the gateway over a
  directory on the Linux host, with real HTTP and real SigV4 signing; the
  FUSE-over-Telegram path was not exercised.
