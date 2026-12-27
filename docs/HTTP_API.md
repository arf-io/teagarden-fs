# teagarden HTTP API Reference

> **Which parts exist in a build.** Part 1 (the REST API) needs the `serve` cargo
> feature (on by default; `cargo build --no-default-features --features serve`).
> Parts 2 (S3 gateway) and 3 (Web GUI) describe `teagarden s3 serve` and
> `teagarden web serve`: the S3 gateway is restored on the restore/gateways
> branch and is Linux-only, and `web serve` is parked until it lands (see
> `docs/design/WEB-PORTAL-RESTORE.md`). Check `teagarden --help` for what your
> binary has.

This document covers the three HTTP interfaces intended for users:

1. **REST API** — management plane, served by `teagarden serve` (default port 8080)
2. **S3 gateway** — object storage interface, served by `teagarden s3 serve` (default port 9000)
3. **Web GUI API** — browser interface, served by `teagarden web serve` (default port 8090)

Two further HTTP surfaces exist in the workspace and are **not** documented here:
`teagarden-metrics` (a source-only, feature-gated metrics endpoint excluded from
release binaries, and disconnected from running mounts) and `teagarden-portal`
(the magic-link sharing portal, which has its own routes). Neither is part of the
API contract below; they are named so this list cannot be read as the complete
set of HTTP listeners.

---

## Common Conventions

### Content-Type

All REST API endpoints accept and return `application/json` unless otherwise
noted. S3 gateway endpoints return `application/xml` for structured responses,
matching the AWS S3 specification. Web GUI endpoints accept
`application/octet-stream` for file uploads and `application/json` for
metadata operations.

### Base URLs

| Interface | Default base URL |
|---|---|
| REST API | `http://127.0.0.1:8080/api/v1` |
| S3 gateway | `http://127.0.0.1:9000` |
| Web GUI | `http://127.0.0.1:8090` |

The bind address (host and port) is configurable with the `--bind` flag on each
subcommand (e.g. `teagarden serve --bind 127.0.0.1:8080`).

---

# Part 1 — REST API

> **Mutation boundary:** the REST server has no Telegram block transport or
> topic provisioning/deletion path, so volume create/delete/mount, share/invite
> mutations and `deadman/arm` over the REST API return `400 INVALID_ARGUMENT`
> without changing state. This is a limit of the REST surface, **not** of the
> product: volume sharing (`share grant`/`share import`) and the deadman switch
> (`deadman arm`) are real and operational **via the CLI**. Use the CLI for those
> and for Telegram-backed volume creation/mounting. Success payloads retained
> below describe removed historical REST behavior, not current responses.

## Authentication

The REST API uses a single static bearer token. Where it comes from:

1. `--api-token` / `TEAGARDEN_API_TOKEN` (at least 32 characters). Prefer the
   token file: a value on the command line is visible in `ps`.
2. `--token-file <path>`: read when it exists (it must be a regular file you
   own with mode 0600), otherwise created with a fresh random token. The token
   survives restarts and is never printed.
3. Neither: a token is generated for the run and shown once on the terminal. If
   there is no terminal to show it on, the server refuses to start rather than
   log a credential.

```
teagarden serve --token-file ~/.config/teagarden/api.token
curl -H "Authorization: Bearer $(cat ~/.config/teagarden/api.token)" http://127.0.0.1:8080/api/v1/volumes
```

Include the token in all requests (except the two public endpoints listed
below):

```
Authorization: Bearer <token>
```

## Listening on a Unix domain socket

For a client on the same machine, `teagarden serve --unix-socket <path>` listens on a
socket instead of a TCP port, with the same routes and the same token:

- the socket's directory must be a real directory you own with mode 0700 (it is
  created that way if it is missing; any other mode is refused);
- the socket file is mode 0600;
- each connection's peer uid must be yours; a connection from another user is
  closed before anything is read;
- a socket left behind by a dead server is replaced, one a live server is
  listening on is never touched, and a path that is not a socket is never
  overwritten; the socket file is removed on a clean exit.

```
teagarden serve --unix-socket "$XDG_RUNTIME_DIR/teagarden/api.sock" --token-file ~/.config/teagarden/api.token
curl --unix-socket "$XDG_RUNTIME_DIR/teagarden/api.sock" \
     -H "Authorization: Bearer $(cat ~/.config/teagarden/api.token)" http://localhost/api/v1/volumes
```

### Public endpoints (no auth required)

- `GET /api/v1/status`
- `GET /api/v1/version`

All other endpoints return `401 Unauthorized` if the header is absent or the
token does not match.

## Error Format

All errors return JSON:

```json
{
  "error": "volume not found: vol-abc123",
  "code": "VOLUME_NOT_FOUND",
  "suggestion": "Check the volume ID with GET /api/v1/volumes"
}
```

| Field | Type | Description |
|---|---|---|
| `error` | string | Human-readable error description |
| `code` | string | Machine-readable error code |
| `suggestion` | string | Recommended remediation |

### Error Codes

| Code | HTTP Status | Trigger |
|---|---|---|
| `VOLUME_NOT_FOUND` | 404 | Volume ID does not exist |
| `VOLUME_EXISTS` | 409 | Volume name already in use |
| `VOLUME_MOUNTED` | 409 | Volume is currently mounted (e.g., attempted delete) |
| `VOLUME_NOT_MOUNTED` | 400 | Operation requires a mounted volume |
| `AUTH_REQUIRED` | 401 | Missing or invalid `Authorization` header |
| `SESSION_NOT_OPEN` | 400 | Volume session not open (must call open first) |
| `SESSION_ALREADY_OPEN` | 409 | Volume session already open |
| `INVALID_ARGUMENT` | 400 | Missing or malformed request field |
| `TELEGRAM_ERROR` | 502 | Telegram connection or API error |
| `CRYPTO_ERROR` | 500 | Cryptographic failure (wrong password, corrupt block) |
| `STORAGE_ERROR` | 500 | SQLite or filesystem error |
| `INTERNAL_ERROR` | 500 | Unexpected server error |
| `IO_ERROR` | 500 | Filesystem I/O failure |
| `RATE_LIMITED` | 429 | Too many failed authentication attempts |

When `RATE_LIMITED` is returned, the response also includes a `Retry-After`
header containing the number of seconds to wait before retrying.

---

## System Endpoints

### GET /api/v1/status

Returns system health and aggregate statistics. This endpoint does not require
authentication.

**Response** `200 OK`:
```json
{
  "version": "1.0.0",
  "telegram_connected": true,
  "volumes_mounted": 0,
  "volumes_open": 1,
  "total_volumes": 3,
  "cache_entries": 42,
  "cache_size_bytes": 22020096,
  "deadman_armed": false,
  "uptime_secs": 3600
}
```

| Field | Type | Description |
|---|---|---|
| `version` | string | Server version (from `CARGO_PKG_VERSION`) |
| `telegram_connected` | boolean | Whether a Telegram session is active |
| `volumes_mounted` | integer | Live FUSE handles owned by this API process (normally zero; separate CLI mounts are not discovered) |
| `volumes_open` | integer | Number of password-open API sessions holding volume keys |
| `total_volumes` | integer | Total configured volumes |
| `cache_entries` | integer | Number of block files in the on-disk caches of the open sessions (measured) |
| `cache_size_bytes` | integer | Cache size in bytes |
| `deadman_armed` | boolean | Whether the persisted deadman state says the switch is armed (read from the state file, not from this process) |
| `uptime_secs` | integer | Seconds since the server started |

```bash
curl http://127.0.0.1:8080/api/v1/status
```

---

### GET /api/v1/version

Returns the server version. Does not require authentication.

**Response** `200 OK`:
```json
{
  "version": "1.0.0"
}
```

```bash
curl http://127.0.0.1:8080/api/v1/version
```

---

## Auth Endpoints

These endpoints manage the Telegram session, not the API bearer token.
The bearer token is a separate secret used to authorize requests to this
API. Telegram authentication is performed interactively via the CLI
(`teagarden auth login`) and the session is persisted on disk.

### POST /api/v1/auth/session

Checks whether a Telegram session is already established. In the current
implementation this is a status check rather than an interactive login flow —
full phone/code/2FA authentication requires the interactive CLI.

**Response** `200 OK` (authenticated):
```json
{
  "status": "authenticated"
}
```

**Response** `200 OK` (not authenticated):
```json
{
  "status": "not_authenticated",
  "message": "Use the CLI `teagarden auth login` for interactive authentication"
}
```

```bash
curl -X POST \
  -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:8080/api/v1/auth/session
```

---

### GET /api/v1/auth/status

Returns the current Telegram authentication state.

**Response** `200 OK`:
```json
{
  "authenticated": true
}
```

```bash
curl -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:8080/api/v1/auth/status
```

---

### DELETE /api/v1/auth/session

Logs out — removes the persisted Telegram session. Mounted volumes are not
automatically unmounted; close them first with the close endpoint.

**Response** `200 OK`:
```json
{
  "status": "logged_out"
}
```

**Errors:** `INTERNAL_ERROR` if the session file cannot be removed.

```bash
curl -X DELETE \
  -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:8080/api/v1/auth/session
```

---

## Volume Endpoints

### GET /api/v1/volumes

Lists all configured volumes, annotated with their current mount status.

**Response** `200 OK`:
```json
[
  {
    "volume_id": "vol-8f3a2b1c",
    "display_name": "Work Documents",
    "created_at": 1717200000,
    "mounted": true,
    "mount_point": "/home/alice/mnt/work",
    "block_count": 1024,
    "total_size": 536870912
  }
]
```

| Field | Type | Description |
|---|---|---|
| `volume_id` | string | Stable volume identifier |
| `display_name` | string | Human-readable name |
| `created_at` | integer | Unix timestamp (seconds) of creation |
| `mounted` | boolean | Whether the volume has a live FUSE mount (an open key session alone is false) |
| `mount_point` | string \| null | Absolute path of FUSE mount, if mounted |
| `block_count` | integer | Number of encrypted blocks stored |
| `total_size` | integer | Total plaintext bytes stored |

**Errors:** `TELEGRAM_ERROR`, `STORAGE_ERROR`.

```bash
curl -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:8080/api/v1/volumes
```

---

### POST /api/v1/volumes

Unavailable: returns `400 INVALID_ARGUMENT` without creating a local-only
volume because this server cannot provision its Telegram topic and transport.

**Request body:**
```json
{
  "name": "Work Documents",
  "password": "correct-horse-battery-staple"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | no | Display name (generated if omitted) |
| `password` | string | yes | Volume encryption passphrase (minimum 8 characters) |
| `block_size` | integer | no | Target block size in bytes (validated by the core volume creator) |

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "REST volume creation is unavailable: this server has no Telegram transport/topic provisioning path; use `teagarden volume create` and no local-only volume was created"
}
```

```bash
curl -X POST \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -d '{"name":"Work","password":"my-passphrase"}' \
  http://127.0.0.1:8080/api/v1/volumes
```

---

### GET /api/v1/volumes/:id

Returns details for a single volume, including mount state.

**Path parameter:** `:id` — volume ID (e.g., `vol-8f3a2b1c`)

**Response** `200 OK`: same schema as an element of `GET /api/v1/volumes`.

**Errors:** `VOLUME_NOT_FOUND`.

```bash
curl -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:8080/api/v1/volumes/vol-8f3a2b1c
```

---

### DELETE /api/v1/volumes/:id

Unavailable: returns `400 INVALID_ARGUMENT` without deleting local or remote
data because the API cannot delete or prove deletion of Telegram messages.

**Path parameter:** `:id` — volume ID.

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "REST volume deletion is unavailable: the handler cannot delete or prove deletion of Telegram data; no local or remote data was deleted"
}
```

```bash
curl -X DELETE \
  -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:8080/api/v1/volumes/vol-8f3a2b1c
```

---

### POST /api/v1/volumes/:id/open

Opens an unprotected volume's local key session with the provided password.
Key-protected volumes fail closed because this API has no MFA unlock surface.
This does not mount FUSE; the API mount route is unavailable.

**Path parameter:** `:id` — volume ID.

**Request body:**
```json
{
  "password": "correct-horse-battery-staple"
}
```

**Response** `200 OK`:
```json
{
  "status": "opened",
  "volume_id": "vol-8f3a2b1c",
  "display_name": "Work Documents"
}
```

**Errors:**
- `INVALID_ARGUMENT` (400) — `password` field missing.
- `VOLUME_NOT_FOUND` (404).
- `SESSION_ALREADY_OPEN` (409).
- `RATE_LIMITED` (429) — a *wrong* password is folded into the backoff and
  returned as `429` (not `401`/`400`), with a `Retry-After` header. The backoff
  is applied both in-memory (resets on server restart) and persistently in
  `{volume_dir}/auth_lockout.json` (survives restarts).

```bash
curl -X POST \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -d '{"password":"correct-horse-battery-staple"}' \
  http://127.0.0.1:8080/api/v1/volumes/vol-8f3a2b1c/open
```

---

### POST /api/v1/volumes/:id/close

Closes an open volume session. Does not unmount the volume — call unmount first
if the volume is mounted.

**Path parameter:** `:id` — volume ID.

**Request body:** empty.

**Response** `200 OK`:
```json
{
  "status": "closed",
  "volume_id": "vol-8f3a2b1c"
}
```

**Errors:** `SESSION_NOT_OPEN` (400).

```bash
curl -X POST \
  -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:8080/api/v1/volumes/vol-8f3a2b1c/close
```

---

### POST /api/v1/volumes/:id/mount

Unavailable: returns `400 INVALID_ARGUMENT` without starting FUSE. The API has
no Telegram block transport and will not mount a local-only filesystem.

**Path parameter:** `:id` — volume ID.

**Request body:**
```json
{
  "mount_point": "/home/alice/mnt/work"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `mount_point` | string | yes | Absolute path inside the user's home directory |

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "REST mounting is unavailable: this server has no Telegram block transport, so mounting here would create a local-only filesystem; use `teagarden volume mount` and no mount was started"
}
```

```bash
curl -X POST \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -d '{"mount_point":"/home/alice/mnt/work"}' \
  http://127.0.0.1:8080/api/v1/volumes/vol-8f3a2b1c/mount
```

---

### POST /api/v1/volumes/:id/unmount

Unmounts a FUSE-mounted volume. Calls `fusermount -u` on Linux or `umount` on
macOS.

**Path parameter:** `:id` — volume ID.

**Request body:** empty.

**Response** `200 OK`:
```json
{
  "status": "unmounted",
  "volume_id": "vol-8f3a2b1c",
  "mount_point": "/home/alice/mnt/work"
}
```

**Errors:**
- `INVALID_ARGUMENT` — volume is not mounted.
- `INTERNAL_ERROR` — `fusermount` / `umount` command failed.

```bash
curl -X POST \
  -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:8080/api/v1/volumes/vol-8f3a2b1c/unmount
```

---

## Sharing Endpoints

> **Semantics (1.0.0):** REST can only list local roster rows previously written
> by the CLI. Every REST share/invite mutation fails closed and writes nothing.
> The CLI roster contains real ML-KEM-768 wrapping, but grants, restricts, and
> revokes no volume access; its `access_level` label is not enforced by a data
> path. See [COLLABORATION_AND_SHARING.md](COLLABORATION_AND_SHARING.md).

### GET /api/v1/shares/volume/:volume_id

Lists all active shares for a volume. The volume session must be open.

**Path parameter:** `:volume_id` — volume ID.

**Response** `200 OK`:
```json
{
  "volume_id": "vol-8f3a2b1c",
  "shares": [
    {
      "user_id": "123456789",
      "display_name": "Bob",
      "access_level": "ReadOnly",
      "granted_at": 1717200000,
      "active": true
    }
  ]
}
```

| Field | Type | Description |
|---|---|---|
| `user_id` | string | Telegram user ID of the grantee |
| `display_name` | string | Telegram display name of the grantee |
| `access_level` | string | `"ReadOnly"`, `"ReadWrite"`, or `"Admin"` |
| `granted_at` | integer | Unix timestamp of grant |
| `active` | boolean | Whether the share is currently active |

**Errors:** `SESSION_NOT_OPEN`.

```bash
curl -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:8080/api/v1/shares/volume/vol-8f3a2b1c
```

---

### POST /api/v1/shares

Unavailable: returns `400 INVALID_ARGUMENT` and writes nothing because a local
record cannot grant access or enforce `access_level`.

**Request body:**
```json
{
  "volume_id": "vol-8f3a2b1c",
  "user_id": "123456789",
  "access_level": "read-only",
  "recipient_ek": "<hex-encoded ML-KEM-768 encapsulation key>"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `volume_id` | string | yes | Volume to share |
| `user_id` | string | yes | Telegram user ID of the grantee |
| `access_level` | string | no | `"read-only"` (default), `"read-write"`, or `"admin"` |
| `recipient_ek` | string | yes | Hex-encoded ML-KEM-768 public key of the grantee; the volume key is encapsulated to it |

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "share creation is unavailable: current records do not grant a recipient volume access or enforce access levels; no share was created"
}
```

```bash
curl -X POST \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -d '{"volume_id":"vol-8f3a2b1c","user_id":"123456789","access_level":"read-only","recipient_ek":"<hex-ml-kem-key>"}' \
  http://127.0.0.1:8080/api/v1/shares
```

---

### DELETE /api/v1/shares/:id

Unavailable: returns `400 INVALID_ARGUMENT` and changes nothing because a local
row update cannot cryptographically revoke access.

**Path parameter:** `:id` — Telegram user ID of the grantee.

**Request body:**
```json
{
  "volume_id": "vol-8f3a2b1c"
}
```

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "share revocation is unavailable: changing a roster row would not revoke cryptographic access; nothing was changed"
}
```

```bash
curl -X DELETE \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -d '{"volume_id":"vol-8f3a2b1c"}' \
  http://127.0.0.1:8080/api/v1/shares/123456789
```

---

## Invite Endpoints

The REST invite mutation endpoints are unavailable. Current invite records do
not install a volume opener or enforce an access level, so returning a signed
token or accepting one would falsely imply usable access.

### POST /api/v1/invites

Returns `400 INVALID_ARGUMENT` and writes nothing.

**Request body:**
```json
{
  "volume_id": "vol-8f3a2b1c",
  "access_level": "read-only",
  "max_uses": 1,
  "expires_at": 1719792000
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `volume_id` | string | yes | Volume to invite to |
| `access_level` | string | no | `"read-only"` (default), `"read-write"`, `"admin"` |
| `max_uses` | integer | no | Maximum redemptions (0 = unlimited) |
| `expires_at` | integer | no | Expiry as Unix timestamp (0 = no expiry) |

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "invite creation is unavailable: current invites cannot grant passwordless volume access or enforce access levels; no invite was created"
}
```

```bash
curl -X POST \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -d '{"volume_id":"vol-8f3a2b1c","access_level":"read-only","max_uses":1}' \
  http://127.0.0.1:8080/api/v1/invites
```

---

### POST /api/v1/invites/accept

Returns `400 INVALID_ARGUMENT` without parsing or consuming the invite and
without adding a roster entry.

**Request body:**
```json
{
  "invite_code": "eyJpbnZpdGVfaWQiOiJpbnYtZD...",
  "volume_id": "vol-8f3a2b1c",
  "user_id": "987654321",
  "recipient_ek": "<hex-encoded ML-KEM-768 encapsulation key>"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `invite_code` | string | yes | Base64url-encoded `InviteCode` blob |
| `volume_id` | string | yes | Volume the invite is for |
| `user_id` | string | yes | Telegram user ID of the new grantee |
| `recipient_ek` | string | yes | Hex-encoded ML-KEM-768 public key of the new grantee |

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "share accept is unavailable: no transferable volume opener or enforced access level exists; no invite was consumed"
}
```

```bash
curl -X POST \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -d '{"invite_code":"eyJ...","volume_id":"vol-8f3a2b1c","user_id":"987654321","recipient_ek":"<hex-ml-kem-key>"}' \
  http://127.0.0.1:8080/api/v1/invites/accept
```

---

## Deadman Switch Endpoints

Status and disarm read and write the same persisted, MAC-sealed state
`teagarden deadman` and the daemon use. Arming is not offered over the API:
`teagarden deadman arm --volume <name>` runs a foreground daemon for as long as
the switch is armed, which a request should not start. The daemon does not hold
the volume while it waits: it takes the volume lock to check at arm time and
again when it fires, so a volume can be mounted while armed. A fire that finds
the volume mounted (lock held) destroys nothing and is recorded as failed.

### GET /api/v1/deadman/status

**Response** `200 OK`:
```json
{
  "configured": true,
  "armed": true,
  "daemon": "running",
  "check_interval_secs": 300,
  "grace_period_secs": 60,
  "trigger_count": 1,
  "config_path": "/home/alice/.config/teagarden/deadman.json",
  "armed_at": 1766000000,
  "grace_period_started_at": null,
  "error": null
}
```

| Field | Type | Description |
|---|---|---|
| `configured` | boolean | Whether a deadman config file exists (defaults apply when not) |
| `armed` | boolean | Whether the persisted state says the switch is armed. It outlives the daemon, for example across a restart |
| `daemon` | string or null | When armed: `running` (a daemon evaluates the triggers), `not_running` (none does, so nothing can fire) or `unknown` (armed by a version that does not say). `null` when not armed |
| `check_interval_secs` | integer | How often the daemon checks its triggers, from the config |
| `grace_period_secs` | integer | Grace period before the switch fires, from the config |
| `trigger_count` | integer | Number of configured triggers |
| `config_path` | string | Path to the config file used |
| `armed_at` | integer or null | Unix time the switch was armed, when armed |
| `grace_period_started_at` | integer or null | Unix time a grace period began, when one is running |
| `error` | string or null | Why the config or state could not be read or verified; `armed` is `false` and unknown when set |

---

### POST /api/v1/deadman/arm

Always `400 INVALID_ARGUMENT`; nothing is armed. The message points at
`teagarden deadman arm`.

---

### POST /api/v1/deadman/disarm

Clears the persisted armed flag, which a running daemon in another process
watches on every tick, and records the disarm in the audit log.

**Response** `200 OK`: `{"status": "disarmed"}`. `400 INVALID_ARGUMENT` when the
switch is not armed.

---

# Part 2 — S3 Gateway

## Overview

The teagarden S3 gateway provides an AWS S3-compatible REST API over a mounted
teagarden FUSE volume. Any tool that speaks S3 — `aws s3`, `rclone`, `s3cmd`,
boto3 — can use it as a drop-in S3 endpoint.

### Starting the gateway

```bash
teagarden s3 serve \
  --volume work \
  --mountpoint /home/alice/mnt/work \
  --bind 127.0.0.1:9000 \
  --access-key my-access-key \
  --secret-key my-secret-key \
  --region us-east-1
```

The gateway operates over a volume that is **already mounted** at
`--mountpoint`. `--access-key` defaults to `teagarden`; pass `--secret-key`
(or the `TEAGARDEN_S3_SECRET` env var) and `--region` (default `us-east-1`).

### Authentication

All requests must be signed with **AWS Signature Version 4** using the
`access_key` and `secret_key` configured at startup.

```
Authorization: AWS4-HMAC-SHA256
  Credential=<access_key>/<date>/<region>/s3/aws4_request,
  SignedHeaders=host;x-amz-date,
  Signature=<hex_signature>
```

Unsigned payloads (`X-Amz-Content-SHA256: UNSIGNED-PAYLOAD`) are accepted for
compatibility with streaming `PUT` requests from the AWS SDK.

Requests without a valid signature return `403 Forbidden` with an XML error
body:
```xml
<?xml version="1.0"?>
<Error>
  <Code>AccessDenied</Code>
  <Message>signature mismatch</Message>
</Error>
```

### Configuring AWS CLI

```bash
aws configure set aws_access_key_id my-access-key
aws configure set aws_secret_access_key my-secret-key
aws configure set default.region us-east-1

# Point all commands at the gateway
export AWS_ENDPOINT_URL=http://127.0.0.1:9000
```

### Bucket model

The gateway presents a **single-volume single-bucket** model by default. The
bucket name is the `access_key` value (a stable string that clients can use
as the bucket identifier). Sub-buckets are simulated as subdirectories within
the mount.

---

## S3 Bucket Operations

### GET / — ListBuckets

Lists all buckets exposed by this gateway instance. Returns one bucket named
after the `access_key`.

**Response** `200 OK` (XML):
```xml
<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Owner>
    <ID>teagarden-owner</ID>
    <DisplayName>teagarden</DisplayName>
  </Owner>
  <Buckets>
    <Bucket>
      <Name>my-access-key</Name>
      <CreationDate>2024-01-15T10:30:00.000Z</CreationDate>
    </Bucket>
  </Buckets>
</ListAllMyBucketsResult>
```

```bash
aws s3 ls
```

---

### PUT /{bucket} — CreateBucket

Creates a bucket (directory) inside the mounted volume. Returns `200 OK`
unconditionally (idempotent — creating an existing bucket is not an error).

```bash
aws s3 mb s3://my-bucket
```

---

### DELETE /{bucket} — DeleteBucket

Deletes a bucket. Only succeeds if the bucket is empty. Returns `204 No
Content` on success.

**Errors:** `InvalidRequest` (400) if the bucket is not empty;
`NoSuchBucket` (404) if the prefix does not exist.

```bash
aws s3 rb s3://my-bucket
```

---

### HEAD /{bucket} — HeadBucket

Checks that a bucket exists. Returns `200 OK` if the bucket is accessible,
`404 NoSuchBucket` otherwise.

```bash
aws s3api head-bucket --bucket my-bucket
```

---

## S3 Object Operations

### GET /{bucket}?prefix=... — ListObjects (V1 and V2)

Lists objects in a bucket, optionally filtered by a key prefix. The gateway
dispatches on the `list-type` query parameter:

- `list-type=2` (or absent) → ListObjectsV2 XML wrapper (the default)
- `list-type=1` → ListObjectsV1 XML wrapper (`marker` is echoed back)

Both share the same sorted object query and pagination implementation; their XML
envelopes and continuation fields differ.

**Query parameters:**

| Parameter | Type | Description |
|---|---|---|
| `prefix` | string | Only return keys starting with this prefix |
| `list-type` | string | `2` for V2 (default) or `1` for V1 |
| `delimiter` | string | Roll matching keys up into `CommonPrefixes` |
| `max-keys` | integer | Page size; defaults to and is capped at 1000 |
| `continuation-token` | string | Opaque V2 resume token from `NextContinuationToken` |
| `start-after` | string | V2 exclusive start key when no continuation token is supplied |
| `marker` | string | V1 exclusive resume key |
| `encoding-type` | string | `url` percent-encodes returned keys and prefixes |

Keys are returned in lexicographic order. `KeyCount` counts both `Contents`
entries and `CommonPrefixes` on the current V2 page. When a page is truncated,
V2 returns `NextContinuationToken`; V1 returns `NextMarker` when a delimiter is
in use. A negative `max-keys` or malformed continuation token is rejected.

**Response** `200 OK` (XML):
```xml
<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>my-bucket</Name>
  <Prefix>docs/</Prefix>
  <KeyCount>2</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>true</IsTruncated>
  <Contents>
    <Key>docs/readme.txt</Key>
    <Size>1024</Size>
    <LastModified>2024-01-15T10:30:00.000Z</LastModified>
    <ETag>&quot;a3f8c2d1e4b5...&quot;</ETag>
    <StorageClass>STANDARD</StorageClass>
  </Contents>
  <NextContinuationToken>ZG9jcy9yZWFkbWUudHh0</NextContinuationToken>
</ListBucketResult>
```

The ETag is a hex-encoded SHA-256 of the object's content. Follow the returned
continuation token until `IsTruncated` becomes `false`; clients such as the AWS
CLI do this automatically.

```bash
aws s3 ls s3://my-bucket/docs/
# or
aws s3api list-objects-v2 --bucket my-bucket --prefix docs/
```

---

### GET /{bucket}?location — GetBucketLocation

Returns the configured region in an S3 `LocationConstraint` XML document. Present
in the gateway and previously undocumented here.

### GET /{bucket}?uploads — ListMultipartUploads

Lists in-progress multipart uploads for the bucket. Present in the gateway and
previously undocumented here. Note the durability limit recorded in
`S3_COMPATIBILITY.md`: multipart state is held in memory, so this lists only
uploads started since the gateway last restarted.

### GET /{bucket}/{key} — GetObject

Downloads an object.

**Response** `200 OK`:
- Body: raw object bytes.
- `Content-Type`: heuristically derived from file extension (e.g., `.jpg` →
  `image/jpeg`, `.json` → `application/json`, unknown → `application/octet-stream`).
- `Content-Length`: byte count.

> Not implemented: HTTP `Range` requests. A `Range` header is ignored — the
> gateway always returns the full object with `200 OK` (never `206 Partial
> Content`), and does not emit `Accept-Ranges`.

**Errors:** `NoSuchKey` (404) if the object does not exist.

```bash
aws s3 cp s3://my-bucket/docs/readme.txt ./readme.txt
# or
curl -o readme.txt \
  -H 'Authorization: AWS4-HMAC-SHA256 ...' \
  http://127.0.0.1:9000/my-bucket/docs/readme.txt
```

---

### PUT /{bucket}/{key} — PutObject

Uploads an object. The request body is stored as the object's content.
Parent directories are created automatically.

**Request headers:**

| Header | Description |
|---|---|
| `Content-Type` | MIME type (stored as metadata) |
| `X-Amz-Content-SHA256` | Body hash (or `UNSIGNED-PAYLOAD` for streaming) |

**Response** `200 OK`: empty body.

```bash
aws s3 cp ./readme.txt s3://my-bucket/docs/readme.txt
# or
curl -X PUT \
  -H 'Authorization: AWS4-HMAC-SHA256 ...' \
  --data-binary @readme.txt \
  http://127.0.0.1:9000/my-bucket/docs/readme.txt
```

---

### DELETE /{bucket}/{key} — DeleteObject

Deletes a single object. Returns `204 No Content` whether or not the object
existed (idempotent).

```bash
aws s3 rm s3://my-bucket/docs/readme.txt
# or
curl -X DELETE \
  -H 'Authorization: AWS4-HMAC-SHA256 ...' \
  http://127.0.0.1:9000/my-bucket/docs/readme.txt
```

---

### HEAD /{bucket}/{key} — HeadObject

Returns object metadata without downloading the body.

**Response** `200 OK`:
- `Content-Length`: size in bytes.
- `Last-Modified`: RFC 2822 date.
- `ETag`: `"<sha256_hex>"` (quoted).
- `Content-Type`: heuristic MIME type.

**Errors:** `NoSuchKey` (404).

```bash
aws s3api head-object --bucket my-bucket --key docs/readme.txt
```

---

## Multipart Upload

Multipart uploads allow large objects to be uploaded in parts. The gateway
accepts the multipart protocol as used by the AWS SDK and `aws s3 cp` for
objects larger than 8 MB (the SDK's default threshold).

### POST /{bucket}/{key}?uploads — CreateMultipartUpload

Initiates a multipart upload session.

**Response** `200 OK` (XML):
```xml
<?xml version="1.0" encoding="UTF-8"?>
<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Bucket>my-bucket</Bucket>
  <Key>large-file.bin</Key>
  <UploadId>upload-a3f8c2d1-4e5b-6789-abcd-ef0123456789</UploadId>
</InitiateMultipartUploadResult>
```

```bash
aws s3api create-multipart-upload --bucket my-bucket --key large-file.bin
```

---

### PUT /{bucket}/{key}?partNumber={n}&uploadId={id} — UploadPart

Uploads a single part. Parts are numbered from 1. Each part except the last
must be at least 5 MB.

**Response** `200 OK`:
- `ETag` response header: `"<part_etag>"`.

```bash
aws s3api upload-part \
  --bucket my-bucket \
  --key large-file.bin \
  --part-number 1 \
  --upload-id upload-a3f8c2d1-... \
  --body part1.bin
```

---

### POST /{bucket}/{key}?uploadId={id} — CompleteMultipartUpload

Completes a multipart upload by assembling the uploaded parts.

**Request body** (XML):
```xml
<CompleteMultipartUpload>
  <Part><PartNumber>1</PartNumber><ETag>"<etag1>"</ETag></Part>
  <Part><PartNumber>2</PartNumber><ETag>"<etag2>"</ETag></Part>
</CompleteMultipartUpload>
```

**Response** `200 OK` (XML):
```xml
<?xml version="1.0" encoding="UTF-8"?>
<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Location>http://127.0.0.1:9000/my-bucket/large-file.bin</Location>
  <Bucket>my-bucket</Bucket>
  <Key>large-file.bin</Key>
  <ETag>"<final_etag>"</ETag>
</CompleteMultipartUploadResult>
```

```bash
aws s3api complete-multipart-upload \
  --bucket my-bucket \
  --key large-file.bin \
  --upload-id upload-a3f8c2d1-... \
  --multipart-upload file://parts.json
```

---

### DELETE /{bucket}/{key}?uploadId={id} — AbortMultipartUpload

Aborts an in-progress multipart upload and cleans up any uploaded parts.

**Response** `204 No Content`.

```bash
aws s3api abort-multipart-upload \
  --bucket my-bucket \
  --key large-file.bin \
  --upload-id upload-a3f8c2d1-...
```

---

## Batch Delete

### POST /{bucket}?delete — DeleteObjects

Deletes multiple objects in a single request.

**Request body** (XML):
```xml
<Delete>
  <Object><Key>docs/a.txt</Key></Object>
  <Object><Key>docs/b.txt</Key></Object>
</Delete>
```

**Response** `200 OK` (XML):
```xml
<?xml version="1.0" encoding="UTF-8"?>
<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Deleted><Key>docs/a.txt</Key></Deleted>
  <Deleted><Key>docs/b.txt</Key></Deleted>
</DeleteResult>
```

Objects that did not exist are listed as `<Deleted>` (idempotent). Objects that
could not be deleted appear as `<Error>` entries:
```xml
<Error>
  <Key>docs/locked.txt</Key>
  <Message>permission denied</Message>
</Error>
```

```bash
aws s3api delete-objects \
  --bucket my-bucket \
  --delete '{"Objects":[{"Key":"docs/a.txt"},{"Key":"docs/b.txt"}]}'
```

---

## S3 Error Format

All S3 errors return XML:
```xml
<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>NoSuchKey</Code>
  <Message>The specified key does not exist: docs/missing.txt</Message>
</Error>
```

| Code | HTTP Status | Description |
|---|---|---|
| `NoSuchBucket` | 404 | Bucket does not exist |
| `NoSuchKey` | 404 | Object key does not exist |
| `AccessDenied` | 403 | Invalid or missing Signature V4 |
| `InvalidRequest` | 400 | Malformed request (e.g., non-empty bucket delete) |
| `InternalError` | 500 | Unexpected error in the gateway |
| `NotImplemented` | 501 | A `POST` to a bucket or object with no recognized query parameter (`?delete`, `?uploads`, `?uploadId`) |

---

# Part 3 — Web GUI API

## Overview

The web GUI is served by `teagarden web serve` (default port 8090). It provides a
browser-based file browser over a mounted teagarden volume.

The static frontend (`index.html`) is bundled inside the binary and served
from both `/` and `/static/index.html`. The JavaScript in the page calls the
endpoints below.

The full route set wired by `teagarden-web` (`crates/teagarden-web/src/server.rs`):

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/` | none | Serve the bundled single-page app |
| GET | `/static/index.html` | none | Same bundled app (alias) |
| GET | `/api/config` | none | Non-sensitive config (site title) |
| GET | `/api/files` | admin or read token | List objects under a prefix |
| GET | `/api/files/*key` | admin or read token | Download a file |
| POST | `/api/files/*key` | admin or read-write token | Upload a file. Returns `200 OK` with a plain-text body, not JSON |
| DELETE | `/api/files/*key` | **admin only** | Delete a file. `delete_file` calls `is_admin` and returns `401` for everything else — a read-write share token does **not** permit deletion. Returns a plain-text body, not JSON |
| POST | `/api/shares` | admin | Create a share token |
| GET | `/api/shares` | admin | Report the share-token model. Does **not** list tokens — they are stateless and unenumerable |

### Authentication — two modes

| Mode | Mechanism | Scope |
|---|---|---|
| Admin | `Authorization: Bearer <password>` in request header | Full read/write access to all paths |
| Share token | `X-Share-Token: <token>` header **only** | Scoped to a path prefix, with configured read or read-write access. **`?token=<token>` in the query string does not authenticate** — `is_authorised` reads the header and nothing else. A URL carrying `?token=` is rejected with `401` (and would leak the token into logs and referrers if it worked, which it does not) |

The `<password>` in admin mode is the admin password configured for the web
server (separate from the volume password and the REST API bearer token).

---

## Web GUI Endpoints

### GET / and GET /static/index.html

Serve the bundled single-page app (`index.html`, compiled into the binary).
No authentication; the page's JavaScript performs auth on the `/api/*` calls.

**Response** `200 OK`: `text/html` body.

---

### GET /api/config

Returns non-sensitive configuration for the frontend. **No authentication.**
Only the site title is exposed — no secrets, paths, or volume details.

**Response** `200 OK`:
```json
{
  "site_title": "teagarden"
}
```

```bash
curl http://127.0.0.1:8090/api/config
```

---

### GET /api/files

Lists objects under an optional path prefix. Used by the browser to populate
the file table.

**Query parameters:**

| Parameter | Type | Description |
|---|---|---|
| `prefix` | string | Path prefix to filter (e.g., `docs/`) |

**Response** `200 OK`:
```json
{
  "files": [
    {
      "key": "docs/readme.txt",
      "size": 1024,
      "last_modified": "2024-01-15T10:30:00Z",
      "etag": "a3f8c2d1e4b5..."
    },
    {
      "key": "docs/image.png",
      "size": 204800,
      "last_modified": "2024-01-14T09:15:00Z",
      "etag": "9b1c4f7a2e..."
    }
  ]
}
```

| Field | Type | Description |
|---|---|---|
| `files` | array | List of file objects (flat; the server does not synthesize directory rows) |
| `files[].key` | string | Full object key (path within the volume) |
| `files[].size` | integer | Size in bytes |
| `files[].last_modified` | string | Timestamp formatted `%Y-%m-%dT%H:%M:%SZ` |
| `files[].etag` | string | Hex content hash of the object |

The frontend groups results into logical directories by splitting keys on `/`
and presenting unique first-level prefixes as folder rows.

**Auth:** admin or valid share token with at least read access to the prefix.

```bash
curl -H 'Authorization: Bearer admin-password' \
  'http://127.0.0.1:8090/api/files?prefix=docs/'
```

---

### GET /api/files/*key

Downloads a single file.

**Path parameter:** `*key` — full object key (URL-encoded).

**Response** `200 OK`:
- Body: raw file bytes.
- `Content-Type`: heuristic MIME type derived from file extension.
- `Content-Disposition: attachment; filename="<filename>"`.

**Auth:** admin or valid share token with read access to the key's path.

```bash
curl -H 'Authorization: Bearer admin-password' \
  http://127.0.0.1:8090/api/files/docs%2Freadme.txt \
  -o readme.txt
```

---

### POST /api/files/*key

Uploads a file. The request body is the raw file content.

**Path parameter:** `*key` — full object key (URL-encoded).

**Request headers:**

| Header | Required | Description |
|---|---|---|
| `Content-Type` | no | MIME type (defaults to `application/octet-stream`) |

**Response** `200 OK` (or `201 Created` for new files):
```json
{
  "status": "ok",
  "key": "docs/readme.txt"
}
```

**Auth:** admin or valid share token with read-write access.

The frontend uses this endpoint for the drag-and-drop and file picker upload:
```javascript
// key = currentPath + '/' + file.name
fetch('/api/files/' + encodeURIComponent(key), {
  method: 'POST',
  headers: { 'Content-Type': 'application/octet-stream', 'Authorization': 'Bearer ' + adminPassword },
  body: fileArrayBuffer
})
```

```bash
curl -X POST \
  -H 'Authorization: Bearer admin-password' \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @readme.txt \
  http://127.0.0.1:8090/api/files/docs%2Freadme.txt
```

---

### DELETE /api/files/*key

Deletes a file.

**Path parameter:** `*key` — full object key (URL-encoded).

**Response** `200 OK`:
```json
{
  "status": "deleted",
  "key": "docs/readme.txt"
}
```

**Auth:** admin or valid share token with read-write access.

```bash
curl -X DELETE \
  -H 'Authorization: Bearer admin-password' \
  http://127.0.0.1:8090/api/files/docs%2Freadme.txt
```

---

### POST /api/shares

Creates a time-limited, path-scoped share token. Admin access required.

**Request body:**
```json
{
  "path": "docs/",
  "scope": "read",
  "expiry_hours": 24
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `path` | string | no | Path prefix the token is scoped to (empty = all paths) |
| `scope` | string | no | `"read"` (default) or `"read-write"` |
| `expiry_hours` | integer | no | Hours until expiry; 0 = never expires |

**Response** `200 OK`:
```json
{
  "token": "sharetoken-a3f8c2d1e4b5..."
}
```

The browser renders a share URL:
```
http://127.0.0.1:8090/?token=sharetoken-a3f8c2d1e4b5...
```

When a visitor opens this URL:
1. The token is extracted from the query string.
2. The frontend sends `X-Share-Token: <token>` (instead of `Authorization`)
   on every `/api/files` and download request.
3. The server validates the token against its scope before serving each request.

**Auth:** admin only.

```bash
curl -X POST \
  -H 'Authorization: Bearer admin-password' \
  -H 'Content-Type: application/json' \
  -d '{"path":"docs/","scope":"read","expiry_hours":48}' \
  http://127.0.0.1:8090/api/shares
```

---

### GET /api/shares

**Reports the share-token model. It does not list issued tokens, and cannot.**
Admin access required.

Share tokens are **stateless HMAC blobs**: the server signs a path + scope and
never stores the result. There is therefore no server-side record to enumerate,
and by the same design **no way to revoke an individual token**. Rotating the
signing secret invalidates all of them at once; that is the only revocation
mechanism.

**Response** `200 OK`:
```json
{
  "mode": "stateless",
  "active_shares_available": false,
  "reason": "share tokens are stateless HMAC blobs; the server does not store issued tokens"
}
```

| Field | Type | Description |
|---|---|---|
| `mode` | string | Always `"stateless"` |
| `active_shares_available` | boolean | Always `false` |
| `reason` | string | Why enumeration is impossible |

> An earlier revision of this document described this endpoint as returning an
> array of `{token_id, path, scope, created_at, expires_at, uses}` objects. **No
> such response is ever produced** — the fields never existed. An operator
> planning to audit or revoke individual shares through this endpoint should
> know it cannot be done.

**Auth:** admin only.

```bash
curl -H 'Authorization: Bearer admin-password' \
  http://127.0.0.1:8090/api/shares
```

---

## Web GUI Error Format

Web GUI errors return JSON:
```json
{
  "error": "permission denied",
  "code": "FORBIDDEN"
}
```

| HTTP Status | Meaning |
|---|---|
| 400 | Missing or invalid request field |
| 401 | No valid auth (no `Authorization` header and no `X-Share-Token`) |
| 403 | Token valid but scope does not cover the requested path |
| 404 | File not found |
| 500 | Internal server error |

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
