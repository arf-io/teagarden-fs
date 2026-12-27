# teagarden REST API Reference

## Overview

The teagarden REST API is served by the `teagarden serve` command. All endpoints
are under the `/api/v1` prefix. The server uses axum 0.7 with localhost-only CORS.

> **Mutation boundary:** this server has no Telegram block transport or topic
> provisioning/deletion path. `POST /volumes`, `DELETE /volumes/:id`,
> `POST /volumes/:id/mount`, all share/invite mutations, and deadman mutations
> return `400 INVALID_ARGUMENT` without changing state. This prevents local-only
> bookkeeping or mounts from being reported as Telegram-backed success. Use the
> CLI for real volume creation and mounting. Sharing and deadman remain
> unavailable product capabilities.

There are 21 routes in total (see `crates/teagarden-api/src/server/routes.rs`).
This document also has a broader companion, [HTTP_API.md](HTTP_API.md), which
covers the same REST surface plus the S3 gateway and web GUI.

**Start the server:**
```bash
teagarden serve --bind 127.0.0.1:8080
```

**Base URL:** `http://127.0.0.1:8080/api/v1`

---

## Authentication

The server generates a random bearer token at startup and prints it to stderr.
Include it on every request **except** the two public endpoints below:

```
Authorization: Bearer <token>
```

### Public endpoints (no auth required)

- `GET /api/v1/status`
- `GET /api/v1/version`

Every other endpoint returns `401 AUTH_REQUIRED` if the `Authorization` header
is missing or the token does not match.

---

## Error Format

All errors return JSON with this structure:

```json
{
  "error": "Human-readable error description",
  "code": "MACHINE_READABLE_CODE",
  "suggestion": "What to do to fix this"
}
```

### Error Codes

| Code | HTTP Status | Description |
|------|-------------|-------------|
| `VOLUME_NOT_FOUND` | 404 | Volume does not exist |
| `VOLUME_EXISTS` | 409 | Volume name already in use |
| `VOLUME_MOUNTED` | 409 | Volume is currently mounted |
| `VOLUME_NOT_MOUNTED` | 400 | Volume is not mounted |
| `AUTH_REQUIRED` | 401 | Missing or invalid `Authorization` bearer token |
| `SESSION_NOT_OPEN` | 400 | Volume session not open (call `/open` first) |
| `SESSION_ALREADY_OPEN` | 409 | Volume session already open |
| `TELEGRAM_ERROR` | 502 | Telegram connection or API error |
| `CRYPTO_ERROR` | 500 | Cryptographic operation failed |
| `STORAGE_ERROR` | 500 | Database or storage error |
| `INVALID_ARGUMENT` | 400 | Missing or invalid request parameter |
| `INTERNAL_ERROR` | 500 | Unexpected server error |
| `IO_ERROR` | 500 | Filesystem I/O error |
| `RATE_LIMITED` | 429 | Too many failed volume-open attempts (includes `Retry-After`) |

---

## System Endpoints

### GET /api/v1/status

Returns system health and aggregate statistics.

This endpoint does not require authentication.

**Response** `200 OK`:
```json
{
  "version": "1.0.0",
  "telegram_connected": false,
  "volumes_mounted": 0,
  "volumes_open": 0,
  "total_volumes": 3,
  "cache_entries": 0,
  "cache_size_bytes": 0,
  "deadman_armed": false,
  "uptime_secs": 120
}
```

| Field | Type | Description |
|-------|------|-------------|
| `version` | string | Server version (from `CARGO_PKG_VERSION`) |
| `telegram_connected` | bool | Whether a Telegram session is active |
| `volumes_mounted` | integer | Live FUSE handles owned by this API process (normally zero because REST mounting is unavailable; separate CLI mounts are not discovered) |
| `volumes_open` | integer | Number of password-open API sessions holding volume keys |
| `total_volumes` | integer | Total configured volumes |
| `cache_entries` | integer | Cached blocks |
| `cache_size_bytes` | integer | Cache size in bytes |
| `deadman_armed` | bool | Whether this API process owns an armed daemon; currently always false and does not discover another process |
| `uptime_secs` | integer | Server uptime in seconds |

---

### GET /api/v1/version

Returns the server version string. Does not require authentication.

**Response** `200 OK`:
```json
{
  "version": "1.0.0"
}
```

---

## Authentication Endpoints

### POST /api/v1/auth/session

Check for an existing Telegram session. Interactive authentication (phone/code/2FA) requires the CLI.

**Request body:** None.

**Response** `200 OK` (session exists):
```json
{
  "status": "authenticated"
}
```

**Response** `200 OK` (no session):
```json
{
  "status": "not_authenticated",
  "message": "Use the CLI `teagarden auth login` for interactive authentication"
}
```

---

### GET /api/v1/auth/status

Check current authentication state.

**Response** `200 OK`:
```json
{
  "authenticated": true
}
```

| Field | Type | Description |
|-------|------|-------------|
| `authenticated` | bool | Whether a Telegram session file exists |

---

### DELETE /api/v1/auth/session

Remove the Telegram session (logout).

**Response** `200 OK`:
```json
{
  "status": "logged_out"
}
```

**Errors:**
- `500 INTERNAL_ERROR` — Failed to remove session file.

---

## Volume Endpoints

### POST /api/v1/volumes

Unavailable. The API cannot provision a Telegram topic/transport and refuses to
create a local-only volume. It returns `400 INVALID_ARGUMENT` without changing
state; the request shape below is retained only for client migration.

**Request body:**
```json
{
  "name": "my-vault",
  "password": "secure_password"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | No | Display name (auto-generated if omitted) |
| `password` | string | Yes | Volume password (minimum 8 characters) |
| `block_size` | integer | No | Target block size in bytes (validated by the core volume creator) |

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "REST volume creation is unavailable: this server has no Telegram transport/topic provisioning path; use `teagarden volume create` and no local-only volume was created"
}
```

---

### GET /api/v1/volumes

List all configured volumes.

**Response** `200 OK`:
```json
[
  {
    "volume_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
    "display_name": "my-vault",
    "created_at": 1739836800,
    "mounted": false,
    "mount_point": null,
    "block_count": 0,
    "total_size": 0
  }
]
```

Returns an empty array if no volumes exist.

---

### GET /api/v1/volumes/:id

Get detailed information about a specific volume.

**Path parameter:** `id` — Volume UUID.

**Response** `200 OK`:
```json
{
  "volume_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "display_name": "my-vault",
  "created_at": 1739836800,
  "mounted": true,
  "mount_point": "/home/user/vault",
  "block_count": 42,
  "total_size": 44040192
}
```

| Field | Type | Description |
|-------|------|-------------|
| `volume_id` | string | Volume UUID |
| `display_name` | string | Human-readable name |
| `created_at` | integer | Unix timestamp |
| `mounted` | bool | Whether the volume is currently mounted |
| `mount_point` | string or null | Mount directory path |
| `block_count` | integer | Number of stored blocks |
| `total_size` | integer | Total data size in bytes |

**Errors:**
- `404 VOLUME_NOT_FOUND` — Volume does not exist.

---

### DELETE /api/v1/volumes/:id

Unavailable. The API cannot delete or prove deletion of Telegram messages. It
returns `400 INVALID_ARGUMENT` without deleting local or remote data.

**Path parameter:** `id` — Volume UUID.

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "REST volume deletion is unavailable: the handler cannot delete or prove deletion of Telegram data; no local or remote data was deleted"
}
```

---

### POST /api/v1/volumes/:id/open

Open an unprotected volume's local key session without mounting the filesystem.
Key-protected volumes fail closed because the API has no MFA unlock surface.
The unavailable share, deadman, and mount routes do not consume this session.

**Path parameter:** `id` — Volume UUID.

**Request body:**
```json
{ "password": "volume-password" }
```

**Response** `200 OK`:
```json
{ "status": "opened", "volume_id": "...", "display_name": "my-vault" }
```

**Errors:**
- `400 INVALID_ARGUMENT` — Missing password.
- `429 RATE_LIMITED` — Wrong password. The handler folds wrong-password failures
  into an exponential backoff and returns `429` with a `Retry-After` header
  (rather than a plain `401`). Backoff is held in memory and also persisted in
  `{volume_dir}/auth_lockout.json` so it survives restarts.
- `404 VOLUME_NOT_FOUND` — Volume does not exist.

---

### POST /api/v1/volumes/:id/close

Close an open volume session, zeroizing keys from memory.

**Path parameter:** `id` — Volume UUID.

**Response** `200 OK`:
```json
{ "status": "closed", "volume_id": "..." }
```

**Errors:**
- `400 SESSION_NOT_OPEN` — No open session for this volume.

---

### POST /api/v1/volumes/:id/mount

Unavailable. The server has no Telegram block transport; the former handler
mounted a local-only filesystem and returned success. It now returns
`400 INVALID_ARGUMENT` before creating a directory or starting FUSE.

**Path parameter:** `id` — Volume UUID.

**Request body:**
```json
{
  "mount_point": "/home/user/vault"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `mount_point` | string | Yes | Absolute path to mount at, inside the user's home directory |

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "REST mounting is unavailable: this server has no Telegram block transport, so mounting here would create a local-only filesystem; use `teagarden volume mount` and no mount was started"
}
```

---

### POST /api/v1/volumes/:id/unmount

Unmount a mounted volume.

**Path parameter:** `id` — Volume UUID.

**Request body:** None.

Calls `fusermount -u` on Linux or `umount` on macOS.

**Response** `200 OK`:
```json
{
  "status": "unmounted",
  "volume_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "mount_point": "/home/user/vault"
}
```

**Errors:**
- `400 SESSION_NOT_OPEN` — No open session for this volume.
- `400 INVALID_ARGUMENT` — Volume is not currently mounted.
- `500 INTERNAL_ERROR` — `fusermount` / `umount` failed.

---

## Sharing Endpoints

> **Semantics (1.0.0):** REST can only list local roster rows previously written
> by the CLI. Every REST share/invite mutation fails closed and writes nothing.
> The CLI roster contains real ML-KEM-768 wrapping, but grants, restricts, and
> revokes no volume access; its `access_level` label is not enforced by a data
> path. See [COLLABORATION_AND_SHARING.md](COLLABORATION_AND_SHARING.md).

### GET /api/v1/shares/volume/:volume_id

List all shares for a volume. The volume session must be open.

**Path parameter:** `volume_id` — Volume UUID.

**Response** `200 OK`:
```json
{
  "volume_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "shares": [
    {
      "user_id": "alice",
      "display_name": "Alice",
      "access_level": "ReadOnly",
      "granted_at": 1739836800,
      "active": true
    }
  ]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `user_id` | string | Grantee identifier |
| `display_name` | string | Grantee display name |
| `access_level` | string | `"ReadOnly"`, `"ReadWrite"`, or `"Admin"` |
| `granted_at` | integer | Unix timestamp of the grant |
| `active` | bool | Whether the share is currently active |

**Errors:**
- `400 SESSION_NOT_OPEN` — Open the volume first.

---

### POST /api/v1/shares

Unavailable. A local share record cannot grant recipient access or enforce an
access level, so the endpoint returns `400 INVALID_ARGUMENT` and writes nothing.
The request schema below is retained only for client migration.

**Request body:**
```json
{
  "volume_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "user_id": "alice",
  "access_level": "read-write",
  "recipient_ek": "<hex-encoded ML-KEM-768 encapsulation key>"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `volume_id` | string | Yes | Volume UUID |
| `user_id` | string | Yes | User identifier |
| `access_level` | string | No | `read-only` (default), `read-write`, or `admin` |
| `recipient_ek` | string | Yes | Hex-encoded ML-KEM-768 public key of the grantee |

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "share creation is unavailable: current records do not grant a recipient volume access or enforce access levels; no share was created"
}
```

---

### DELETE /api/v1/shares/:id

Unavailable. Returns `400 INVALID_ARGUMENT` and changes nothing because a roster
row update cannot cryptographically revoke access.

**Path parameter:** `id` — User ID of the grantee.

**Request body:**
```json
{
  "volume_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
}
```

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "error": "share revocation is unavailable: changing a roster row would not revoke cryptographic access; nothing was changed"
}
```

---

## Invite Endpoints

### POST /api/v1/invites

Unavailable. Returns `400 INVALID_ARGUMENT` and writes nothing because the
current invite format cannot install a volume opener or enforce an access
level.

**Request body:**
```json
{
  "volume_id": "a1b2c3d4-...",
  "access_level": "read-only",
  "max_uses": 1,
  "expires_at": 1765000000
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `volume_id` | string | required | Volume UUID |
| `access_level` | string | `"read-only"` | One of: `"read-only"`, `"read-write"`, `"admin"` |
| `max_uses` | integer | 0 (unlimited) | Maximum number of times the code can be accepted |
| `expires_at` | integer | 0 (no expiry) | Unix timestamp for expiry |

**Response:** `400 INVALID_ARGUMENT`; no invite or roster state is written.

---

### POST /api/v1/invites/accept

Unavailable. Returns `400 INVALID_ARGUMENT` without parsing or consuming the
invite and without adding a roster entry.

**Request body:**
```json
{
  "invite_code": "<base64url-encoded InviteCode>",
  "volume_id": "a1b2c3d4-...",
  "user_id": "alice",
  "recipient_ek": "<hex-encoded ML-KEM-768 encapsulation key>"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `invite_code` | string | Base64url blob from `POST /api/v1/invites` |
| `volume_id` | string | Must match the volume in the invite code |
| `user_id` | string | Identity string for the new user |
| `recipient_ek` | string | Hex-encoded ML-KEM-768 public key for key encapsulation |

**Response:** `400 INVALID_ARGUMENT`; no access was granted and no state was
changed.

---

## Deadman Switch Endpoints

### GET /api/v1/deadman/status

Check deadman switch configuration and armed state.

**Response** `200 OK`:
```json
{
  "configured": true,
  "armed": false,
  "daemon": null,
  "check_interval_secs": 3600,
  "grace_period_secs": 7200,
  "trigger_count": 0,
  "config_path": "/home/user/.config/teagarden/deadman.json"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `configured` | bool | Whether a deadman config file exists |
| `armed` | bool | Whether the switch was armed and not disarmed since |
| `daemon` | string or null | When armed, whether a daemon evaluates the triggers: `running`, `not_running` or `unknown` |
| `check_interval_secs` | integer | How often the daemon checks in |
| `grace_period_secs` | integer | Time after a missed check-in before triggering |
| `trigger_count` | integer | Number of times the trigger has fired |
| `config_path` | string | Path to the config file |

---

### POST /api/v1/deadman/arm

Unavailable in 1.0.0. The endpoint returns `400 INVALID_ARGUMENT` because the API
daemon has no real volume/key/cache/Telegram destruction targets wired.

**Request body** (optional):
```json
{
  "config": {
    "check_interval_secs": 3600,
    "grace_period_secs": 7200
  }
}
```

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "message": "deadman arm is unavailable: no volume, key, cache, or Telegram destruction targets are wired"
}
```

**Errors:**
- `400 INVALID_ARGUMENT` — Malformed `config`.

---

### POST /api/v1/deadman/disarm

Returns `400 INVALID_ARGUMENT`; this API service never starts a deadman daemon.

**Request body:** None.

**Response** `400 Bad Request`:
```json
{
  "code": "INVALID_ARGUMENT",
  "message": "deadman is unavailable and no API daemon is running"
}
```

---

## Data Types

### VolumeSummary

```json
{
  "volume_id": "string (UUID)",
  "display_name": "string",
  "created_at": "integer (Unix timestamp)",
  "mounted": "boolean",
  "mount_point": "string or null",
  "block_count": "integer",
  "total_size": "integer (bytes)"
}
```

### SystemStatus

```json
{
  "version": "string",
  "telegram_connected": "boolean",
  "volumes_mounted": "integer",
  "volumes_open": "integer",
  "total_volumes": "integer",
  "cache_entries": "integer",
  "cache_size_bytes": "integer",
  "deadman_armed": "boolean",
  "uptime_secs": "integer"
}
```

### ErrorResponse

```json
{
  "error": "string",
  "code": "string",
  "suggestion": "string"
}
```

---

## Examples

### Inspect and open a CLI-created volume via the API

```bash
# Create and mount through the Telegram-aware CLI, not this API.
teagarden volume create --name test-vol
teagarden volume mount test-vol "$HOME/mnt"

# List
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/volumes

# Open the session (decrypts keys into memory)
curl -X POST http://localhost:8080/api/v1/volumes/VOLUME_ID/open \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"password": "my-password"}'

# Close the key session. REST create/mount/delete all fail closed.
curl -X POST http://localhost:8080/api/v1/volumes/VOLUME_ID/close \
  -H "Authorization: Bearer $TOKEN"
```

### Inspect the local sharing roster

```bash
# Listing is read-only roster inspection. REST create/revoke/invite/accept fail
# closed and do not grant or revoke volume access.
curl -H "Authorization: Bearer $TOKEN" \
  http://localhost:8080/api/v1/shares/volume/VOLUME_ID
```
