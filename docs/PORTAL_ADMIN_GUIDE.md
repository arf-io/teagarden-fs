> **Not available in this build yet.** `teagarden portal` is restored as source
> but parked until `teagarden-s3` (restore/gateways) is merged; see
> `docs/design/WEB-PORTAL-RESTORE.md`. This guide describes the command as it
> was before the 1.0 scope cut.

# Portal Admin Guide

How to run and administer the **teagarden portal** — the multi-user HTTP gateway
with a file browser, share links, WebDAV, and (as of **v0.5.0**) a web-based
**user and session management** surface.

This guide is for the **administrator** operating a portal for one or more users.
End users only need the browse UI, covered in [USER_GUIDE.md](USER_GUIDE.md).

---

## Portal vs. web gateway

teagarden ships two HTTP GUIs; pick one:

| | `teagarden portal serve` | `teagarden web serve` |
|---|---|---|
| Auth model | **Multi-user** — accounts, roles, sessions | **Single** admin password |
| Roles | Admin / Editor / Viewer | none |
| User management | **Yes — `/admin` UI** | no |
| Magic-link / Telegram login | yes | no |
| WebDAV | yes (`/dav`) | no |
| Best for | A shared deployment for a team | A quick personal GUI |

The rest of this guide is about the **portal**.

## Starting the portal

```bash
teagarden portal serve --bind 127.0.0.1:8080 --volume <volume-name> \
  --mountpoint /path/to/that/active/teagarden-mount
```

Bind to `127.0.0.1` and put a TLS-terminating reverse proxy in front for any
non-local deployment (see [DEPLOYING_TGCRYPTFS.md](DEPLOYING_TGCRYPTFS.md)). The
HTTP front door is tuned by `TEAGARDEN_HTTP_MAX_CONCURRENT` and
`TEAGARDEN_HTTP_BODY_IDLE_SECS` — see
[ENVIRONMENT_VARIABLES.md](ENVIRONMENT_VARIABLES.md).

On first start the portal generates and persists a random HMAC secret (used to
sign session tokens and share links) at `0600`. Don't share or commit it;
rotating it invalidates all existing sessions and share links.

## The role model

The portal uses three authenticated roles (plus `Public` for unauthenticated
share-link access):

| Role | Browse / download | Upload / delete | Create share links | Manage users |
|------|:---:|:---:|:---:|:---:|
| **Viewer** | ✓ | | | |
| **Editor** | ✓ | ✓ | ✓ | |
| **Admin** | ✓ | ✓ | ✓ | ✓ |

> Do not confuse the **portal role** with the **share access level**
> (`ReadOnly`/`ReadWrite`/`Admin`) used when sharing a volume's keys between
> Telegram accounts — they are different mechanisms. See
> [COLLABORATION_AND_SHARING.md](COLLABORATION_AND_SHARING.md).

## Signing in

Browsing to the portal redirects to `/browse/` and prompts for sign-in. Three
methods are supported:

1. **Password** — username + password (the fully-wired path).
2. **Magic link** — "Email me a magic link" requests a one-time sign-in URL
   (requires SMTP configured on the portal; the link is valid for 15 minutes).
3. **Telegram linking** — an account can be linked to a Telegram user ID.

The session token is held in the browser's `sessionStorage` and sent as
`Authorization: Bearer <token>` on every API call. Downloads (which navigate via
a plain link and cannot send a header) carry the token as an `?access_token=`
query parameter — accepted **only on GET/HEAD**, so a token leaked into a log can
never drive a write.

## The admin panel (`/admin`)

Admins see an **Admin** link in the browse header → `/admin`. Non-admins are
redirected away; every action is additionally enforced server-side (a Viewer or
Editor receives `403` from every admin endpoint, and cannot reach the
role-assignment endpoint to self-escalate).

From the admin panel you can:

### Manage users
- **List** all users (username, email, role, whether a password is set, created date).
- **Create** a user — username, optional email, optional password, and a role.
- **Change role** — promote/demote between Viewer / Editor / Admin via the
  per-user dropdown.
- **Reset password** — set a new password for a user.
- **Delete** a user — also revokes all of their active sessions.

### Manage sessions
- **List** active sessions (which user, when each expires).
- **Revoke** a session — immediately signs that session out.

### Safety: last-admin lock-out guard
The portal **refuses to delete or demote the only remaining admin**. This
prevents an operator from accidentally leaving the portal with no administrator
and therefore permanently unmanageable. To remove an admin, first promote
another user to Admin.

A role change takes effect on the user's **next request** (sessions carry no
cached role); a deletion takes effect immediately (sessions are revoked).

## Admin API (for automation)

The `/admin` UI is a thin client over these Admin-only endpoints (all require a
valid Admin session bearer token):

| Method & path | Action |
|---|---|
| `GET /auth/me` | Current user's identity (any role) |
| `GET /api/admin/users` | List users (never exposes password hashes) |
| `POST /api/admin/users` | Create a user `{username, email?, password?, role}` |
| `PUT /api/admin/users/:id` | Update `{role?, email?, password?}` |
| `DELETE /api/admin/users/:id` | Delete user + revoke their sessions |
| `GET /api/admin/sessions` | List active sessions |
| `DELETE /api/admin/sessions/:id` | Revoke a session by its opaque id |

Example — create an editor:

```bash
curl -X POST https://portal.example/api/admin/users \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","email":"alice@example.com","password":"…","role":"editor"}'
```

User listings expose `has_password: true|false`, never the hash. A session's `id`
is the SHA-256 of the bearer token (safe to display; not reversible to the live
token).

## Security notes

- The admin surface is **red-teamed** in the test suite
  (`crates/teagarden-portal/tests/admin_api.rs`): non-admins are locked out of
  every admin route, an Editor cannot self-escalate, and the last admin cannot be
  removed. An independent adversarial review found no auth-bypass,
  privilege-escalation, or data-exposure defect.
- `?access_token=` can appear in access/proxy logs. Session tokens are
  short-lived (24 h) and revocable, which bounds the exposure; a dedicated
  single-use download ticket is a tracked follow-on.
- See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for the
  cryptographic model and residual risks.

## Related

- [Deploying teagarden](DEPLOYING_TGCRYPTFS.md) · [Environment Variables](ENVIRONMENT_VARIABLES.md) · [Collaboration & Sharing](COLLABORATION_AND_SHARING.md) · [User Guide](USER_GUIDE.md)
