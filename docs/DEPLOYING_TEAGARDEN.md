# Deploying teagarden

A production checklist for an **administrator** standing up teagarden to serve
one or more users. For single-user local use, [GETTING_STARTED.md](GETTING_STARTED.md)
is enough; this guide is about multi-user / always-on deployments.

> **Durability disclaimer.** Telegram is the block transport, not a backup
> service. It can rate-limit, suspend accounts, or delete data. Keep an
> independent backup of anything you cannot lose, and back up
> `TEAGARDEN_VOLUMES_DIR` (the local metadata) separately. See
> [BEST_PRACTICES.md](BEST_PRACTICES.md).

---

## 1. Prerequisites

- A host (Linux recommended for servers) with the Rust toolchain to build, or a
  prebuilt binary.
- A dedicated **Telegram account** for the storage (not your personal one).
- Telegram **API credentials** (`TG_API_ID`, `TG_API_HASH`) — see
  [TELEGRAM_SETUP.md](TELEGRAM_SETUP.md).
- For FUSE mounts: `fusermount3` available at runtime (the binary itself links no
  build-time libfuse).

## 2. Configure credentials & paths

```bash
teagarden configure          # writes a .env with TG_API_ID/HASH, paths, deadman
```

This produces a `.env` (loaded on startup) containing `TG_API_ID`, `TG_API_HASH`,
`TEAGARDEN_VOLUMES_DIR`, `TEAGARDEN_SESSION_PATH`, and optional deadman settings.
Lock it down (`chmod 600`). Full list:
[ENVIRONMENT_VARIABLES.md](ENVIRONMENT_VARIABLES.md).

## 3. Create the volume(s)

```bash
teagarden volume create --name myvolume      # prompts for a strong passphrase
```

Store the passphrase and any recovery phrase in a password manager. There is no
recovery if the passphrase is lost.

## 4. Choose and run a gateway

| Need | Gateway | Command |
|------|---------|---------|
| Team file browser, accounts, WebDAV | **portal** | `teagarden portal serve --volume myvolume --mountpoint /srv/myvolume --bind 127.0.0.1:8080` |
| Quick single-password GUI | web | `teagarden web serve --volume myvolume --mountpoint /srv/myvolume --bind 127.0.0.1:8081` |
| S3-compatible API | s3 | `teagarden s3 serve --volume myvolume --mountpoint /srv/myvolume --bind 127.0.0.1:9000 --access-key …` (`TEAGARDEN_S3_SECRET`) |
| NFSv3 mount | nfs | `teagarden nfs serve --volume myvolume --mountpoint /srv/myvolume …` |
| iSCSI protocol library (not a 1.0 gateway) | source-only `iscsi` feature | Excluded from release CLIs; an explicit source build still fails closed because discovery/LUN enumeration are incomplete |

See [HTTP_API.md](HTTP_API.md), [S3_COMPATIBILITY.md](S3_COMPATIBILITY.md),
[NFS_COMPATIBILITY.md](NFS_COMPATIBILITY.md), and [CLI_REFERENCE.md](CLI_REFERENCE.md).

## 5. TLS: native or reverse-proxy

The **portal** and **web** gateways terminate TLS natively (rustls) — point them
at a cert/key or generate a self-signed cert at startup:

```bash
teagarden portal serve --bind 0.0.0.0:8088 --volume myvol --mountpoint /srv/myvol \
    --tls-cert /etc/teagarden/fullchain.pem --tls-key /etc/teagarden/key.pem
# or, for a quick internal endpoint:
teagarden web serve --bind 0.0.0.0:8090 --volume myvol --mountpoint /srv/myvol \
    --admin-password "$PW" --tls-self-signed myhost.lan
```

NFS and S3 do not terminate TLS; bind them to `127.0.0.1` and use a
protocol-appropriate tunnel/VPN or a private network. Either way,
tune the HTTP front door for your bot pool with `TEAGARDEN_HTTP_MAX_CONCURRENT`
(default 1024) and
`TEAGARDEN_HTTP_BODY_IDLE_SECS` (default 300) — see
[ENVIRONMENT_VARIABLES.md](ENVIRONMENT_VARIABLES.md).

Example nginx location (portal on 8080):

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_request_buffering off;     # stream large uploads, don't buffer
    proxy_buffering off;             # stream large downloads
    client_max_body_size 0;          # no proxy-imposed upload cap
    proxy_read_timeout 600s;
}
```

## 6. Set up portal users (if using the portal)

Create the first admin, then manage everyone from the web `/admin` panel:

```bash
# create an initial admin account in the portal user store (see CLI_REFERENCE)
# then sign in at the portal and use /admin to add Viewers/Editors/Admins
```

Full workflow — roles, password resets, session revocation, the last-admin
safety guard — is in [PORTAL_ADMIN_GUIDE.md](PORTAL_ADMIN_GUIDE.md). For SMTP
(magic-link email) configuration, see [BEST_PRACTICES.md](BEST_PRACTICES.md).

## 7. Run it as a service

Run the gateway under a process supervisor (systemd) so it restarts on failure
and starts at boot. Two installers generate the units for you:

```bash
# 1. Auto-mount the volume at login/boot (creates teagarden-<volume>.service):
scripts/service-install.sh myvol /srv/myvol

# 2. Run a gateway as a service, ordered AFTER the mount unit above:
scripts/gateway-service-install.sh --system s3 myvol /srv/myvol \
    --bind 0.0.0.0:9000 --env-file /etc/teagarden/s3.env -- --access-key teagarden
```

`gateway-service-install.sh` supports `nfs`, `s3`, `web`, and `portal`,
but not the disabled iSCSI CLI; `--system` (root) or `--user`; per-gateway bind defaults; an
`--env-file` so secrets (`TEAGARDEN_S3_SECRET`, `TEAGARDEN_ADMIN_PASSWORD`) stay
out of the unit; and `--` passthrough for any extra `serve` flags. The generated
unit `Wants`/`After` the volume's mount unit, so the gateway only starts once the
encrypted volume is mounted. Run the service as a non-root user and ensure only
that user can read `TEAGARDEN_VOLUMES_DIR`, `TEAGARDEN_SESSION_PATH`, and the
portal HMAC secret.

## 8. Monitor & back up

- Monitor the selected gateway's health endpoint and service-manager state.
  There is no shipped application-wide Prometheus endpoint in 1.0; the
  source-only metrics experiment is disconnected from running mounts.
- Back up `TEAGARDEN_VOLUMES_DIR` regularly — it holds the local metadata DB and
  journal that map your files to Telegram blocks.
- Keep an independent copy of irreplaceable data (durability disclaimer above).

## Security checklist

- [ ] Gateways bound to `127.0.0.1`, TLS at the proxy
- [ ] `.env`, session file, volumes dir, and portal HMAC secret are `0600` and
      owned by the service user
- [ ] Secrets supplied via env/`.env`, never on the command line
- [ ] Portal: strong admin password; SMTP configured if using magic links
- [ ] A second portal admin exists (the last-admin guard blocks removing the only one)
- [ ] Dead man's switch configured if appropriate ([BEST_PRACTICES.md](BEST_PRACTICES.md))
- [ ] Independent backups of metadata and critical data
- [ ] Reviewed [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md)

## Related

- [Portal Admin Guide](PORTAL_ADMIN_GUIDE.md) · [Environment Variables](ENVIRONMENT_VARIABLES.md) · [Best Practices](BEST_PRACTICES.md) · [Security](SECURITY.md) · [CLI Reference](CLI_REFERENCE.md)
