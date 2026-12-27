# NFS Gateway Compatibility

> **Build and platform.** Cargo feature `nfs` of `teagarden-cli` (crate
> `teagarden-nfs`). On by default on Linux; the feature compiles nothing on other
> targets, because the path safety below is built on `openat2(2)`.

teagarden includes a built-in NFSv3 server that re-exports a directory over the
standard NFS wire protocol. This document lists every NFSv3 and MOUNT protocol
procedure, its support status, and the rationale for any deliberate omission.

> **What the shipped server operates on.** The VFS backend wired into the CLI
> (`teagarden nfs serve`) is `LocalFsVfs`, which operates on an
> **already-mounted directory** (its `mountpoint` argument). It does **not** use
> `tokio::fs`: it pins an `O_PATH` descriptor to the export root
> (`fs_safe::RootDir`) and performs every operation through
> `openat2(RESOLVE_BENEATH)`, so a path or symlink cannot escape the export root
> even if the underlying directory is mutated mid-request.  It does not encrypt or decrypt on the NFS path itself — to serve an
> encrypted volume you first mount it with the FUSE layer and then point the NFS
> server at that mountpoint. A `CryptFs`-backed VFS is not what the CLI ships
> today.

## Access control

Three checks run on every connection, before any RPC is served:

1. **Client address.** `allowed_clients` is a CIDR allow-list; the CLI sets it to
   `127.0.0.1/32`. An empty list admits everyone.
2. **Local user.** A client whose socket lives on the gateway's own machine is
   admitted only when the process that owns the socket runs as the same user
   as the gateway (`ServerConfig::allowed_local_uid`, default: the gateway's
   effective uid). The owner is read from the kernel socket table
   (`/proc/net/tcp`, `/proc/net/tcp6`), not from the AUTH_SYS credential, which
   the client chooses. Without this check, loopback-only access would hand the
   volume to every other user on the host, although FUSE keeps it private to the
   user who mounted it. A loopback client that cannot be identified is refused.
   Remote clients cannot be identified this way and are held only by
   `allowed_clients`. The check is Linux-only (so is the gateway).
3. **RPC credential flavor.** Only `AUTH_NULL` and `AUTH_SYS` are accepted;
   anything else (including RPCSEC_GSS) is answered `MSG_DENIED / AUTH_ERROR`.
   The flavors are not a security boundary: `AUTH_SYS` is a claim by the client.

Because the volume is a single local identity, this gateway is **not** a
multi-user file server: it serves the one user who mounted the volume.

## File handles

A file handle is 48 bytes: the inode number, a random per-process boot id and an
HMAC-SHA256 tag under a per-process random key. A handle that fails its tag is
`NFS3ERR_BADHANDLE`; a handle minted by another server instance or before a
restart is `NFS3ERR_STALE`; an inode the gateway no longer knows is also
`NFS3ERR_STALE` (it is never mapped to the export root). **Handles do not survive
a gateway restart**: clients with the export mounted get stale-handle errors
until they remount. Handles from before this was added (a bare inode number) are
refused.

## Compatibility Target

The NFS gateway is designed to satisfy read/write access from standard Linux
NFS clients using `mount -t nfs` (kernel NFS client, NFSv3). The target use
case is:

- Reaching a teagarden volume, mounted on a Linux host, through the kernel NFS
  client on that host.
- Performing typical file operations: read, write, create, rename, delete,
  directory traversal.
- Large-file transfers capped at the documented per-request limits.

Features that require POSIX extensions not present in teagarden (symlinks, hard
links, device nodes) are intentionally unsupported at the protocol level and
return `NFS3ERR_NOTSUPP` rather than silently misbehaving.

## NFSv3 Procedure Support

| # | Procedure     | Status              | Notes |
|---|---------------|---------------------|-------|
| 0 | NULL          | Supported           | Keepalive no-op; always returns success. |
| 1 | GETATTR       | Supported           | Returns full `fattr3` for files and directories. |
| 2 | SETATTR       | Supported           | Applies `mode` (chmod), `size` (truncate/extend), and `atime`/`mtime` (utimes). `uid`/`gid` are parsed but **not** honored (the gateway serves a single local identity — no client-driven chown). Truncated/malformed `sattr3` is rejected with `NFS3ERR_INVAL` before any mutation (so a truncated request can never silently truncate a file to zero). This makes the gateway read-write — the Linux client issues SETATTR during `open(O_CREAT)`. |
| 3 | LOOKUP        | Supported           | Resolves names to file handles and attributes. |
| 4 | ACCESS        | Supported           | Returns appropriate permission bits for the requesting client. |
| 5 | READLINK      | Not supported       | Returns `NFS3ERR_NOTSUPP`; `SYMLINK` likewise. Symlinks cannot be created or followed **through this gateway**. They are not invisible, though: a pre-existing symlink in the exported directory is classified by `lstat` and reported as `NF3LNK` in `GETATTR`/`READDIR`/`READDIRPLUS`. |
| 6 | READ          | Supported           | Reads are capped at 64 MiB per request to bound memory use. |
| 7 | WRITE         | Supported           | All writes use `FILE_SYNC` (stable storage) semantics; UNSTABLE and DATA_SYNC modes are accepted but treated as FILE_SYNC. |
| 8 | CREATE        | Supported           | `UNCHECKED` and `GUARDED` create modes are implemented. `EXCLUSIVE` is accepted and treated as `UNCHECKED` (no verifier check). **The client's initial `sattr3` is not applied** — the file is created `0o644` regardless of the requested mode or timestamps. Clients that need a specific mode must follow with `SETATTR`, which the Linux client does. |
| 9 | MKDIR         | Supported           | Creates a new directory. |
|10 | SYMLINK       | Not supported       | Returns `NFS3ERR_NOTSUPP`. teagarden has no symlink support. |
|11 | MKNOD         | Not supported       | Returns `NFS3ERR_NOTSUPP`. Device nodes and FIFOs have no representation in the teagarden store. |
|12 | REMOVE        | Supported           | Removes files. |
|13 | RMDIR         | Supported           | Removes directories (uses the same internal remove path as REMOVE). |
|14 | RENAME        | Supported           | Renames and moves files and directories within the same volume. |
|15 | LINK          | Not supported       | Returns `NFS3ERR_NOTSUPP`. teagarden does not track hard-link counts. |
|16 | READDIR       | Supported (no server-side pagination) | Returns directory entries with cookies. The reply **always** sets `eof=TRUE`: the server returns every entry the VFS yields for the request in one response and never reports a truncated/continued listing. Cookies are honored as a starting point but the server does not split a directory across multiple replies based on the client's `count` budget. |
|17 | READDIRPLUS   | Supported (no server-side pagination) | Extends READDIR with per-entry `name_attributes` and `name_handle`, reducing client round trips. Like READDIR, the reply **always** sets `eof=TRUE` and is never truncated by the server. |
|18 | FSSTAT        | Supported           | Returns notional filesystem statistics: 1 TiB total, 512 GiB free. These values are intentional constants — teagarden does not expose real storage quotas over NFS. |
|19 | FSINFO        | Supported           | Reports maximum read/write transfer size (512 KiB), maximum file size (`u64::MAX`), and properties `HOMOGENEOUS \| CANSETTIME`. `CANSETTIME` is honored for **client-supplied** `atime`/`mtime`, applied via `utimensat`. A `SET_TO_SERVER_TIME` request is **silently ignored** — `read_set_time` yields `None`, no `utimensat` runs, and the reply is still `NFS3_OK`. |
|20 | PATHCONF      | Supported           | Returns POSIX path/name length limits for the mounted filesystem. |
|21 | COMMIT        | Supported           | Always replies with `FILE_SYNC`. Because all writes are synchronous, there is nothing to flush. |

## MOUNT Protocol Support

The teagarden NFS gateway also implements the NFSv3 MOUNT sidecar protocol
(served on the same port as NFS; there is no separate mountd port).

| Procedure | Status              | Notes |
|-----------|---------------------|-------|
| NULL      | Supported           | Keepalive no-op. |
| MNT       | Supported           | Mounts the configured export path and returns a file handle. |
| DUMP      | Supported (by design: stateless) | The gateway is stateless — mount records are not tracked. DUMP always returns an empty mounted-client list. This is valid NFSv3 behavior for a stateless server. |
| UMNT      | Supported (no-op)   | Accepted without error. No mount state to remove. |
| UMNTALL   | Supported (no-op)   | Accepted without error. No mount state to remove. |
| EXPORT    | Supported           | Returns the configured export path. |

## Unsupported Features Summary

| Feature          | Reason |
|------------------|--------|
| Symlinks         | READLINK and SYMLINK return `NFS3ERR_NOTSUPP`, so symlinks cannot be created or dereferenced through the gateway. Pre-existing symlinks under the export are still *typed* correctly (`NF3LNK`) in attribute and directory-listing replies. |
| Hard links       | teagarden does not maintain link-count metadata. LINK returns `NFS3ERR_NOTSUPP`. |
| Device / special files | No device-node support in the store. MKNOD returns `NFS3ERR_NOTSUPP`. |
| SETATTR chown    | `mode`/`size`/`atime`/`mtime` are applied (see procedure 2), but `uid`/`gid` changes are **not** honored — the gateway serves a single local identity. |
| Network exposure | The server is **not** an unconstrained endpoint. It enforces a client CIDR allow-list (`allowed_clients`, `127.0.0.1/32` from the CLI), the local-user check described under "Access control", a `max_connections` semaphore, a per-connection idle timeout, a 32 MiB maximum RPC record size, and a 1024-fragment cap. There is still no RPCSEC_GSS — see the authentication section. |
| READDIR pagination | READDIR and READDIRPLUS always set `eof=TRUE` and never split a directory across replies. There is no server-side truncation based on the client's `count`/`maxcount` budget. |
| CREATE EXCLUSIVE | Accepted but verifier is not checked; behaves as UNCHECKED. Clients relying on strict exclusive-create semantics should not depend on this. |
| CREATE `sattr3`  | Initial attributes in `CREATE3args` are not parsed or applied; the file is created `0o644`. |
| `SET_TO_SERVER_TIME` | Ignored. The call succeeds (`NFS3_OK`) without changing `atime`/`mtime`. |
| PATHCONF `chown_restricted` | Reported as `FALSE`, which advertises unrestricted `chown` — but `SETATTR` discards `uid`/`gid` entirely (see procedure 2). **The advertised value contradicts the behaviour** and should be `TRUE`. Known defect, not fixed (`server.rs`, PATHCONF reply); it is client-visible protocol behaviour and needs a test with a real kernel client alongside the fix. |
| Real quota stats | FSSTAT returns fixed notional values (1 TiB / 512 GiB). |
| Mount-client tracking | DUMP always returns an empty list. The server is stateless with respect to client mount records. |

## Client Configuration Notes

- Protocol version: NFSv3 only. NFSv4 is not supported.
- Recommended mount options (Linux), for a gateway started with the CLI defaults:

  ```
  sudo mount -t nfs -o port=2049,mountport=2049,nfsvers=3,tcp,nolock \
      127.0.0.1:/teagarden /mnt/point
  ```

  See "Known limits" for who the gateway admits.

- `nolock` is recommended because the NFS lock manager (NLM) protocol is not
  implemented. NLM lock requests will not be serviced.
- Large-file performance: per-request READ is capped at 64 MiB. Most clients
  will pipeline requests automatically, so this does not limit throughput.
- Writes are always synchronous from the server's perspective. Client-side
  write-back caching is subject to normal NFS client behavior.

## Known limits

- **A kernel NFS mount is probably refused unless the gateway runs as root.**
  `mount -t nfs` opens its TCP connection from the kernel, and the kernel's
  socket table normally reports a kernel-owned socket as uid 0. With the default
  local-user check (the uid running `teagarden nfs serve`), a `sudo mount`
  against a gateway run by an ordinary user would then be refused. **This is an
  inference, not an observation**: the tests here drive the wire protocol
  directly, and no kernel NFS mount was made (it needs root on a host the
  author did not alter). Until it is tested, run the gateway as root to serve a
  kernel mount, or set `allowed_local_uid` to `None` through the library, and
  treat any other local user as able to read the volume.
- **Gateway restart.** File handles do not survive it (see "File handles").
- **Remote clients** are held only by `allowed_clients`; the CLI does not offer a
  way to widen it.
- **Linux only.** The gateway, its tests and the uid check need `openat2` and
  `/proc`; macOS builds skip them.
