# SMB / Samba access

teagarden does **not** ship a built-in SMB server, and deliberately so. A
teagarden volume mounts as an ordinary POSIX directory via FUSE, so any standard
file server already exports it — there is no value in reimplementing the SMB
protocol in-process. To serve a volume over SMB/CIFS (Windows "network drive",
macOS Finder "Connect to Server", Linux `mount -t cifs`), point **Samba's
`smbd`** at the mountpoint.

This is the same model as the NFS and S3 gateways: `teagarden nfs serve` and
`teagarden s3 serve` also operate on an already-mounted directory (they refuse
to start unless the named volume is a live teagarden FUSE mount at that path).
The difference is that their protocol servers are in-process Rust, while Samba is
a separate, mature daemon. There is no `smb` command and no `teagarden-smb`
crate; this document is the whole of the SMB story.

## Setup

1. Mount the volume (or install the auto-mount unit so it mounts at boot):

   ```bash
   teagarden volume mount media /srv/media --allow-other
   # or, persistent:
   scripts/service-install.sh media /srv/media
   ```

   **`--allow-other` is required here, not optional.** A FUSE mount is visible
   only to the mounting UID by default, so `smbd` — running as root or as a
   different user — gets `EACCES` on every path under it. The flag also needs
   `user_allow_other` uncommented in `/etc/fuse.conf`; without that line FUSE
   refuses the option and the mount fails.

2. Install Samba and add a share pointing at the mountpoint. Example
   `/etc/samba/smb.conf` stanza:

   ```ini
   [media]
       path = /srv/media
       browseable = yes
       read only = no
       valid users = @teagarden
       # The backing store is a FUSE mount over Telegram — keep the kernel from
       # making assumptions a network filesystem can't honour:
       oplocks = no
       level2 oplocks = no
       kernel oplocks = no
       # Optional: a larger read/write size helps throughput over the bot pool.
       # strict sync = no            # faster; relies on teagarden' own durability
   ```

3. Create the Samba user and (re)start the service:

   ```bash
   sudo smbpasswd -a youruser
   sudo systemctl restart smbd
   ```

## Ordering with the mount

If both the volume auto-mount unit and `smbd` run at boot, `smbd` must start
*after* the mount or it will export an empty directory.

> **This is not a drop-in you can just write, and the obvious version silently
> does nothing.** `scripts/service-install.sh` installs the auto-mount unit as a
> **systemd *user* service** — `~/.config/systemd/user/teagarden-<slug>.service`.
> `smbd` is a **system** service owned by PID 1, and a system unit cannot order
> itself against a user unit: PID 1 searches `/etc/systemd/system` and
> `/lib/systemd/system`, does not find `teagarden-media.service`, and starts
> `smbd` anyway. An `After=`/`Wants=` drop-in added with `systemctl edit smbd`
> therefore has **no effect**, and the failure is silent — an empty share rather
> than an error.
>
> To order them for real, one of these has to change: install the mount as a
> **system** unit (running as a user that can reach the FUSE mount), or drive the
> mount and `smbd` from the same manager. Ordering across the user/system
> boundary is not something a drop-in can express.

## Caveats

- **Performance** is governed by the teagarden bot pool, not Samba. Large
  sequential transfers move at the pool's throughput; lots of small-file
  metadata operations are slower than a local disk. Size the bot pool
  (`volume add-bot`) for your workload.
- **Oplocks / caching off** is recommended (above) so SMB clients don't cache
  state the underlying FUSE/Telegram store can't guarantee.
- **Locking**: cross-protocol byte-range locks (an SMB client and an NFS client
  on the same volume) are not coordinated. Prefer one access protocol per volume,
  or treat concurrent writers as your own responsibility.
- **Security**: Samba handles SMB auth and transport (SMB3 encryption); teagarden
  handles encryption at rest. Bind `smbd` to a trusted network or require SMB3
  encryption (`smb encrypt = required`) for untrusted links.

## Why not a native gateway?

Building an SMB3 server (auth, DCE/RPC, change-notify, byte-range locking,
Windows ACL semantics) is a large surface to get right and to keep secure —
`smbd` already does it. The native NFS and S3 gateways exist because they are
small, well-scoped protocols worth serving in-process; SMB is not in that
category. (Neither of them goes through the block layer — `teagarden-nfs` and
`teagarden-s3` do not depend on `teagarden-blockdev` at all. The block-layer
exports are NBD and iSCSI.) If a future need justifies it, an
in-process SMB gateway would slot in as another feature-flagged gateway, but
Samba-over-FUSE is the supported path today.
