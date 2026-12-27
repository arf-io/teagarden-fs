# Supported platforms

TeaGarden 1.0.0 has prebuilt archives for Linux x86-64 and macOS Apple silicon on the
GitHub release. Everything else builds from source (see [GETTING_STARTED.md](GETTING_STARTED.md)).
It needs Rust 1.89 or newer. The results behind the table are in
[TEST_REPORT.md](TEST_REPORT.md).

| Platform | Status for 1.0.0 | What was run |
|---|---|---|
| Linux on x86-64 | Tested on the release candidate build | A clean Ubuntu 24.04 install from the locked source, real FUSE mounts, live Telegram tests at 1, 10 and 100 MiB, the durability and three-installation tests, and ext4, XFS and Btrfs on the block device. CI runs the test suite with real FUSE on Ubuntu 24.04. The live Telegram tests ran on the release candidate executable recorded in the test report, not on the published archive. |
| macOS on Apple silicon (arm64) | Mounting not verified | The build, Clippy and the non-mount tests passed (1,414 tests). macFUSE mounting was not tested on this release; it needs macFUSE and an approved kernel extension. |
| Linux on aarch64 | Not tested | No build or test was run on aarch64 for 1.0.0, and there is no prebuilt archive. |
| Windows | Not supported | The CLI and mount code assume Unix and FUSE |

## Linux

- FUSE: the `fuse3` package (for `fusermount3`). Mounting does not need root.
  `--allow-other` additionally needs `user_allow_other` in `/etc/fuse.conf`.
- Block device: the `nbd` kernel module and `nbd-client`.
- Key slots: `tpm2-tools` for TPM2, `clevis` for Tang, the token's PKCS#11 module,
  and `age-plugin-fido2-hmac` v0.5.0+ for FIDO2.
- Process hardening (`PR_SET_DUMPABLE=0`) is Linux-only; `mlockall` is used on
  both Linux and macOS (see [SECURITY_MODEL.md](SECURITY_MODEL.md)).

## macOS

- FUSE: install macFUSE. Building needs `pkg-config` so that TeaGarden can link
  macFUSE's libfuse. Mounting needs macFUSE's kernel extension to be allowed: on
  Apple silicon that means starting in Recovery, choosing reduced security with
  kernel extensions from identified developers allowed, then approving macFUSE in
  System Settings > Privacy & Security and restarting. Until you do, a mount fails
  with `FUSE mount failed: Unspecified Error`.
- `volume unmount` uses the system `umount`.

## Network servers

TeaGarden has no network server that is open to other computers by default. Use
`volume attach` to open a volume on another computer; see the
[user guide](USER_GUIDE.md).

Two gateways re-export a volume that is already mounted through FUSE. They are
**Linux only**: their path safety is built on `openat2(2)` with
`RESOLVE_BENEATH`, which macOS does not have, so the `nfs` and `s3` cargo
features compile nothing there and the commands do not exist.

| Gateway | Command | Cargo feature | Listens on (default) | Document |
|---|---|---|---|---|
| NFSv3 | `teagarden nfs serve` | `nfs` (default on Linux) | 127.0.0.1:2049, local clients of the same user only | [NFS_COMPATIBILITY.md](NFS_COMPATIBILITY.md) |
| S3 | `teagarden s3 serve` | `s3` (default on Linux) | 127.0.0.1:9000, SigV4 | [S3_COMPATIBILITY.md](S3_COMPATIBILITY.md) |

SMB is served by pointing Samba at the mounted directory
([SAMBA_GATEWAY.md](SAMBA_GATEWAY.md)); there is no SMB server in TeaGarden.
The listening socket for the separate block device is the NBD export of
`dev serve nbd`, which is unauthenticated (see [BLOCK_DEVICE.md](BLOCK_DEVICE.md)).
