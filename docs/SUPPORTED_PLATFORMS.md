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

## No built-in network server

TeaGarden 1.0.0 contains no network server for volumes. Use `volume attach` to open a volume on another computer; see the
[user guide](USER_GUIDE.md). The listening socket for the separate block device is the
NBD export of `dev serve nbd`, which is unauthenticated (see
[BLOCK_DEVICE.md](BLOCK_DEVICE.md)).
