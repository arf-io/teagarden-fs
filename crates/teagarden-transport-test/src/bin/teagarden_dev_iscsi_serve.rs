//! Serve a `teagarden-dev` encrypted block device as an **iSCSI target**, for the
//! kernel iSCSI e2e (scripts/test/teagarden-dev-iscsi-fs-e2e.sh).
//!
//! The audited `teagarden-iscsi` target is generic over
//! `teagarden_blockdev::BlockDevice`, which `BlockDeviceAdapter` implements — so
//! this is the same encrypted engine exposed as SCSI-over-TCP instead of NBD.
//! Backing transport is the in-memory mock (fast local mkfs); every byte is still
//! AEAD-sealed. Live Telegram is proven separately by `p3-device-e2e`.
//!
//! Usage: `teagarden-dev-iscsi-serve [BIND_ADDR] [CAPACITY_MIB] [SEGMENT_MIB]`
//! Prints `LISTENING <addr>` once bound, then serves until killed.

//! **Test double.** The backing transport is the in-memory `MockTransport`: nothing
//! this process stores survives it, and nothing reaches Telegram. It is built only
//! with the `mock-serve` feature of this crate and is not a way to run a device.

use std::sync::Arc;

use anyhow::{Context, Result};

use teagarden_core::crypto::kdf;
use teagarden_core::crypto::keys::Argon2Params;
use teagarden_dev::adapter::BlockDeviceAdapter;
use teagarden_dev::cache::CacheConfig;
use teagarden_dev::device::{DeviceConfig, DeviceKeys, TeaGardenDevice};
use teagarden_iscsi::config::IscsiConfig;
use teagarden_iscsi::server::IscsiTarget;
use teagarden_telegram::mock::MockTransport;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let bind: std::net::SocketAddr = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("127.0.0.1:3260")
        .parse()
        .context("bind addr")?;
    let cap_mib: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(512);
    let seg_mib: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(4);

    let dir = std::env::temp_dir().join(format!("teagarden-dev-iscsi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).context("device dir")?;

    // A4 — REAL device keys, no hardcoded fallback (see teagarden-dev_nbd_serve for
    // the rationale): credential → Argon2id root → KeyHierarchy → domain-separated
    // device keys; the device UUID is derived, not invented.
    let password = std::env::var("TEAGARDEN_DEV_PASSWORD")
        .ok()
        .or_else(|| args.get(4).cloned())
        .context(
            "TEAGARDEN_DEV_PASSWORD (or arg 4) is required — this serve path derives REAL \
             device keys from a credential and has no hardcoded-key fallback",
        )?;
    let salt = [0u8; 32]; // fresh throwaway device per run; a live device uses the volume salt
    let root = kdf::derive_root_key(password.as_bytes(), &salt, &Argon2Params::default())
        .context("derive root key")?;
    let hierarchy = kdf::derive_hierarchy_v1(root, &salt, 0, 0).context("derive hierarchy")?;
    let keys = DeviceKeys::from_hierarchy(&hierarchy).context("derive device keys")?;
    let device_uuid = DeviceKeys::device_uuid_for(&hierarchy).context("derive device uuid")?;
    let cfg = DeviceConfig {
        segment_target: seg_mib * 1024 * 1024,
        record_max: 1024 * 1024,
        cache: CacheConfig {
            budget_bytes: (cap_mib + 64) * 1024 * 1024,
            ..Default::default()
        },
        ..Default::default()
    };
    let capacity_blocks = cap_mib * 256; // MiB → 4 KiB blocks

    let transport = Arc::new(MockTransport::new());
    let device = TeaGardenDevice::create(transport, keys, device_uuid, capacity_blocks, &dir, cfg)
        .context("create device")?;
    let adapter = BlockDeviceAdapter::new(device, tokio::runtime::Handle::current());

    let config = IscsiConfig {
        bind,
        ..Default::default()
    };
    let target = IscsiTarget::new(
        config,
        Arc::new(adapter),
        "iqn.2026-07.io.arf.teagarden:dev".to_string(),
    );

    let listener = tokio::net::TcpListener::bind(bind).await.context("bind")?;
    println!("LISTENING {}", listener.local_addr()?);
    eprintln!(
        "teagarden-dev-iscsi-serve: IN-MEMORY MockTransport (data is lost on exit); {cap_mib} MiB device, {seg_mib} MiB segments, dir {}",
        dir.display()
    );
    target.serve_with_listener(listener).await
}
