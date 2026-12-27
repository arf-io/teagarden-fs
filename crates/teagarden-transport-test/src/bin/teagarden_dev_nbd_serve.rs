//! Serve a `teagarden-dev` encrypted block device over NBD, for the kernel
//! `mkfs`+mount+benchmark end-to-end (scripts/test/teagarden-dev-nbd-fs-e2e.sh).
//!
//! The backing transport is the in-memory mock, so the whole encrypted,
//! position-addressed, log-structured block device runs locally and fast — this
//! proves a REAL kernel filesystem (ext4 / xfs / btrfs) mounts and operates
//! correctly on the teagarden-dev *engine* (records are still AEAD-sealed, the FTL
//! still maps LBAs → segments). The live-Telegram transport path is proven
//! separately, byte-exact, by `p3-device-e2e`.
//!
//! Usage: `teagarden-dev-nbd-serve [BIND_ADDR] [CAPACITY_MIB] [SEGMENT_MIB]`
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
use teagarden_nbd::NbdServer;
use teagarden_telegram::mock::MockTransport;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let bind: std::net::SocketAddr = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("127.0.0.1:10809")
        .parse()
        .context("bind addr")?;
    let cap_mib: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(256);
    let seg_mib: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(4);

    // The device dir must outlive the process; a plain temp dir under the target.
    let dir = std::env::temp_dir().join(format!("teagarden-dev-nbd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).context("device dir")?;

    // A4 — REAL device keys. The credential is REQUIRED and has no hardcoded
    // fallback: the keys travel the same audited path a live device's do
    // (credential → Argon2id root → KeyHierarchy → domain-separated device keys),
    // and the device UUID is derived, not invented. The mock transport below makes
    // this a throwaway *benchmark target*, but its KEY PATH is the real one — no
    // `[0x11;32]` reaches a serve verb.
    let password = std::env::var("TEAGARDEN_DEV_PASSWORD")
        .ok()
        .or_else(|| args.get(4).cloned())
        .context(
            "TEAGARDEN_DEV_PASSWORD (or arg 4) is required — this serve path derives REAL \
             device keys from a credential and has no hardcoded-key fallback",
        )?;
    // Fixed salt: this harness creates a fresh throwaway device each run, so the
    // salt only needs to be stable within the run. A live device takes its salt
    // from the volume config via `open_volume`.
    let salt = [0u8; 32];
    let root = kdf::derive_root_key(password.as_bytes(), &salt, &Argon2Params::default())
        .context("derive root key")?;
    let hierarchy = kdf::derive_hierarchy_v1(root, &salt, 0, 0).context("derive hierarchy")?;
    let keys = DeviceKeys::from_hierarchy(&hierarchy).context("derive device keys")?;
    let device_uuid = DeviceKeys::device_uuid_for(&hierarchy).context("derive device uuid")?;
    let cfg = DeviceConfig {
        segment_target: seg_mib * 1024 * 1024,
        record_max: 1024 * 1024,
        cache: CacheConfig {
            // large enough to keep the whole (mock) device warm for the benchmark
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

    let server = NbdServer::new(Arc::new(adapter), "");
    let listener = tokio::net::TcpListener::bind(bind).await.context("bind")?;
    // Signal readiness on stdout (the e2e script waits for this line).
    println!("LISTENING {}", listener.local_addr()?);
    eprintln!(
        "teagarden-dev-nbd-serve: IN-MEMORY MockTransport (data is lost on exit); {cap_mib} MiB device, {seg_mib} MiB segments, dir {}",
        dir.display()
    );
    server.serve_with_listener(listener).await
}
