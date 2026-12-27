//! Red-team / DoS-resilience tests for the iSCSI target's connection + PDU loop.
//!
//! A hostile or broken initiator drives the REAL target over a real TCP socket; the
//! target must BOUND its resource use — drop slowloris / partial-PDU connections
//! within the idle timeout and refuse connections past the concurrency cap, never
//! spinning or hanging forever. Every interaction is wrapped in `tokio::time::timeout`
//! so a regression (unbounded read, missing accept backoff, no cap) FAILS the test
//! instead of hanging CI. RED without the v0.4.10 hardening (per-PDU idle timeout +
//! connection cap + accept backoff).
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use teagarden_blockdev::MemBlockDevice;
use teagarden_iscsi::config::IscsiConfig;
use teagarden_iscsi::server::{IscsiTarget, BLOCK_SIZE};

/// Start a real iSCSI target with explicit DoS knobs; returns the bound address.
async fn start_target(idle_timeout_secs: u64, max_connections: usize) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();
    let device = Arc::new(MemBlockDevice::new(16 * BLOCK_SIZE as usize));
    let config = IscsiConfig {
        bind: addr,
        max_connections,
        idle_timeout_secs,
        ..Default::default()
    };
    let target = IscsiTarget::new(config, device, "iqn.2026-06.io.arf.teagarden:test".into());
    tokio::spawn(async move {
        let _ = target.serve_with_listener(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    addr
}

/// Assert the target closes `stream` (read yields EOF/reset) within `deadline`.
async fn assert_dropped_within(stream: &mut TcpStream, deadline: Duration) {
    let mut buf = [0u8; 64];
    match tokio::time::timeout(deadline, stream.read(&mut buf)).await {
        Ok(Ok(0)) => {}  // clean EOF — dropped
        Ok(Ok(_)) => {}  // some reply then close is fine; the point is it didn't hang
        Ok(Err(_)) => {} // reset == dropped
        Err(_) => {
            panic!("target did not drop the connection within {deadline:?} (hang/no-timeout)")
        }
    }
}

/// An initiator that connects then sends NOTHING must be dropped after the idle
/// timeout — not pinned forever on the first BHS read (pre-auth slowloris).
#[tokio::test]
async fn slowloris_silent_connection_is_dropped() {
    let addr = start_target(1, 1024).await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    assert_dropped_within(&mut stream, Duration::from_secs(4)).await;
}

/// An initiator that sends a partial BHS (fewer than the 48 required bytes) then
/// stalls must be dropped after the idle timeout, not blocked forever in read_exact.
#[tokio::test]
async fn partial_bhs_then_stall_is_dropped() {
    let addr = start_target(1, 1024).await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(&[0x43, 0x00, 0x00])
        .await
        .expect("send 3 bytes"); // 3 of 48 BHS bytes
    assert_dropped_within(&mut stream, Duration::from_secs(4)).await;
}

/// Connections past `max_connections` are refused promptly (dropped) instead of
/// being spawned — a flood of cheap/hung pre-auth sessions cannot exhaust the target.
#[tokio::test]
async fn connections_past_the_cap_are_refused() {
    // Long idle timeout so the held connections stay alive during the test; tiny cap.
    let addr = start_target(60, 3).await;

    // Open and hold `cap` silent connections (each grabs a permit and parks on the
    // first BHS read).
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(TcpStream::connect(addr).await.expect("connect held"));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The next connection must be refused — accepted at the OS level, then promptly
    // dropped because the permit pool is exhausted.
    let mut overflow = TcpStream::connect(addr).await.expect("connect overflow");
    assert_dropped_within(&mut overflow, Duration::from_secs(2)).await;

    drop(held);
}
