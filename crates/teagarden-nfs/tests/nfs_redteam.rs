#![cfg(target_os = "linux")]

//! Red-team / DoS-resilience tests for the NFS server's connection + record loop.
//!
//! These drive the REAL server over a real TCP socket with hostile byte patterns
//! a malicious or broken client could send, and assert the server BOUNDS its
//! resource use — it drops slowloris / no-progress connections within the idle
//! timeout, refuses connections past the concurrency cap, and never spins or hangs
//! forever. Every interaction is wrapped in `tokio::time::timeout`, so a regression
//! that reintroduces an unbounded loop or missing timeout makes the test FAIL
//! (rather than hang CI). They are RED without the v0.4.9 hardening
//! (idle timeout + fragment-progress guard + connection cap + accept backoff).
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use teagarden_nfs::local_vfs::LocalFsVfs;
use teagarden_nfs::server::{NfsServer, ServerConfig};

/// Start a real NFS server with explicit DoS knobs; returns the bound address.
async fn start_server(
    idle_timeout: Duration,
    max_connections: usize,
) -> (std::net::SocketAddr, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    let vfs: Arc<dyn teagarden_nfs::vfs::Vfs> = Arc::new(LocalFsVfs::new(dir.path()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();
    let config = ServerConfig {
        bind: addr,
        allowed_clients: vec![],
        export_path: "/teagarden".into(),
        max_connections,
        idle_timeout,
        ..Default::default()
    };
    let server = NfsServer::new(config, vfs);
    tokio::spawn(async move {
        let _ = server.serve_with_listener(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, dir)
}

/// Assert the server closes `stream` (read yields EOF) within `deadline`. Fails
/// (does not hang) if the server holds the connection open past the deadline.
async fn assert_dropped_within(stream: &mut TcpStream, deadline: Duration) {
    let mut buf = [0u8; 64];
    match tokio::time::timeout(deadline, stream.read(&mut buf)).await {
        Ok(Ok(0)) => {} // clean EOF — the server dropped us, as required
        Ok(Ok(n)) => {
            // A small reply (e.g. an RPC error) followed by close is also acceptable,
            // as long as the next read is EOF within the deadline.
            let _ = n;
            match tokio::time::timeout(deadline, stream.read(&mut buf)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(_)) => panic!("server kept sending; connection not bounded"),
                Ok(Err(_)) => {} // reset == dropped
                Err(_) => panic!("server did not drop the connection within {deadline:?}"),
            }
        }
        Ok(Err(_)) => {} // connection reset == dropped
        Err(_) => {
            panic!("server did not drop the connection within {deadline:?} (hang/no-timeout)")
        }
    }
}

/// A client that connects and then sends NOTHING must be dropped after the idle
/// timeout — not pinned forever (pre-auth slowloris).
#[tokio::test]
async fn slowloris_silent_connection_is_dropped_after_idle_timeout() {
    let idle = Duration::from_millis(400);
    let (addr, _dir) = start_server(idle, 1024).await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    // Send nothing at all.
    assert_dropped_within(&mut stream, idle * 4).await;
}

/// A client that sends a partial record mark (fewer than 4 bytes) then stalls must
/// be dropped after the idle timeout, not blocked forever in `read_exact`.
#[tokio::test]
async fn partial_record_mark_then_stall_is_dropped() {
    let idle = Duration::from_millis(400);
    let (addr, _dir) = start_server(idle, 1024).await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(&[0x80, 0x00]).await.expect("send 2 bytes"); // half a record mark
    assert_dropped_within(&mut stream, idle * 4).await;
}

/// A client that streams an endless run of zero-length, non-final record-mark
/// fragments (0x00000000) must NOT drive the server's record loop forever — it is
/// bounded by the fragment-progress guard and/or the idle timeout.
#[tokio::test]
async fn zero_length_fragment_flood_is_bounded() {
    let idle = Duration::from_millis(500);
    let (addr, _dir) = start_server(idle, 1024).await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    // Fire a large burst of zero-length non-final fragments. Each is a 4-byte
    // record mark with the "last" bit clear and length 0 — no progress is ever
    // made toward a complete record.
    let zero_mark = [0u8; 4];
    let mut burst = Vec::new();
    for _ in 0..20_000 {
        burst.extend_from_slice(&zero_mark);
    }
    // The write may block once the server stops reading (it dropped us) — bound it.
    let _ = tokio::time::timeout(idle * 4, stream.write_all(&burst)).await;

    assert_dropped_within(&mut stream, idle * 6).await;
}

/// Connections past `max_connections` are refused promptly (dropped) instead of
/// being spawned — a flood of cheap/hung connections cannot exhaust the server.
#[tokio::test]
async fn connections_past_the_cap_are_refused() {
    // Long idle timeout so the held connections stay alive during the test; tiny cap.
    let (addr, _dir) = start_server(Duration::from_secs(30), 3).await;

    // Open and hold `cap` silent connections (each grabs a permit and parks on read).
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(TcpStream::connect(addr).await.expect("connect held"));
    }
    // Give the server time to accept + register all three permits.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // The next connection must be refused — accepted at the OS level, then promptly
    // dropped by the server because the permit pool is exhausted.
    let mut overflow = TcpStream::connect(addr).await.expect("connect overflow");
    assert_dropped_within(&mut overflow, Duration::from_secs(2)).await;

    drop(held);
}
