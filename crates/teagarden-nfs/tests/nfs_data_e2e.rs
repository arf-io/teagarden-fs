#![cfg(target_os = "linux")]

//! Real-application data-path E2E for the NFS server: a hand-rolled NFSv3 client
//! speaks the actual ONC-RPC/NFSv3 wire protocol over TCP against a live server
//! (`MOUNT MNT` -> root fh -> `LOOKUP` -> file fh -> `READ` -> bytes), proving the
//! filesystem data path works end-to-end, not just the framing layer.
//!
//! It also red-teams the write half of the connection loop: a slow-reader client
//! that requests a large reply then stops draining its socket must not pin its
//! connection permit forever (the reply write is bounded by the idle timeout, so
//! the permit is released and a fresh client can be served). That case is RED
//! without the v0.4.9 symmetric write-timeout fix.
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use teagarden_nfs::local_vfs::LocalFsVfs;
use teagarden_nfs::server::{NfsServer, ServerConfig};

const MOUNT_PROG: u32 = 100005;
const MOUNT_VERS: u32 = 3;
const NFS_PROG: u32 = 100003;
const NFS_VERS: u32 = 3;
const EXPORT: &str = "/teagarden";

fn be(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// AUTH_NULL cred + verifier (flavor 0, len 0) × 2.
fn auth_null() -> Vec<u8> {
    vec![0u8; 16]
}

/// XDR variable-length opaque / string: u32 length, bytes, padded to 4.
fn xdr_bytes(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&be(b.len() as u32));
    v.extend_from_slice(b);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

fn build_call(xid: u32, prog: u32, vers: u32, proc_num: u32, args: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&be(xid));
    msg.extend_from_slice(&be(0)); // CALL
    msg.extend_from_slice(&be(2)); // RPC version 2
    msg.extend_from_slice(&be(prog));
    msg.extend_from_slice(&be(vers));
    msg.extend_from_slice(&be(proc_num));
    msg.extend_from_slice(&auth_null());
    msg.extend_from_slice(args);
    msg
}

fn wrap_record(payload: &[u8]) -> Vec<u8> {
    let mark: u32 = 0x8000_0000 | payload.len() as u32;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&mark.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_record(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    loop {
        let mark = stream.read_u32().await.expect("read record mark");
        let last = (mark & 0x8000_0000) != 0;
        let frag_len = (mark & 0x7FFF_FFFF) as usize;
        let start = buf.len();
        buf.resize(start + frag_len, 0);
        stream
            .read_exact(&mut buf[start..])
            .await
            .expect("read record body");
        if last {
            break;
        }
    }
    buf
}

/// One request/response round-trip on `stream`.
async fn call(stream: &mut TcpStream, msg: Vec<u8>) -> Vec<u8> {
    stream.write_all(&wrap_record(&msg)).await.expect("send");
    read_record(stream).await
}

/// accept_stat lives at offset 20 (after xid, REPLY, ACCEPTED, verf flavor+len).
fn accept_stat(reply: &[u8]) -> u32 {
    u32::from_be_bytes(reply[20..24].try_into().unwrap())
}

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
        export_path: EXPORT.into(),
        max_connections,
        idle_timeout,
        ..Default::default()
    };
    tokio::spawn(async move {
        let _ = NfsServer::new(config, vfs)
            .serve_with_listener(listener)
            .await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    (addr, dir)
}

/// MOUNT MNT(EXPORT) -> the 64-byte root file handle.
async fn mount_root_fh(stream: &mut TcpStream) -> Vec<u8> {
    let reply = call(
        stream,
        build_call(1, MOUNT_PROG, MOUNT_VERS, 1, &xdr_bytes(EXPORT.as_bytes())),
    )
    .await;
    assert_eq!(accept_stat(&reply), 0, "MNT rpc accepted");
    let mnt_stat = u32::from_be_bytes(reply[24..28].try_into().unwrap());
    assert_eq!(mnt_stat, 0, "MNT3_OK");
    let fh_len = u32::from_be_bytes(reply[28..32].try_into().unwrap()) as usize;
    reply[32..32 + fh_len].to_vec()
}

/// NFS LOOKUP(dir_fh, name) -> the object's file handle.
async fn lookup_fh(stream: &mut TcpStream, dir_fh: &[u8], name: &str) -> Vec<u8> {
    let mut args = xdr_bytes(dir_fh);
    args.extend_from_slice(&xdr_bytes(name.as_bytes()));
    let reply = call(stream, build_call(2, NFS_PROG, NFS_VERS, 3, &args)).await;
    let nfs_stat = u32::from_be_bytes(reply[24..28].try_into().unwrap());
    assert_eq!(nfs_stat, 0, "LOOKUP NFS3_OK");
    let fh_len = u32::from_be_bytes(reply[28..32].try_into().unwrap()) as usize;
    reply[32..32 + fh_len].to_vec()
}

/// Build an NFS READ(fh, offset, count) call.
fn read_call(fh: &[u8], offset: u64, count: u32) -> Vec<u8> {
    let mut args = xdr_bytes(fh);
    args.extend_from_slice(&offset.to_be_bytes());
    args.extend_from_slice(&be(count));
    build_call(3, NFS_PROG, NFS_VERS, 6, &args)
}

/// Happy path: write a file into the export, then read it back THROUGH the NFS wire
/// protocol and assert the bytes round-trip.
#[tokio::test]
async fn nfs_read_round_trips_file_content_over_the_wire() {
    let (addr, dir) = start_server(Duration::from_secs(120), 1024).await;
    let content = b"the quick brown fox jumps over the lazy dog\n".repeat(64);
    std::fs::write(dir.path().join("hello.txt"), &content).unwrap();

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let root_fh = mount_root_fh(&mut stream).await;
    let file_fh = lookup_fh(&mut stream, &root_fh, "hello.txt").await;

    let reply = call(&mut stream, read_call(&file_fh, 0, content.len() as u32)).await;
    assert_eq!(accept_stat(&reply), 0);
    let nfs_stat = u32::from_be_bytes(reply[24..28].try_into().unwrap());
    assert_eq!(nfs_stat, 0, "READ NFS3_OK");
    // After stat(4): post_op_attr (attr_follows=1 + fattr3=84), count(4), eof(4),
    // opaque_len(4), data.
    let attr_follows = u32::from_be_bytes(reply[28..32].try_into().unwrap());
    assert_eq!(attr_follows, 1, "READ returns post_op_attr");
    let data_start = 32 + 84 + 4 + 4 + 4;
    let data = &reply[data_start..data_start + content.len()];
    assert_eq!(data, &content[..], "file content round-trips over NFS READ");
}

/// Red-team the WRITE half: a client that requests a large reply then stops reading
/// must not pin its connection permit forever. With max_connections=1, after the
/// slow reader's reply write times out (idle_timeout) the permit is released and a
/// fresh client is served. RED without the symmetric write-timeout fix (the permit
/// would be held forever and the second client refused).
#[tokio::test]
async fn slow_reader_large_reply_does_not_pin_the_connection_permit() {
    // Floored idle timeout is 1s; cap of 1 so the slow reader holds the only permit.
    let (addr, dir) = start_server(Duration::from_secs(1), 1).await;

    // A reply large enough to overflow the loopback socket buffers so the server's
    // write_all blocks while the client refuses to drain.
    let big = vec![0xABu8; 16 * 1024 * 1024];
    std::fs::write(dir.path().join("big.bin"), &big).unwrap();

    // Slow reader: mount, look up, fire a 16 MiB READ, then NEVER read the reply.
    let mut slow = TcpStream::connect(addr).await.expect("connect slow");
    let root_fh = mount_root_fh(&mut slow).await;
    let file_fh = lookup_fh(&mut slow, &root_fh, "big.bin").await;
    slow.write_all(&wrap_record(&read_call(&file_fh, 0, big.len() as u32)))
        .await
        .expect("send large READ");
    // Deliberately do not read `slow` — the server's reply write now blocks.

    // Wait past the idle timeout so the write times out and the permit is released.
    tokio::time::sleep(Duration::from_millis(2500)).await;

    // A fresh client must now be served (permit was released). Bound the whole
    // exchange so a regression (permit held forever) FAILS instead of hanging. A
    // refused connection surfaces as EOF/reset (Ok(None)), distinct from a hang.
    let served = tokio::time::timeout(Duration::from_secs(3), async {
        let mut fresh = TcpStream::connect(addr).await.expect("connect fresh");
        fresh
            .write_all(&wrap_record(&build_call(9, MOUNT_PROG, MOUNT_VERS, 0, &[])))
            .await
            .expect("send MOUNT NULL");
        // Read the reply tolerantly: a refused connection yields EOF/reset.
        let mut buf = vec![0u8; 64];
        match fresh.read(&mut buf).await {
            Ok(0) => None,                        // refused (clean EOF)
            Err(_) => None,                       // refused (reset)
            Ok(_n) => Some(accept_stat_at(&buf)), // served — first record holds the header
        }
    })
    .await;

    match served {
        Ok(Some(stat)) => assert_eq!(stat, 0, "fresh client served after permit release"),
        Ok(None) => {
            panic!("permit not released — slow reader pinned the connection (write unbounded)")
        }
        Err(_) => panic!("fresh client hung — connection cap never freed the permit"),
    }

    drop(slow);
}

/// accept_stat from a raw reply that still carries its 4-byte record mark prefix.
fn accept_stat_at(record: &[u8]) -> u32 {
    // [0..4] record mark, then the RPC reply: accept_stat is at offset 4 + 20 = 24.
    u32::from_be_bytes(record[24..28].try_into().unwrap())
}
