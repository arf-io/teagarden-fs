#![cfg(target_os = "linux")]

/// Integration tests for the ONC-RPC framing layer of teagarden-nfs.
///
/// Each test starts a real NFS server bound to a random port, sends a
/// hand-crafted RPC message over TCP, and verifies the reply bytes.
///
/// No Telegram credentials are required — the server is backed by a
/// `LocalFsVfs` pointing at a `tempfile::TempDir`.
use std::sync::Arc;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use teagarden_nfs::local_vfs::LocalFsVfs;
use teagarden_nfs::server::{NfsServer, ServerConfig};

// ---------------------------------------------------------------------------
// ONC-RPC constants (RFC 5531)
// ---------------------------------------------------------------------------

const RPC_CALL: u32 = 0;
const RPC_REPLY: u32 = 1;
const RPC_VERSION: u32 = 2;

// reply_stat
const MSG_ACCEPTED: u32 = 0;
const MSG_DENIED: u32 = 1;

// accept_stat
const SUCCESS: u32 = 0;
const PROG_UNAVAIL: u32 = 1;

// reject_stat
const RPC_MISMATCH: u32 = 0;

// Program / version numbers
const MOUNT_PROG: u32 = 100005;
const MOUNT_VERS: u32 = 3;
const NFS_PROG: u32 = 100003;
const NFS_VERS: u32 = 3;
const UNKNOWN_PROG: u32 = 999999;

// ---------------------------------------------------------------------------
// Helpers — raw ONC-RPC record marshaling
// ---------------------------------------------------------------------------

/// Encode `value` as a big-endian u32.
fn be(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// Build a minimal AUTH_NULL credential / verifier pair (8 bytes each → 16 bytes total).
fn auth_null() -> Vec<u8> {
    let mut v = Vec::new();
    // cred: AUTH_NULL flavor=0, length=0
    v.extend_from_slice(&be(0));
    v.extend_from_slice(&be(0));
    // verf: AUTH_NULL flavor=0, length=0
    v.extend_from_slice(&be(0));
    v.extend_from_slice(&be(0));
    v
}

/// Wrap `payload` in an ONC-RPC record mark (single last-fragment).
fn wrap_record(payload: &[u8]) -> Vec<u8> {
    let mark: u32 = 0x8000_0000 | payload.len() as u32;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&mark.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Build a minimal RPC CALL XDR for program `prog`, version `vers`, procedure `proc_num`.
fn build_call(xid: u32, prog: u32, vers: u32, proc_num: u32) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&be(xid));
    msg.extend_from_slice(&be(RPC_CALL));
    msg.extend_from_slice(&be(RPC_VERSION));
    msg.extend_from_slice(&be(prog));
    msg.extend_from_slice(&be(vers));
    msg.extend_from_slice(&be(proc_num));
    msg.extend_from_slice(&auth_null());
    msg
}

/// Build an RPC CALL with an intentionally wrong RPC version (e.g. 99) to trigger MISMATCH.
fn build_call_bad_rpcvers(xid: u32, prog: u32, vers: u32, proc_num: u32) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&be(xid));
    msg.extend_from_slice(&be(RPC_CALL));
    msg.extend_from_slice(&be(99)); // bad RPC version
    msg.extend_from_slice(&be(prog));
    msg.extend_from_slice(&be(vers));
    msg.extend_from_slice(&be(proc_num));
    msg.extend_from_slice(&auth_null());
    msg
}

/// Read one complete ONC-RPC record from the stream.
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

/// Parse the first four u32 fields of an RPC reply:
/// (xid, msg_type=REPLY, reply_stat, ...)
fn parse_reply_header(buf: &[u8]) -> (u32, u32, u32) {
    assert!(buf.len() >= 12, "reply too short: {} bytes", buf.len());
    let xid = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let msg_type = u32::from_be_bytes(buf[4..8].try_into().unwrap());
    let reply_stat = u32::from_be_bytes(buf[8..12].try_into().unwrap());
    (xid, msg_type, reply_stat)
}

/// For MSG_ACCEPTED replies, read accept_stat (after the 8-byte AUTH_NULL verifier).
/// Layout after reply_stat=0:
///   verifier (AUTH_NULL): 4+4 = 8 bytes
///   accept_stat: 4 bytes
fn parse_accept_stat(buf: &[u8]) -> u32 {
    // offset 12: verifier flavor (4) + verifier length (4) + accept_stat (4)
    assert!(
        buf.len() >= 24,
        "reply too short for accept_stat: {} bytes",
        buf.len()
    );
    u32::from_be_bytes(buf[20..24].try_into().unwrap())
}

/// For MSG_DENIED replies, read reject_stat (immediately after reply_stat).
fn parse_reject_stat(buf: &[u8]) -> u32 {
    assert!(buf.len() >= 16, "reply too short for reject_stat");
    u32::from_be_bytes(buf[12..16].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Server fixture
// ---------------------------------------------------------------------------

/// Start a full NfsServer on a random port and return the bound `SocketAddr`.
///
/// Uses `serve_with_listener` so the OS-assigned port is known before the
/// server starts. The server runs in a background tokio task for the duration
/// of the test. A `TempDir`-backed `LocalFsVfs` provides the filesystem —
/// no Telegram credentials are required.
async fn start_full_server() -> (std::net::SocketAddr, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    let vfs: Arc<dyn teagarden_nfs::vfs::Vfs> = Arc::new(LocalFsVfs::new(dir.path()));

    // Bind to port 0 — the OS assigns a free port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local_addr");

    let config = ServerConfig {
        bind: addr,
        allowed_clients: vec![],
        export_path: "/teagarden".into(),
        ..Default::default()
    };

    let server = NfsServer::new(config, vfs);

    // Hand the already-bound listener to the server so it doesn't re-bind.
    tokio::spawn(async move {
        let _ = server.serve_with_listener(listener).await;
    });

    // Brief pause to ensure the spawn is scheduled and the accept loop starts.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    (addr, dir)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// MOUNT NULL procedure (proc=0) — server must reply with an empty body.
#[tokio::test]
async fn mount_null_returns_success_with_empty_body() {
    let (addr, _dir) = start_full_server().await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    let call = build_call(0xAABB_CCDD, MOUNT_PROG, MOUNT_VERS, 0);
    stream.write_all(&wrap_record(&call)).await.expect("send");

    let reply = read_record(&mut stream).await;
    let (xid, msg_type, reply_stat) = parse_reply_header(&reply);

    assert_eq!(xid, 0xAABB_CCDD, "xid echoed");
    assert_eq!(msg_type, RPC_REPLY);
    assert_eq!(reply_stat, MSG_ACCEPTED);

    let accept_stat = parse_accept_stat(&reply);
    assert_eq!(accept_stat, SUCCESS, "MOUNT NULL must reply SUCCESS");
}

/// NFS NULL procedure (proc=0) — server must reply with an empty body.
#[tokio::test]
async fn nfs_null_returns_success_with_empty_body() {
    let (addr, _dir) = start_full_server().await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    let call = build_call(0x1234_5678, NFS_PROG, NFS_VERS, 0);
    stream.write_all(&wrap_record(&call)).await.expect("send");

    let reply = read_record(&mut stream).await;
    let (xid, msg_type, reply_stat) = parse_reply_header(&reply);

    assert_eq!(xid, 0x1234_5678, "xid echoed");
    assert_eq!(msg_type, RPC_REPLY);
    assert_eq!(reply_stat, MSG_ACCEPTED);

    let accept_stat = parse_accept_stat(&reply);
    assert_eq!(accept_stat, SUCCESS, "NFS NULL must reply SUCCESS");
}

/// Unknown program — server must reply PROG_UNAVAIL.
#[tokio::test]
async fn unknown_program_returns_prog_unavail() {
    let (addr, _dir) = start_full_server().await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    let call = build_call(0xDEAD_BEEF, UNKNOWN_PROG, 1, 0);
    stream.write_all(&wrap_record(&call)).await.expect("send");

    let reply = read_record(&mut stream).await;
    let (xid, msg_type, reply_stat) = parse_reply_header(&reply);

    assert_eq!(xid, 0xDEAD_BEEF, "xid echoed");
    assert_eq!(msg_type, RPC_REPLY);
    assert_eq!(reply_stat, MSG_ACCEPTED);

    let accept_stat = parse_accept_stat(&reply);
    assert_eq!(
        accept_stat, PROG_UNAVAIL,
        "unknown program must yield PROG_UNAVAIL"
    );
}

/// Wrong RPC version (e.g. 99) — server must reply MSG_DENIED / RPC_MISMATCH.
#[tokio::test]
async fn wrong_rpc_version_returns_mismatch() {
    let (addr, _dir) = start_full_server().await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    let call = build_call_bad_rpcvers(0xCAFE_BABE, NFS_PROG, NFS_VERS, 0);
    stream.write_all(&wrap_record(&call)).await.expect("send");

    let reply = read_record(&mut stream).await;
    let (xid, msg_type, reply_stat) = parse_reply_header(&reply);

    assert_eq!(xid, 0xCAFE_BABE, "xid echoed");
    assert_eq!(msg_type, RPC_REPLY);
    assert_eq!(reply_stat, MSG_DENIED);

    let reject_stat = parse_reject_stat(&reply);
    assert_eq!(
        reject_stat, RPC_MISMATCH,
        "bad RPC version must yield RPC_MISMATCH"
    );
}

/// XID is echoed back exactly in the reply.
#[tokio::test]
async fn xid_is_echoed_in_reply() {
    let (addr, _dir) = start_full_server().await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    let xid: u32 = 0xFEED_F00D;
    let call = build_call(xid, NFS_PROG, NFS_VERS, 0);
    stream.write_all(&wrap_record(&call)).await.expect("send");

    let reply = read_record(&mut stream).await;
    let echoed_xid = u32::from_be_bytes(reply[0..4].try_into().unwrap());
    assert_eq!(echoed_xid, xid);
}

/// Server can handle multiple sequential calls on the same connection.
#[tokio::test]
async fn multiple_calls_on_same_connection() {
    let (addr, _dir) = start_full_server().await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    for xid in [0x0001u32, 0x0002, 0x0003] {
        let call = build_call(xid, NFS_PROG, NFS_VERS, 0);
        stream.write_all(&wrap_record(&call)).await.expect("send");
        let reply = read_record(&mut stream).await;
        let echoed_xid = u32::from_be_bytes(reply[0..4].try_into().unwrap());
        assert_eq!(echoed_xid, xid, "xid {xid} echoed on sequential call");
    }
}

/// MOUNT EXPORT procedure (proc=5) must reply with at least one export entry.
#[tokio::test]
async fn mount_export_returns_export_list() {
    let (addr, _dir) = start_full_server().await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    let call = build_call(0xABCD_1234, MOUNT_PROG, MOUNT_VERS, 5);
    stream.write_all(&wrap_record(&call)).await.expect("send");

    let reply = read_record(&mut stream).await;
    let (_, _, reply_stat) = parse_reply_header(&reply);
    assert_eq!(reply_stat, MSG_ACCEPTED);
    let accept_stat = parse_accept_stat(&reply);
    assert_eq!(accept_stat, SUCCESS, "EXPORT must reply SUCCESS");

    // After the accept header (24 bytes), the value_follows=TRUE indicator must be 1.
    assert!(reply.len() >= 28, "export reply too short");
    let value_follows = u32::from_be_bytes(reply[24..28].try_into().unwrap());
    assert_eq!(value_follows, 1, "export list must have at least one entry");
}

/// Wrong MOUNT program version triggers PROG_MISMATCH (accept_stat=2).
#[tokio::test]
async fn wrong_mount_version_returns_prog_mismatch() {
    let (addr, _dir) = start_full_server().await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    // Use MOUNT program with version 99 (should be 3).
    let call = build_call(0x1111_2222, MOUNT_PROG, 99, 0);
    stream.write_all(&wrap_record(&call)).await.expect("send");

    let reply = read_record(&mut stream).await;
    let (_, msg_type, reply_stat) = parse_reply_header(&reply);
    assert_eq!(msg_type, RPC_REPLY);
    assert_eq!(reply_stat, MSG_ACCEPTED);

    let accept_stat = parse_accept_stat(&reply);
    // accept_stat=2 is PROG_MISMATCH
    assert_eq!(
        accept_stat, 2,
        "wrong program version must yield PROG_MISMATCH(2)"
    );
}
