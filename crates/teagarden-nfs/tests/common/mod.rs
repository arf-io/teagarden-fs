//! A minimal hand-rolled NFSv3 client for the security tests: it speaks the real
//! ONC-RPC/XDR wire protocol over TCP against a live `NfsServer`.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use teagarden_nfs::local_vfs::LocalFsVfs;
use teagarden_nfs::server::{NfsServer, ServerConfig};

pub const MOUNT_PROG: u32 = 100005;
pub const MOUNT_VERS: u32 = 3;
pub const NFS_PROG: u32 = 100003;
pub const NFS_VERS: u32 = 3;
pub const EXPORT: &str = "/teagarden";

pub const NFS3_OK: u32 = 0;
pub const NFS3ERR_STALE: u32 = 70;
pub const NFS3ERR_BADHANDLE: u32 = 10001;

pub fn be(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

pub fn xdr_bytes(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&be(b.len() as u32));
    v.extend_from_slice(b);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

/// An RPC CALL with an AUTH_NULL credential and verifier.
pub fn build_call(xid: u32, prog: u32, vers: u32, proc_num: u32, args: &[u8]) -> Vec<u8> {
    build_call_with_cred(xid, prog, vers, proc_num, &[0u8; 8], args)
}

/// An RPC CALL with a caller-supplied `opaque_auth` credential (flavor + body,
/// already XDR encoded) and an AUTH_NULL verifier.
pub fn build_call_with_cred(
    xid: u32,
    prog: u32,
    vers: u32,
    proc_num: u32,
    cred: &[u8],
    args: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&be(xid));
    msg.extend_from_slice(&be(0)); // CALL
    msg.extend_from_slice(&be(2)); // RPC version 2
    msg.extend_from_slice(&be(prog));
    msg.extend_from_slice(&be(vers));
    msg.extend_from_slice(&be(proc_num));
    msg.extend_from_slice(cred);
    msg.extend_from_slice(&[0u8; 8]); // verifier: AUTH_NULL, empty body
    msg.extend_from_slice(args);
    msg
}

pub fn wrap_record(payload: &[u8]) -> Vec<u8> {
    let mark: u32 = 0x8000_0000 | payload.len() as u32;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&mark.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub async fn read_record(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    loop {
        let mark = stream.read_u32().await?;
        let last = (mark & 0x8000_0000) != 0;
        let frag_len = (mark & 0x7FFF_FFFF) as usize;
        let start = buf.len();
        buf.resize(start + frag_len, 0);
        stream.read_exact(&mut buf[start..]).await?;
        if last {
            break;
        }
    }
    Ok(buf)
}

/// One request/response round trip, bounded so a bug fails instead of hanging.
pub async fn call(stream: &mut TcpStream, msg: Vec<u8>) -> std::io::Result<Vec<u8>> {
    stream.write_all(&wrap_record(&msg)).await?;
    tokio::time::timeout(Duration::from_secs(5), read_record(stream))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no reply"))?
}

/// The u32 at byte `off` of a reply.
pub fn u32_at(reply: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(reply[off..off + 4].try_into().unwrap())
}

/// A running server over a temp export directory.
pub struct Fixture {
    pub addr: std::net::SocketAddr,
    pub dir: TempDir,
}

pub async fn start_server_with(config: impl FnOnce(ServerConfig) -> ServerConfig) -> Fixture {
    let dir = TempDir::new().expect("tempdir");
    let vfs: Arc<dyn teagarden_nfs::vfs::Vfs> = Arc::new(LocalFsVfs::new(dir.path()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();
    let cfg = config(ServerConfig {
        bind: addr,
        allowed_clients: vec![],
        export_path: EXPORT.into(),
        ..Default::default()
    });
    tokio::spawn(async move {
        let _ = NfsServer::new(cfg, vfs).serve_with_listener(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    Fixture { addr, dir }
}

pub async fn start_server() -> Fixture {
    start_server_with(|c| c).await
}

/// MOUNT MNT(EXPORT): the root file handle exactly as the server put it on the wire.
pub async fn mount_root_fh(stream: &mut TcpStream) -> Vec<u8> {
    let reply = call(
        stream,
        build_call(1, MOUNT_PROG, MOUNT_VERS, 1, &xdr_bytes(EXPORT.as_bytes())),
    )
    .await
    .expect("MNT reply");
    assert_eq!(u32_at(&reply, 20), 0, "MNT rpc accepted");
    assert_eq!(u32_at(&reply, 24), 0, "MNT3_OK");
    let fh_len = u32_at(&reply, 28) as usize;
    reply[32..32 + fh_len].to_vec()
}

/// LOOKUP(dir_fh, name): the NFS status and, on success, the object's handle.
pub async fn lookup(stream: &mut TcpStream, dir_fh: &[u8], name: &str) -> (u32, Vec<u8>) {
    let mut args = xdr_bytes(dir_fh);
    args.extend_from_slice(&xdr_bytes(name.as_bytes()));
    let reply = call(stream, build_call(2, NFS_PROG, NFS_VERS, 3, &args))
        .await
        .expect("LOOKUP reply");
    let stat = u32_at(&reply, 24);
    if stat != NFS3_OK {
        return (stat, Vec::new());
    }
    let fh_len = u32_at(&reply, 28) as usize;
    (stat, reply[32..32 + fh_len].to_vec())
}

/// GETATTR(fh): the NFS status.
pub async fn getattr_status(stream: &mut TcpStream, fh: &[u8]) -> u32 {
    let reply = call(stream, build_call(3, NFS_PROG, NFS_VERS, 1, &xdr_bytes(fh)))
        .await
        .expect("GETATTR reply");
    u32_at(&reply, 24)
}

/// READ(fh, offset, count): the NFS status and the data bytes on success.
pub async fn read(stream: &mut TcpStream, fh: &[u8], offset: u64, count: u32) -> (u32, Vec<u8>) {
    let mut args = xdr_bytes(fh);
    args.extend_from_slice(&offset.to_be_bytes());
    args.extend_from_slice(&be(count));
    let reply = call(stream, build_call(4, NFS_PROG, NFS_VERS, 6, &args))
        .await
        .expect("READ reply");
    let stat = u32_at(&reply, 24);
    if stat != NFS3_OK {
        return (stat, Vec::new());
    }
    // stat(4) + post_op_attr(4 + 84) + count(4) + eof(4) + opaque_len(4) + data
    let n = u32_at(&reply, 24 + 4 + 4 + 84 + 4 + 4) as usize;
    let start = 24 + 4 + 4 + 84 + 4 + 4 + 4;
    (stat, reply[start..start + n].to_vec())
}
