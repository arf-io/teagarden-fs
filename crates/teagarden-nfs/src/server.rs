use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tracing::info;

use crate::handle::{HandleError, HandleSealer};
use crate::mount_proto::{self, MOUNT_VERSION};
use crate::nfs_proto::NFS_VERSION;
use crate::vfs::Vfs;

/// NFS server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Address to bind — TCP port 2049 is the standard NFS port.
    /// Use a high port (e.g. 12049) if not running as root.
    pub bind: SocketAddr,
    /// Allowed client IP CIDRs (empty = allow all, use with caution)
    pub allowed_clients: Vec<String>,
    /// Volume display name (used in mount export path)
    pub export_path: String,
    /// Maximum number of concurrent client connections (0 = unlimited). A DoS
    /// backstop: once reached, further connections are refused (dropped) rather
    /// than spawned, so a flood of (cheap, possibly hung) connections cannot
    /// exhaust tasks/fds/memory.
    pub max_connections: usize,
    /// Per-RPC-record idle timeout. A connection that does not deliver a complete
    /// ONC-RPC record within this window is dropped — slowloris / no-progress
    /// protection (a client that connects and sends nothing, trickles bytes, or
    /// streams endless zero-length fragments must not pin a task forever).
    ///
    /// This also bounds how long a connection may sit idle between requests, so the
    /// default is generous: legitimate NFS mounts hold long-lived connections and
    /// reconnect transparently if one is reclaimed, and the connection cap — not this
    /// timeout — is the primary DoS backstop (a slowloris can hold a permit for at
    /// most one timeout window, and there are only `max_connections` permits).
    pub idle_timeout: std::time::Duration,
    /// The one local user allowed to connect from this host.
    ///
    /// A connection whose client socket lives on this machine (any local address,
    /// loopback included) is admitted only when the process that owns that socket
    /// runs as this uid. Without it, `allowed_clients = 127.0.0.1/32` would hand
    /// the volume, which FUSE keeps private to the mounting user, to every other
    /// user on the box. The owner is read from the kernel's socket table
    /// (`/proc/net/tcp{,6}`), not from the AUTH_SYS credential, which the client
    /// chooses. Remote clients cannot be identified this way and are held only by
    /// `allowed_clients`. A loopback client that cannot be identified is refused.
    ///
    /// `None` turns the check off. The default is the uid the server runs as.
    pub allowed_local_uid: Option<u32>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:2049".parse().unwrap(),
            allowed_clients: vec!["127.0.0.1/32".into()],
            export_path: "/teagarden".into(),
            max_connections: 1024,
            idle_timeout: std::time::Duration::from_secs(120),
            // SAFETY: geteuid has no preconditions and cannot fail.
            allowed_local_uid: Some(unsafe { libc::geteuid() }),
        }
    }
}

/// NFSv3 server.
pub struct NfsServer {
    config: ServerConfig,
    vfs: Arc<dyn Vfs>,
    /// Seals every handle this server issues; see [`crate::handle`].
    sealer: Arc<HandleSealer>,
}

impl NfsServer {
    /// Build a server that serves `vfs` under the given `config`.
    pub fn new(config: ServerConfig, vfs: Arc<dyn Vfs>) -> Self {
        Self {
            config,
            vfs,
            sealer: Arc::new(HandleSealer::new()),
        }
    }

    /// Start listening and handle NFS RPC calls.
    ///
    /// Binds two listeners:
    /// - Port `bind.port()`: NFSv3 NFS program (100003)
    /// - Port `bind.port() + 1` (or configurable): MOUNT program (100005)
    pub async fn serve(self) -> anyhow::Result<()> {
        let addr = self.config.bind;
        info!(%addr, export = %self.config.export_path, "NFS server listening");

        let listener = tokio::net::TcpListener::bind(addr).await?;
        self.serve_with_listener(listener).await
    }

    /// Start serving using a pre-bound `TcpListener`.
    ///
    /// This variant is useful in tests where the caller needs to discover the
    /// bound port before starting the server (bind to port 0, then call this).
    pub async fn serve_with_listener(
        self,
        listener: tokio::net::TcpListener,
    ) -> anyhow::Result<()> {
        let addr = listener.local_addr()?;
        info!(%addr, export = %self.config.export_path, "NFS server listening");

        // Connection concurrency cap (DoS backstop): each live connection holds one
        // permit for its lifetime; when the pool is exhausted, new connections are
        // refused (dropped) rather than spawned. `max_connections == 0` = unlimited.
        // Clamp to `MAX_PERMITS` so an over-large config can't panic `Semaphore::new`.
        let max_conns = if self.config.max_connections == 0 {
            tokio::sync::Semaphore::MAX_PERMITS
        } else {
            self.config
                .max_connections
                .min(tokio::sync::Semaphore::MAX_PERMITS)
        };
        let limiter = Arc::new(tokio::sync::Semaphore::new(max_conns));
        // Floor the idle timeout so a misconfigured zero/sub-second value can't drop
        // every connection before it can be served.
        let idle_timeout = self
            .config
            .idle_timeout
            .max(std::time::Duration::from_secs(1));

        loop {
            match listener.accept().await {
                Ok((stream, client_addr)) => {
                    // Enforce allowed_clients CIDR list before spawning a task.
                    if !self.config.allowed_clients.is_empty() {
                        let ip = client_addr.ip();
                        let allowed = self
                            .config
                            .allowed_clients
                            .iter()
                            .any(|cidr| cidr_contains(cidr, ip));
                        if !allowed {
                            tracing::warn!(%client_addr, "NFS connection refused: not in allowed_clients");
                            continue;
                        }
                    }

                    // Acquire a connection permit; if none is free, refuse (drop the
                    // stream) instead of spawning an unbounded task.
                    let permit = match Arc::clone(&limiter).try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            tracing::warn!(%client_addr, "NFS connection refused: max_connections reached");
                            drop(stream);
                            continue;
                        }
                    };

                    tracing::debug!(%client_addr, "NFS connection accepted");
                    let vfs = self.vfs.clone();
                    let sealer = self.sealer.clone();
                    let export_path = self.config.export_path.clone();
                    let allowed_uid = self.config.allowed_local_uid;
                    tokio::spawn(async move {
                        // Hold the permit for the connection's lifetime.
                        let _permit = permit;
                        if let Some(uid) = allowed_uid {
                            if !admit_local_user(&stream, client_addr, uid).await {
                                return;
                            }
                        }
                        if let Err(e) =
                            handle_connection(stream, vfs, sealer, export_path, idle_timeout).await
                        {
                            tracing::warn!(error = %e, %client_addr, "NFS connection error");
                        }
                    });
                }
                Err(e) => {
                    // Back off on accept errors. Under fd exhaustion (EMFILE/ENFILE)
                    // accept() returns immediately without dequeuing a connection, so
                    // re-looping with no delay spins at 100% CPU — sleep briefly so the
                    // loop cannot become a CPU-runaway.
                    tracing::error!(error = %e, "NFS accept error; backing off");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Apply `allowed_local_uid` to a freshly accepted connection. `false` means the
/// connection must be dropped (and has been logged).
async fn admit_local_user(
    stream: &tokio::net::TcpStream,
    client_addr: SocketAddr,
    uid: u32,
) -> bool {
    let Ok(server_addr) = stream.local_addr() else {
        tracing::warn!(%client_addr, "NFS connection refused: no local address");
        return false;
    };
    // Reading /proc is a short blocking read; keep it off the reactor threads.
    let verdict =
        tokio::task::spawn_blocking(move || crate::peer::judge(client_addr, server_addr, uid))
            .await
            .unwrap_or(crate::peer::Verdict::Unknown);
    match verdict {
        crate::peer::Verdict::Admit => true,
        crate::peer::Verdict::WrongUser(owner) => {
            tracing::warn!(%client_addr, owner, allowed = uid, "NFS connection refused: local client runs as another user");
            false
        }
        crate::peer::Verdict::Unknown => {
            tracing::warn!(%client_addr, "NFS connection refused: could not identify the local client (the uid check fails closed; set allowed_local_uid to None to disable it)");
            false
        }
    }
}

// ---------------------------------------------------------------------------
// CIDR access check
// ---------------------------------------------------------------------------

/// Returns true if `addr` falls within the CIDR range (e.g. "192.168.1.0/24").
/// Accepts "0.0.0.0/0" and "::/0" as universal wildcards.
fn cidr_contains(cidr: &str, addr: std::net::IpAddr) -> bool {
    let (net_str, prefix_len) = match cidr.rsplit_once('/') {
        Some(p) => p,
        None => return cidr.parse::<std::net::IpAddr>().ok() == Some(addr),
    };
    let prefix_len: u8 = match prefix_len.parse() {
        Ok(n) => n,
        Err(_) => return false,
    };
    let net_addr: std::net::IpAddr = match net_str.parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    match (net_addr, addr) {
        (std::net::IpAddr::V4(net), std::net::IpAddr::V4(host)) => {
            if prefix_len > 32 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = !0u32 << (32 - prefix_len);
            (u32::from(net) & mask) == (u32::from(host) & mask)
        }
        (std::net::IpAddr::V6(net), std::net::IpAddr::V6(host)) => {
            if prefix_len > 128 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = !0u128 << (128 - prefix_len);
            (u128::from(net) & mask) == (u128::from(host) & mask)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// ONC-RPC record marking (RFC 5531 §11)
// ---------------------------------------------------------------------------

/// Maximum total RPC record size accepted from a client.
/// 32 MiB is generous for any NFSv3 operation; prevents remote memory exhaustion.
const MAX_RPC_RECORD_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of fragments a single RPC record may be split into. A
/// well-behaved client sends one (the server itself writes single-fragment
/// records); this bound fails fast on a hostile client that streams an endless run
/// of zero-length non-final fragments (which never grow the buffer, so the byte cap
/// above never trips) — a no-progress loop guard.
const MAX_RPC_FRAGMENTS: usize = 1024;

/// Read one complete ONC-RPC record from a TCP stream.
///
/// The record may be split across multiple fragments. Each fragment starts
/// with a 4-byte big-endian "record mark":
///   - bit 31 set  → this is the last fragment
///   - bits 30..0  → fragment length in bytes
async fn read_rpc_record(
    stream: &mut tokio::io::BufReader<tokio::net::TcpStream>,
) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut fragments = 0usize;
    loop {
        fragments += 1;
        if fragments > MAX_RPC_FRAGMENTS {
            anyhow::bail!(
                "RPC record exceeded {MAX_RPC_FRAGMENTS} fragments (no-progress / fragment flood)"
            );
        }
        let mark = stream.read_u32().await?;
        let last = (mark & 0x8000_0000) != 0;
        let frag_len = (mark & 0x7FFF_FFFF) as usize;
        if buf.len() + frag_len > MAX_RPC_RECORD_BYTES {
            anyhow::bail!(
                "RPC record too large: {} + {} bytes exceeds {} limit",
                buf.len(),
                frag_len,
                MAX_RPC_RECORD_BYTES
            );
        }
        // Read the body incrementally rather than pre-sizing to the attacker-
        // declared `frag_len`: a 4-byte mark claiming (up to) 32 MiB must NOT commit
        // 32 MiB before any payload byte arrives (a trickle of the body would then
        // pin that memory for a whole idle window, × the connection cap). Grow `buf`
        // only by bytes actually received, in bounded chunks.
        let mut remaining = frag_len;
        let mut chunk = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            stream.read_exact(&mut chunk[..want]).await?;
            buf.extend_from_slice(&chunk[..want]);
            remaining -= want;
        }
        if last {
            break;
        }
    }
    Ok(buf)
}

/// Write one ONC-RPC record as a single last-fragment to a TCP stream.
async fn write_rpc_record(stream: &mut tokio::net::TcpStream, data: &[u8]) -> anyhow::Result<()> {
    let mark: u32 = 0x8000_0000 | data.len() as u32;
    stream.write_u32(mark).await?;
    stream.write_all(data).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// XDR reader / writer — big-endian u32/u64, 4-byte aligned byte strings
// ---------------------------------------------------------------------------

struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
    /// Set to true on any truncated-read attempt; callers check `is_ok()`.
    overflow: bool,
}

impl<'a> XdrReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            overflow: false,
        }
    }

    /// Returns false if any read has gone past the end of the buffer.
    fn is_ok(&self) -> bool {
        !self.overflow
    }

    fn u32(&mut self) -> u32 {
        if self.pos + 4 > self.buf.len() {
            self.overflow = true;
            return 0;
        }
        let b = &self.buf[self.pos..self.pos + 4];
        self.pos += 4;
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }

    #[allow(dead_code)]
    fn u64(&mut self) -> u64 {
        let hi = self.u32() as u64;
        let lo = self.u32() as u64;
        (hi << 32) | lo
    }

    /// Read a variable-length byte array (4-byte length prefix, padded to 4-byte boundary).
    fn bytes(&mut self) -> Vec<u8> {
        let len = self.u32() as usize;
        let padded = (len + 3) & !3;
        if self.pos + len > self.buf.len() {
            self.overflow = true;
            self.pos += padded.min(self.buf.len().saturating_sub(self.pos));
            return Vec::new();
        }
        let data = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += padded.min(self.buf.len() - self.pos);
        data
    }

    /// Read an XDR string (same encoding as bytes).
    fn string(&mut self) -> String {
        String::from_utf8_lossy(&self.bytes()).into_owned()
    }

    /// Skip `n` bytes (used to skip opaque_auth body).
    fn skip(&mut self, n: usize) {
        let padded = (n + 3) & !3;
        if self.pos + padded > self.buf.len() {
            self.overflow = true;
            self.pos = self.buf.len();
        } else {
            self.pos += padded;
        }
    }

    #[allow(dead_code)]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
}

struct XdrWriter {
    buf: Vec<u8>,
}

impl XdrWriter {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    #[allow(dead_code)]
    fn u64(&mut self, v: u64) {
        self.u32((v >> 32) as u32);
        self.u32(v as u32);
    }

    /// Write a variable-length byte array (4-byte length prefix, zero-padded to 4-byte boundary).
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
        let pad = (4 - (b.len() % 4)) % 4;
        for _ in 0..pad {
            self.buf.push(0);
        }
    }

    fn string(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

// ---------------------------------------------------------------------------
// RPC message constants
// ---------------------------------------------------------------------------

const RPC_MSG_CALL: u32 = 0;
const RPC_MSG_REPLY: u32 = 1;

const RPC_VERS: u32 = 2;

// reply_stat
const MSG_ACCEPTED: u32 = 0;
const MSG_DENIED: u32 = 1;

// accept_stat
const SUCCESS: u32 = 0;
const PROG_UNAVAIL: u32 = 1;
const PROG_MISMATCH: u32 = 2;
const PROC_UNAVAIL: u32 = 3;
#[allow(dead_code)]
const GARBAGE_ARGS: u32 = 4;

// reject_stat
const RPC_MISMATCH: u32 = 0;
const RPC_AUTH_ERROR: u32 = 1;

// AUTH_NULL verifier
const AUTH_NULL: u32 = 0;
const AUTH_SYS: u32 = 1;
// auth_stat
const AUTH_BADCRED: u32 = 1;

// Unused: NFS3_OK and NFS3ERR_NOTSUPP are now defined in the nfs dispatch block

// MOUNT status codes
const MNT3_OK: u32 = 0;
#[allow(dead_code)]
const MNT3ERR_ACCES: u32 = 13;

// ---------------------------------------------------------------------------
// RPC dispatch
// ---------------------------------------------------------------------------

/// Build an RPC accepted reply header (MSG_ACCEPTED / SUCCESS).
fn rpc_accepted_reply_header(xid: u32) -> XdrWriter {
    let mut w = XdrWriter::new();
    w.u32(xid);
    w.u32(RPC_MSG_REPLY);
    w.u32(MSG_ACCEPTED);
    // verifier: AUTH_NULL, zero-length body
    w.u32(AUTH_NULL);
    w.u32(0);
    // accept_stat: SUCCESS
    w.u32(SUCCESS);
    w
}

/// Build an RPC accepted reply with PROG_UNAVAIL.
fn rpc_prog_unavail(xid: u32) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.u32(xid);
    w.u32(RPC_MSG_REPLY);
    w.u32(MSG_ACCEPTED);
    w.u32(AUTH_NULL);
    w.u32(0);
    w.u32(PROG_UNAVAIL);
    w.into_vec()
}

/// Build an RPC accepted reply with PROC_UNAVAIL.
fn rpc_proc_unavail(xid: u32) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.u32(xid);
    w.u32(RPC_MSG_REPLY);
    w.u32(MSG_ACCEPTED);
    w.u32(AUTH_NULL);
    w.u32(0);
    w.u32(PROC_UNAVAIL);
    w.into_vec()
}

/// Build an RPC denied reply for RPC version mismatch.
/// MSG_DENIED / AUTH_ERROR reply (RFC 5531 §9).
fn rpc_auth_error_reply(xid: u32, stat: u32) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.u32(xid);
    w.u32(RPC_MSG_REPLY);
    w.u32(MSG_DENIED);
    w.u32(RPC_AUTH_ERROR);
    w.u32(stat);
    w.into_vec()
}

fn rpc_mismatch_reply(xid: u32) -> Vec<u8> {
    let mut w = XdrWriter::new();
    w.u32(xid);
    w.u32(RPC_MSG_REPLY);
    w.u32(MSG_DENIED);
    w.u32(RPC_MISMATCH);
    w.u32(2); // low
    w.u32(2); // high
    w.into_vec()
}

/// Dispatch a single RPC call from the raw XDR bytes.
///
/// Returns the XDR-encoded reply to send back, or an error if the message
/// is fundamentally malformed.
async fn dispatch_rpc(
    payload: &[u8],
    vfs: &Arc<dyn Vfs>,
    sealer: &HandleSealer,
    export_path: &str,
) -> anyhow::Result<Vec<u8>> {
    if payload.len() < 24 {
        anyhow::bail!("RPC message too short: {} bytes", payload.len());
    }

    let mut r = XdrReader::new(payload);

    let xid = r.u32();
    let msg_type = r.u32();

    if msg_type != RPC_MSG_CALL {
        anyhow::bail!("expected RPC CALL (0), got {}", msg_type);
    }

    let rpcvers = r.u32();
    if rpcvers != RPC_VERS {
        return Ok(rpc_mismatch_reply(xid));
    }

    let prog = r.u32();
    let vers = r.u32();
    let proc = r.u32();

    // Skip credentials: opaque_auth = flavor (u32) + body (variable bytes). The
    // body (an AUTH_SYS uid and gids) is chosen by the client, so it is not used
    // to decide anything; only AUTH_NULL and AUTH_SYS are spoken, since there is no
    // Kerberos / RPCSEC_GSS here and silently treating one as AUTH_NULL would let a
    // client believe it had negotiated security it did not get.
    let cred_flavor = r.u32();
    let cred_len = r.u32() as usize;
    r.skip(cred_len);
    if r.is_ok() && cred_flavor != AUTH_NULL && cred_flavor != AUTH_SYS {
        return Ok(rpc_auth_error_reply(xid, AUTH_BADCRED));
    }

    // Skip verifier
    let _verf_flavor = r.u32();
    let verf_len = r.u32() as usize;
    r.skip(verf_len);

    if !r.is_ok() {
        anyhow::bail!("truncated RPC header");
    }
    tracing::debug!(xid, prog, vers, proc, "RPC call");

    match prog {
        p if p == crate::mount_proto::MOUNT_PROGRAM => {
            if vers != MOUNT_VERSION {
                let mut w = XdrWriter::new();
                w.u32(xid);
                w.u32(RPC_MSG_REPLY);
                w.u32(MSG_ACCEPTED);
                w.u32(AUTH_NULL);
                w.u32(0);
                w.u32(PROG_MISMATCH);
                w.u32(MOUNT_VERSION);
                w.u32(MOUNT_VERSION);
                return Ok(w.into_vec());
            }
            dispatch_mount(xid, proc, &mut r, vfs, sealer, export_path).await
        }
        p if p == crate::nfs_proto::NFS_PROGRAM => {
            if vers != NFS_VERSION {
                let mut w = XdrWriter::new();
                w.u32(xid);
                w.u32(RPC_MSG_REPLY);
                w.u32(MSG_ACCEPTED);
                w.u32(AUTH_NULL);
                w.u32(0);
                w.u32(PROG_MISMATCH);
                w.u32(NFS_VERSION);
                w.u32(NFS_VERSION);
                return Ok(w.into_vec());
            }
            dispatch_nfs(xid, proc, &mut r, vfs, sealer).await
        }
        _ => {
            tracing::debug!(prog, "unknown RPC program");
            Ok(rpc_prog_unavail(xid))
        }
    }
}

/// Dispatch MOUNT program procedures.
async fn dispatch_mount(
    xid: u32,
    proc: u32,
    r: &mut XdrReader<'_>,
    vfs: &Arc<dyn Vfs>,
    sealer: &HandleSealer,
    export_path: &str,
) -> anyhow::Result<Vec<u8>> {
    match proc {
        // MOUNTPROC3_NULL — ping, reply with empty body
        0 => {
            let w = rpc_accepted_reply_header(xid);
            Ok(w.into_vec())
        }
        // MOUNTPROC3_MNT — obtain root file handle
        1 => {
            let path = r.string();
            tracing::debug!(%path, "MOUNT MNT request");

            let mut w = rpc_accepted_reply_header(xid);

            match mount_proto::proc_mnt(&path, export_path, vfs).await {
                Ok(result) => {
                    w.u32(MNT3_OK);
                    // fhandle3: variable-length opaque, max 64 bytes
                    w.bytes(&sealer.seal(&result.fh));
                    // auth_flavors array
                    w.u32(result.auth_flavors.len() as u32);
                    for flavor in &result.auth_flavors {
                        w.u32(*flavor);
                    }
                }
                Err(stat) => {
                    w.u32(stat);
                }
            }
            Ok(w.into_vec())
        }
        // MOUNTPROC3_DUMP — list mounted clients
        // INTENTIONAL_STUB: stateless mount protocol; client list is not tracked.
        2 => {
            let mut w = rpc_accepted_reply_header(xid);
            w.u32(0); // no entries (value 0 = end of list)
            Ok(w.into_vec())
        }
        // MOUNTPROC3_UMNT — client unmounts, no reply body needed
        3 => {
            let _path = r.string();
            let w = rpc_accepted_reply_header(xid);
            Ok(w.into_vec())
        }
        // MOUNTPROC3_UMNTALL — unmount all, no reply body
        4 => {
            let w = rpc_accepted_reply_header(xid);
            Ok(w.into_vec())
        }
        // MOUNTPROC3_EXPORT — list exports
        5 => {
            let mut w = rpc_accepted_reply_header(xid);
            // One export entry followed by end-of-list marker
            w.u32(1); // value_follows = TRUE
            w.string(export_path);
            w.u32(0); // no groups (end of group list)
            w.u32(0); // value_follows = FALSE (end of export list)
            Ok(w.into_vec())
        }
        _ => {
            tracing::debug!(proc, "unknown MOUNT procedure");
            Ok(rpc_proc_unavail(xid))
        }
    }
}

// ---------------------------------------------------------------------------
// NFSv3 XDR helpers
// ---------------------------------------------------------------------------

/// NF3 file type values (RFC 1813 §2.5).
const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;
#[allow(dead_code)]
const NF3BLK: u32 = 3;
#[allow(dead_code)]
const NF3CHR: u32 = 4;
const NF3LNK: u32 = 5;
const NF3SOCK: u32 = 6;
const NF3FIFO: u32 = 7;

/// NFSv3 status codes.
const NFS3_OK: u32 = 0;
#[allow(dead_code)]
const NFS3ERR_PERM: u32 = 1;
#[allow(dead_code)]
const NFS3ERR_NOENT: u32 = 2;
#[allow(dead_code)]
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_EXIST: u32 = 17;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_STALE: u32 = 70;
const NFS3ERR_BADHANDLE: u32 = 10001;
#[allow(dead_code)]
const NFS3ERR_SERVERFAULT: u32 = 10006;
const NFS3ERR_NOTSUPP: u32 = 10004;

// RFC 1813 §3.3.4 — ACCESS3 bit masks
const ACCESS3_READ: u32 = 0x0001;
const ACCESS3_LOOKUP: u32 = 0x0002;
const ACCESS3_MODIFY: u32 = 0x0004;
const ACCESS3_EXTEND: u32 = 0x0008;
const ACCESS3_DELETE: u32 = 0x0010;
const ACCESS3_EXECUTE: u32 = 0x0020;

/// Derive the granted ACCESS3 bits from POSIX mode bits and requested mask.
///
/// Uses only owner bits (mode & 0o700).  teagarden runs as the mount owner, so
/// group/other bits are not relevant for single-user local mounts.
fn access3_from_mode(mode: u32, is_dir: bool, requested: u32) -> u32 {
    let readable = (mode & 0o400) != 0;
    let writable = (mode & 0o200) != 0;
    let executable = (mode & 0o100) != 0;

    let mut granted = 0u32;
    if readable && (requested & ACCESS3_READ != 0) {
        granted |= ACCESS3_READ;
    }
    if writable && (requested & ACCESS3_MODIFY != 0) {
        granted |= ACCESS3_MODIFY;
    }
    if writable && (requested & ACCESS3_EXTEND != 0) {
        granted |= ACCESS3_EXTEND;
    }
    if is_dir && readable && (requested & ACCESS3_LOOKUP != 0) {
        granted |= ACCESS3_LOOKUP;
    }
    if is_dir && writable && (requested & ACCESS3_DELETE != 0) {
        granted |= ACCESS3_DELETE;
    }
    if !is_dir && executable && (requested & ACCESS3_EXECUTE != 0) {
        granted |= ACCESS3_EXECUTE;
    }
    granted
}

fn filetype_to_nf3(ft: &crate::vfs::FileType) -> u32 {
    match ft {
        crate::vfs::FileType::Regular => NF3REG,
        crate::vfs::FileType::Directory => NF3DIR,
        crate::vfs::FileType::Symlink => NF3LNK,
        crate::vfs::FileType::Socket => NF3SOCK,
        crate::vfs::FileType::Fifo => NF3FIFO,
        crate::vfs::FileType::BlockDevice => NF3BLK,
        crate::vfs::FileType::CharDevice => NF3CHR,
    }
}

fn nfsstat_from_error(e: &crate::error::NfsError) -> u32 {
    e.stat as u32
}

fn write_nfstime(w: &mut XdrWriter, t: std::time::SystemTime) {
    let dur = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    w.u32(dur.as_secs() as u32);
    w.u32(dur.subsec_nanos());
}

fn write_fattr3(w: &mut XdrWriter, a: &crate::vfs::FileAttr) {
    w.u32(filetype_to_nf3(&a.file_type));
    w.u32(a.mode);
    w.u32(a.nlink);
    w.u32(a.uid);
    w.u32(a.gid);
    w.u64(a.size);
    w.u64(a.used);
    w.u32(a.rdev.0);
    w.u32(a.rdev.1);
    w.u64(a.fsid);
    w.u64(a.fileid);
    write_nfstime(w, a.atime);
    write_nfstime(w, a.mtime);
    write_nfstime(w, a.ctime);
}

/// Encode a file handle for the wire: sealed (see [`crate::handle`]) and sent as
/// a variable-length opaque.
fn write_fh(w: &mut XdrWriter, sealer: &HandleSealer, fh: &crate::vfs::FileHandle) {
    w.bytes(&sealer.seal(fh));
}

/// Read a file handle from XDR and verify it. On failure returns the `nfsstat3`
/// to answer with: `NFS3ERR_BADHANDLE` for a forged, corrupted or wrongly sized
/// handle, `NFS3ERR_STALE` for one issued by another server process.
fn read_fh(r: &mut XdrReader<'_>, sealer: &HandleSealer) -> Result<crate::vfs::FileHandle, u32> {
    let data = r.bytes();
    if !r.is_ok() {
        return Err(NFS3ERR_BADHANDLE);
    }
    sealer.open(&data).map_err(|e| match e {
        HandleError::Malformed => NFS3ERR_BADHANDLE,
        HandleError::Stale => NFS3ERR_STALE,
    })
}

/// Parse `sattr3` (RFC 1813 §2.6): each attribute is a `set_it` boolean (u32)
/// followed by its value only when set. `uid`/`gid` are parsed off the wire but
/// discarded — the gateway does not honor client-driven chown.
fn read_sattr3(r: &mut XdrReader<'_>) -> crate::vfs::SetAttr {
    let mode = if r.u32() != 0 { Some(r.u32()) } else { None };
    if r.u32() != 0 {
        let _uid = r.u32();
    }
    if r.u32() != 0 {
        let _gid = r.u32();
    }
    let size = if r.u32() != 0 { Some(r.u64()) } else { None };
    let atime = read_set_time(r);
    let mtime = read_set_time(r);
    crate::vfs::SetAttr {
        mode,
        size,
        atime,
        mtime,
    }
}

/// Parse a `set_atime`/`set_mtime` field: a `time_how` selector (u32) plus an
/// `nfstime3` (seconds, nanoseconds) only for `SET_TO_CLIENT_TIME`. For
/// `DONT_CHANGE` and `SET_TO_SERVER_TIME` no value follows and we return `None`
/// (the underlying write already stamps server time).
fn read_set_time(r: &mut XdrReader<'_>) -> Option<std::time::SystemTime> {
    const SET_TO_CLIENT_TIME: u32 = 2;
    if r.u32() == SET_TO_CLIENT_TIME {
        let secs = r.u32();
        let nsecs = r.u32();
        Some(std::time::UNIX_EPOCH + std::time::Duration::new(u64::from(secs), nsecs))
    } else {
        None
    }
}

/// Parse and discard `sattrguard3` (`set_it` bool + optional ctime). The
/// ctime-guard optimistic-concurrency check is not enforced by this
/// single-writer gateway.
fn read_sattrguard3(r: &mut XdrReader<'_>) {
    if r.u32() != 0 {
        let _ctime_secs = r.u32();
        let _ctime_nsecs = r.u32();
    }
}

/// Write post_op_attr: TRUE + fattr3 when Some, FALSE when None.
fn write_post_op_attr(w: &mut XdrWriter, attr: Option<&crate::vfs::FileAttr>) {
    match attr {
        Some(a) => {
            w.u32(1);
            write_fattr3(w, a);
        }
        None => w.u32(0),
    }
}

/// Write wcc_data (pre+post): simplify by always sending no-pre + Some-post.
fn write_wcc_data(w: &mut XdrWriter, post: Option<&crate::vfs::FileAttr>) {
    w.u32(0); // pre_op_attr: FALSE
    write_post_op_attr(w, post);
}

/// Write a cookieverf3 (8-byte opaque) — use a fixed verifier for simplicity.
fn write_cookieverf(w: &mut XdrWriter) {
    w.u32(0xdeadbeef);
    w.u32(0xcafebabe);
}

// ---------------------------------------------------------------------------
// Dispatch NFS program procedures
// ---------------------------------------------------------------------------

/// Dispatch NFS program procedures.
async fn dispatch_nfs(
    xid: u32,
    proc: u32,
    r: &mut XdrReader<'_>,
    vfs: &Arc<dyn Vfs>,
    sealer: &HandleSealer,
) -> anyhow::Result<Vec<u8>> {
    match proc {
        // NFSPROC3_NULL
        0 => Ok(rpc_accepted_reply_header(xid).into_vec()),

        // NFSPROC3_GETATTR
        1 => {
            let fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.getattr(&fh).await {
                Ok(attr) => {
                    w.u32(NFS3_OK);
                    write_fattr3(&mut w, &attr);
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_SETATTR — apply mode/size/times (makes the gateway read-write:
        // the Linux client issues SETATTR while creating a file via open(O_CREAT)).
        2 => {
            let fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    write_wcc_data(&mut w, None);
                    return Ok(w.into_vec());
                }
            };
            let new_attr = read_sattr3(r);
            read_sattrguard3(r); // ctime guard: not enforced (single-writer gateway)
                                 // A truncated/malformed SETATTR must NOT apply partially-parsed
                                 // attributes: an over-read yields 0 for the unread field, which for
                                 // `size` would be Some(0) — silently truncating the file to zero on a
                                 // malformed request. Reject before touching the object. (The RPC
                                 // header is_ok-checked earlier; this covers the procedure args.)
            if !r.is_ok() {
                let mut w = rpc_accepted_reply_header(xid);
                w.u32(NFS3ERR_INVAL);
                write_wcc_data(&mut w, None);
                return Ok(w.into_vec());
            }
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.setattr(&fh, &new_attr).await {
                Ok(attr) => {
                    w.u32(NFS3_OK);
                    write_wcc_data(&mut w, Some(&attr));
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    write_wcc_data(&mut w, None);
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_LOOKUP
        3 => {
            let dir_fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let name = r.string();
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.lookup(&dir_fh, &name).await {
                Ok((obj_fh, obj_attr)) => {
                    w.u32(NFS3_OK);
                    write_fh(&mut w, sealer, &obj_fh);
                    write_post_op_attr(&mut w, Some(&obj_attr));
                    // dir_attributes: query getattr for the dir
                    let dir_attr = vfs.getattr(&dir_fh).await.ok();
                    write_post_op_attr(&mut w, dir_attr.as_ref());
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    let dir_attr = vfs.getattr(&dir_fh).await.ok();
                    write_post_op_attr(&mut w, dir_attr.as_ref());
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_ACCESS
        4 => {
            let fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let access_req = r.u32();
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.getattr(&fh).await {
                Ok(attr) => {
                    let is_dir = matches!(attr.file_type, crate::vfs::FileType::Directory);
                    let granted = access3_from_mode(attr.mode, is_dir, access_req);
                    w.u32(NFS3_OK);
                    write_post_op_attr(&mut w, Some(&attr));
                    w.u32(granted);
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    w.u32(0);
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_READLINK — intentionally unsupported (no symlinks in teagarden)
        // INTENTIONAL_STUB: teagarden does not support symlinks through NFS.
        5 => {
            let mut w = rpc_accepted_reply_header(xid);
            w.u32(NFS3ERR_NOTSUPP);
            w.u32(0);
            Ok(w.into_vec())
        }

        // NFSPROC3_READ
        6 => {
            let fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let offset = r.u64();
            // Cap client-supplied count to prevent large single-read buffer allocations.
            const MAX_NFS_READ_BYTES: u32 = 64 * 1024 * 1024; // 64 MiB
            let count = r.u32().min(MAX_NFS_READ_BYTES);
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.read(&fh, offset, count).await {
                Ok((data, eof)) => {
                    let attr = vfs.getattr(&fh).await.ok();
                    w.u32(NFS3_OK);
                    write_post_op_attr(&mut w, attr.as_ref());
                    w.u32(data.len() as u32); // count
                    w.u32(if eof { 1 } else { 0 }); // eof
                    w.bytes(&data);
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    w.u32(0); // no post_op_attr
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_WRITE
        7 => {
            let fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let offset = r.u64();
            let count = r.u32() as usize;
            let _stable = r.u32(); // stable_how (ignored — we always file_sync)
            let raw_data = r.bytes();
            // Clamp to the client-declared count; extra bytes are padding.
            let data = &raw_data[..count.min(raw_data.len())];
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.write(&fh, offset, data).await {
                Ok(written) => {
                    let attr = vfs.getattr(&fh).await.ok();
                    w.u32(NFS3_OK);
                    write_wcc_data(&mut w, attr.as_ref());
                    w.u32(written);
                    w.u32(2); // FILE_SYNC
                              // writeverf3: 8-byte stable verifier
                    w.u32(0x74676372); // "tgcr"
                    w.u32(0x79707466); // "yptf"
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    write_wcc_data(&mut w, None);
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_CREATE
        8 => {
            let dir_fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let name = r.string();
            let create_mode = r.u32(); // UNCHECKED=0, GUARDED=1, EXCLUSIVE=2
                                       // Skip sattr3 (simplified: mode u32, uid/gid/size/atime/mtime all optional)
                                       // Just read until we have enough to proceed.
            let mut w = rpc_accepted_reply_header(xid);
            // GUARDED: fail with NFS3ERR_EXIST if file already exists.
            // EXCLUSIVE: treated as UNCHECKED (createverf3 not tracked).
            if create_mode == 1 && vfs.lookup(&dir_fh, &name).await.is_ok() {
                w.u32(NFS3ERR_EXIST);
                write_wcc_data(&mut w, None);
                return Ok(w.into_vec());
            }
            match vfs.create(&dir_fh, &name, 0o644).await {
                Ok((fh, attr)) => {
                    w.u32(NFS3_OK);
                    w.u32(1); // post_op_fh3: TRUE
                    write_fh(&mut w, sealer, &fh);
                    write_post_op_attr(&mut w, Some(&attr));
                    let dir_attr = vfs.getattr(&dir_fh).await.ok();
                    write_wcc_data(&mut w, dir_attr.as_ref());
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    write_wcc_data(&mut w, None);
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_MKDIR
        9 => {
            let dir_fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let name = r.string();
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.mkdir(&dir_fh, &name, 0o755).await {
                Ok((fh, attr)) => {
                    w.u32(NFS3_OK);
                    w.u32(1); // post_op_fh3: TRUE
                    write_fh(&mut w, sealer, &fh);
                    write_post_op_attr(&mut w, Some(&attr));
                    let dir_attr = vfs.getattr(&dir_fh).await.ok();
                    write_wcc_data(&mut w, dir_attr.as_ref());
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    write_wcc_data(&mut w, None);
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_SYMLINK, NFSPROC3_MKNOD — not supported
        10 | 11 => {
            let mut w = rpc_accepted_reply_header(xid);
            w.u32(NFS3ERR_NOTSUPP);
            write_wcc_data(&mut w, None);
            Ok(w.into_vec())
        }

        // NFSPROC3_REMOVE
        12 => {
            let dir_fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let name = r.string();
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.remove(&dir_fh, &name).await {
                Ok(()) => {
                    w.u32(NFS3_OK);
                    write_wcc_data(&mut w, None);
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    write_wcc_data(&mut w, None);
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_RMDIR
        13 => {
            let dir_fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let name = r.string();
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.remove(&dir_fh, &name).await {
                Ok(()) => {
                    w.u32(NFS3_OK);
                    write_wcc_data(&mut w, None);
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    write_wcc_data(&mut w, None);
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_RENAME
        14 => {
            let from_dir = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let from_name = r.string();
            let to_dir = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let to_name = r.string();
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.rename(&from_dir, &from_name, &to_dir, &to_name).await {
                Ok(()) => {
                    w.u32(NFS3_OK);
                    write_wcc_data(&mut w, None);
                    write_wcc_data(&mut w, None);
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    write_wcc_data(&mut w, None);
                    write_wcc_data(&mut w, None);
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_LINK — not supported
        15 => {
            let mut w = rpc_accepted_reply_header(xid);
            w.u32(NFS3ERR_NOTSUPP);
            w.u32(0); // post_op_attr for file: FALSE
            write_wcc_data(&mut w, None);
            Ok(w.into_vec())
        }

        // NFSPROC3_READDIR
        16 => {
            let dir_fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let cookie = r.u64();
            let _cookieverf = [r.u32(), r.u32()]; // cookieverf3 (ignored)
            let count = r.u32();
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.readdir(&dir_fh, cookie, count).await {
                Ok(entries) => {
                    let dir_attr = vfs.getattr(&dir_fh).await.ok();
                    w.u32(NFS3_OK);
                    write_post_op_attr(&mut w, dir_attr.as_ref());
                    write_cookieverf(&mut w);
                    for entry in &entries {
                        w.u32(1); // value_follows: TRUE
                        w.u64(entry.file_id);
                        w.string(&entry.name);
                        w.u64(entry.cookie);
                    }
                    w.u32(0); // value_follows: FALSE (end of list)
                              // eof: TRUE if we returned all entries
                    w.u32(1);
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    w.u32(0); // post_op_attr: FALSE
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_READDIRPLUS
        17 => {
            let dir_fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let cookie = r.u64();
            let _cookieverf = [r.u32(), r.u32()];
            let _dircount = r.u32();
            let maxcount = r.u32();
            let mut w = rpc_accepted_reply_header(xid);
            match vfs.readdir(&dir_fh, cookie, maxcount).await {
                Ok(entries) => {
                    let dir_attr = vfs.getattr(&dir_fh).await.ok();
                    w.u32(NFS3_OK);
                    write_post_op_attr(&mut w, dir_attr.as_ref());
                    write_cookieverf(&mut w);
                    for entry in &entries {
                        w.u32(1); // value_follows: TRUE
                        w.u64(entry.file_id);
                        w.string(&entry.name);
                        w.u64(entry.cookie);
                        // name_attributes
                        write_post_op_attr(&mut w, entry.attr.as_ref());
                        // name_handle
                        match &entry.fh {
                            Some(fh) => {
                                w.u32(1);
                                write_fh(&mut w, sealer, fh);
                            }
                            None => w.u32(0),
                        }
                    }
                    w.u32(0); // end of list
                    w.u32(1); // eof
                }
                Err(e) => {
                    w.u32(nfsstat_from_error(&e));
                    w.u32(0);
                }
            }
            Ok(w.into_vec())
        }

        // NFSPROC3_FSSTAT
        18 => {
            let _fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let mut w = rpc_accepted_reply_header(xid);
            w.u32(NFS3_OK);
            w.u32(0); // post_op_attr: FALSE
                      // tbytes, fbytes, abytes, tfiles, ffiles, afiles, invarsec
            let tb: u64 = 1 << 40; // 1 TiB total (notional)
            let fb: u64 = 1 << 39; // 512 GiB free
            w.u64(tb);
            w.u64(fb);
            w.u64(fb);
            w.u64(1_000_000); // tfiles
            w.u64(999_000); // ffiles
            w.u64(999_000); // afiles
            w.u32(0); // invarsec
            Ok(w.into_vec())
        }

        // NFSPROC3_FSINFO
        19 => {
            let _fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let mut w = rpc_accepted_reply_header(xid);
            w.u32(NFS3_OK);
            w.u32(0); // post_op_attr: FALSE
            w.u32(512 * 1024); // rtmax
            w.u32(512 * 1024); // rtpref
            w.u32(4096); // rtmult
            w.u32(512 * 1024); // wtmax
            w.u32(512 * 1024); // wtpref
            w.u32(4096); // wtmult
            w.u32(512 * 1024); // dtpref
            w.u64(u64::MAX); // maxfilesize
            w.u32(1);
            w.u32(0); // time_delta (1 second resolution)
                      // properties: HOMOGENEOUS | CANSETTIME
            w.u32(crate::nfs_proto::FSF3_HOMOGENEOUS | crate::nfs_proto::FSF3_CANSETTIME);
            Ok(w.into_vec())
        }

        // NFSPROC3_PATHCONF
        20 => {
            let _fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let mut w = rpc_accepted_reply_header(xid);
            w.u32(NFS3_OK);
            w.u32(0); // post_op_attr: FALSE
            w.u32(u16::MAX as u32); // linkmax
            w.u32(255); // name_max
            w.u32(1); // no_trunc: TRUE
            w.u32(0); // chown_restricted: FALSE
            w.u32(1); // case_insensitive: FALSE → 1 means case-sensitive
            w.u32(1); // case_preserving: TRUE
            Ok(w.into_vec())
        }

        // NFSPROC3_COMMIT — always reply FILE_SYNC (writes are synchronous)
        21 => {
            let _fh = match read_fh(r, sealer) {
                Ok(h) => h,
                Err(fh_stat) => {
                    let mut w = rpc_accepted_reply_header(xid);
                    w.u32(fh_stat);
                    return Ok(w.into_vec());
                }
            };
            let _offset = r.u64();
            let _count = r.u32();
            let mut w = rpc_accepted_reply_header(xid);
            w.u32(NFS3_OK);
            write_wcc_data(&mut w, None);
            // writeverf3
            w.u32(0x74676372);
            w.u32(0x79707466);
            Ok(w.into_vec())
        }

        _ => {
            tracing::debug!(proc, "unknown NFS procedure");
            Ok(rpc_proc_unavail(xid))
        }
    }
}

// ---------------------------------------------------------------------------
// Connection handler
// ---------------------------------------------------------------------------

async fn handle_connection(
    stream: tokio::net::TcpStream,
    vfs: Arc<dyn Vfs>,
    sealer: Arc<HandleSealer>,
    export_path: String,
    idle_timeout: std::time::Duration,
) -> anyhow::Result<()> {
    // Split the stream so we can write while holding the BufReader for reads.
    // We take the inner stream back from the BufReader for writes.
    let mut reader = tokio::io::BufReader::new(stream);

    loop {
        // Bound each record read by the idle timeout: a client that connects and
        // sends nothing, trickles bytes, or floods zero-length fragments cannot pin
        // this task forever.
        let payload = match tokio::time::timeout(idle_timeout, read_rpc_record(&mut reader)).await {
            Err(_elapsed) => {
                tracing::debug!("NFS connection idle-timed-out; dropping");
                return Ok(());
            }
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                // EOF or connection reset is normal when the client disconnects.
                let kind = e
                    .downcast_ref::<std::io::Error>()
                    .map(|io| io.kind())
                    .unwrap_or(std::io::ErrorKind::Other);
                if kind == std::io::ErrorKind::UnexpectedEof
                    || kind == std::io::ErrorKind::ConnectionReset
                {
                    tracing::debug!("NFS client disconnected");
                    return Ok(());
                }
                return Err(e);
            }
        };

        let reply = match dispatch_rpc(&payload, &vfs, &sealer, &export_path).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "RPC dispatch error, dropping connection");
                return Err(e);
            }
        };

        // Bound the reply write by the SAME idle timeout as the read. Otherwise a
        // slow-reader / zero-window client (one that sends a valid request producing
        // a large reply, then stops draining its socket) makes `write_all` block
        // forever once the kernel send buffer fills — pinning this task and its
        // connection permit indefinitely, which would defeat the connection cap (the
        // primary DoS backstop). The permit-hold must be symmetric: read AND write.
        let inner = reader.get_mut();
        match tokio::time::timeout(idle_timeout, write_rpc_record(inner, &reply)).await {
            Err(_elapsed) => {
                tracing::debug!("NFS reply write idle-timed-out; dropping");
                return Ok(());
            }
            Ok(r) => r?,
        }
    }
}

#[cfg(test)]
mod sattr3_tests {
    use super::*;

    const SENTINEL: u32 = 0xDEAD_BEEF;
    const SET_TO_SERVER_TIME: u32 = 1;
    const SET_TO_CLIENT_TIME: u32 = 2;

    /// After `read_sattr3` consumes the sattr3, the very next u32 must be the
    /// sentinel we appended — this proves byte-exact consumption (RFC 1813 §2.6).
    fn parse_with_sentinel(buf: Vec<u8>) -> (crate::vfs::SetAttr, u32) {
        let mut r = XdrReader::new(&buf);
        let attr = read_sattr3(&mut r);
        (attr, r.u32())
    }

    #[test]
    fn read_sattr3_all_fields_set_consumes_exact_bytes() {
        let mut w = XdrWriter::new();
        w.u32(1);
        w.u32(0o640); // mode set
        w.u32(1);
        w.u32(1000); // uid set (discarded)
        w.u32(1);
        w.u32(1000); // gid set (discarded)
        w.u32(1);
        w.u64(4096); // size set
        w.u32(SET_TO_CLIENT_TIME);
        w.u32(111);
        w.u32(222); // atime
        w.u32(SET_TO_CLIENT_TIME);
        w.u32(333);
        w.u32(444); // mtime
        w.u32(SENTINEL);

        let (a, tail) = parse_with_sentinel(w.into_vec());
        assert_eq!(a.mode, Some(0o640));
        assert_eq!(a.size, Some(4096));
        assert_eq!(
            a.atime,
            Some(std::time::UNIX_EPOCH + std::time::Duration::new(111, 222))
        );
        assert_eq!(
            a.mtime,
            Some(std::time::UNIX_EPOCH + std::time::Duration::new(333, 444))
        );
        assert_eq!(tail, SENTINEL, "sattr3 over-/under-read the buffer");
    }

    #[test]
    fn read_sattr3_nothing_set_consumes_six_u32() {
        let mut w = XdrWriter::new();
        for _ in 0..6 {
            w.u32(0); // mode/uid/gid/size unset + atime/mtime DONT_CHANGE
        }
        w.u32(SENTINEL);

        let (a, tail) = parse_with_sentinel(w.into_vec());
        assert_eq!(a.mode, None);
        assert_eq!(a.size, None);
        assert_eq!(a.atime, None);
        assert_eq!(a.mtime, None);
        assert_eq!(tail, SENTINEL);
    }

    #[test]
    fn read_set_time_server_time_consumes_no_value() {
        // SET_TO_SERVER_TIME carries no nfstime3 → parser must not read a value.
        let mut w = XdrWriter::new();
        // mode/uid/gid/size all unset, atime=SERVER_TIME, mtime=SERVER_TIME
        w.u32(0);
        w.u32(0);
        w.u32(0);
        w.u32(0);
        w.u32(SET_TO_SERVER_TIME);
        w.u32(SET_TO_SERVER_TIME);
        w.u32(SENTINEL);

        let (a, tail) = parse_with_sentinel(w.into_vec());
        assert_eq!(a.atime, None, "SERVER_TIME must not set a client value");
        assert_eq!(a.mtime, None);
        assert_eq!(tail, SENTINEL);
    }

    #[test]
    fn truncated_sattr3_after_size_set_it_flags_overflow_not_silent_zero() {
        // Danger case: bytes end right after `size set_it = TRUE`, before the
        // u64 value. The over-read yields size = Some(0) — which would TRUNCATE
        // the file — so the SETATTR handler MUST reject on !is_ok(), never apply it.
        let mut w = XdrWriter::new();
        w.u32(0); // mode unset
        w.u32(0); // uid unset
        w.u32(0); // gid unset
        w.u32(1); // size SET — but no value follows (truncated here)
        let buf = w.into_vec();
        let mut r = XdrReader::new(&buf);
        let a = read_sattr3(&mut r);
        assert_eq!(a.size, Some(0), "over-read fabricates a zero size");
        assert!(
            !r.is_ok(),
            "reader MUST record the overflow so the handler can reject"
        );
    }

    #[test]
    fn read_sattrguard3_consumes_ctime_only_when_set() {
        // guard set → 1 + nfstime3 (2×u32); then a sentinel must follow.
        let mut w = XdrWriter::new();
        w.u32(1);
        w.u32(1_600_000_000);
        w.u32(7);
        w.u32(SENTINEL);
        let buf = w.into_vec();
        let mut r = XdrReader::new(&buf);
        read_sattrguard3(&mut r);
        assert_eq!(r.u32(), SENTINEL, "guard(set) must consume set_it + ctime");

        // guard unset → just the u32 FALSE.
        let mut w = XdrWriter::new();
        w.u32(0);
        w.u32(SENTINEL);
        let buf = w.into_vec();
        let mut r = XdrReader::new(&buf);
        read_sattrguard3(&mut r);
        assert_eq!(r.u32(), SENTINEL, "guard(unset) must consume only set_it");
    }
}
