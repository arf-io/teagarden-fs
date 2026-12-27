/// iSCSI TCP server — RFC 7143.
///
/// Implements:
///   - `IscsiTarget` — TCP listener + session handler, generic over the shared
///     `teagarden_blockdev::BlockDevice` storage seam
///
/// Each accepted TCP connection is serviced by a dedicated Tokio task.  All
/// BlockDevice calls are dispatched through `spawn_blocking` so that sync
/// storage never stalls the async runtime.
use std::sync::Arc;

use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, error, info, warn};

use crate::chap::ChapCredential;
use crate::config::IscsiConfig;
use crate::pdu::{self, opcode};
use crate::scsi::ScsiCommand;

// ---------------------------------------------------------------------------
// Block size constant (matches block.rs)
// ---------------------------------------------------------------------------

/// Logical block size (bytes) advertised to initiators; matches
/// `block::ISCSI_BLOCK_SIZE`.
pub const BLOCK_SIZE: u32 = 4096;
/// Maximum blocks per READ(10) command — caps single-command allocation at 64 MiB.
const MAX_READ_BLOCKS: u32 = 16 * 1024;
/// Maximum blocks per WRITE(10) command — caps single-command allocation at 64 MiB.
const MAX_WRITE_BLOCKS: u32 = 16 * 1024;
/// Maximum blocks per WRITE SAME(10) command — caps zero-fill allocation at 64 MiB.
const MAX_WRITE_SAME_BLOCKS: u32 = 16 * 1024;
/// Negotiated MaxRecvDataSegmentLength (256 KiB). A single PDU data segment may
/// not exceed this; it also bounds how Data-In responses are segmented. Any
/// inbound PDU advertising a larger data segment is a protocol violation and is
/// rejected before allocation to prevent a pre-auth memory-exhaustion DoS.
const MAX_RECV_DATA_SEGMENT_LEN: usize = 262144;

// ---------------------------------------------------------------------------
// BlockDevice trait (moved to the shared `teagarden-blockdev` crate)
// ---------------------------------------------------------------------------

// The storage-back-end seam now lives in `teagarden-blockdev` so the iSCSI and
// NBD front-ends and the `teagarden-dev` back-end all share one trait. Re-exported
// here so existing `teagarden_iscsi::server::BlockDevice` paths keep resolving.
// The in-memory `MemBlockDevice` test double moved there too (behind its
// `test-util` feature; the iSCSI tests pull it in as a dev-dependency).
pub use teagarden_blockdev::BlockDevice;

// ---------------------------------------------------------------------------
// IscsiTarget
// ---------------------------------------------------------------------------

/// An iSCSI target that listens for TCP connections on the address specified
/// in `IscsiConfig`.
pub struct IscsiTarget<D: BlockDevice> {
    config: IscsiConfig,
    device: Arc<D>,
    target_iqn: String,
}

impl<D: BlockDevice> IscsiTarget<D> {
    /// Create a new target.
    pub fn new(config: IscsiConfig, device: Arc<D>, target_iqn: String) -> Self {
        Self {
            config,
            device,
            target_iqn,
        }
    }

    /// Bind the TCP socket and accept connections indefinitely.
    ///
    /// Each accepted connection is handed off to a new Tokio task; errors
    /// inside individual sessions are logged but do not shut down the target.
    pub async fn run(&self) -> anyhow::Result<()> {
        let listener = TcpListener::bind(self.config.bind)
            .await
            .with_context(|| format!("bind {}", self.config.bind))?;
        self.serve_with_listener(listener).await
    }

    /// Accept connections on a pre-bound listener. Useful in tests, which bind to
    /// port 0 to discover the OS-assigned port before serving.
    pub async fn serve_with_listener(&self, listener: TcpListener) -> anyhow::Result<()> {
        info!(
            "iSCSI target {} listening on {}",
            self.target_iqn, self.config.bind
        );

        // Connection concurrency cap (DoS backstop): each live session holds one
        // permit for its lifetime; when the pool is exhausted, new connections are
        // refused (dropped) rather than spawned. `max_connections == 0` = unlimited.
        let max_conns = if self.config.max_connections == 0 {
            tokio::sync::Semaphore::MAX_PERMITS
        } else {
            self.config
                .max_connections
                .min(tokio::sync::Semaphore::MAX_PERMITS)
        };
        let limiter = Arc::new(tokio::sync::Semaphore::new(max_conns));

        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    // Back off on accept errors rather than tearing down the target
                    // (the old `?`) or spinning at 100% CPU under fd exhaustion
                    // (EMFILE/ENFILE return immediately without dequeuing).
                    error!("iSCSI accept error; backing off: {e:#}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };

            // Refuse if the connection pool is exhausted (drop the stream) instead
            // of spawning an unbounded task.
            let permit = match Arc::clone(&limiter).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    // Back off + log at debug: when the cap is full there is nothing
                    // to serve, so a brief sleep both prevents this refuse branch from
                    // busy-spinning at 100% CPU under a sustained connect flood and
                    // avoids one warn! per refused connection (log amplification).
                    tracing::debug!(%peer_addr, "iSCSI connection refused: max_connections reached");
                    drop(stream);
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };

            info!("iSCSI: accepted connection from {peer_addr}");

            let device = Arc::clone(&self.device);
            let config = self.config.clone();
            let iqn = self.target_iqn.clone();

            tokio::spawn(async move {
                // Hold the permit for the session's lifetime.
                let _permit = permit;
                if let Err(e) =
                    run_session(stream, peer_addr.to_string(), config, device, iqn).await
                {
                    error!("iSCSI session error from {peer_addr}: {e:#}");
                }
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Session state
// ---------------------------------------------------------------------------

/// Per-session mutable state shared by all the handlers within a single
/// TCP connection lifetime.
struct Session<D: BlockDevice> {
    device: Arc<D>,
    config: IscsiConfig,
    target_iqn: String,
    peer_ip: String,

    // iSCSI sequence numbers
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,

    // Login state
    tsih: u16,
    initiator_name: String,

    // CHAP state — populated when CHAP is required for this initiator
    chap_credentials: Option<ChapCredential>,
    chap_required: bool,
    chap_challenge: Option<[u8; 16]>,
    chap_id: u8,
    chap_authenticated: bool,

    /// True when the matched InitiatorEntry has AccessMode::ReadOnly.
    read_only: bool,
}

impl<D: BlockDevice> Session<D> {
    fn new(device: Arc<D>, config: IscsiConfig, target_iqn: String, peer_ip: String) -> Self {
        Self {
            device,
            config,
            target_iqn,
            peer_ip,
            stat_sn: 1,
            exp_cmd_sn: 0,
            max_cmd_sn: 4,
            tsih: 1,
            initiator_name: String::new(),
            chap_credentials: None,
            chap_required: false,
            chap_challenge: None,
            chap_id: 0,
            chap_authenticated: false,
            read_only: false,
        }
    }

    fn next_stat_sn(&mut self) -> u32 {
        let sn = self.stat_sn;
        self.stat_sn = self.stat_sn.wrapping_add(1);
        sn
    }

    /// Write one PDU to the initiator, bounded by the idle timeout. Every PDU the
    /// server emits (a status/response PDU, an R2T, or a Data-In segment) is at most
    /// the negotiated MaxRecvDataSegmentLength, so the idle timeout drops a stalled
    /// or zero-window reader — which would otherwise block `write_all` forever and
    /// pin this session's connection permit, defeating the connection cap — without
    /// false-aborting a legitimate reader that keeps draining.
    async fn write_pdu(&self, stream: &mut TcpStream, bytes: &[u8]) -> anyhow::Result<()> {
        match tokio::time::timeout(self.config.idle_timeout(), stream.write_all(bytes)).await {
            Ok(r) => r.context("write PDU"),
            Err(_) => anyhow::bail!("iSCSI PDU write idle-timed-out (slow/stalled reader)"),
        }
    }
}

// ---------------------------------------------------------------------------
// Top-level session driver
// ---------------------------------------------------------------------------

async fn run_session<D: BlockDevice>(
    mut stream: TcpStream,
    peer_addr: String,
    config: IscsiConfig,
    device: Arc<D>,
    target_iqn: String,
) -> anyhow::Result<()> {
    let mut session = Session::new(device, config, target_iqn, peer_addr.clone());

    // ---- Login phase -------------------------------------------------------
    // Keep processing Login Request PDUs until transit to full-feature phase.
    let mut in_full_feature = false;

    while !in_full_feature {
        let (bhs_bytes, _ahs, data) = read_pdu(&mut stream, session.config.idle_timeout()).await?;
        let bhs = pdu::Bhs::from_bytes(&bhs_bytes);

        match bhs.opcode() {
            opcode::LOGIN_REQ => {
                in_full_feature =
                    handle_login(&mut stream, &mut session, &bhs_bytes, &data).await?;
            }
            other => {
                warn!("iSCSI: expected LOGIN_REQ during login phase, got opcode {other:#04x}");
                return Ok(());
            }
        }
    }

    info!(
        "iSCSI: {peer_addr} entered full-feature phase as '{}'",
        session.initiator_name
    );

    // ---- Full-feature phase ------------------------------------------------
    // Per-PDU bounding gives true idle semantics: every read is bounded by read_pdu's
    // idle timeout, and every WRITE is bounded inside the handlers by
    // `session.write_pdu` (each PDU — incl. a Data-In segment — is ≤ the negotiated
    // MaxRecvDataSegmentLength, so a per-write idle timeout drops a stalled reader
    // without false-aborting a legitimate large multi-PDU transfer that keeps making
    // progress).
    loop {
        let (bhs_bytes, _ahs, data) = read_pdu(&mut stream, session.config.idle_timeout()).await?;
        let bhs = pdu::Bhs::from_bytes(&bhs_bytes);

        match bhs.opcode() {
            opcode::SCSI_CMD => {
                handle_scsi_command(&mut stream, &mut session, &bhs_bytes, &data).await?;
            }
            opcode::SCSI_DATA_OUT => {
                // The server issues exactly one R2T per write and reads the Data-Out
                // immediately in handle_write10, so a stray Data-Out here means the
                // session is out of sync. Log and ignore.
                warn!("iSCSI: unexpected SCSI_DATA_OUT in full-feature dispatch — ignoring");
            }
            opcode::NOP_OUT => {
                handle_nop_out(&mut stream, &mut session, &bhs_bytes).await?;
            }
            opcode::LOGOUT_REQ => {
                handle_logout(&mut stream, &mut session, &bhs_bytes).await?;
                return Ok(());
            }
            other => {
                warn!("iSCSI: unhandled opcode {other:#04x}, ignoring PDU");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PDU reader
// ---------------------------------------------------------------------------

/// Read one complete iSCSI PDU from the stream.
///
/// Returns `(bhs_bytes, ahs_bytes, data_segment)`.  The data segment is
/// de-padded (padding bytes are consumed but not returned).
/// Read one iSCSI PDU, bounded by `idle_timeout`. A client that connects and sends
/// nothing, trickles a partial BHS, or stalls mid-PDU cannot pin the session task
/// forever — the timeout fires and the read fails (the caller drops the session).
/// This applies from the very first login PDU, BEFORE authentication.
async fn read_pdu(
    stream: &mut TcpStream,
    idle_timeout: std::time::Duration,
) -> anyhow::Result<([u8; 48], Vec<u8>, Vec<u8>)> {
    match tokio::time::timeout(idle_timeout, read_pdu_inner(stream)).await {
        Ok(r) => r,
        Err(_) => anyhow::bail!("iSCSI PDU read idle-timed-out"),
    }
}

async fn read_pdu_inner(stream: &mut TcpStream) -> anyhow::Result<([u8; 48], Vec<u8>, Vec<u8>)> {
    // Read 48-byte BHS
    let mut bhs_buf = [0u8; 48];
    stream.read_exact(&mut bhs_buf).await.context("read BHS")?;

    let bhs = pdu::Bhs::from_bytes(&bhs_buf);

    // Read AHS (ahs_len is in 4-byte units)
    let ahs_bytes_len = bhs.ahs_len() * 4;
    let mut ahs = vec![0u8; ahs_bytes_len];
    if ahs_bytes_len > 0 {
        stream.read_exact(&mut ahs).await.context("read AHS")?;
    }

    // Read data segment (padded to 4-byte boundary).
    // SECURITY: reject any PDU whose data segment exceeds the negotiated
    // MaxRecvDataSegmentLength *before* allocating, so an unauthenticated peer
    // cannot force up to a 16 MiB allocation per PDU across many connections.
    let data_len = bhs.data_len();
    if data_len > MAX_RECV_DATA_SEGMENT_LEN {
        anyhow::bail!(
            "PDU data segment {data_len} exceeds MaxRecvDataSegmentLength {MAX_RECV_DATA_SEGMENT_LEN}"
        );
    }
    let padded_len = data_len + pad_to_4(data_len);
    let mut padded_data = vec![0u8; padded_len];
    if padded_len > 0 {
        stream
            .read_exact(&mut padded_data)
            .await
            .context("read data segment")?;
    }
    let data = padded_data[..data_len].to_vec();

    Ok((bhs_buf, ahs, data))
}

#[inline]
fn pad_to_4(len: usize) -> usize {
    let rem = len % 4;
    if rem == 0 {
        0
    } else {
        4 - rem
    }
}

// ---------------------------------------------------------------------------
// Login handler
// ---------------------------------------------------------------------------

/// Handle one Login Request PDU.
///
/// Returns `true` when the session has transited to full-feature phase.
async fn handle_login<D: BlockDevice>(
    stream: &mut TcpStream,
    session: &mut Session<D>,
    bhs_bytes: &[u8; 48],
    data: &[u8],
) -> anyhow::Result<bool> {
    // RFC 7143 §11.12 — Login Request BHS layout
    //   byte  0: I|0|LOGIN_REQ
    //   byte  1: T|C|x|x|CSG|NSG
    //   bytes 8-13: ISID
    //   bytes 14-15: TSIH
    //   bytes 16-19: ITT
    //   bytes 20-21: CID
    //   bytes 22-23: reserved
    //   bytes 24-27: CmdSN
    //   bytes 28-31: ExpStatSN

    let flags = bhs_bytes[1];
    let transit_req = (flags & 0x80) != 0;
    let csg = (flags >> 2) & 0x03;
    let nsg = flags & 0x03;

    let isid: [u8; 6] = bhs_bytes[8..14].try_into().unwrap();
    let tsih = u16::from_be_bytes([bhs_bytes[14], bhs_bytes[15]]);
    let itt = u32::from_be_bytes([bhs_bytes[16], bhs_bytes[17], bhs_bytes[18], bhs_bytes[19]]);

    let cmd_sn = u32::from_be_bytes([bhs_bytes[24], bhs_bytes[25], bhs_bytes[26], bhs_bytes[27]]);

    // Update expected command SN from initiator
    session.exp_cmd_sn = cmd_sn.wrapping_add(1);

    let params = pdu::parse_text_params(data);
    debug!("iSCSI: login params: {params:?}");

    // ---- Stage 0 (Security Negotiation) ----------------------------------------
    if csg == 0 {
        // Validate InitiatorName and look up CHAP requirements on first visit.
        // Reject immediately if the first stage-0 PDU omits InitiatorName —
        // without it we cannot perform an allowlist check.
        if !params.contains_key("InitiatorName") && session.initiator_name.is_empty() {
            let rsp = pdu::build_login_response(
                false,
                0,
                0,
                isid,
                tsih,
                itt,
                session.next_stat_sn(),
                session.exp_cmd_sn,
                session.max_cmd_sn,
                0x02,
                0x01, // initiator error / auth failure
                &[],
            );
            session.write_pdu(stream, &rsp).await?;
            return Err(anyhow::anyhow!(
                "login PDU missing InitiatorName from {}",
                session.peer_ip
            ));
        }
        if let Some(name) = params.get("InitiatorName") {
            session.initiator_name = name.clone();
            match session.config.find_entry(name, &session.peer_ip) {
                None => {
                    let rsp = pdu::build_login_response(
                        false,
                        0,
                        0,
                        isid,
                        tsih,
                        itt,
                        session.next_stat_sn(),
                        session.exp_cmd_sn,
                        session.max_cmd_sn,
                        0x02,
                        0x02, // initiator error / not allowed
                        &[],
                    );
                    session.write_pdu(stream, &rsp).await?;
                    return Err(anyhow::anyhow!(
                        "initiator '{}' not allowed from {}",
                        name,
                        session.peer_ip
                    ));
                }
                Some(entry) => {
                    use crate::config::{AccessMode, ChapMode};
                    session.chap_required = entry.chap == ChapMode::Required;
                    session.chap_credentials = entry.credentials.clone();
                    session.read_only = entry.access == AccessMode::ReadOnly;
                }
            }
        }

        // If this PDU is a CHAP response (contains CHAP_R), verify it.
        if let Some(chap_r_hex) = params.get("CHAP_R") {
            let creds = match &session.chap_credentials {
                Some(c) => c.clone(),
                None => {
                    let rsp = pdu::build_login_response(
                        false,
                        0,
                        0,
                        isid,
                        tsih,
                        itt,
                        session.next_stat_sn(),
                        session.exp_cmd_sn,
                        session.max_cmd_sn,
                        0x02,
                        0x01, // auth failure
                        &[],
                    );
                    session.write_pdu(stream, &rsp).await?;
                    return Err(anyhow::anyhow!(
                        "CHAP response received but no credentials configured"
                    ));
                }
            };
            let challenge = match session.chap_challenge {
                Some(c) => c,
                None => {
                    return Err(anyhow::anyhow!("CHAP response before challenge was sent"));
                }
            };
            // Parse hex response
            let response_bytes: Vec<u8> = chap_r_hex
                .trim_start_matches("0x")
                .trim_start_matches("0X")
                .as_bytes()
                .chunks(2)
                .filter_map(|pair| {
                    let s = std::str::from_utf8(pair).ok()?;
                    u8::from_str_radix(s, 16).ok()
                })
                .collect();
            if response_bytes.len() != 16 {
                let rsp = pdu::build_login_response(
                    false,
                    0,
                    0,
                    isid,
                    tsih,
                    itt,
                    session.next_stat_sn(),
                    session.exp_cmd_sn,
                    session.max_cmd_sn,
                    0x02,
                    0x01,
                    &[],
                );
                session.write_pdu(stream, &rsp).await?;
                return Err(anyhow::anyhow!("CHAP response wrong length"));
            }
            let resp_arr: [u8; 16] = response_bytes.try_into().unwrap();
            if !crate::chap::verify_chap_response(
                session.chap_id,
                &creds.initiator_secret,
                &challenge,
                &resp_arr,
            ) {
                let rsp = pdu::build_login_response(
                    false,
                    0,
                    0,
                    isid,
                    tsih,
                    itt,
                    session.next_stat_sn(),
                    session.exp_cmd_sn,
                    session.max_cmd_sn,
                    0x02,
                    0x01, // auth failure
                    &[],
                );
                session.write_pdu(stream, &rsp).await?;
                return Err(anyhow::anyhow!(
                    "CHAP authentication failed for '{}'",
                    session.initiator_name
                ));
            }
            session.chap_authenticated = true;
            info!(
                "iSCSI: CHAP authentication successful for '{}'",
                session.initiator_name
            );
            // Transit to stage 1 (or stay if not requested)
            let (resp_transit, resp_nsg) = if transit_req && nsg == 1 {
                (true, 1u8)
            } else {
                (false, 0u8)
            };
            let rsp = pdu::build_login_response(
                resp_transit,
                0,
                resp_nsg,
                isid,
                session.tsih,
                itt,
                session.next_stat_sn(),
                session.exp_cmd_sn,
                session.max_cmd_sn,
                0,
                0,
                &[],
            );
            session.write_pdu(stream, &rsp).await?;
            return Ok(false);
        }

        // No CHAP response yet — decide which auth method to advertise.
        if session.chap_required {
            // Generate a cryptographically-secure 16-byte challenge.
            let mut challenge = [0u8; 16];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut challenge);
            let mut id_buf = [0u8; 1];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut id_buf);
            let chap_id = id_buf[0];
            session.chap_challenge = Some(challenge);
            session.chap_id = chap_id;

            let challenge_hex: String = challenge.iter().map(|b| format!("{b:02x}")).collect();
            let id_str = chap_id.to_string();
            let resp_params = pdu::serialize_text_params(&[
                ("AuthMethod", "CHAP"),
                ("CHAP_A", "5"), // MD5
                ("CHAP_I", &id_str),
                ("CHAP_C", &format!("0x{challenge_hex}")),
            ]);
            let rsp = pdu::build_login_response(
                false,
                0,
                0,
                isid,
                session.tsih,
                itt,
                session.next_stat_sn(),
                session.exp_cmd_sn,
                session.max_cmd_sn,
                0,
                0,
                &resp_params,
            );
            session.write_pdu(stream, &rsp).await?;
            return Ok(false);
        }

        // CHAP not required — accept AuthMethod=None and move to stage 1.
        session.chap_authenticated = true;
        let resp_params = pdu::serialize_text_params(&[("AuthMethod", "None")]);
        let (resp_transit, resp_csg, resp_nsg) = if transit_req && nsg == 1 {
            (true, 0u8, 1u8)
        } else {
            (false, 0u8, 0u8)
        };
        let rsp = pdu::build_login_response(
            resp_transit,
            resp_csg,
            resp_nsg,
            isid,
            session.tsih,
            itt,
            session.next_stat_sn(),
            session.exp_cmd_sn,
            session.max_cmd_sn,
            0,
            0,
            &resp_params,
        );
        session.write_pdu(stream, &rsp).await?;
        return Ok(false);
    }

    // ---- Stage 1 (Operational Negotiation) -----------------------------------
    if csg == 1 {
        // Refuse entry to stage 1 if CHAP authentication has not completed.
        if !session.chap_authenticated {
            let rsp = pdu::build_login_response(
                false,
                1,
                1,
                isid,
                tsih,
                itt,
                session.next_stat_sn(),
                session.exp_cmd_sn,
                session.max_cmd_sn,
                0x02,
                0x01, // initiator error / auth failure
                &[],
            );
            session.write_pdu(stream, &rsp).await?;
            return Err(anyhow::anyhow!(
                "stage-1 login before CHAP authentication completed"
            ));
        }

        // Validate TargetName if provided
        if let Some(tgt) = params.get("TargetName") {
            if tgt != &session.target_iqn {
                warn!(
                    "iSCSI: initiator requested target '{}', we are '{}'",
                    tgt, session.target_iqn
                );
                let rsp = pdu::build_login_response(
                    false,
                    1,
                    1,
                    isid,
                    tsih,
                    itt,
                    session.next_stat_sn(),
                    session.exp_cmd_sn,
                    session.max_cmd_sn,
                    0x02,
                    0x03, // not found
                    &[],
                );
                session.write_pdu(stream, &rsp).await?;
                return Err(anyhow::anyhow!("target IQN mismatch"));
            }
        }

        // Build operational parameters response
        let resp_params = pdu::serialize_text_params(&[
            ("HeaderDigest", "None"),
            ("DataDigest", "None"),
            ("InitialR2T", "Yes"),
            ("ImmediateData", "No"),
            ("MaxBurstLength", "262144"),
            ("FirstBurstLength", "65536"),
            ("MaxRecvDataSegmentLength", "262144"),
            ("DataPDUInOrder", "Yes"),
            ("DataSequenceInOrder", "Yes"),
            ("ErrorRecoveryLevel", "0"),
            ("DefaultTime2Wait", "2"),
            ("DefaultTime2Retain", "0"),
        ]);

        let transit_to_ff = transit_req && nsg == 3;
        let (resp_transit, resp_nsg) = if transit_to_ff {
            (true, 3u8)
        } else {
            (false, 1u8)
        };

        // Assign TSIH on first login (tsih == 0 in request means new session)
        if tsih == 0 {
            session.tsih = 1;
        }

        let rsp = pdu::build_login_response(
            resp_transit,
            1,
            resp_nsg,
            isid,
            session.tsih,
            itt,
            session.next_stat_sn(),
            session.exp_cmd_sn,
            session.max_cmd_sn,
            0,
            0,
            &resp_params,
        );
        session.write_pdu(stream, &rsp).await?;
        return Ok(transit_to_ff);
    }

    // Unknown CSG — reject
    let rsp = pdu::build_login_response(
        false,
        csg,
        csg,
        isid,
        tsih,
        itt,
        session.next_stat_sn(),
        session.exp_cmd_sn,
        session.max_cmd_sn,
        0x02,
        0x00,
        &[],
    );
    session.write_pdu(stream, &rsp).await?;
    Err(anyhow::anyhow!("unexpected CSG {csg} in login request"))
}

// ---------------------------------------------------------------------------
// SCSI command handler
// ---------------------------------------------------------------------------

async fn handle_scsi_command<D: BlockDevice>(
    stream: &mut TcpStream,
    session: &mut Session<D>,
    bhs_bytes: &[u8; 48],
    _data: &[u8],
) -> anyhow::Result<()> {
    // RFC 7143 §11.6 — SCSI Command BHS layout
    //   byte  0: I|0|SCSI_CMD
    //   byte  1: F|R|W|x|x|ATTR
    //   bytes 2-3: reserved
    //   bytes 8-15: LUN
    //   bytes 16-19: ITT
    //   bytes 20-23: Expected Data Transfer Length
    //   bytes 24-27: CmdSN
    //   bytes 28-31: ExpStatSN
    //   bytes 32-47: CDB (16 bytes, may be shorter for 6-byte CDBs but we always
    //                have 16 bytes available in the BHS)

    let _flags = bhs_bytes[1];
    let write_flag = (bhs_bytes[1] & 0x20) != 0;
    let _read_flag = (bhs_bytes[1] & 0x40) != 0;
    let itt = u32::from_be_bytes([bhs_bytes[16], bhs_bytes[17], bhs_bytes[18], bhs_bytes[19]]);
    let expected_len =
        u32::from_be_bytes([bhs_bytes[20], bhs_bytes[21], bhs_bytes[22], bhs_bytes[23]]);
    let cmd_sn = u32::from_be_bytes([bhs_bytes[24], bhs_bytes[25], bhs_bytes[26], bhs_bytes[27]]);
    session.exp_cmd_sn = cmd_sn.wrapping_add(1);

    let cdb = &bhs_bytes[32..48];
    let cmd = match ScsiCommand::parse(cdb) {
        Ok(c) => c,
        Err(e) => {
            warn!("iSCSI: CDB parse error: {e}");
            let sense = build_sense_illegal_request();
            let stat_sn = session.next_stat_sn();
            let rsp = pdu::build_scsi_response(
                0x02,
                0,
                false,
                false,
                itt,
                stat_sn,
                session.exp_cmd_sn,
                session.max_cmd_sn,
                &sense,
            );
            session.write_pdu(stream, &rsp).await?;
            return Ok(());
        }
    };

    debug!("iSCSI: SCSI command {cmd:?} write={write_flag} expected_len={expected_len}");

    match cmd {
        ScsiCommand::TestUnitReady => {
            let stat_sn = session.next_stat_sn();
            let rsp = pdu::build_scsi_response(
                0,
                0,
                false,
                false,
                itt,
                stat_sn,
                session.exp_cmd_sn,
                session.max_cmd_sn,
                &[],
            );
            session.write_pdu(stream, &rsp).await?;
        }

        ScsiCommand::Inquiry {
            evpd: _,
            page_code: _,
            allocation_length,
        } => {
            let data = build_inquiry_data();
            let len = (allocation_length as usize).min(data.len());
            let stat_sn = session.next_stat_sn();
            let residual = data.len().saturating_sub(allocation_length as usize) as u32;
            let overflow = data.len() > allocation_length as usize;
            let underflow = (allocation_length as usize) > data.len();
            // For INQUIRY we return data in a SCSI Response (not Data-In) for simplicity:
            // the data goes in the sense/data field of the SCSI Response PDU.
            let rsp = pdu::build_scsi_response(
                0,
                residual,
                overflow,
                underflow,
                itt,
                stat_sn,
                session.exp_cmd_sn,
                session.max_cmd_sn,
                &data[..len],
            );
            session.write_pdu(stream, &rsp).await?;
        }

        ScsiCommand::ReadCapacity10 => {
            let data = build_read_capacity10(session.device.capacity());
            let stat_sn = session.next_stat_sn();
            let rsp = pdu::build_scsi_response(
                0,
                0,
                false,
                false,
                itt,
                stat_sn,
                session.exp_cmd_sn,
                session.max_cmd_sn,
                &data,
            );
            session.write_pdu(stream, &rsp).await?;
        }

        ScsiCommand::ReadCapacity16 { allocation_length } => {
            let data = build_read_capacity16(session.device.capacity());
            let len = (allocation_length as usize).min(data.len());
            let stat_sn = session.next_stat_sn();
            let rsp = pdu::build_scsi_response(
                0,
                0,
                false,
                false,
                itt,
                stat_sn,
                session.exp_cmd_sn,
                session.max_cmd_sn,
                &data[..len],
            );
            session.write_pdu(stream, &rsp).await?;
        }

        ScsiCommand::Read10 {
            lba,
            transfer_length,
        } => {
            handle_read10(stream, session, itt, lba as u64, transfer_length as u32).await?;
        }

        ScsiCommand::Write10 {
            lba,
            transfer_length,
        } => {
            if session.read_only {
                let sense = build_sense_write_protected();
                let stat_sn = session.next_stat_sn();
                let rsp = pdu::build_scsi_response(
                    0x07,
                    0,
                    false,
                    false,
                    itt,
                    stat_sn,
                    session.exp_cmd_sn,
                    session.max_cmd_sn,
                    &sense,
                );
                session.write_pdu(stream, &rsp).await?;
            } else {
                handle_write10(
                    stream,
                    session,
                    itt,
                    lba as u64,
                    transfer_length as u32,
                    expected_len,
                )
                .await?;
            }
        }

        ScsiCommand::SynchronizeCache10 => {
            // Actually flush the device to durable storage before reporting
            // success — returning GOOD without flushing would falsely promise
            // durability to the initiator (and any filesystem above it).
            let device = Arc::clone(&session.device);
            let flush_res = tokio::task::spawn_blocking(move || device.flush())
                .await
                .context("spawn_blocking flush")?;
            let stat_sn = session.next_stat_sn();
            let rsp = match flush_res {
                Ok(()) => pdu::build_scsi_response(
                    0,
                    0,
                    false,
                    false,
                    itt,
                    stat_sn,
                    session.exp_cmd_sn,
                    session.max_cmd_sn,
                    &[],
                ),
                Err(_) => {
                    // CHECK CONDITION with MEDIUM ERROR / WRITE ERROR sense so the
                    // initiator treats this as a transient I/O failure and keeps
                    // issuing SYNCHRONIZE CACHE — not ILLEGAL REQUEST, which would
                    // make it conclude the command is unsupported and stop. No data
                    // residual exists, so overflow/underflow are false.
                    let sense = build_sense_medium_error();
                    pdu::build_scsi_response(
                        2,
                        0,
                        false,
                        false,
                        itt,
                        stat_sn,
                        session.exp_cmd_sn,
                        session.max_cmd_sn,
                        &sense,
                    )
                }
            };
            session.write_pdu(stream, &rsp).await?;
        }

        ScsiCommand::Reserve6 | ScsiCommand::Release6 => {
            let stat_sn = session.next_stat_sn();
            let rsp = pdu::build_scsi_response(
                0,
                0,
                false,
                false,
                itt,
                stat_sn,
                session.exp_cmd_sn,
                session.max_cmd_sn,
                &[],
            );
            session.write_pdu(stream, &rsp).await?;
        }

        ScsiCommand::ReportLuns {
            select_report: _,
            allocation_length,
        } => {
            let data = build_report_luns();
            let len = (allocation_length as usize).min(data.len());
            let stat_sn = session.next_stat_sn();
            let rsp = pdu::build_scsi_response(
                0,
                0,
                false,
                false,
                itt,
                stat_sn,
                session.exp_cmd_sn,
                session.max_cmd_sn,
                &data[..len],
            );
            session.write_pdu(stream, &rsp).await?;
        }

        ScsiCommand::ModeSense10 {
            page_code: _,
            subpage_code: _,
            allocation_length,
        } => {
            let data = build_mode_sense10();
            let len = (allocation_length as usize).min(data.len());
            let stat_sn = session.next_stat_sn();
            let rsp = pdu::build_scsi_response(
                0,
                0,
                false,
                false,
                itt,
                stat_sn,
                session.exp_cmd_sn,
                session.max_cmd_sn,
                &data[..len],
            );
            session.write_pdu(stream, &rsp).await?;
        }

        ScsiCommand::WriteSame10 { lba, num_blocks } => {
            if session.read_only {
                let sense = build_sense_write_protected();
                let stat_sn = session.next_stat_sn();
                let rsp = pdu::build_scsi_response(
                    0x07,
                    0,
                    false,
                    false,
                    itt,
                    stat_sn,
                    session.exp_cmd_sn,
                    session.max_cmd_sn,
                    &sense,
                );
                session.write_pdu(stream, &rsp).await?;
            } else {
                handle_write_same10(stream, session, itt, lba as u64, num_blocks as u32).await?;
            }
        }

        ScsiCommand::Unsupported { opcode } => {
            warn!("iSCSI: unsupported SCSI opcode {opcode:#04x}");
            let sense = build_sense_illegal_request();
            let stat_sn = session.next_stat_sn();
            let rsp = pdu::build_scsi_response(
                0x02,
                0,
                false,
                false,
                itt,
                stat_sn,
                session.exp_cmd_sn,
                session.max_cmd_sn,
                &sense,
            );
            session.write_pdu(stream, &rsp).await?;
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// SCSI sub-handlers
// ---------------------------------------------------------------------------

/// Handle READ(10): read blocks from the device and send back as Data-In PDUs.
async fn handle_read10<D: BlockDevice>(
    stream: &mut TcpStream,
    session: &mut Session<D>,
    itt: u32,
    lba: u64,
    count: u32,
) -> anyhow::Result<()> {
    if count == 0 {
        let stat_sn = session.next_stat_sn();
        let rsp = pdu::build_scsi_response(
            0,
            0,
            false,
            false,
            itt,
            stat_sn,
            session.exp_cmd_sn,
            session.max_cmd_sn,
            &[],
        );
        session.write_pdu(stream, &rsp).await?;
        return Ok(());
    }

    if count > MAX_READ_BLOCKS {
        let stat_sn = session.next_stat_sn();
        let sense = build_sense_illegal_request();
        let rsp = pdu::build_scsi_response(
            2,
            0,
            true,
            false,
            itt,
            stat_sn,
            session.exp_cmd_sn,
            session.max_cmd_sn,
            &sense,
        );
        session.write_pdu(stream, &rsp).await?;
        return Ok(());
    }

    let total_bytes = count as usize * BLOCK_SIZE as usize;
    let device = Arc::clone(&session.device);

    let buf = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
        let mut buf = vec![0u8; total_bytes];
        device.read_blocks(lba, count, &mut buf)?;
        Ok(buf)
    })
    .await
    .context("spawn_blocking read")?
    .context("device read")?;

    // Segment the read into Data-In PDUs no larger than the negotiated
    // MaxRecvDataSegmentLength. A single PDU cannot carry the whole transfer:
    // the DataSegmentLength field is only 24 bits (16 MiB), but a max read is
    // MAX_READ_BLOCKS * BLOCK_SIZE = 64 MiB, which would overflow it (panicking
    // in debug, silently truncating in release). Only the final PDU carries
    // status (the S bit); intermediate PDUs leave StatSN reserved (0).
    for (offset, len, is_final, data_sn) in data_in_segments(buf.len(), MAX_RECV_DATA_SEGMENT_LEN) {
        let stat_sn = if is_final { session.next_stat_sn() } else { 0 };
        let data_in = pdu::build_data_in(
            is_final, // F: final PDU of the sequence
            is_final, // S: carries SCSI status only on the last PDU
            0,        // SCSI GOOD
            itt,
            0xFFFF_FFFF, // TTT = none
            stat_sn,
            session.exp_cmd_sn,
            session.max_cmd_sn,
            data_sn,
            offset as u32, // buffer_offset
            0,             // residual
            &buf[offset..offset + len],
        );
        session.write_pdu(stream, &data_in).await?;
    }
    Ok(())
}

/// Split a Data-In transfer of `total` bytes into PDU segments no larger than
/// `seg` (the negotiated MaxRecvDataSegmentLength).
///
/// Returns `(buffer_offset, len, is_final, data_sn)` per PDU. A zero-length read
/// yields a single final empty segment so the SCSI status is still delivered.
/// Pure and side-effect-free so the framing can be unit-tested without a live
/// session.
fn data_in_segments(total: usize, seg: usize) -> Vec<(usize, usize, bool, u32)> {
    if total == 0 {
        return vec![(0, 0, true, 0)];
    }
    let seg = seg.max(1);
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut data_sn = 0u32;
    while offset < total {
        let end = (offset + seg).min(total);
        let is_final = end == total;
        out.push((offset, end - offset, is_final, data_sn));
        data_sn = data_sn.wrapping_add(1);
        offset = end;
    }
    out
}

/// Handle WRITE(10): issue R2T, receive Data-Out, write to device.
async fn handle_write10<D: BlockDevice>(
    stream: &mut TcpStream,
    session: &mut Session<D>,
    itt: u32,
    lba: u64,
    count: u32,
    expected_len: u32,
) -> anyhow::Result<()> {
    if count == 0 {
        let stat_sn = session.next_stat_sn();
        let rsp = pdu::build_scsi_response(
            0,
            0,
            false,
            false,
            itt,
            stat_sn,
            session.exp_cmd_sn,
            session.max_cmd_sn,
            &[],
        );
        session.write_pdu(stream, &rsp).await?;
        return Ok(());
    }

    if count > MAX_WRITE_BLOCKS {
        // Return ILLEGAL REQUEST sense — do not allocate the buffer.
        let sense = build_sense_illegal_request();
        let stat_sn = session.next_stat_sn();
        let rsp = pdu::build_scsi_response(
            2,
            0,
            true,
            false,
            itt,
            stat_sn,
            session.exp_cmd_sn,
            session.max_cmd_sn,
            &sense,
        );
        session.write_pdu(stream, &rsp).await?;
        return Ok(());
    }

    let total_bytes = count as usize * BLOCK_SIZE as usize;
    let transfer_len = if expected_len > 0 {
        expected_len
    } else {
        total_bytes as u32
    };

    // Assign a target transfer tag for this write sequence.
    let ttt: u32 = 0x0001_0001;

    // Send R2T requesting all data.
    let r2t = pdu::build_r2t(
        itt,
        ttt,
        session.stat_sn, // StatSN — not incremented for R2T
        session.exp_cmd_sn,
        session.max_cmd_sn,
        0, // R2TSN
        0, // buffer_offset
        transfer_len,
    );
    session.write_pdu(stream, &r2t).await?;

    // Receive Data-Out PDU(s) — collect all data.
    let idle_timeout = session.config.idle_timeout();
    let mut write_buf = vec![0u8; total_bytes];
    let mut bytes_received: usize = 0;
    let mut empty_pdus: u32 = 0;

    while bytes_received < total_bytes {
        let (bhs_bytes, _ahs, seg_data) = read_pdu(stream, idle_timeout).await?;
        let bhs = pdu::Bhs::from_bytes(&bhs_bytes);

        if bhs.opcode() != opcode::SCSI_DATA_OUT {
            // Protocol violation: abort instead of writing zero-filled data.
            anyhow::bail!(
                "iSCSI: unexpected opcode {:#04x} during Data-Out sequence — aborting write",
                bhs.opcode()
            );
        }

        // No-progress guard: a non-final Data-Out PDU that carries no data makes no
        // progress toward `total_bytes`. A hostile client streaming such PDUs would
        // otherwise loop forever; bail after a small run of them. (read_pdu's idle
        // timeout is the backstop; this fails fast on the active no-progress flood.)
        let final_bit = bhs.flags() & 0x80 != 0;
        if seg_data.is_empty() && !final_bit {
            empty_pdus += 1;
            if empty_pdus > 16 {
                anyhow::bail!(
                    "iSCSI: too many empty non-final Data-Out PDUs (no-progress flood) — aborting write"
                );
            }
        }

        // Buffer offset from BHS bytes 40-43
        let buf_off =
            u32::from_be_bytes([bhs_bytes[40], bhs_bytes[41], bhs_bytes[42], bhs_bytes[43]])
                as usize;
        let end = (buf_off + seg_data.len()).min(write_buf.len());
        if buf_off < write_buf.len() {
            write_buf[buf_off..end].copy_from_slice(&seg_data[..end - buf_off]);
        }
        bytes_received += seg_data.len();

        let final_pdu = bhs.flags() & 0x80 != 0;
        if final_pdu {
            break;
        }
    }

    // Reject incomplete data to prevent zero-fill corruption of unwritten blocks.
    if bytes_received < total_bytes {
        anyhow::bail!(
            "iSCSI: WRITE(10) incomplete — received {} of {} bytes; aborting",
            bytes_received,
            total_bytes
        );
    }

    // Write to device via spawn_blocking.
    let device = Arc::clone(&session.device);
    tokio::task::spawn_blocking(move || device.write_blocks(lba, count, &write_buf))
        .await
        .context("spawn_blocking write")?
        .context("device write")?;

    // Send SCSI Response.
    let stat_sn = session.next_stat_sn();
    let rsp = pdu::build_scsi_response(
        0,
        0,
        false,
        false,
        itt,
        stat_sn,
        session.exp_cmd_sn,
        session.max_cmd_sn,
        &[],
    );
    session.write_pdu(stream, &rsp).await?;
    Ok(())
}

/// Handle WRITE SAME(10): zero-fill a range.
async fn handle_write_same10<D: BlockDevice>(
    stream: &mut TcpStream,
    session: &mut Session<D>,
    itt: u32,
    lba: u64,
    num_blocks: u32,
) -> anyhow::Result<()> {
    if num_blocks > MAX_WRITE_SAME_BLOCKS {
        let sense = build_sense_illegal_request();
        let stat_sn = session.next_stat_sn();
        let rsp = pdu::build_scsi_response(
            2,
            0,
            true,
            false,
            itt,
            stat_sn,
            session.exp_cmd_sn,
            session.max_cmd_sn,
            &sense,
        );
        session.write_pdu(stream, &rsp).await?;
        return Ok(());
    }
    if num_blocks > 0 {
        let zero_data = vec![0u8; num_blocks as usize * BLOCK_SIZE as usize];
        let device = Arc::clone(&session.device);
        tokio::task::spawn_blocking(move || device.write_blocks(lba, num_blocks, &zero_data))
            .await
            .context("spawn_blocking write_same")?
            .context("device write_same")?;
    }
    let stat_sn = session.next_stat_sn();
    let rsp = pdu::build_scsi_response(
        0,
        0,
        false,
        false,
        itt,
        stat_sn,
        session.exp_cmd_sn,
        session.max_cmd_sn,
        &[],
    );
    session.write_pdu(stream, &rsp).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// NOP-Out / Logout handlers
// ---------------------------------------------------------------------------

async fn handle_nop_out<D: BlockDevice>(
    stream: &mut TcpStream,
    session: &mut Session<D>,
    bhs_bytes: &[u8; 48],
) -> anyhow::Result<()> {
    let itt = u32::from_be_bytes([bhs_bytes[16], bhs_bytes[17], bhs_bytes[18], bhs_bytes[19]]);
    // Only send NOP-In if the initiator expects a reply (ITT != 0xFFFFFFFF).
    if itt != 0xFFFF_FFFF {
        let stat_sn = session.next_stat_sn();
        let nop_in = pdu::build_nop_in(
            itt,
            0xFFFF_FFFF,
            stat_sn,
            session.exp_cmd_sn,
            session.max_cmd_sn,
            &[],
        );
        session.write_pdu(stream, &nop_in).await?;
    }
    Ok(())
}

async fn handle_logout<D: BlockDevice>(
    stream: &mut TcpStream,
    session: &mut Session<D>,
    bhs_bytes: &[u8; 48],
) -> anyhow::Result<()> {
    let itt = u32::from_be_bytes([bhs_bytes[16], bhs_bytes[17], bhs_bytes[18], bhs_bytes[19]]);
    let stat_sn = session.next_stat_sn();
    let rsp = pdu::build_logout_response(
        0,
        itt,
        stat_sn,
        session.exp_cmd_sn,
        session.max_cmd_sn,
        2,
        0,
    );
    session.write_pdu(stream, &rsp).await?;
    info!("iSCSI: {} logged out", session.peer_ip);
    Ok(())
}

// ---------------------------------------------------------------------------
// SCSI response data builders
// ---------------------------------------------------------------------------

/// Standard INQUIRY response (36 bytes).
fn build_inquiry_data() -> Vec<u8> {
    let mut data = vec![0u8; 36];
    data[0] = 0x00; // device type: direct-access block device
    data[1] = 0x00; // RMB = 0 (non-removable)
    data[2] = 0x05; // VERSION: SPC-3
    data[3] = 0x02; // Response data format: 2
    data[4] = 31; // Additional length (36 - 5 = 31)
    data[5] = 0x00;
    data[6] = 0x00;
    data[7] = 0x00;

    // Vendor identification (bytes 8-15, padded with spaces)
    let vendor = b"TGCRYPTS";
    data[8..16].copy_from_slice(vendor);

    // Product identification (bytes 16-31, padded with spaces)
    let product = b"teagarden       "; // 16 chars
    data[16..32].copy_from_slice(product);

    // Product revision level (bytes 32-35)
    let rev = b"0100";
    data[32..36].copy_from_slice(rev);

    data
}

/// READ CAPACITY(10) response — 8 bytes.
///
/// Returns the LBA of the last logical block (capacity - 1) and the block size.
fn build_read_capacity10(capacity_bytes: u64) -> Vec<u8> {
    let lba_count = capacity_bytes / BLOCK_SIZE as u64;
    let last_lba = if lba_count > 0 { lba_count - 1 } else { 0 };

    // If the device is larger than 2^32 blocks, saturate to 0xFFFFFFFF and
    // let the initiator use READ CAPACITY(16).
    let reported_last = if last_lba > 0xFFFF_FFFF {
        0xFFFF_FFFF_u32
    } else {
        last_lba as u32
    };

    let mut data = vec![0u8; 8];
    data[0..4].copy_from_slice(&reported_last.to_be_bytes());
    data[4..8].copy_from_slice(&BLOCK_SIZE.to_be_bytes());
    data
}

/// READ CAPACITY(16) response — 32 bytes.
fn build_read_capacity16(capacity_bytes: u64) -> Vec<u8> {
    let lba_count = capacity_bytes / BLOCK_SIZE as u64;
    let last_lba = if lba_count > 0 { lba_count - 1 } else { 0 };

    let mut data = vec![0u8; 32];
    data[0..8].copy_from_slice(&last_lba.to_be_bytes());
    data[8..12].copy_from_slice(&BLOCK_SIZE.to_be_bytes());
    // byte 12: protection info etc. — all 0
    // bytes 13-31: reserved
    data
}

/// REPORT LUNS response — minimal, reporting a single LUN 0.
fn build_report_luns() -> Vec<u8> {
    // LUN List Length = 8 (one 8-byte LUN entry)
    let mut data = vec![0u8; 16];
    data[0] = 0x00;
    data[1] = 0x00;
    data[2] = 0x00;
    data[3] = 0x08; // LUN list length = 8 bytes
                    // Reserved (bytes 4-7)
                    // LUN 0: 8 bytes, all zeros (flat address space, LUN 0)
    data
}

/// MODE SENSE(10) — minimal response with no write-protect and no caching.
fn build_mode_sense10() -> Vec<u8> {
    // Minimal response: mode data length (2 bytes) + header fields (6 bytes)
    // = 8 bytes, followed by no mode pages.
    let mut data = vec![0u8; 8];
    // Mode data length = 6 (bytes following the first 2 length bytes)
    data[0] = 0x00;
    data[1] = 0x06;
    // Medium type = 0x00
    // Device-specific parameter = 0x00 (no write-protect)
    // Long LBA = 0
    // Reserved
    // Block descriptor length = 0
    data
}

/// Build a fixed-format 18-byte sense buffer for DATA PROTECT /
/// WRITE PROTECTED (SK=0x07, ASC=0x27, ASCQ=0x00).
fn build_sense_write_protected() -> Vec<u8> {
    let mut sense = vec![0u8; 18];
    sense[0] = 0x70; // Fixed format, current errors
    sense[2] = 0x07; // Sense key: DATA PROTECT
    sense[7] = 0x0A; // Additional sense length
    sense[12] = 0x27; // ASC: WRITE PROTECTED
    sense[13] = 0x00; // ASCQ
    sense
}

/// Build a fixed-format 18-byte sense buffer for ILLEGAL REQUEST /
/// INVALID COMMAND OPERATION CODE (SK=0x05, ASC=0x20, ASCQ=0x00).
fn build_sense_illegal_request() -> Vec<u8> {
    let mut sense = vec![0u8; 18];
    sense[0] = 0x70; // Fixed format, current errors
    sense[2] = 0x05; // Sense key: ILLEGAL REQUEST
    sense[7] = 0x0A; // Additional sense length (18 - 8 = 10)
    sense[12] = 0x20; // ASC: INVALID COMMAND OPERATION CODE
    sense[13] = 0x00; // ASCQ
    sense
}

/// MEDIUM ERROR sense for a failed I/O (e.g. a SYNCHRONIZE CACHE that could not
/// flush). Must NOT be ILLEGAL REQUEST / INVALID COMMAND OPERATION CODE — that
/// tells the initiator the opcode is unsupported and it stops issuing the
/// command, which would silently disable durability flushing.
fn build_sense_medium_error() -> Vec<u8> {
    let mut sense = vec![0u8; 18];
    sense[0] = 0x70; // Fixed format, current errors
    sense[2] = 0x03; // Sense key: MEDIUM ERROR
    sense[7] = 0x0A; // Additional sense length (18 - 8 = 10)
    sense[12] = 0x0C; // ASC: WRITE ERROR
    sense[13] = 0x00; // ASCQ
    sense
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{capacity_to_lba_count, lba_to_block_span};
    use crate::chap::{compute_chap_response, verify_chap_response};
    use crate::pdu::{parse_text_params, serialize_text_params};
    use teagarden_blockdev::MemBlockDevice;

    #[test]
    fn medium_error_sense_is_not_illegal_request() {
        // SYNCHRONIZE CACHE failure must report MEDIUM ERROR / WRITE ERROR, not
        // ILLEGAL REQUEST / INVALID COMMAND OPERATION CODE — the latter makes
        // initiators stop issuing the command and disables durability flushing.
        let med = build_sense_medium_error();
        assert_eq!(med[2], 0x03, "sense key must be MEDIUM ERROR");
        assert_eq!(med[12], 0x0C, "ASC must be WRITE ERROR");
        let illegal = build_sense_illegal_request();
        assert_eq!(illegal[2], 0x05);
        assert_ne!(med[2], illegal[2]);
    }

    // --- Data-In segmentation (regression for the 24-bit length overflow) ---

    #[test]
    fn data_in_segments_zero_length_yields_one_final_empty_pdu() {
        assert_eq!(
            data_in_segments(0, MAX_RECV_DATA_SEGMENT_LEN),
            vec![(0, 0, true, 0)]
        );
    }

    #[test]
    fn data_in_segments_small_read_is_single_final_pdu() {
        let segs = data_in_segments(1000, MAX_RECV_DATA_SEGMENT_LEN);
        assert_eq!(segs, vec![(0, 1000, true, 0)]);
    }

    #[test]
    fn data_in_segments_exact_multiple_has_no_trailing_empty_pdu() {
        let segs = data_in_segments(2 * MAX_RECV_DATA_SEGMENT_LEN, MAX_RECV_DATA_SEGMENT_LEN);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0], (0, MAX_RECV_DATA_SEGMENT_LEN, false, 0));
        assert_eq!(
            segs[1],
            (
                MAX_RECV_DATA_SEGMENT_LEN,
                MAX_RECV_DATA_SEGMENT_LEN,
                true,
                1
            )
        );
    }

    #[test]
    fn data_in_segments_max_read_never_exceeds_24bit_field() {
        // The exact bug: a 64 MiB read (MAX_READ_BLOCKS * BLOCK_SIZE) must be
        // split so no single PDU data segment exceeds the 24-bit length field.
        let total = MAX_READ_BLOCKS as usize * BLOCK_SIZE as usize; // 64 MiB
        let segs = data_in_segments(total, MAX_RECV_DATA_SEGMENT_LEN);
        assert_eq!(segs.len(), total / MAX_RECV_DATA_SEGMENT_LEN); // 256 PDUs
                                                                   // Every segment fits the 24-bit DataSegmentLength field.
        for (off, len, _final, _sn) in &segs {
            assert!(*len <= MAX_RECV_DATA_SEGMENT_LEN);
            assert!(*len <= 0xFF_FFFF, "segment {len} overflows 24-bit length");
            assert!(off + len <= total);
        }
        // DataSN increments by one per PDU, contiguous from 0.
        for (i, (_off, _len, _final, sn)) in segs.iter().enumerate() {
            assert_eq!(*sn as usize, i);
        }
        // buffer_offsets are contiguous and cover the whole transfer.
        let mut expected_off = 0usize;
        for (off, len, _f, _s) in &segs {
            assert_eq!(*off, expected_off);
            expected_off += len;
        }
        assert_eq!(expected_off, total);
        // Exactly one final PDU, and it is the last.
        assert_eq!(segs.iter().filter(|(_, _, f, _)| *f).count(), 1);
        assert!(segs.last().unwrap().2);
    }

    // -----------------------------------------------------------------------
    // MemBlockDevice tests
    // -----------------------------------------------------------------------

    #[test]
    fn mem_block_device_read_write() {
        let dev = MemBlockDevice::new(8 * BLOCK_SIZE as usize); // 8 blocks = 32 KiB

        let write_data: Vec<u8> = (0u8..=255).cycle().take(2 * BLOCK_SIZE as usize).collect();
        dev.write_blocks(0, 2, &write_data)
            .expect("write_blocks failed");

        let mut read_buf = vec![0u8; 2 * BLOCK_SIZE as usize];
        dev.read_blocks(0, 2, &mut read_buf)
            .expect("read_blocks failed");

        assert_eq!(
            read_buf, write_data,
            "read back data must match written data"
        );
    }

    #[test]
    fn mem_block_device_out_of_bounds_read() {
        let dev = MemBlockDevice::new(4 * BLOCK_SIZE as usize);
        let mut buf = vec![0u8; 2 * BLOCK_SIZE as usize];
        let err = dev.read_blocks(4, 2, &mut buf); // starts at last block, 2 blocks → out of bounds
        assert!(err.is_err(), "out-of-bounds read should fail");
    }

    #[test]
    fn mem_block_device_out_of_bounds_write() {
        let dev = MemBlockDevice::new(4 * BLOCK_SIZE as usize);
        let data = vec![0xFFu8; 2 * BLOCK_SIZE as usize];
        let err = dev.write_blocks(4, 2, &data);
        assert!(err.is_err(), "out-of-bounds write should fail");
    }

    // -----------------------------------------------------------------------
    // SCSI response builder tests
    // -----------------------------------------------------------------------

    #[test]
    fn scsi_inquiry_response() {
        let data = build_inquiry_data();
        // Length must be exactly 36 bytes for a standard INQUIRY response
        assert_eq!(data.len(), 36);
        // Byte 0: device type 0 = SBC (direct-access block device)
        assert_eq!(data[0], 0x00);
        // Vendor ID at bytes 8-15 must be "TGCRYPTS"
        assert_eq!(&data[8..16], b"TGCRYPTS");
        // Product ID at bytes 16-32
        let product = std::str::from_utf8(&data[16..32]).expect("product id is utf-8");
        assert!(
            product.contains("teagarden"),
            "product id should contain 'teagarden'"
        );
    }

    #[test]
    fn scsi_read_capacity() {
        // 64 MiB device
        let cap_bytes: u64 = 64 * 1024 * 1024;
        let lba_count = cap_bytes / BLOCK_SIZE as u64; // 16384
        let expected_last_lba: u32 = (lba_count - 1) as u32;

        let data10 = build_read_capacity10(cap_bytes);
        assert_eq!(data10.len(), 8);
        let reported_lba = u32::from_be_bytes([data10[0], data10[1], data10[2], data10[3]]);
        assert_eq!(reported_lba, expected_last_lba);
        let reported_block_size = u32::from_be_bytes([data10[4], data10[5], data10[6], data10[7]]);
        assert_eq!(reported_block_size, BLOCK_SIZE);

        let data16 = build_read_capacity16(cap_bytes);
        assert_eq!(data16.len(), 32);
        let reported_lba64 = u64::from_be_bytes(data16[0..8].try_into().unwrap());
        assert_eq!(reported_lba64, expected_last_lba as u64);
    }

    // -----------------------------------------------------------------------
    // lba_to_block_span / capacity tests
    // -----------------------------------------------------------------------

    #[test]
    fn read10_lba_span() {
        // LBA 0, 1 block (4 KiB) → sits inside teagarden block 0
        let span = lba_to_block_span(0, 1).unwrap();
        assert_eq!(span.first_block, 0);
        assert_eq!(span.last_block, 0);
        assert_eq!(span.offset_in_first, 0);
        assert_eq!(span.byte_length, 4096);

        // LBA 128 (512 KiB offset), 128 blocks (512 KiB) → exactly teagarden block 1
        let span2 = lba_to_block_span(128, 128).unwrap();
        assert_eq!(span2.first_block, 1);
        assert_eq!(span2.last_block, 1);
        assert!(span2.is_aligned());

        // LBA 64 (256 KiB), 128 blocks (512 KiB) → crosses from block 0 to block 1
        let span3 = lba_to_block_span(64, 128).unwrap();
        assert_eq!(span3.first_block, 0);
        assert_eq!(span3.last_block, 1);
        assert!(!span3.is_aligned());
    }

    #[test]
    fn scsi_read_capacity_matches_lba_count() {
        let cap_bytes: u64 = 128 * 1024 * 1024; // 128 MiB
        let lba_count = capacity_to_lba_count(cap_bytes);
        let data = build_read_capacity10(cap_bytes);
        let last_lba = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        assert_eq!(last_lba as u64 + 1, lba_count);
    }

    // -----------------------------------------------------------------------
    // CHAP combined test
    // -----------------------------------------------------------------------

    #[test]
    fn chap_response_verify() {
        let secret = [0x42u8; 16];
        let challenge = b"iscsi-challenge-bytes";
        let id: u8 = 7;

        let response = compute_chap_response(id, &secret, challenge);
        assert!(
            verify_chap_response(id, &secret, challenge, &response),
            "correct response must verify"
        );

        // Flip a byte — must not verify
        let mut bad = response;
        bad[0] ^= 0xFF;
        assert!(
            !verify_chap_response(id, &secret, challenge, &bad),
            "corrupted response must not verify"
        );

        // Wrong secret — must not verify
        let wrong_secret = [0x99u8; 16];
        let wrong_response = compute_chap_response(id, &wrong_secret, challenge);
        assert!(
            !verify_chap_response(id, &secret, challenge, &wrong_response),
            "response from wrong secret must not verify against correct secret"
        );
    }

    // -----------------------------------------------------------------------
    // PDU text parameter tests (mirrors pdu.rs tests but exercised from server)
    // -----------------------------------------------------------------------

    #[test]
    fn text_params_roundtrip_server() {
        let input = [
            ("InitialR2T", "Yes"),
            ("ImmediateData", "No"),
            ("MaxBurstLength", "262144"),
        ];
        let encoded = serialize_text_params(&input);
        let decoded = parse_text_params(&encoded);
        for (k, v) in &input {
            assert_eq!(decoded.get(*k).map(|s| s.as_str()), Some(*v));
        }
    }

    #[test]
    fn login_phase_text_negotiation_server() {
        let params_raw = serialize_text_params(&[
            ("InitiatorName", "iqn.2024-01.io.teagarden:myhost"),
            ("SessionType", "Normal"),
            ("TargetName", "iqn.2024-01.io.teagarden:vol0"),
        ]);
        let parsed = parse_text_params(&params_raw);
        assert_eq!(
            parsed.get("InitiatorName").map(|s| s.as_str()),
            Some("iqn.2024-01.io.teagarden:myhost")
        );
        assert_eq!(
            parsed.get("SessionType").map(|s| s.as_str()),
            Some("Normal")
        );
        assert_eq!(
            parsed.get("TargetName").map(|s| s.as_str()),
            Some("iqn.2024-01.io.teagarden:vol0")
        );
    }

    // -----------------------------------------------------------------------
    // Sense data structure test
    // -----------------------------------------------------------------------

    #[test]
    fn sense_illegal_request_structure() {
        let sense = build_sense_illegal_request();
        assert_eq!(sense.len(), 18);
        assert_eq!(
            sense[0], 0x70,
            "response code must be 0x70 (fixed, current)"
        );
        assert_eq!(sense[2] & 0x0F, 0x05, "sense key must be ILLEGAL REQUEST");
        assert_eq!(sense[12], 0x20, "ASC must be 0x20");
        assert_eq!(sense[13], 0x00, "ASCQ must be 0x00");
    }

    // -----------------------------------------------------------------------
    // Report LUNS structure test
    // -----------------------------------------------------------------------

    #[test]
    fn report_luns_contains_lun_zero() {
        let data = build_report_luns();
        // LUN list length at bytes 0-3 must be 8 (one 8-byte LUN entry)
        let lun_list_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        assert_eq!(lun_list_len, 8, "one LUN entry = 8 bytes");
        // LUN 0 entry at bytes 8-15 must be all zeros
        assert_eq!(&data[8..16], &[0u8; 8], "LUN 0 encoded as all-zeros");
    }
}
