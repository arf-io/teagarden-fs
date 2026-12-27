/// iSCSI PDU types and binary I/O — RFC 7143.
///
/// Only the subset of opcodes needed for a target that serves SCSI block
/// storage is implemented here.  All multi-byte integers are big-endian as
/// required by the spec.
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// iSCSI opcode constants
// ---------------------------------------------------------------------------

/// iSCSI BHS opcode values for the PDU types this target sends and receives.
pub mod opcode {
    /// NOP-Out — initiator keep-alive / ping (I→T).
    pub const NOP_OUT: u8 = 0x00;
    /// SCSI Command — carries a CDB from the initiator (I→T).
    pub const SCSI_CMD: u8 = 0x01;
    /// SCSI Data-Out — write data following a command or R2T (I→T).
    pub const SCSI_DATA_OUT: u8 = 0x05;
    /// Login Request — begins or continues login negotiation (I→T).
    pub const LOGIN_REQ: u8 = 0x43;
    /// Logout Request — tears down a connection or session (I→T).
    pub const LOGOUT_REQ: u8 = 0x46;

    /// NOP-In — target keep-alive or NOP-Out reply (T→I).
    pub const NOP_IN: u8 = 0x20;
    /// SCSI Response — command completion with status/sense (T→I).
    pub const SCSI_RSP: u8 = 0x21;
    /// Login Response — answers a Login Request (T→I).
    pub const LOGIN_RSP: u8 = 0x23;
    /// SCSI Data-In — read data sent to the initiator (T→I).
    pub const SCSI_DATA_IN: u8 = 0x25;
    /// Logout Response — answers a Logout Request (T→I).
    pub const LOGOUT_RSP: u8 = 0x26;
    /// Ready To Transfer — solicits write data from the initiator (T→I).
    pub const R2T: u8 = 0x31;
}

// ---------------------------------------------------------------------------
// Basic Header Segment (BHS) — always 48 bytes
// ---------------------------------------------------------------------------

/// The 48-byte Basic Header Segment present at the start of every iSCSI PDU.
#[derive(Debug, Clone)]
pub struct Bhs {
    bytes: [u8; 48],
}

impl Bhs {
    /// Construct from a 48-byte buffer.
    pub fn from_bytes(buf: &[u8; 48]) -> Self {
        Self { bytes: *buf }
    }

    /// Serialize back to a 48-byte array.
    pub fn to_bytes(&self) -> [u8; 48] {
        self.bytes
    }

    /// Opcode (bits 5-0 of byte 0; the I-bit is bit 6).
    pub fn opcode(&self) -> u8 {
        self.bytes[0] & 0x3F
    }

    /// Flags byte (byte 1).
    pub fn flags(&self) -> u8 {
        self.bytes[1]
    }

    /// AHS length in 4-byte words (byte 4).  Convert to bytes by multiplying
    /// by 4.
    pub fn ahs_len(&self) -> usize {
        self.bytes[4] as usize
    }

    /// Data segment length in bytes (24-bit big-endian at bytes 5-7).
    pub fn data_len(&self) -> usize {
        let hi = self.bytes[5] as usize;
        let mid = self.bytes[6] as usize;
        let lo = self.bytes[7] as usize;
        (hi << 16) | (mid << 8) | lo
    }
}

// ---------------------------------------------------------------------------
// Text parameter helpers
// ---------------------------------------------------------------------------

/// Parse an iSCSI text parameter block into a `HashMap`.
///
/// The wire format is a sequence of NUL-terminated "Key=Value" strings packed
/// together.  Pairs that do not contain `=` are silently skipped.
pub fn parse_text_params(data: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for token in data.split(|&b| b == 0) {
        if token.is_empty() {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(token) {
            if let Some((k, v)) = s.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

/// Serialize key-value pairs into an iSCSI text parameter block.
///
/// Each pair is written as `Key=Value\0`.
pub fn serialize_text_params(params: &[(impl AsRef<str>, impl AsRef<str>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in params {
        out.extend_from_slice(k.as_ref().as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_ref().as_bytes());
        out.push(0u8);
    }
    out
}

// ---------------------------------------------------------------------------
// Padding helper
// ---------------------------------------------------------------------------

/// Returns the number of padding bytes needed to round `len` up to the next
/// 4-byte boundary.
#[inline]
fn pad_to_4(len: usize) -> usize {
    let rem = len % 4;
    if rem == 0 {
        0
    } else {
        4 - rem
    }
}

/// Appends `data` to `buf` and then appends zero-padding to reach the next
/// 4-byte boundary.
fn push_padded(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(data);
    let pad = pad_to_4(data.len());
    for _ in 0..pad {
        buf.push(0u8);
    }
}

// ---------------------------------------------------------------------------
// Build helpers — each returns a complete PDU as a `Vec<u8>`.
//
// All helpers place the 48-byte BHS first, followed by the (padded) data
// segment.  AHS is never generated by the target in this implementation.
// ---------------------------------------------------------------------------

// --- u24 helpers ---

#[inline]
fn u24_be(n: usize) -> [u8; 3] {
    debug_assert!(n <= 0xFF_FFFF, "data segment larger than 16 MiB");
    [
        ((n >> 16) & 0xFF) as u8,
        ((n >> 8) & 0xFF) as u8,
        (n & 0xFF) as u8,
    ]
}

// --- Login Response (opcode 0x23) ---

/// Build a complete Login Response PDU.
///
/// * `transit` — set the Transit bit (T flag) in byte 1.
/// * `csg` / `nsg` — current / next stage numbers (2-bit each, packed into
///   byte 1 bits 3-2 and 1-0).
/// * `status_class` / `status_detail` — byte 36 / 37.
#[allow(clippy::too_many_arguments)]
pub fn build_login_response(
    transit: bool,
    csg: u8,
    nsg: u8,
    isid: [u8; 6],
    tsih: u16,
    itt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    status_class: u8,
    status_detail: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut bhs = [0u8; 48];

    bhs[0] = 0x80 | opcode::LOGIN_RSP; // I-bit always 0 for target; set high bit (reserved, spec says 0 but convenience)
                                       // Actually per RFC the high bit should be 0 for target PDUs; correct:
    bhs[0] = opcode::LOGIN_RSP;

    // Byte 1: T|C|x|x|CSG|NSG
    let mut flags: u8 = 0;
    if transit {
        flags |= 0x80;
    }
    flags |= (csg & 0x03) << 2;
    flags |= nsg & 0x03;
    bhs[1] = flags;

    // Version-max / Version-min (bytes 2-3) — ISCSI version 0
    bhs[2] = 0x00;
    bhs[3] = 0x00;

    // AHS length (byte 4) — 0
    bhs[4] = 0;

    // Data segment length (bytes 5-7)
    let dl = u24_be(data.len());
    bhs[5] = dl[0];
    bhs[6] = dl[1];
    bhs[7] = dl[2];

    // ISID (bytes 8-13)
    bhs[8..14].copy_from_slice(&isid);

    // TSIH (bytes 14-15)
    let tsih_be = tsih.to_be_bytes();
    bhs[14] = tsih_be[0];
    bhs[15] = tsih_be[1];

    // Initiator Task Tag (bytes 16-19)
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());

    // Reserved (bytes 20-23) — 0

    // StatSN (bytes 24-27)
    bhs[24..28].copy_from_slice(&stat_sn.to_be_bytes());

    // ExpCmdSN (bytes 28-31)
    bhs[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());

    // MaxCmdSN (bytes 32-35)
    bhs[32..36].copy_from_slice(&max_cmd_sn.to_be_bytes());

    // Status-Class (byte 36), Status-Detail (byte 37)
    bhs[36] = status_class;
    bhs[37] = status_detail;

    // Bytes 38-47: reserved / version-failure — left as 0

    let mut pdu = Vec::with_capacity(48 + data.len() + pad_to_4(data.len()));
    pdu.extend_from_slice(&bhs);
    push_padded(&mut pdu, data);
    pdu
}

// --- SCSI Response (opcode 0x21) ---

/// Build a SCSI Response PDU (no data-in payload; sense data goes in the data
/// segment).
///
/// * `scsi_status` — SCSI status byte (0 = GOOD, 2 = CHECK CONDITION, …).
/// * `residual` — residual count (meaningful when `overflow` or `underflow`).
/// * `data` — sense data blob (may be empty).
#[allow(clippy::too_many_arguments)]
pub fn build_scsi_response(
    scsi_status: u8,
    residual: u32,
    overflow: bool,
    underflow: bool,
    itt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    data: &[u8],
) -> Vec<u8> {
    let mut bhs = [0u8; 48];

    bhs[0] = opcode::SCSI_RSP;

    // Byte 1: flags.  Bit 7 = '1' (always set per RFC), bit 1 = O (overflow),
    // bit 0 = U (underflow).
    let mut flags: u8 = 0x80; // Response field (always set)
    if overflow {
        flags |= 0x04;
    }
    if underflow {
        flags |= 0x02;
    }
    bhs[1] = flags;

    // Response (byte 2) — 0x00 = Target Failure (iSCSI response), 0x00 = command completed at target
    bhs[2] = 0x00; // iSCSI response: "Command Completed at Target"

    // SCSI status (byte 3)
    bhs[3] = scsi_status;

    // AHS length (byte 4) = 0
    bhs[4] = 0;

    // Data segment length (bytes 5-7)
    let dl = u24_be(data.len());
    bhs[5] = dl[0];
    bhs[6] = dl[1];
    bhs[7] = dl[2];

    // Bytes 8-15: reserved (LUN) — left as 0

    // ITT (bytes 16-19)
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());

    // SNACK Tag (bytes 20-23) — reserved / 0xFFFFFFFF for no tag
    bhs[20..24].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());

    // StatSN (bytes 24-27)
    bhs[24..28].copy_from_slice(&stat_sn.to_be_bytes());

    // ExpCmdSN (bytes 28-31)
    bhs[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());

    // MaxCmdSN (bytes 32-35)
    bhs[32..36].copy_from_slice(&max_cmd_sn.to_be_bytes());

    // Exp Data SN (bytes 36-39) — 0

    // Bidirectional Read Residual Count (bytes 40-43) — 0

    // Residual Count (bytes 44-47)
    bhs[44..48].copy_from_slice(&residual.to_be_bytes());

    let mut pdu = Vec::with_capacity(48 + data.len() + pad_to_4(data.len()));
    pdu.extend_from_slice(&bhs);
    push_padded(&mut pdu, data);
    pdu
}

// --- Data-In (opcode 0x25) ---

/// Build a Data-In PDU (target → initiator data transfer).
///
/// * `is_final` — set the F flag (last PDU for this data transfer).
/// * `has_status` — set the S flag (this PDU also carries SCSI status).
/// * `scsi_status` — relevant only when `has_status` is true.
/// * `ttt` — Target Transfer Tag (0xFFFFFFFF if unsolicited).
#[allow(clippy::too_many_arguments)]
pub fn build_data_in(
    is_final: bool,
    has_status: bool,
    scsi_status: u8,
    itt: u32,
    ttt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    data_sn: u32,
    buffer_offset: u32,
    residual: u32,
    data: &[u8],
) -> Vec<u8> {
    let mut bhs = [0u8; 48];

    bhs[0] = opcode::SCSI_DATA_IN;

    // Flags byte 1: F | A | x | x | x | x | O | U | S
    // F = final (bit 7), A = ACK (bit 6), O = overflow (bit 2),
    // U = underflow (bit 1), S = status (bit 0)
    let mut flags: u8 = 0;
    if is_final {
        flags |= 0x80;
    }
    if has_status {
        flags |= 0x01;
    }
    bhs[1] = flags;

    // Byte 2: reserved
    // Byte 3: SCSI status (only meaningful when S=1)
    bhs[3] = if has_status { scsi_status } else { 0 };

    // AHS length = 0
    bhs[4] = 0;

    // Data segment length (bytes 5-7)
    let dl = u24_be(data.len());
    bhs[5] = dl[0];
    bhs[6] = dl[1];
    bhs[7] = dl[2];

    // LUN (bytes 8-15) — 0

    // ITT (bytes 16-19)
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());

    // TTT (bytes 20-23)
    bhs[20..24].copy_from_slice(&ttt.to_be_bytes());

    // StatSN (bytes 24-27) — only meaningful when S=1, but we always write it
    bhs[24..28].copy_from_slice(&stat_sn.to_be_bytes());

    // ExpCmdSN (bytes 28-31)
    bhs[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());

    // MaxCmdSN (bytes 32-35)
    bhs[32..36].copy_from_slice(&max_cmd_sn.to_be_bytes());

    // DataSN (bytes 36-39)
    bhs[36..40].copy_from_slice(&data_sn.to_be_bytes());

    // Buffer Offset (bytes 40-43)
    bhs[40..44].copy_from_slice(&buffer_offset.to_be_bytes());

    // Residual Count (bytes 44-47)
    bhs[44..48].copy_from_slice(&residual.to_be_bytes());

    let mut pdu = Vec::with_capacity(48 + data.len() + pad_to_4(data.len()));
    pdu.extend_from_slice(&bhs);
    push_padded(&mut pdu, data);
    pdu
}

// --- R2T (opcode 0x31) ---

/// Build a Ready To Transfer PDU.
///
/// `ttt` is the Target Transfer Tag assigned by the target for this transfer.
#[allow(clippy::too_many_arguments)]
pub fn build_r2t(
    itt: u32,
    ttt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    r2t_sn: u32,
    buffer_offset: u32,
    desired_transfer_len: u32,
) -> Vec<u8> {
    let mut bhs = [0u8; 48];

    bhs[0] = opcode::R2T;

    // Byte 1: flags — bit 7 always set (F flag, "final", always 1 for R2T)
    bhs[1] = 0x80;

    // Bytes 2-3: reserved
    // AHS length = 0 (byte 4)
    // Data segment length = 0 (bytes 5-7)

    // LUN (bytes 8-15) — 0

    // ITT (bytes 16-19)
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());

    // TTT (bytes 20-23)
    bhs[20..24].copy_from_slice(&ttt.to_be_bytes());

    // StatSN (bytes 24-27)
    bhs[24..28].copy_from_slice(&stat_sn.to_be_bytes());

    // ExpCmdSN (bytes 28-31)
    bhs[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());

    // MaxCmdSN (bytes 32-35)
    bhs[32..36].copy_from_slice(&max_cmd_sn.to_be_bytes());

    // R2TSN (bytes 36-39)
    bhs[36..40].copy_from_slice(&r2t_sn.to_be_bytes());

    // Buffer Offset (bytes 40-43)
    bhs[40..44].copy_from_slice(&buffer_offset.to_be_bytes());

    // Desired Data Transfer Length (bytes 44-47)
    bhs[44..48].copy_from_slice(&desired_transfer_len.to_be_bytes());

    let mut pdu = Vec::with_capacity(48);
    pdu.extend_from_slice(&bhs);
    pdu
}

// --- NOP-In (opcode 0x20) ---

/// Build a NOP-In PDU.
///
/// Used to respond to a NOP-Out from the initiator (in which case `ttt` should
/// be 0xFFFFFFFF and `itt` echoed from the NOP-Out), or as a target-initiated
/// keep-alive (in which case `itt` = 0xFFFFFFFF).
pub fn build_nop_in(
    itt: u32,
    ttt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    data: &[u8],
) -> Vec<u8> {
    let mut bhs = [0u8; 48];

    bhs[0] = opcode::NOP_IN;

    // Byte 1: F flag always 1 for NOP-In
    bhs[1] = 0x80;

    // AHS length = 0 (byte 4)
    // Data segment length (bytes 5-7)
    let dl = u24_be(data.len());
    bhs[5] = dl[0];
    bhs[6] = dl[1];
    bhs[7] = dl[2];

    // LUN (bytes 8-15) — 0

    // ITT (bytes 16-19)
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());

    // TTT (bytes 20-23)
    bhs[20..24].copy_from_slice(&ttt.to_be_bytes());

    // StatSN (bytes 24-27)
    bhs[24..28].copy_from_slice(&stat_sn.to_be_bytes());

    // ExpCmdSN (bytes 28-31)
    bhs[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());

    // MaxCmdSN (bytes 32-35)
    bhs[32..36].copy_from_slice(&max_cmd_sn.to_be_bytes());

    // Bytes 36-47: reserved

    let mut pdu = Vec::with_capacity(48 + data.len() + pad_to_4(data.len()));
    pdu.extend_from_slice(&bhs);
    push_padded(&mut pdu, data);
    pdu
}

// --- Logout Response (opcode 0x26) ---

/// Build a Logout Response PDU.
///
/// * `response` — 0 = Connection closed successfully.
/// * `time2wait` / `time2retain` — seconds (bytes 40-41 / 42-43).
pub fn build_logout_response(
    response: u8,
    itt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    time2wait: u16,
    time2retain: u16,
) -> Vec<u8> {
    let mut bhs = [0u8; 48];

    bhs[0] = opcode::LOGOUT_RSP;

    // Byte 1: F flag always 1
    bhs[1] = 0x80;

    // Byte 2: response code
    bhs[2] = response;

    // AHS length = 0, data length = 0

    // ITT (bytes 16-19)
    bhs[16..20].copy_from_slice(&itt.to_be_bytes());

    // Reserved (bytes 20-23)

    // StatSN (bytes 24-27)
    bhs[24..28].copy_from_slice(&stat_sn.to_be_bytes());

    // ExpCmdSN (bytes 28-31)
    bhs[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());

    // MaxCmdSN (bytes 32-35)
    bhs[32..36].copy_from_slice(&max_cmd_sn.to_be_bytes());

    // Bytes 36-39: reserved

    // Time2Wait (bytes 40-41)
    bhs[40..42].copy_from_slice(&time2wait.to_be_bytes());

    // Time2Retain (bytes 42-43)
    bhs[42..44].copy_from_slice(&time2retain.to_be_bytes());

    let mut pdu = Vec::with_capacity(48);
    pdu.extend_from_slice(&bhs);
    pdu
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_params_roundtrip() {
        let params = [
            ("HeaderDigest", "None"),
            ("DataDigest", "None"),
            ("MaxRecvDataSegmentLength", "262144"),
        ];
        let encoded = serialize_text_params(&params);
        let decoded = parse_text_params(&encoded);
        assert_eq!(
            decoded.get("HeaderDigest").map(|s| s.as_str()),
            Some("None")
        );
        assert_eq!(decoded.get("DataDigest").map(|s| s.as_str()), Some("None"));
        assert_eq!(
            decoded.get("MaxRecvDataSegmentLength").map(|s| s.as_str()),
            Some("262144")
        );
        assert_eq!(decoded.len(), 3);
    }

    #[test]
    fn pdu_login_response_structure() {
        let isid = [0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
        let data_params = serialize_text_params(&[("AuthMethod", "None")]);
        let pdu = build_login_response(
            true,
            0,
            1,
            isid,
            1,
            0xDEAD_BEEF,
            1,
            0,
            4,
            0,
            0,
            &data_params,
        );
        // Length must be a multiple of 4 (BHS + padded data)
        assert_eq!(pdu.len() % 4, 0);
        // Must be at least 48 bytes
        assert!(pdu.len() >= 48);
        // Opcode in byte 0 must be LOGIN_RSP
        assert_eq!(pdu[0] & 0x3F, opcode::LOGIN_RSP);
        // Transit bit set
        assert!(pdu[1] & 0x80 != 0);
        // NSG = 1
        assert_eq!(pdu[1] & 0x03, 1);
        // ITT at bytes 16-19
        let itt = u32::from_be_bytes([pdu[16], pdu[17], pdu[18], pdu[19]]);
        assert_eq!(itt, 0xDEAD_BEEF);
    }

    #[test]
    fn login_phase_text_negotiation() {
        let raw = b"InitiatorName=iqn.2024-01.io.teagarden:client\x00SessionType=Normal\x00";
        let params = parse_text_params(raw);
        assert_eq!(
            params.get("InitiatorName").map(|s| s.as_str()),
            Some("iqn.2024-01.io.teagarden:client")
        );
        assert_eq!(
            params.get("SessionType").map(|s| s.as_str()),
            Some("Normal")
        );
    }

    #[test]
    fn parse_text_params_ignores_no_equals() {
        let raw = b"NoEquals\x00Key=Value\x00\x00";
        let params = parse_text_params(raw);
        assert_eq!(params.len(), 1);
        assert_eq!(params.get("Key").map(|s| s.as_str()), Some("Value"));
    }

    #[test]
    fn bhs_from_to_roundtrip() {
        let mut raw = [0u8; 48];
        raw[0] = opcode::SCSI_CMD; // opcode
        raw[1] = 0x81; // flags
        raw[4] = 0; // ahs_len
        raw[5] = 0x00;
        raw[6] = 0x00;
        raw[7] = 0x20; // data_len = 32

        let bhs = Bhs::from_bytes(&raw);
        assert_eq!(bhs.opcode(), opcode::SCSI_CMD);
        assert_eq!(bhs.flags(), 0x81);
        assert_eq!(bhs.ahs_len(), 0);
        assert_eq!(bhs.data_len(), 32);

        let back = bhs.to_bytes();
        assert_eq!(&back[..], &raw[..]);
    }

    #[test]
    fn r2t_pdu_is_48_bytes() {
        let pdu = build_r2t(1, 2, 3, 0, 4, 0, 0, 512);
        assert_eq!(pdu.len(), 48);
        assert_eq!(pdu[0], opcode::R2T);
    }

    #[test]
    fn nop_in_with_data_is_padded() {
        let data = b"hello"; // 5 bytes → padded to 8
        let pdu = build_nop_in(0xFFFFFFFF, 0xFFFFFFFF, 1, 0, 4, data);
        assert_eq!(pdu.len() % 4, 0);
        assert_eq!(pdu.len(), 48 + 8);
        assert_eq!(pdu[0], opcode::NOP_IN);
    }

    #[test]
    fn logout_response_is_48_bytes() {
        let pdu = build_logout_response(0, 0xABCD_EF01, 5, 0, 4, 2, 0);
        assert_eq!(pdu.len(), 48);
        assert_eq!(pdu[0], opcode::LOGOUT_RSP);
        assert_eq!(pdu[2], 0); // response = success
    }

    #[test]
    fn scsi_response_has_correct_residual() {
        let pdu = build_scsi_response(0, 1024, false, true, 42, 7, 0, 4, &[]);
        // Residual at bytes 44-47
        let res = u32::from_be_bytes([pdu[44], pdu[45], pdu[46], pdu[47]]);
        assert_eq!(res, 1024);
        // Underflow flag set
        assert!(pdu[1] & 0x02 != 0);
    }
}
