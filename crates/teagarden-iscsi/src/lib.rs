//! Partial iSCSI target protocol library for generic block devices (RFC 7143).
//!
//! Login, SCSI framing, CHAP, and a TCP server are implemented. Standard
//! SendTargets discovery and LUN enumeration are not interoperable with the
//! tested initiator, so the teagarden CLI refuses to expose this as a usable
//! encrypted block-device target.
//!
//! The crate splits into block-address translation, CHAP authentication, target
//! configuration / access control, IQN handling, iSCSI PDU and SCSI CDB codecs,
//! and the TCP server that ties them together.

#![deny(missing_docs)]

/// LBA-to-storage-block address translation and block-size constants.
pub mod block;
/// CHAP (RFC 1994) credentials and challenge/response authentication.
pub mod chap;
/// Target configuration and initiator access-control rules.
pub mod config;
/// Error type for the iSCSI target and SCSI sense helpers.
pub mod error;
/// File-backed `BlockDevice` storage backend.
pub mod file_device;
/// IQN construction and validation.
pub mod iqn;
/// iSCSI PDU types and big-endian wire encoding/decoding.
pub mod pdu;
/// SCSI command (CDB) opcodes and parsing.
pub mod scsi;
/// The iSCSI TCP server, session handling, and `BlockDevice` trait.
pub mod server;

pub use error::IscsiError;
pub use file_device::FileBlockDevice;
