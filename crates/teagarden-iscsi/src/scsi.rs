/// SCSI Command Descriptor Block opcodes handled by the target.
pub mod opcode {
    /// TEST UNIT READY — probe whether the LUN is ready.
    pub const TEST_UNIT_READY: u8 = 0x00;
    /// INQUIRY — report device type and identification.
    pub const INQUIRY: u8 = 0x12;
    /// READ CAPACITY(10) — return last LBA and block size (32-bit).
    pub const READ_CAPACITY_10: u8 = 0x25;
    /// READ CAPACITY(16) — return last LBA and block size (64-bit).
    pub const READ_CAPACITY_16: u8 = 0x9E;
    /// READ(10) — read blocks using a 32-bit LBA.
    pub const READ_10: u8 = 0x28;
    /// WRITE(10) — write blocks using a 32-bit LBA.
    pub const WRITE_10: u8 = 0x2A;
    /// SYNCHRONIZE CACHE(10) — flush cached writes to media.
    pub const SYNCHRONIZE_CACHE_10: u8 = 0x35;
    /// RESERVE(6) — acquire a LUN reservation.
    pub const RESERVE_6: u8 = 0x16;
    /// RELEASE(6) — release a LUN reservation.
    pub const RELEASE_6: u8 = 0x17;
    /// REPORT LUNS — enumerate available logical units.
    pub const REPORT_LUNS: u8 = 0xA0;
    /// MODE SENSE(10) — return device mode pages.
    pub const MODE_SENSE_10: u8 = 0x5A;
    /// WRITE SAME(10) — overwrite a range of blocks. (This target zero-fills
    /// the range rather than replicating the supplied data pattern.)
    pub const WRITE_SAME_10: u8 = 0x41;
}

/// A parsed SCSI command from an initiator's CDB, in the subset the target serves.
#[derive(Debug, Clone, PartialEq)]
pub enum ScsiCommand {
    /// TEST UNIT READY.
    TestUnitReady,
    /// INQUIRY request for device or vital-product-data identification.
    Inquiry {
        /// Enable Vital Product Data: request the page named by `page_code`.
        evpd: bool,
        /// VPD page code to return when `evpd` is set.
        page_code: u8,
        /// Maximum number of bytes the initiator will accept in the response.
        allocation_length: u16,
    },
    /// READ CAPACITY(10).
    ReadCapacity10,
    /// READ CAPACITY(16).
    ReadCapacity16 {
        /// Maximum number of bytes the initiator will accept in the response.
        allocation_length: u32,
    },
    /// READ(10) data transfer.
    Read10 {
        /// Starting logical block address.
        lba: u32,
        /// Number of logical blocks to read.
        transfer_length: u16,
    },
    /// WRITE(10) data transfer.
    Write10 {
        /// Starting logical block address.
        lba: u32,
        /// Number of logical blocks to write.
        transfer_length: u16,
    },
    /// SYNCHRONIZE CACHE(10) flush.
    SynchronizeCache10,
    /// RESERVE(6) — acquire a LUN reservation.
    Reserve6,
    /// RELEASE(6) — release a LUN reservation.
    Release6,
    /// REPORT LUNS enumeration.
    ReportLuns {
        /// SELECT REPORT field controlling which LUN classes to list.
        select_report: u8,
        /// Maximum number of bytes the initiator will accept in the response.
        allocation_length: u32,
    },
    /// MODE SENSE(10) request for mode pages.
    ModeSense10 {
        /// Mode page code requested (low 6 bits of the CDB field).
        page_code: u8,
        /// Subpage code requested.
        subpage_code: u8,
        /// Maximum number of bytes the initiator will accept in the response.
        allocation_length: u16,
    },
    /// WRITE SAME(10) — request to overwrite a range of blocks. This target
    /// ignores the supplied data pattern and zero-fills the range.
    WriteSame10 {
        /// Starting logical block address.
        lba: u32,
        /// Number of logical blocks to overwrite.
        num_blocks: u16,
    },
    /// Any opcode the target does not implement.
    Unsupported {
        /// The unrecognized SCSI opcode byte.
        opcode: u8,
    },
}

impl ScsiCommand {
    /// Parse a CDB into a `ScsiCommand`, returning `InvalidCdb` for an empty CDB.
    /// Most opcodes also reject CDBs shorter than the opcode requires, though a few
    /// (SYNCHRONIZE CACHE(10), RESERVE(6), RELEASE(6)) are accepted without a
    /// length check. Unknown opcodes parse as `Unsupported`.
    pub fn parse(cdb: &[u8]) -> Result<Self, crate::error::IscsiError> {
        if cdb.is_empty() {
            return Err(crate::error::IscsiError::InvalidCdb("empty CDB".into()));
        }
        match cdb[0] {
            opcode::TEST_UNIT_READY => {
                if cdb.len() < 6 {
                    return Err(crate::error::IscsiError::InvalidCdb("TUR too short".into()));
                }
                Ok(Self::TestUnitReady)
            }
            opcode::INQUIRY => {
                if cdb.len() < 6 {
                    return Err(crate::error::IscsiError::InvalidCdb(
                        "INQUIRY too short".into(),
                    ));
                }
                Ok(Self::Inquiry {
                    evpd: cdb[1] & 0x01 != 0,
                    page_code: cdb[2],
                    allocation_length: u16::from_be_bytes([cdb[3], cdb[4]]),
                })
            }
            opcode::READ_CAPACITY_10 => {
                if cdb.len() < 10 {
                    return Err(crate::error::IscsiError::InvalidCdb(
                        "RC10 too short".into(),
                    ));
                }
                Ok(Self::ReadCapacity10)
            }
            opcode::READ_CAPACITY_16 => {
                if cdb.len() < 16 {
                    return Err(crate::error::IscsiError::InvalidCdb(
                        "RC16 too short".into(),
                    ));
                }
                let alloc = u32::from_be_bytes([cdb[10], cdb[11], cdb[12], cdb[13]]);
                Ok(Self::ReadCapacity16 {
                    allocation_length: alloc,
                })
            }
            opcode::READ_10 => {
                if cdb.len() < 10 {
                    return Err(crate::error::IscsiError::InvalidCdb(
                        "READ10 too short".into(),
                    ));
                }
                Ok(Self::Read10 {
                    lba: u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]),
                    transfer_length: u16::from_be_bytes([cdb[7], cdb[8]]),
                })
            }
            opcode::WRITE_10 => {
                if cdb.len() < 10 {
                    return Err(crate::error::IscsiError::InvalidCdb(
                        "WRITE10 too short".into(),
                    ));
                }
                Ok(Self::Write10 {
                    lba: u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]),
                    transfer_length: u16::from_be_bytes([cdb[7], cdb[8]]),
                })
            }
            opcode::SYNCHRONIZE_CACHE_10 => Ok(Self::SynchronizeCache10),
            opcode::RESERVE_6 => Ok(Self::Reserve6),
            opcode::RELEASE_6 => Ok(Self::Release6),
            opcode::REPORT_LUNS => {
                if cdb.len() < 12 {
                    return Err(crate::error::IscsiError::InvalidCdb(
                        "REPORT_LUNS too short".into(),
                    ));
                }
                Ok(Self::ReportLuns {
                    select_report: cdb[2],
                    allocation_length: u32::from_be_bytes([cdb[6], cdb[7], cdb[8], cdb[9]]),
                })
            }
            opcode::MODE_SENSE_10 => {
                if cdb.len() < 10 {
                    return Err(crate::error::IscsiError::InvalidCdb(
                        "MODE_SENSE_10 too short".into(),
                    ));
                }
                Ok(Self::ModeSense10 {
                    page_code: cdb[2] & 0x3F,
                    subpage_code: cdb[3],
                    allocation_length: u16::from_be_bytes([cdb[7], cdb[8]]),
                })
            }
            opcode::WRITE_SAME_10 => {
                if cdb.len() < 10 {
                    return Err(crate::error::IscsiError::InvalidCdb(
                        "WRITE_SAME_10 too short".into(),
                    ));
                }
                Ok(Self::WriteSame10 {
                    lba: u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]),
                    num_blocks: u16::from_be_bytes([cdb[7], cdb[8]]),
                })
            }
            op => Ok(Self::Unsupported { opcode: op }),
        }
    }
}
