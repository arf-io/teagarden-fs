/// Errors produced while parsing SCSI/iSCSI requests or serving the target.
#[derive(Debug, thiserror::Error)]
pub enum IscsiError {
    /// A SCSI CHECK CONDITION carrying the sense key / ASC / ASCQ to report back
    /// to the initiator.
    #[error("SCSI sense: key={sense_key:#04x} asc={asc:#04x} ascq={ascq:#04x}")]
    Sense {
        /// SCSI sense key identifying the error category (e.g. ILLEGAL REQUEST).
        sense_key: u8,
        /// Additional Sense Code — the specific error within the sense key.
        asc: u8,
        /// Additional Sense Code Qualifier — further refines the `asc`.
        ascq: u8,
    },
    /// A Command Descriptor Block that was malformed or too short to parse.
    #[error("invalid CDB: {0}")]
    InvalidCdb(String),
    /// Invalid or unparseable target configuration.
    #[error("config error: {0}")]
    Config(String),
    /// An underlying I/O failure from the storage backend or socket.
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    /// A request whose byte range could not be aligned/mapped onto storage blocks.
    #[error("block alignment: {0}")]
    Alignment(String),
}

impl IscsiError {
    /// Sense for ILLEGAL REQUEST / INVALID FIELD IN CDB (key 0x05, ASC 0x20).
    pub fn illegal_request() -> Self {
        Self::Sense {
            sense_key: 0x05,
            asc: 0x20,
            ascq: 0x00,
        }
    }

    /// Sense for NOT READY / LOGICAL UNIT NOT READY (key 0x02, ASC 0x04).
    pub fn not_ready() -> Self {
        Self::Sense {
            sense_key: 0x02,
            asc: 0x04,
            ascq: 0x00,
        }
    }

    /// Sense for RESERVATION CONFLICT (key 0x06), reported when the LUN is held
    /// by another initiator's reservation.
    pub fn reservation_conflict() -> Self {
        Self::Sense {
            sense_key: 0x06,
            asc: 0x00,
            ascq: 0x00,
        }
    }
}
