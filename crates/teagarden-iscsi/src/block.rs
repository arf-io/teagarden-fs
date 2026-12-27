/// Logical block size advertised to iSCSI initiators (the SCSI LBA size), in bytes.
pub const ISCSI_BLOCK_SIZE: u64 = 4096;
/// Native teagarden storage block size, in bytes — the granularity at which the
/// backend reads, encrypts, and writes data.
pub const TEAGARDEN_BLOCK_SIZE: u64 = 512 * 1024;
/// Number of iSCSI logical blocks that fit inside one teagarden storage block.
pub const ISCSI_BLOCKS_PER_TEAGARDEN_BLOCK: u64 = TEAGARDEN_BLOCK_SIZE / ISCSI_BLOCK_SIZE;

/// A byte range mapped onto the teagarden storage blocks that contain it, used to
/// translate an iSCSI LBA request into the backend block(s) that must be touched.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockSpan {
    /// Index of the first teagarden storage block covered by the range.
    pub first_block: u64,
    /// Index of the last teagarden storage block covered by the range (inclusive).
    pub last_block: u64,
    /// Byte offset within `first_block` at which the range begins.
    pub offset_in_first: u64,
    /// Total length of the range in bytes.
    pub byte_length: u64,
}

impl BlockSpan {
    /// Returns true when the span begins at a storage-block boundary and spans a
    /// whole number of storage blocks (so it can be read/written without a
    /// read-modify-write cycle).
    pub fn is_aligned(&self) -> bool {
        self.offset_in_first == 0 && self.byte_length.is_multiple_of(TEAGARDEN_BLOCK_SIZE)
    }
}

/// Translate an iSCSI request (`start_lba`, `num_iscsi_blocks`) into the
/// `BlockSpan` of teagarden storage blocks it touches. Returns an `Alignment`
/// error if the byte arithmetic overflows.
pub fn lba_to_block_span(
    start_lba: u64,
    num_iscsi_blocks: u64,
) -> Result<BlockSpan, crate::error::IscsiError> {
    let byte_start = start_lba
        .checked_mul(ISCSI_BLOCK_SIZE)
        .ok_or_else(|| crate::error::IscsiError::Alignment("LBA overflow".into()))?;
    let byte_length = num_iscsi_blocks
        .checked_mul(ISCSI_BLOCK_SIZE)
        .ok_or_else(|| crate::error::IscsiError::Alignment("length overflow".into()))?;

    let first_block = byte_start / TEAGARDEN_BLOCK_SIZE;
    let last_block = (byte_start + byte_length.saturating_sub(1)) / TEAGARDEN_BLOCK_SIZE;
    let offset_in_first = byte_start % TEAGARDEN_BLOCK_SIZE;

    Ok(BlockSpan {
        first_block,
        last_block,
        offset_in_first,
        byte_length,
    })
}

/// Number of addressable iSCSI logical blocks in a volume of the given byte size.
pub fn capacity_to_lba_count(volume_bytes: u64) -> u64 {
    volume_bytes / ISCSI_BLOCK_SIZE
}
