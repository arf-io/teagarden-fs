use teagarden_iscsi::{
    block::{
        capacity_to_lba_count, lba_to_block_span, BlockSpan, ISCSI_BLOCK_SIZE, TEAGARDEN_BLOCK_SIZE,
    },
    chap::{compute_chap_response, verify_chap_response},
    config::{AccessMode, ChapMode, IscsiConfig},
    iqn::{build_iqn, validate_iqn},
    scsi::ScsiCommand,
    IscsiError,
};

// --- scsi tests ---

#[test]
fn test_parse_test_unit_ready() {
    let cdb = [0x00u8, 0, 0, 0, 0, 0];
    assert_eq!(
        ScsiCommand::parse(&cdb).unwrap(),
        ScsiCommand::TestUnitReady
    );
}

#[test]
fn test_parse_inquiry_no_evpd() {
    let cdb = [0x12u8, 0x00, 0x00, 0x00, 0x24, 0x00];
    let cmd = ScsiCommand::parse(&cdb).unwrap();
    assert_eq!(
        cmd,
        ScsiCommand::Inquiry {
            evpd: false,
            page_code: 0x00,
            allocation_length: 0x0024
        }
    );
}

#[test]
fn test_parse_inquiry_evpd() {
    let cdb = [0x12u8, 0x01, 0x80, 0x00, 0x40, 0x00];
    let cmd = ScsiCommand::parse(&cdb).unwrap();
    assert_eq!(
        cmd,
        ScsiCommand::Inquiry {
            evpd: true,
            page_code: 0x80,
            allocation_length: 0x0040
        }
    );
}

#[test]
fn test_parse_read_capacity_10() {
    let cdb = [0x25u8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        ScsiCommand::parse(&cdb).unwrap(),
        ScsiCommand::ReadCapacity10
    );
}

#[test]
fn test_parse_read_10() {
    // READ(10): opcode=0x28, lba at bytes 2-5, transfer_length at bytes 7-8
    let cdb = [0x28u8, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x08, 0x00];
    let cmd = ScsiCommand::parse(&cdb).unwrap();
    assert_eq!(
        cmd,
        ScsiCommand::Read10 {
            lba: 0x80,
            transfer_length: 8
        }
    );
}

#[test]
fn test_parse_write_10() {
    let cdb = [0x2Au8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00];
    let cmd = ScsiCommand::parse(&cdb).unwrap();
    assert_eq!(
        cmd,
        ScsiCommand::Write10 {
            lba: 0x100,
            transfer_length: 16
        }
    );
}

#[test]
fn test_parse_synchronize_cache_10() {
    let cdb = [0x35u8];
    assert_eq!(
        ScsiCommand::parse(&cdb).unwrap(),
        ScsiCommand::SynchronizeCache10
    );
}

#[test]
fn test_parse_report_luns() {
    let cdb = [0xA0u8, 0, 0x02, 0, 0, 0, 0x00, 0x00, 0x00, 0x10, 0, 0];
    let cmd = ScsiCommand::parse(&cdb).unwrap();
    assert_eq!(
        cmd,
        ScsiCommand::ReportLuns {
            select_report: 0x02,
            allocation_length: 0x10
        }
    );
}

#[test]
fn test_parse_unknown_opcode() {
    let cdb = [0xFFu8, 0, 0, 0, 0, 0];
    let cmd = ScsiCommand::parse(&cdb).unwrap();
    assert_eq!(cmd, ScsiCommand::Unsupported { opcode: 0xFF });
}

#[test]
fn test_parse_empty_cdb_error() {
    let result = ScsiCommand::parse(&[]);
    assert!(matches!(result, Err(IscsiError::InvalidCdb(_))));
}

// --- block tests ---

#[test]
fn test_lba_to_block_span_start() {
    let span = lba_to_block_span(0, 1).unwrap();
    assert_eq!(span.first_block, 0);
    assert_eq!(span.offset_in_first, 0);
    assert_eq!(span.byte_length, ISCSI_BLOCK_SIZE);
}

#[test]
fn test_lba_to_block_span_exact_one_teagarden_block() {
    // 128 iSCSI blocks of 4096 = 512 KiB = exactly one teagarden block
    // starting at lba 128 → byte_start = 128 * 4096 = 524288 = 1 * TEAGARDEN_BLOCK_SIZE
    let span = lba_to_block_span(128, 128).unwrap();
    assert_eq!(span.first_block, 1);
    assert_eq!(span.last_block, 1);
    assert_eq!(span.offset_in_first, 0);
    assert!(span.is_aligned());
}

#[test]
fn test_lba_to_block_span_crosses_blocks() {
    // lba 64 → byte_start = 64 * 4096 = 262144 (halfway through block 0)
    // 128 iSCSI blocks = 524288 bytes → end byte = 786431 → block 1
    let span = lba_to_block_span(64, 128).unwrap();
    assert_eq!(span.first_block, 0);
    assert_eq!(span.last_block, 1);
    assert_ne!(span.offset_in_first, 0);
    assert!(!span.is_aligned());
}

#[test]
fn test_block_span_is_aligned_true() {
    let span = BlockSpan {
        first_block: 0,
        last_block: 0,
        offset_in_first: 0,
        byte_length: TEAGARDEN_BLOCK_SIZE,
    };
    assert!(span.is_aligned());
}

#[test]
fn test_block_span_is_aligned_false_offset() {
    let span = BlockSpan {
        first_block: 0,
        last_block: 0,
        offset_in_first: 4096,
        byte_length: TEAGARDEN_BLOCK_SIZE,
    };
    assert!(!span.is_aligned());
}

#[test]
fn test_capacity_to_lba_count() {
    // 512 MiB / 4096 = 131072
    assert_eq!(capacity_to_lba_count(512 * 1024 * 1024), 131072);
}

// --- chap tests ---

#[test]
fn test_compute_chap_response_deterministic() {
    let secret = [1u8; 16];
    let challenge = b"test-challenge";
    let r1 = compute_chap_response(42, &secret, challenge);
    let r2 = compute_chap_response(42, &secret, challenge);
    assert_eq!(r1, r2);
}

#[test]
fn test_verify_chap_response_correct() {
    let secret = [0xABu8; 16];
    let challenge = b"hello";
    let response = compute_chap_response(1, &secret, challenge);
    assert!(verify_chap_response(1, &secret, challenge, &response));
}

#[test]
fn test_verify_chap_response_wrong() {
    let secret = [0xABu8; 16];
    let challenge = b"hello";
    let bad_response = [0u8; 16];
    assert!(!verify_chap_response(1, &secret, challenge, &bad_response));
}

// --- config tests ---

#[test]
fn test_iscsi_config_default_parses() {
    let cfg = IscsiConfig::default();
    assert_eq!(cfg.bind.port(), 3260);
    assert_eq!(cfg.allowed_initiators.len(), 1);
    assert_eq!(cfg.allowed_initiators[0].chap, ChapMode::Optional);
    assert_eq!(cfg.allowed_initiators[0].access, AccessMode::ReadWrite);
}

#[test]
fn test_is_allowed_wildcard_iqn_localhost() {
    let cfg = IscsiConfig::default();
    assert!(cfg.is_allowed("iqn.2024-01.io.teagarden:vol1", "127.0.0.1"));
}

// --- iqn tests ---

#[test]
fn test_build_iqn() {
    assert_eq!(build_iqn("test-vol"), "iqn.2024-01.io.teagarden:test-vol");
}

#[test]
fn test_validate_iqn_valid() {
    assert!(validate_iqn("iqn.2024-01.io.teagarden:test-vol"));
}

#[test]
fn test_validate_iqn_invalid_garbage() {
    assert!(!validate_iqn("not-an-iqn"));
    assert!(!validate_iqn("iqn."));
    assert!(!validate_iqn("eui.1234567890abcdef"));
}
