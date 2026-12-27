use std::path::PathBuf;
use teagarden_nzb::{decode_yenc, decode_yenc_multi, NzbConfig, NzbDocument, NzbDownloader};

const SAMPLE_NZB: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nzb PUBLIC "-//newzBin//DTD NZB 1.1//EN" "http://www.newzbin.com/DTD/nzb/nzb-1.1.dtd">
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">My Download</meta>
    <meta type="password">secret</meta>
  </head>
  <file poster="poster@example.com" date="1234567890" subject="[1/5] filename.rar">
    <groups>
      <group>alt.binaries.example</group>
    </groups>
    <segments>
      <segment bytes="750000" number="1">message-id@example.com</segment>
      <segment bytes="250000" number="2">message-id2@example.com</segment>
    </segments>
  </file>
</nzb>"#;

#[test]
fn test_parse_valid_nzb() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    assert_eq!(doc.file_count(), 1);
    let file = &doc.files[0];
    assert_eq!(file.subject, "[1/5] filename.rar");
    assert_eq!(file.poster, "poster@example.com");
    assert_eq!(file.date, 1234567890);
}

#[test]
fn test_meta_extraction() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    assert_eq!(
        doc.meta.get("title").map(String::as_str),
        Some("My Download")
    );
    assert_eq!(doc.meta.get("password").map(String::as_str), Some("secret"));
}

#[test]
fn test_title_helper() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    assert_eq!(doc.title(), Some("My Download"));
}

#[test]
fn test_password_helper() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    assert_eq!(doc.password(), Some("secret"));
}

#[test]
fn test_total_bytes() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    assert_eq!(doc.total_bytes(), 1_000_000);
}

#[test]
fn test_file_count() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    assert_eq!(doc.file_count(), 1);
}

#[test]
fn test_groups_parsed() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    assert_eq!(doc.files[0].groups, vec!["alt.binaries.example"]);
}

#[test]
fn test_segments_parsed() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    let segs = &doc.files[0].segments;
    assert_eq!(segs.len(), 2);
    assert_eq!(segs[0].message_id, "message-id@example.com");
    assert_eq!(segs[0].number, 1);
    assert_eq!(segs[0].bytes, 750_000);
    assert_eq!(segs[1].message_id, "message-id2@example.com");
    assert_eq!(segs[1].number, 2);
    assert_eq!(segs[1].bytes, 250_000);
}

#[test]
fn test_parse_invalid_xml() {
    let result = NzbDocument::parse("<broken");
    assert!(result.is_err());
}

#[test]
fn test_empty_file_list() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head></head>
</nzb>"#;
    let doc = NzbDocument::parse(xml).unwrap();
    assert_eq!(doc.file_count(), 0);
    assert_eq!(doc.total_bytes(), 0);
}

#[test]
fn test_yenc_simple_roundtrip() {
    let original: Vec<u8> = (0u8..=255).collect();
    let encoded: Vec<u8> = original
        .iter()
        .flat_map(|&b| {
            let enc = b.wrapping_add(42);
            if enc == b'=' || enc == 0x00 || enc == b'\n' || enc == b'\r' {
                vec![b'=', (enc.wrapping_add(64))]
            } else {
                vec![enc]
            }
        })
        .collect();

    let mut yenc_input = b"=ybegin line=128 size=256 name=test.bin\n".to_vec();
    yenc_input.extend_from_slice(&encoded);
    yenc_input.extend_from_slice(b"\n=yend size=256\n");

    let decoded = decode_yenc(&yenc_input).unwrap();
    assert_eq!(decoded, original);
}

#[test]
fn test_yenc_escape_sequences() {
    let mut yenc_input = b"=ybegin line=128 size=3 name=esc.bin\n".to_vec();
    yenc_input.extend_from_slice(b"=J=L=M");
    yenc_input.extend_from_slice(b"\n=yend size=3\n");

    let decoded = decode_yenc(&yenc_input).unwrap();
    assert_eq!(decoded.len(), 3);
    // '=' is 0x3D=61; escaped: next byte 'J'=74, decoded = (74-64-42) wrapping = 224
    assert_eq!(decoded[0], b'J'.wrapping_sub(64).wrapping_sub(42));
    // 'L'=76 -> (76-64-42) wrapping = 226
    assert_eq!(decoded[1], b'L'.wrapping_sub(64).wrapping_sub(42));
    // 'M'=77 -> (77-64-42) wrapping = 227
    assert_eq!(decoded[2], b'M'.wrapping_sub(64).wrapping_sub(42));
}

#[test]
fn test_yenc_empty_data() {
    let yenc_input = b"=ybegin line=128 size=0 name=empty.bin\n\n=yend size=0\n";
    let decoded = decode_yenc(yenc_input).unwrap();
    assert!(decoded.is_empty());
}

#[test]
fn test_yenc_single_byte() {
    let b: u8 = b'A';
    let enc = b.wrapping_add(42);
    let mut yenc_input = b"=ybegin line=128 size=1 name=single.bin\n".to_vec();
    yenc_input.push(enc);
    yenc_input.extend_from_slice(b"\n=yend size=1\n");
    let decoded = decode_yenc(&yenc_input).unwrap();
    assert_eq!(decoded, vec![b'A']);
}

#[test]
fn test_yenc_meta_name() {
    let mut yenc_input = b"=ybegin line=128 size=1 name=myfile.bin\n".to_vec();
    yenc_input.push(b'A'.wrapping_add(42));
    yenc_input.extend_from_slice(b"\n=yend size=1\n");
    let (_data, meta) = decode_yenc_multi(&yenc_input).unwrap();
    assert_eq!(meta.name, "myfile.bin");
    assert_eq!(meta.size, 1);
}

#[test]
fn test_yenc_missing_header() {
    let result = decode_yenc(b"not yenc data\n");
    assert!(result.is_err());
}

#[test]
fn test_downloader_validate_valid() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    let config = NzbConfig::default();
    let dl = NzbDownloader::new(config);
    assert!(dl.validate(&doc).is_ok());
}

#[test]
fn test_downloader_validate_empty_files() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head></head>
</nzb>"#;
    let doc = NzbDocument::parse(xml).unwrap();
    let dl = NzbDownloader::new(NzbConfig::default());
    assert!(dl.validate(&doc).is_err());
}

#[test]
fn test_downloader_validate_zero_connections() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    let config = NzbConfig {
        connections: 0,
        ..NzbConfig::default()
    };
    let dl = NzbDownloader::new(config);
    assert!(dl.validate(&doc).is_err());
}

#[test]
fn test_downloader_plan_body_commands() {
    let doc = NzbDocument::parse(SAMPLE_NZB).unwrap();
    let dl = NzbDownloader::new(NzbConfig::default());
    let plan = dl.plan(&doc);
    assert_eq!(plan.len(), 2);
    assert_eq!(plan[0], "BODY <message-id@example.com>");
    assert_eq!(plan[1], "BODY <message-id2@example.com>");
}

#[test]
fn test_nzbconfig_defaults() {
    let cfg = NzbConfig::default();
    assert_eq!(cfg.server, "news.example.com");
    assert_eq!(cfg.port, 563);
    assert!(cfg.ssl);
    assert!(cfg.username.is_none());
    assert!(cfg.password.is_none());
    assert_eq!(cfg.connections, 4);
    assert_eq!(cfg.output_dir, PathBuf::from("."));
}

/// Regression test for the quick-xml 0.36 -> 0.41 upgrade.
///
/// 0.41 stopped inlining entity references in `Event::Text` and now emits them as
/// separate `Event::GeneralRef` events, so `a&amp;b` arrives as three events. A
/// parser that assigns (rather than accumulates) character data silently TRUNCATES
/// every value containing an entity. This asserts the accumulation is correct for
/// predefined entities, numeric character references, and hex character references,
/// in all three places NZB carries character data.
#[test]
fn entities_in_character_data_are_not_truncated() {
    const NZB: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">Rock &amp; Roll &#65;&#x42;</meta>
  </head>
  <file poster="p" date="1" subject="s">
    <groups>
      <group>alt.binaries.a&amp;b</group>
    </groups>
    <segments>
      <segment bytes="10" number="1">part1&amp;of2@news</segment>
    </segments>
  </file>
</nzb>"#;

    let doc = NzbDocument::parse(NZB).expect("parse");

    assert_eq!(
        doc.meta.get("title").map(String::as_str),
        Some("Rock & Roll AB"),
        "predefined + numeric + hex refs must all resolve and concatenate"
    );
    assert_eq!(
        doc.files[0].groups,
        vec!["alt.binaries.a&b".to_string()],
        "group text must not be split into two entries by the entity"
    );
    assert_eq!(
        doc.files[0].segments[0].message_id, "part1&of2@news",
        "segment message-id must not be truncated at the entity"
    );
}
