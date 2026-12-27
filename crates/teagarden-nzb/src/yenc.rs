use crate::error::NzbError;

/// Metadata recovered from the `=ybegin`/`=yend` lines of a yEnc article.
pub struct YencMeta {
    /// Filename from the `name=` field of the `=ybegin` line (empty if absent).
    pub name: String,
    /// Declared decoded size from the `size=` field (0 if absent).
    pub size: u64,
    /// CRC-32 checksum from the `pcrc32=`/`crc32=` field of `=yend`, if present.
    pub crc32: Option<u32>,
}

/// Decode a yEnc-encoded article body, returning just the decoded bytes.
pub fn decode_yenc(input: &[u8]) -> Result<Vec<u8>, NzbError> {
    let (data, _meta) = decode_yenc_multi(input)?;
    Ok(data)
}

/// Decode a yEnc-encoded article body, returning the decoded bytes together with
/// the [`YencMeta`] parsed from its header and trailer lines.
pub fn decode_yenc_multi(input: &[u8]) -> Result<(Vec<u8>, YencMeta), NzbError> {
    let mut lines = input.split(|&b| b == b'\n');

    let header = lines
        .next()
        .ok_or_else(|| NzbError::YencDecode("empty input".into()))?;
    let header = strip_cr(header);

    if !header.starts_with(b"=ybegin") {
        return Err(NzbError::YencDecode("missing =ybegin line".into()));
    }

    let name = parse_kv(header, b"name=")
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .unwrap_or_default();
    let size: u64 = parse_kv(header, b"size=")
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut output: Vec<u8> = Vec::with_capacity((size as usize).min(1 << 24));
    let mut crc32_val: Option<u32> = None;
    let mut part_size: Option<u64> = None;

    for line in lines {
        let line = strip_cr(line);
        if line.starts_with(b"=yend") {
            crc32_val = parse_kv(line, b"pcrc32=")
                .or_else(|| parse_kv(line, b"crc32="))
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|v| u32::from_str_radix(v.trim(), 16).ok());
            part_size = parse_kv(line, b"size=")
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|v| v.parse().ok());
            break;
        }
        if line.starts_with(b"=ypart") {
            continue;
        }
        decode_line(line, &mut output)?;
    }

    // Integrity: the trailer states this part's decoded size and CRC-32. A
    // mismatch means the article was damaged in transit or by the server; writing
    // it out would silently corrupt the file.
    if let Some(expected) = part_size {
        if expected != output.len() as u64 {
            return Err(NzbError::YencDecode(format!(
                "decoded {} bytes but =yend declares {expected}",
                output.len()
            )));
        }
    }
    if let Some(expected) = crc32_val {
        let actual = crc32(&output);
        if actual != expected {
            return Err(NzbError::YencDecode(format!(
                "CRC-32 mismatch: computed {actual:08x}, =yend declares {expected:08x}"
            )));
        }
    }

    Ok((
        output,
        YencMeta {
            name,
            size,
            crc32: crc32_val,
        },
    ))
}

/// CRC-32 (IEEE 802.3, reflected), the checksum yEnc trailers carry.
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn decode_line(line: &[u8], out: &mut Vec<u8>) -> Result<(), NzbError> {
    let mut i = 0;
    while i < line.len() {
        let b = line[i];
        if b == b'=' {
            i += 1;
            if i >= line.len() {
                return Err(NzbError::YencDecode("truncated escape sequence".into()));
            }
            let escaped = line[i];
            out.push(escaped.wrapping_sub(64).wrapping_sub(42));
        } else {
            out.push(b.wrapping_sub(42));
        }
        i += 1;
    }
    Ok(())
}

fn strip_cr(line: &[u8]) -> &[u8] {
    if line.ends_with(b"\r") {
        &line[..line.len() - 1]
    } else {
        line
    }
}

fn parse_kv<'a>(line: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let pos = line.windows(key.len()).position(|w| w == key)?;
    let start = pos + key.len();
    let rest = &line[start..];
    let end = rest
        .iter()
        .position(|&b| b == b' ' || b == b'\r' || b == b'\n')
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    fn article(data: &[u8], trailer: &str) -> Vec<u8> {
        let mut v = format!("=ybegin line=128 size={} name=a.bin\n", data.len()).into_bytes();
        v.extend(data.iter().map(|b| b.wrapping_add(42)));
        v.extend_from_slice(format!("\n{trailer}\n").as_bytes());
        v
    }

    #[test]
    fn a_matching_crc_and_size_decode() {
        // 'a'+42 = 139, a plain byte (no escape needed).
        let ok = article(b"abc", "=yend size=3 pcrc32=352441c2");
        assert_eq!(decode_yenc(&ok).unwrap(), b"abc");
    }

    #[test]
    fn a_wrong_crc_or_size_is_an_error() {
        let bad_crc = article(b"abc", "=yend size=3 pcrc32=00000000");
        assert!(
            matches!(decode_yenc(&bad_crc), Err(NzbError::YencDecode(m)) if m.contains("CRC-32"))
        );
        let bad_size = article(b"abc", "=yend size=4");
        assert!(
            matches!(decode_yenc(&bad_size), Err(NzbError::YencDecode(m)) if m.contains("declares"))
        );
    }
}
