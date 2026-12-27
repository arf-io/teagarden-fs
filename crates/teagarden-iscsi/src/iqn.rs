/// Build the target IQN for a volume, e.g. `iqn.2024-01.io.teagarden:<volume_id>`.
pub fn build_iqn(volume_id: &str) -> String {
    format!("iqn.2024-01.io.teagarden:{volume_id}")
}

/// Returns true if `iqn` is well-formed: an `iqn.` prefix, a `YYYY-MM`-style
/// naming-authority date, and a `:` separating the unique suffix.
pub fn validate_iqn(iqn: &str) -> bool {
    if !iqn.starts_with("iqn.") {
        return false;
    }
    let rest = &iqn[4..];
    if rest.len() < 8 {
        return false;
    }
    let date_part = &rest[..7];
    if !date_part.chars().enumerate().all(
        |(i, c)| {
            if i == 4 {
                c == '-'
            } else {
                c.is_ascii_digit()
            }
        },
    ) {
        return false;
    }
    if rest.as_bytes().get(7) != Some(&b'.') {
        return false;
    }
    rest.contains(':')
}
