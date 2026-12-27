//! S3 `ListObjects` pagination, delimiter grouping, and continuation tokens.
//!
//! The core is a pure `paginate` function so the (subtle) ordering, grouping,
//! and truncation logic can be unit-tested exhaustively without a live gateway.
//! It is shared by ListObjectsV1 (`marker`/`NextMarker`) and ListObjectsV2
//! (`continuation-token`/`NextContinuationToken`); the HTTP layer is responsible
//! for the version-specific token encoding (V2 tokens are base64, V1 markers are
//! raw keys).

use base64::Engine as _;

/// Hard cap on `max-keys`, matching the S3 service limit. Larger requests are
/// clamped to this value.
pub const MAX_KEYS_LIMIT: usize = 1000;

/// Normalized, version-agnostic listing parameters.
#[derive(Debug, Clone, Default)]
pub struct ListParams {
    /// Key prefix (relative to the bucket). Empty means "whole bucket".
    pub prefix: String,
    /// Group delimiter (e.g. `/`). `None` disables CommonPrefixes rollup.
    pub delimiter: Option<String>,
    /// Maximum number of keys + common prefixes to return (clamped to
    /// `[0, MAX_KEYS_LIMIT]`).
    pub max_keys: usize,
    /// Resume point — keys strictly greater than this are returned. Already
    /// decoded to a raw key by the caller (from a V2 continuation-token or a V1
    /// marker). Takes precedence over `start_after`.
    pub cursor: Option<String>,
    /// V2 `start-after` — like `cursor` but only used when `cursor` is absent.
    pub start_after: Option<String>,
}

impl ListParams {
    /// The effective exclusive lower-bound key: `cursor` if present, else
    /// `start_after`.
    fn lower_bound(&self) -> Option<&str> {
        self.cursor.as_deref().or(self.start_after.as_deref())
    }
}

/// Result of paginating a sorted key set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagedKeys {
    /// Keys returned as `<Contents>`, in lexicographic order.
    pub contents: Vec<String>,
    /// Rolled-up `<CommonPrefixes>`, in lexicographic order.
    pub common_prefixes: Vec<String>,
    /// True when more keys remain beyond this page.
    pub is_truncated: bool,
    /// Raw key to resume after on the next page. `Some` whenever `is_truncated`.
    pub next_cursor: Option<String>,
    /// `Contents.len() + CommonPrefixes.len()` — the S3 `KeyCount`.
    pub key_count: usize,
}

/// Paginate `keys` according to `p`.
///
/// `keys` may be in any order and may contain duplicates or entries that do not
/// match the prefix; this function sorts, de-duplicates, and prefix-filters
/// internally. The algorithm walks the sorted keys once: when the delimiter
/// produces a common prefix, the *entire* group of keys under that prefix is
/// skipped in the same pass, so a prefix is never emitted twice and the
/// continuation cursor always advances past the whole group (no cross-page
/// duplication).
pub fn paginate(mut keys: Vec<String>, p: &ListParams) -> PagedKeys {
    keys.sort();
    keys.dedup();

    let max_keys = p.max_keys.min(MAX_KEYS_LIMIT);

    // max-keys=0 is a terminal empty page. Reporting IsTruncated=true here would
    // be an unsatisfiable promise of progress (no key is ever returned, so no
    // continuation token can advance), making a compliant paginator loop forever.
    if max_keys == 0 {
        return PagedKeys {
            contents: Vec::new(),
            common_prefixes: Vec::new(),
            is_truncated: false,
            next_cursor: None,
            key_count: 0,
        };
    }

    let lower = p.lower_bound();
    let plen = p.prefix.len();

    // Working set: prefix-matching keys strictly above the lower bound.
    let working: Vec<&String> = keys
        .iter()
        .filter(|k| k.starts_with(&p.prefix))
        .filter(|k| lower.is_none_or(|c| k.as_str() > c))
        .collect();

    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut count = 0usize;
    let mut is_truncated = false;
    let mut next_cursor: Option<String> = None;
    let mut last_key: Option<String> = None;

    let mut i = 0;
    while i < working.len() {
        if count >= max_keys {
            is_truncated = true;
            next_cursor = last_key.clone();
            break;
        }
        let key = working[i];
        if let Some(delim) = &p.delimiter {
            if !delim.is_empty() {
                let rest = &key[plen..];
                if let Some(idx) = rest.find(delim.as_str()) {
                    let cp_end = plen + idx + delim.len();
                    let cp = key[..cp_end].to_string();
                    common_prefixes.push(cp.clone());
                    count += 1;
                    // Skip the whole group sharing this common prefix.
                    while i < working.len() && working[i].starts_with(&cp) {
                        last_key = Some(working[i].clone());
                        i += 1;
                    }
                    continue;
                }
            }
        }
        contents.push(key.clone());
        last_key = Some(key.clone());
        count += 1;
        i += 1;
    }

    // For max_keys >= 1, any truncation path has processed at least one key, so
    // `last_key` (hence `next_cursor`) is always set when `is_truncated` is true.
    debug_assert!(!is_truncated || next_cursor.is_some());

    let key_count = contents.len() + common_prefixes.len();
    PagedKeys {
        contents,
        common_prefixes,
        is_truncated,
        next_cursor,
        key_count,
    }
}

/// Encode a raw resume key as an opaque V2 continuation token.
///
/// Uses URL-safe base64 *without* padding so the token contains only
/// `[A-Za-z0-9_-]` and can be placed in a query string (and SigV4-signed)
/// without further percent-encoding.
pub fn encode_token(raw_key: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw_key.as_bytes())
}

/// Decode a V2 continuation token back to a raw resume key. Returns `None` on
/// malformed input (treated as "start from the beginning").
pub fn decode_token(token: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .ok()?;
    String::from_utf8(bytes).ok()
}

/// Percent-encode a string for S3 `encoding-type=url`, leaving RFC 3986
/// unreserved characters and `/` unescaped (the conventional interpretation
/// used by AWS clients, which decode the result back to the raw key).
pub fn url_encode(s: &str) -> String {
    const UNRESERVED_EXTRA: &[u8] = b"-._~/";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || UNRESERVED_EXTRA.contains(&b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(
                char::from_digit((b >> 4) as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
            out.push(
                char::from_digit((b & 0xf) as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn params(max_keys: usize) -> ListParams {
        ListParams {
            max_keys,
            ..Default::default()
        }
    }

    #[test]
    fn empty_input_is_not_truncated() {
        let r = paginate(vec![], &params(1000));
        assert_eq!(r.contents.len(), 0);
        assert!(!r.is_truncated);
        assert_eq!(r.next_cursor, None);
        assert_eq!(r.key_count, 0);
    }

    #[test]
    fn under_max_keys_is_not_truncated() {
        let r = paginate(keys(&["b", "a", "c"]), &params(1000));
        assert_eq!(r.contents, keys(&["a", "b", "c"])); // sorted
        assert!(!r.is_truncated);
        assert_eq!(r.key_count, 3);
    }

    #[test]
    fn exact_fit_is_not_truncated() {
        let r = paginate(keys(&["a", "b", "c"]), &params(3));
        assert_eq!(r.contents, keys(&["a", "b", "c"]));
        assert!(
            !r.is_truncated,
            "an exact-fit final page must not be truncated"
        );
        assert_eq!(r.next_cursor, None);
    }

    #[test]
    fn over_max_keys_truncates_with_cursor() {
        let r = paginate(keys(&["a", "b", "c", "d"]), &params(2));
        assert_eq!(r.contents, keys(&["a", "b"]));
        assert!(r.is_truncated);
        assert_eq!(r.next_cursor, Some("b".to_string()));
    }

    /// The border of the product's own largest page, whatever a client asks for.
    #[test]
    fn no_page_holds_more_than_the_limit_and_the_rest_follows() {
        let all: Vec<String> = (0..=MAX_KEYS_LIMIT).map(|i| format!("{i:05}")).collect();
        let first = paginate(all.clone(), &params(5 * MAX_KEYS_LIMIT));
        assert_eq!(first.contents, all[..1000]);
        assert!(first.is_truncated);
        let rest = ListParams {
            cursor: first.next_cursor,
            ..params(5 * MAX_KEYS_LIMIT)
        };
        let rest = paginate(all.clone(), &rest);
        assert_eq!(rest.contents, all[1000..]);
        assert!(!rest.is_truncated);
        // One key less fits on one page.
        assert!(!paginate(all[1..].to_vec(), &params(usize::MAX)).is_truncated);
    }

    #[test]
    fn cursor_resumes_after_last_key_no_gaps_no_dupes() {
        let all = keys(&["a", "b", "c", "d", "e"]);
        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let p = ListParams {
                max_keys: 2,
                cursor: cursor.clone(),
                ..Default::default()
            };
            let page = paginate(all.clone(), &p);
            seen.extend(page.contents.clone());
            if !page.is_truncated {
                break;
            }
            cursor = page.next_cursor;
        }
        assert_eq!(seen, all, "every key exactly once, in order, across pages");
    }

    #[test]
    fn start_after_is_exclusive() {
        let p = ListParams {
            max_keys: 1000,
            start_after: Some("b".to_string()),
            ..Default::default()
        };
        let r = paginate(keys(&["a", "b", "c", "d"]), &p);
        assert_eq!(r.contents, keys(&["c", "d"]));
    }

    #[test]
    fn cursor_takes_precedence_over_start_after() {
        let p = ListParams {
            max_keys: 1000,
            cursor: Some("c".to_string()),
            start_after: Some("a".to_string()),
            ..Default::default()
        };
        let r = paginate(keys(&["a", "b", "c", "d"]), &p);
        assert_eq!(r.contents, keys(&["d"]));
    }

    #[test]
    fn delimiter_rolls_up_common_prefixes() {
        let p = ListParams {
            max_keys: 1000,
            delimiter: Some("/".to_string()),
            ..Default::default()
        };
        let r = paginate(keys(&["a/1", "a/2", "b/1", "top.txt"]), &p);
        assert_eq!(r.contents, keys(&["top.txt"]));
        assert_eq!(r.common_prefixes, keys(&["a/", "b/"]));
        assert_eq!(r.key_count, 3); // 1 content + 2 prefixes
        assert!(!r.is_truncated);
    }

    #[test]
    fn delimiter_with_prefix_groups_below_prefix() {
        let p = ListParams {
            prefix: "docs/".to_string(),
            delimiter: Some("/".to_string()),
            max_keys: 1000,
            ..Default::default()
        };
        let r = paginate(keys(&["docs/a/1", "docs/a/2", "docs/b.txt", "other/x"]), &p);
        assert_eq!(r.contents, keys(&["docs/b.txt"]));
        assert_eq!(r.common_prefixes, keys(&["docs/a/"]));
    }

    #[test]
    fn delimiter_pagination_never_duplicates_a_prefix() {
        // Two groups, max-keys=1 forces the prefix split across pages; the second
        // page must NOT re-emit the first group's common prefix.
        let all = keys(&["a/1", "a/2", "a/3", "b/1", "b/2"]);
        let p1 = ListParams {
            delimiter: Some("/".to_string()),
            max_keys: 1,
            ..Default::default()
        };
        let page1 = paginate(all.clone(), &p1);
        assert_eq!(page1.common_prefixes, keys(&["a/"]));
        assert!(page1.is_truncated);
        // Cursor must be past the whole "a/" group (i.e. "a/3").
        assert_eq!(page1.next_cursor, Some("a/3".to_string()));

        let p2 = ListParams {
            delimiter: Some("/".to_string()),
            max_keys: 1,
            cursor: page1.next_cursor,
            ..Default::default()
        };
        let page2 = paginate(all, &p2);
        assert_eq!(page2.common_prefixes, keys(&["b/"]), "no duplicate a/");
        assert!(!page2.is_truncated);
    }

    #[test]
    fn max_keys_clamped_to_limit() {
        let big: Vec<String> = (0..1100).map(|i| format!("k{i:05}")).collect();
        let r = paginate(
            big,
            &ListParams {
                max_keys: 100_000,
                ..Default::default()
            },
        );
        assert_eq!(r.contents.len(), MAX_KEYS_LIMIT);
        assert!(r.is_truncated);
    }

    #[test]
    fn max_keys_zero_is_a_terminal_empty_page() {
        // max-keys=0 must NOT be truncated — otherwise a compliant client loops
        // forever (it can never make progress with a zero page size).
        let r = paginate(keys(&["a", "b"]), &params(0));
        assert_eq!(r.contents.len(), 0);
        assert!(!r.is_truncated);
        assert_eq!(r.next_cursor, None);
        assert_eq!(r.key_count, 0);
    }

    #[test]
    fn token_round_trips() {
        for k in ["", "a/b/c.txt", "key with spaces", "emoji-🚀", "a=b&c"] {
            assert_eq!(decode_token(&encode_token(k)).as_deref(), Some(k));
        }
    }

    #[test]
    fn decode_bad_token_is_none() {
        assert_eq!(decode_token("!!!not base64!!!"), None);
    }

    #[test]
    fn url_encode_escapes_specials_keeps_slash() {
        assert_eq!(url_encode("a/b c.txt"), "a/b%20c.txt");
        assert_eq!(url_encode("plain-_.~/"), "plain-_.~/");
        assert_eq!(url_encode("k+v&x=y"), "k%2Bv%26x%3Dy");
    }

    // --- adversarial edge cases (confirmed correct during the feature audit) ---

    #[test]
    fn bare_key_is_not_swallowed_by_its_own_group() {
        // "a" has no delimiter in it, so it is a Content; "a/b","a/c" roll up to
        // "a/". The group-skip must not consume the bare "a".
        let p = ListParams {
            delimiter: Some("/".to_string()),
            max_keys: 1000,
            ..Default::default()
        };
        let r = paginate(keys(&["a", "a/b", "a/c"]), &p);
        assert_eq!(r.contents, keys(&["a"]));
        assert_eq!(r.common_prefixes, keys(&["a/"]));
    }

    #[test]
    fn key_equal_to_prefix_is_content() {
        let p = ListParams {
            prefix: "foo".to_string(),
            delimiter: Some("/".to_string()),
            max_keys: 1000,
            ..Default::default()
        };
        let r = paginate(keys(&["foo", "foo/bar", "foobar"]), &p);
        // "foo" and "foobar" have no delimiter after the prefix → Contents;
        // "foo/bar" rolls up to "foo/".
        assert_eq!(r.contents, keys(&["foo", "foobar"]));
        assert_eq!(r.common_prefixes, keys(&["foo/"]));
    }

    #[test]
    fn multibyte_delimiter_does_not_panic_and_groups_correctly() {
        // A 2-byte UTF-8 delimiter must not split a char boundary when slicing.
        let p = ListParams {
            delimiter: Some("é".to_string()),
            max_keys: 1000,
            ..Default::default()
        };
        let r = paginate(keys(&["aébc", "aéxy", "z"]), &p);
        assert_eq!(r.contents, keys(&["z"]));
        assert_eq!(r.common_prefixes, keys(&["aé"]));
    }

    #[test]
    fn multibyte_keys_paginate_in_byte_order() {
        let r = paginate(keys(&["é", "a", "z", "🚀"]), &params(2));
        // String Ord is UTF-8 byte order: a < z < é < 🚀
        assert_eq!(r.contents, keys(&["a", "z"]));
        assert!(r.is_truncated);
        assert_eq!(r.next_cursor, Some("z".to_string()));
    }
}
