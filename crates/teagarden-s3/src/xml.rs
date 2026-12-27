/// S3 XML response builders.
///
/// S3's REST API returns XML bodies for list operations, errors, and other
/// structured responses. This module produces those XML strings without
/// pulling in a full serialization framework — the schemas are small and fixed.
///
/// All user-supplied strings are passed through [`xml_escape`] before
/// interpolation to prevent XML injection.
use chrono::{DateTime, Utc};

/// True if `c` is a legal XML 1.0 character. Most C0 control bytes (everything
/// except tab/LF/CR) cannot be represented in XML 1.0 at all — not even as a
/// numeric reference — so they must be dropped to keep the document well-formed.
fn is_xml_1_0_char(c: char) -> bool {
    matches!(c,
        '\u{9}' | '\u{A}' | '\u{D}'
        | '\u{20}'..='\u{D7FF}'
        | '\u{E000}'..='\u{FFFD}'
        | '\u{10000}'..='\u{10FFFF}')
}

/// Escape a string for safe embedding in an XML text node or attribute value.
///
/// XML-1.0-invalid control characters are dropped so the response is always
/// well-formed regardless of `encoding-type`. (Keys containing such bytes should
/// be listed with `encoding-type=url` for byte-exact fidelity.)
pub(crate) fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if is_xml_1_0_char(c) => out.push(c),
            _ => {} // drop XML-invalid control characters
        }
    }
    out
}

/// Render a `<ListAllMyBucketsResult>` body for ListBuckets, listing each
/// `(name, creation date)` pair under the given owner identity.
pub fn list_buckets_response(
    owner_id: &str,
    owner_name: &str,
    buckets: &[(&str, DateTime<Utc>)],
) -> String {
    let bucket_xml: String = buckets
        .iter()
        .map(|(name, created)| {
            format!(
                "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
                xml_escape(name),
                created.format("%Y-%m-%dT%H:%M:%S.000Z")
            )
        })
        .collect();

    let oid = xml_escape(owner_id);
    let oname = xml_escape(owner_name);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Owner><ID>{oid}</ID><DisplayName>{oname}</DisplayName></Owner>
  <Buckets>{bucket_xml}</Buckets>
</ListAllMyBucketsResult>"#
    )
}

/// Full input set for rendering a `<ListBucketResult>` (ListObjectsV1 or V2).
///
/// The HTTP layer fills this from [`crate::listing::PagedKeys`] plus the request
/// parameters; the builder renders the version-appropriate fields.
#[derive(Default)]
pub struct ListObjectsXml<'a> {
    /// Name of the bucket being listed.
    pub bucket: &'a str,
    /// Prefix filter applied to the listing (empty when none).
    pub prefix: &'a str,
    /// Group delimiter that rolls keys up into `<CommonPrefixes>`, if requested.
    pub delimiter: Option<&'a str>,
    /// Maximum number of keys plus common prefixes returned in this page.
    pub max_keys: usize,
    /// `Some("url")` when `encoding-type=url` was requested.
    pub encoding_type: Option<&'a str>,
    /// Whether the listing was truncated and another page is available.
    pub is_truncated: bool,
    /// Count of keys plus common prefixes in this page (ListObjectsV2 `KeyCount`).
    pub key_count: usize,
    /// The object entries returned in this page.
    pub contents: &'a [ObjectEntry],
    /// Common prefixes rolled up by the delimiter.
    pub common_prefixes: &'a [String],
    // V2-only:
    /// V2 continuation token supplied by the client for this page.
    pub continuation_token: Option<&'a str>,
    /// V2 token to fetch the next page when truncated.
    pub next_continuation_token: Option<&'a str>,
    /// V2 exclusive start key (`start-after`).
    pub start_after: Option<&'a str>,
    // V1-only:
    /// V1 marker supplied by the client for this page.
    pub marker: Option<&'a str>,
    /// V1 marker to fetch the next page when truncated.
    pub next_marker: Option<&'a str>,
}

impl ListObjectsXml<'_> {
    fn url_encoding(&self) -> bool {
        matches!(self.encoding_type, Some("url"))
    }
}

/// Escape a value for XML, first URL-encoding it when `encoding-type=url` is in
/// effect (so keys/prefixes/delimiters with reserved or non-ASCII bytes are
/// transmitted safely and decoded back by the client).
fn enc(value: &str, url: bool) -> String {
    if url {
        xml_escape(&crate::listing::url_encode(value))
    } else {
        xml_escape(value)
    }
}

/// Render a `<ListBucketResult>`. `v2` selects ListObjectsV2 semantics
/// (`KeyCount`, `ContinuationToken`/`NextContinuationToken`, `StartAfter`)
/// versus V1 (`Marker`/`NextMarker`).
pub fn list_bucket_result_xml(out: &ListObjectsXml, v2: bool) -> String {
    let url = out.url_encoding();
    let contents: String = out.contents.iter().map(|o| o.to_xml_encoded(url)).collect();
    let common: String = out
        .common_prefixes
        .iter()
        .map(|p| {
            format!(
                "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                enc(p, url)
            )
        })
        .collect();

    let mut head = format!(
        "<Name>{}</Name><Prefix>{}</Prefix>",
        xml_escape(out.bucket),
        enc(out.prefix, url),
    );
    if let Some(d) = out.delimiter {
        head.push_str(&format!("<Delimiter>{}</Delimiter>", enc(d, url)));
    }
    if let Some(e) = out.encoding_type {
        head.push_str(&format!("<EncodingType>{}</EncodingType>", xml_escape(e)));
    }
    head.push_str(&format!("<MaxKeys>{}</MaxKeys>", out.max_keys));

    if v2 {
        head.push_str(&format!("<KeyCount>{}</KeyCount>", out.key_count));
        if let Some(t) = out.continuation_token {
            head.push_str(&format!(
                "<ContinuationToken>{}</ContinuationToken>",
                xml_escape(t)
            ));
        }
        if let Some(t) = out.next_continuation_token {
            head.push_str(&format!(
                "<NextContinuationToken>{}</NextContinuationToken>",
                xml_escape(t)
            ));
        }
        if let Some(s) = out.start_after {
            head.push_str(&format!("<StartAfter>{}</StartAfter>", enc(s, url)));
        }
    } else {
        head.push_str(&format!(
            "<Marker>{}</Marker>",
            enc(out.marker.unwrap_or(""), url)
        ));
        if let Some(m) = out.next_marker {
            head.push_str(&format!("<NextMarker>{}</NextMarker>", enc(m, url)));
        }
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  {head}
  <IsTruncated>{}</IsTruncated>
  {contents}{common}
</ListBucketResult>"#,
        out.is_truncated
    )
}

/// Backward-compatible thin wrapper: ListObjectsV2 with no delimiter/pagination.
pub fn list_objects_v2_response(
    bucket: &str,
    prefix: &str,
    objects: &[ObjectEntry],
    is_truncated: bool,
) -> String {
    list_bucket_result_xml(
        &ListObjectsXml {
            bucket,
            prefix,
            max_keys: 1000,
            is_truncated,
            key_count: objects.len(),
            contents: objects,
            ..Default::default()
        },
        true,
    )
}

/// One object entry rendered as a `<Contents>` element in a list response.
pub struct ObjectEntry {
    /// The object's full key.
    pub key: String,
    /// Object size in bytes.
    pub size: u64,
    /// Last-modified timestamp.
    pub last_modified: DateTime<Utc>,
    /// The object's ETag (its content hash). Stored unquoted; the renderer wraps it in the quotes S3 requires.
    pub etag: String,
}

impl ObjectEntry {
    /// Render this entry as `<Contents>` XML without URL-encoding the key.
    pub fn to_xml(&self) -> String {
        self.to_xml_encoded(false)
    }

    /// Render this entry, URL-encoding the key when `url` is set.
    pub fn to_xml_encoded(&self, url: bool) -> String {
        format!(
            "<Contents>\
               <Key>{}</Key>\
               <Size>{}</Size>\
               <LastModified>{}</LastModified>\
               <ETag>&quot;{}&quot;</ETag>\
               <StorageClass>STANDARD</StorageClass>\
             </Contents>",
            enc(&self.key, url),
            self.size,
            self.last_modified.format("%Y-%m-%dT%H:%M:%S.000Z"),
            xml_escape(&self.etag),
        )
    }
}

// ---------------------------------------------------------------------------
// Multipart upload XML
// ---------------------------------------------------------------------------

/// `<InitiateMultipartUploadResult>` — response to CreateMultipartUpload.
pub fn create_multipart_upload_response(bucket: &str, key: &str, upload_id: &str) -> String {
    let ebucket = xml_escape(bucket);
    let ekey = xml_escape(key);
    let euid = xml_escape(upload_id);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Bucket>{ebucket}</Bucket>
  <Key>{ekey}</Key>
  <UploadId>{euid}</UploadId>
</InitiateMultipartUploadResult>"#
    )
}

/// `<CompleteMultipartUploadResult>` — response to CompleteMultipartUpload.
pub fn complete_multipart_upload_response(
    location: &str,
    bucket: &str,
    key: &str,
    etag: &str,
) -> String {
    let eloc = xml_escape(location);
    let ebucket = xml_escape(bucket);
    let ekey = xml_escape(key);
    let eetag = xml_escape(etag);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Location>{eloc}</Location>
  <Bucket>{ebucket}</Bucket>
  <Key>{ekey}</Key>
  <ETag>&quot;{eetag}&quot;</ETag>
</CompleteMultipartUploadResult>"#
    )
}

/// One part entry for `<ListPartsResult>`.
pub struct PartEntry {
    /// 1-based number of this uploaded part.
    pub part_number: u32,
    /// The part's ETag (its content hash). Stored unquoted; the renderer wraps it in the quotes S3 requires.
    pub etag: String,
    /// Part size in bytes.
    pub size: u64,
}

/// `<ListPartsResult>` — response to ListParts.
pub fn list_parts_response(
    bucket: &str,
    key: &str,
    upload_id: &str,
    parts: &[PartEntry],
) -> String {
    let parts_xml: String = parts
        .iter()
        .map(|p| {
            format!(
                "<Part><PartNumber>{}</PartNumber><ETag>&quot;{}&quot;</ETag><Size>{}</Size></Part>",
                p.part_number, xml_escape(&p.etag), p.size
            )
        })
        .collect();
    let ebucket = xml_escape(bucket);
    let ekey = xml_escape(key);
    let euid = xml_escape(upload_id);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListPartsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Bucket>{ebucket}</Bucket>
  <Key>{ekey}</Key>
  <UploadId>{euid}</UploadId>
  {parts_xml}
</ListPartsResult>"#
    )
}

/// One in-progress multipart upload entry for `<ListMultipartUploadsResult>`.
pub struct MultipartUploadEntry {
    /// Identifier of the in-progress upload.
    pub upload_id: String,
    /// Target object key of the upload.
    pub key: String,
    /// Time the upload was initiated.
    pub initiated: DateTime<Utc>,
}

/// `<ListMultipartUploadsResult>` — response to ListMultipartUploads.
pub fn list_multipart_uploads_response(bucket: &str, uploads: &[MultipartUploadEntry]) -> String {
    let uploads_xml: String = uploads
        .iter()
        .map(|u| {
            format!(
                "<Upload>\
                   <Key>{}</Key>\
                   <UploadId>{}</UploadId>\
                   <Initiated>{}</Initiated>\
                 </Upload>",
                xml_escape(&u.key),
                xml_escape(&u.upload_id),
                u.initiated.to_rfc3339(),
            )
        })
        .collect();
    let ebucket = xml_escape(bucket);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Bucket>{ebucket}</Bucket>
  {uploads_xml}
</ListMultipartUploadsResult>"#
    )
}

// ---------------------------------------------------------------------------
// GetBucketLocation XML
// ---------------------------------------------------------------------------

/// `<LocationConstraint>` — response to GetBucketLocation.
pub fn get_bucket_location_response(region: &str) -> String {
    let eregion = xml_escape(region);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">{eregion}</LocationConstraint>"#
    )
}

// ---------------------------------------------------------------------------
// ListObjectsV1 XML
// ---------------------------------------------------------------------------

/// Backward-compatible thin wrapper: ListObjectsV1 with no delimiter/pagination.
pub fn list_objects_v1_response(
    bucket: &str,
    prefix: &str,
    marker: &str,
    objects: &[ObjectEntry],
    is_truncated: bool,
) -> String {
    list_bucket_result_xml(
        &ListObjectsXml {
            bucket,
            prefix,
            max_keys: 1000,
            is_truncated,
            key_count: objects.len(),
            contents: objects,
            marker: Some(marker),
            ..Default::default()
        },
        false,
    )
}

// ---------------------------------------------------------------------------
// DeleteObjects XML
// ---------------------------------------------------------------------------

/// Render a `<DeleteResult>` body for DeleteObjects, listing successfully
/// deleted keys and per-key `(key, message)` error pairs.
pub fn delete_objects_response(deleted: &[&str], errors: &[(&str, &str)]) -> String {
    let deleted_xml: String = deleted
        .iter()
        .map(|k| format!("<Deleted><Key>{}</Key></Deleted>", xml_escape(k)))
        .collect();
    let error_xml: String = errors
        .iter()
        .map(|(k, msg)| {
            format!(
                "<Error><Key>{}</Key><Message>{}</Message></Error>",
                xml_escape(k),
                xml_escape(msg)
            )
        })
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  {deleted_xml}{error_xml}
</DeleteResult>"#
    )
}

/// Build a minimal S3 error XML body.
pub fn error_response(code: &str, message: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>{}</Code><Message>{}</Message></Error>"#,
        xml_escape(code),
        xml_escape(message),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn fixed_ts() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2024, 1, 15, 10, 30, 0).unwrap()
    }

    // ---------------------------------------------------------------------------
    // xml_escape
    // ---------------------------------------------------------------------------

    #[test]
    fn xml_escape_ampersand() {
        assert_eq!(xml_escape("a&b"), "a&amp;b");
    }

    #[test]
    fn xml_escape_less_than() {
        assert_eq!(xml_escape("a<b"), "a&lt;b");
    }

    #[test]
    fn xml_escape_greater_than() {
        assert_eq!(xml_escape("a>b"), "a&gt;b");
    }

    #[test]
    fn xml_escape_double_quote() {
        assert_eq!(xml_escape("a\"b"), "a&quot;b");
    }

    #[test]
    fn xml_escape_single_quote() {
        assert_eq!(xml_escape("a'b"), "a&apos;b");
    }

    #[test]
    fn xml_escape_no_special_chars() {
        assert_eq!(xml_escape("hello-world"), "hello-world");
    }

    #[test]
    fn xml_injection_in_bucket_name() {
        let ts = fixed_ts();
        let out = list_buckets_response("id", "owner", &[("<script>", ts)]);
        assert!(
            !out.contains("<script>"),
            "raw angle bracket must not appear"
        );
        assert!(out.contains("&lt;script&gt;"), "must be escaped");
    }

    #[test]
    fn xml_injection_in_error_message() {
        let out = error_response("NoSuchKey", "key </Key><Injected/> not found");
        assert!(
            !out.contains("</Key>"),
            "injection must not appear verbatim"
        );
        assert!(out.contains("&lt;/Key&gt;"));
    }

    // ---------------------------------------------------------------------------
    // list_buckets_response
    // ---------------------------------------------------------------------------

    #[test]
    fn list_buckets_has_xml_declaration() {
        let out = list_buckets_response("owner-id", "owner-name", &[]);
        assert!(out.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
    }

    #[test]
    fn list_buckets_contains_owner_id() {
        let out = list_buckets_response("my-owner-id", "my-owner", &[]);
        assert!(out.contains("<ID>my-owner-id</ID>"));
    }

    #[test]
    fn list_buckets_contains_owner_display_name() {
        let out = list_buckets_response("id", "display-name-here", &[]);
        assert!(out.contains("<DisplayName>display-name-here</DisplayName>"));
    }

    #[test]
    fn list_buckets_contains_bucket_name() {
        let ts = fixed_ts();
        let out = list_buckets_response("id", "owner", &[("my-bucket", ts)]);
        assert!(out.contains("<Name>my-bucket</Name>"));
    }

    #[test]
    fn list_buckets_contains_creation_date() {
        let ts = fixed_ts();
        let out = list_buckets_response("id", "owner", &[("b", ts)]);
        assert!(out.contains("2024-01-15T10:30:00.000Z"));
    }

    #[test]
    fn list_buckets_multiple_buckets() {
        let ts = fixed_ts();
        let buckets = [("alpha", ts), ("beta", ts)];
        let out = list_buckets_response("id", "owner", &buckets);
        assert!(out.contains("<Name>alpha</Name>"));
        assert!(out.contains("<Name>beta</Name>"));
    }

    #[test]
    fn list_buckets_empty_bucket_list() {
        let out = list_buckets_response("id", "owner", &[]);
        assert!(out.contains("<Buckets></Buckets>"));
    }

    #[test]
    fn list_buckets_is_well_formed_xml() {
        let ts = fixed_ts();
        let out = list_buckets_response("id", "owner", &[("bucket1", ts)]);
        assert!(out.contains("</ListAllMyBucketsResult>"));
        assert!(out.contains("</Owner>"));
        assert!(out.contains("</Buckets>"));
    }

    // ---------------------------------------------------------------------------
    // list_objects_v2_response
    // ---------------------------------------------------------------------------

    #[test]
    fn list_objects_v2_contains_bucket_name() {
        let out = list_objects_v2_response("my-bucket", "", &[], false);
        assert!(out.contains("<Name>my-bucket</Name>"));
    }

    #[test]
    fn list_objects_v2_contains_prefix() {
        let out = list_objects_v2_response("b", "images/", &[], false);
        assert!(out.contains("<Prefix>images/</Prefix>"));
    }

    #[test]
    fn list_objects_v2_key_count_matches_entries() {
        let ts = fixed_ts();
        let entries = vec![
            ObjectEntry {
                key: "a.txt".into(),
                size: 10,
                last_modified: ts,
                etag: "aaa".into(),
            },
            ObjectEntry {
                key: "b.txt".into(),
                size: 20,
                last_modified: ts,
                etag: "bbb".into(),
            },
        ];
        let out = list_objects_v2_response("b", "", &entries, false);
        assert!(out.contains("<KeyCount>2</KeyCount>"));
    }

    #[test]
    fn list_objects_v2_contains_key_and_size() {
        let ts = fixed_ts();
        let entries = vec![ObjectEntry {
            key: "photos/img.jpg".into(),
            size: 4096,
            last_modified: ts,
            etag: "deadbeef".into(),
        }];
        let out = list_objects_v2_response("bucket", "", &entries, false);
        assert!(out.contains("<Key>photos/img.jpg</Key>"));
        assert!(out.contains("<Size>4096</Size>"));
    }

    #[test]
    fn list_objects_v2_etag_is_quoted() {
        let ts = fixed_ts();
        let entries = vec![ObjectEntry {
            key: "f.bin".into(),
            size: 1,
            last_modified: ts,
            etag: "cafebabe".into(),
        }];
        let out = list_objects_v2_response("b", "", &entries, false);
        // The ETag value is XML-entity-escaped in the output (&quot; = ").
        // Either the raw quote characters or the XML entity form is acceptable —
        // verify that the etag value appears flanked by quote markers.
        let has_raw_quotes = out.contains("\"cafebabe\"");
        let has_entity_quotes = out.contains("&quot;cafebabe&quot;");
        assert!(
            has_raw_quotes || has_entity_quotes,
            "etag should be surrounded by quote characters (raw or entity-escaped), got: {out}"
        );
    }

    #[test]
    fn list_objects_v2_truncated_flag_true() {
        let out = list_objects_v2_response("b", "", &[], true);
        assert!(out.contains("<IsTruncated>true</IsTruncated>"));
    }

    #[test]
    fn list_objects_v2_truncated_flag_false() {
        let out = list_objects_v2_response("b", "", &[], false);
        assert!(out.contains("<IsTruncated>false</IsTruncated>"));
    }

    // ---------------------------------------------------------------------------
    // delete_objects_response
    // ---------------------------------------------------------------------------

    #[test]
    fn delete_objects_response_contains_deleted_keys() {
        let out = delete_objects_response(&["key1.txt", "key2.txt"], &[]);
        assert!(out.contains("<Deleted><Key>key1.txt</Key></Deleted>"));
        assert!(out.contains("<Deleted><Key>key2.txt</Key></Deleted>"));
    }

    #[test]
    fn delete_objects_response_contains_error_entries() {
        let out = delete_objects_response(&[], &[("bad.txt", "NoSuchKey")]);
        assert!(out.contains("<Key>bad.txt</Key>"));
        assert!(out.contains("<Message>NoSuchKey</Message>"));
    }

    #[test]
    fn delete_objects_response_is_well_formed() {
        let out = delete_objects_response(&["k.txt"], &[("missing.txt", "NotFound")]);
        assert!(out.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
        assert!(out.contains("</DeleteResult>"));
    }

    // ---------------------------------------------------------------------------
    // error_response
    // ---------------------------------------------------------------------------

    #[test]
    fn error_response_contains_code() {
        let out = error_response("NoSuchKey", "The key does not exist");
        assert!(out.contains("<Code>NoSuchKey</Code>"));
    }

    #[test]
    fn error_response_contains_message() {
        let out = error_response("AccessDenied", "Permission denied");
        assert!(out.contains("<Message>Permission denied</Message>"));
    }

    #[test]
    fn error_response_is_well_formed_xml() {
        let out = error_response("InternalError", "oops");
        assert!(out.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
        assert!(out.contains("</Error>"));
    }
}
