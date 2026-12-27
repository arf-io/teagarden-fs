use crate::error::NzbError;
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::HashMap;

/// A single Usenet article that makes up part of a file.
#[derive(Debug, Clone)]
pub struct NzbSegment {
    /// Usenet message ID (without angle brackets) used in the `BODY` command.
    pub message_id: String,
    /// 1-based position of this segment within its file, used for ordering.
    pub number: u32,
    /// Encoded size of this segment in bytes, as declared in the NZB.
    pub bytes: u64,
}

/// One file described by an NZB, split across one or more [`NzbSegment`]s.
#[derive(Debug, Clone)]
pub struct NzbFile {
    /// Subject line of the originating Usenet post, often containing the filename.
    pub subject: String,
    /// Poster (From header) of the originating Usenet post.
    pub poster: String,
    /// Post date as a Unix timestamp.
    pub date: u64,
    /// Newsgroups the article was posted to.
    pub groups: Vec<String>,
    /// Article segments that together form the file.
    pub segments: Vec<NzbSegment>,
}

/// A parsed NZB index: its `<meta>` key/value pairs and the files it references.
#[derive(Debug, Clone)]
pub struct NzbDocument {
    /// `<meta>` entries keyed by their `type` attribute (e.g. `title`, `password`).
    pub meta: HashMap<String, String>,
    /// Files described by the NZB.
    pub files: Vec<NzbFile>,
}

impl NzbDocument {
    /// Parse NZB XML into a document of files, segments, and `<meta>` entries.
    pub fn parse(xml: &str) -> Result<Self, NzbError> {
        let mut reader = Reader::from_str(xml);
        // NOT trim_text(true): quick-xml 0.41 splits character data around entity
        // references, so per-event trimming would eat the whitespace *inside* a
        // value ("Rock &amp; Roll" -> "Rock&Roll"). Whitespace-only text between
        // elements is instead discarded by clearing the buffer at each Start, and
        // the accumulated value is trimmed once when the closing tag consumes it.
        reader.config_mut().trim_text(false);

        let mut meta: HashMap<String, String> = HashMap::new();
        let mut files: Vec<NzbFile> = Vec::new();

        let mut current_meta_key: Option<String> = None;
        let mut current_file: Option<NzbFile> = None;
        let mut current_segment: Option<NzbSegment> = None;
        let mut in_groups = false;

        // quick-xml 0.41 emits entity references as their own `Event::GeneralRef`
        // rather than inlining them in `Event::Text`. So `<segment>a&amp;b</segment>`
        // arrives as Text("a") + GeneralRef("amp") + Text("b"). Character data is
        // therefore ACCUMULATED here and consumed at the closing tag; assigning on
        // each Text event (as this parser used to) would silently truncate any value
        // containing an entity.
        let mut text_buf = String::new();

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    let local_name = e.local_name();
                    let name = std::str::from_utf8(local_name.as_ref())
                        .map_err(|e| NzbError::Xml(e.to_string()))?;

                    // A new element begins: any character data seen so far belongs
                    // to the enclosing element and is not this one's content.
                    text_buf.clear();

                    match name {
                        "meta" => {
                            let key = e
                                .attributes()
                                .filter_map(|a| a.ok())
                                .find(|a| a.key.local_name().as_ref() == b"type")
                                .and_then(|a| String::from_utf8(a.value.to_vec()).ok());
                            current_meta_key = key;
                        }
                        "file" => {
                            let mut subject = String::new();
                            let mut poster = String::new();
                            let mut date = 0u64;
                            for attr in e.attributes().filter_map(|a| a.ok()) {
                                let k = attr.key.local_name();
                                let v = String::from_utf8(attr.value.to_vec()).unwrap_or_default();
                                match k.as_ref() {
                                    b"subject" => subject = v,
                                    b"poster" => poster = v,
                                    b"date" => date = v.parse().unwrap_or(0),
                                    _ => {}
                                }
                            }
                            current_file = Some(NzbFile {
                                subject,
                                poster,
                                date,
                                groups: Vec::new(),
                                segments: Vec::new(),
                            });
                        }
                        "groups" => in_groups = true,
                        "segment" => {
                            let mut number = 0u32;
                            let mut bytes = 0u64;
                            for attr in e.attributes().filter_map(|a| a.ok()) {
                                let k = attr.key.local_name();
                                let v = String::from_utf8(attr.value.to_vec()).unwrap_or_default();
                                match k.as_ref() {
                                    b"number" => number = v.parse().unwrap_or(0),
                                    b"bytes" => bytes = v.parse().unwrap_or(0),
                                    _ => {}
                                }
                            }
                            current_segment = Some(NzbSegment {
                                message_id: String::new(),
                                number,
                                bytes,
                            });
                        }
                        _ => {}
                    }
                }
                Ok(Event::End(e)) => {
                    let local_name = e.local_name();
                    let name = std::str::from_utf8(local_name.as_ref())
                        .map_err(|e| NzbError::Xml(e.to_string()))?;

                    match name {
                        "meta" => {
                            if let Some(key) = current_meta_key.take() {
                                meta.insert(key, text_buf.trim().to_string());
                            }
                        }
                        "file" => {
                            if let Some(f) = current_file.take() {
                                files.push(f);
                            }
                        }
                        "group" => {
                            if in_groups {
                                if let Some(file) = current_file.as_mut() {
                                    file.groups.push(text_buf.trim().to_string());
                                }
                            }
                        }
                        "groups" => in_groups = false,
                        "segment" => {
                            if let (Some(mut seg), Some(file)) =
                                (current_segment.take(), current_file.as_mut())
                            {
                                seg.message_id = text_buf.trim().to_string();
                                file.segments.push(seg);
                            }
                        }
                        _ => {}
                    }
                    text_buf.clear();
                }
                Ok(Event::Text(e)) => {
                    // quick-xml 0.41 removed `BytesText::unescape()` (which was
                    // decode-then-unescape-predefined-entities). Reproduce exactly
                    // that, rather than `xml10_content()`, which decodes and
                    // normalizes EOLs but does NOT resolve entities.
                    let decoded = e.decode().map_err(|e| NzbError::Xml(e.to_string()))?;
                    let text = quick_xml::escape::unescape(&decoded)
                        .map_err(|e| NzbError::Xml(e.to_string()))?;
                    text_buf.push_str(&text);
                }
                Ok(Event::GeneralRef(e)) => {
                    // An `&entity;` / `&#NN;` reference inside character data.
                    // Reconstruct the reference and resolve it with the same
                    // unescaper used for Text, so predefined AND numeric character
                    // references are handled by tested upstream code.
                    let name = e.decode().map_err(|e| NzbError::Xml(e.to_string()))?;
                    let reference = format!("&{name};");
                    let resolved = quick_xml::escape::unescape(&reference)
                        .map_err(|e| NzbError::Xml(e.to_string()))?;
                    text_buf.push_str(&resolved);
                }
                Ok(Event::DocType(_))
                | Ok(Event::PI(_))
                | Ok(Event::Decl(_))
                | Ok(Event::Comment(_))
                | Ok(Event::CData(_))
                | Ok(Event::Empty(_)) => {}
                Ok(Event::Eof) => break,
                Err(e) => return Err(NzbError::Xml(e.to_string())),
            }
        }

        Ok(NzbDocument { meta, files })
    }

    /// Total encoded size in bytes summed across every segment of every file.
    pub fn total_bytes(&self) -> u64 {
        self.files
            .iter()
            .flat_map(|f| f.segments.iter())
            .map(|s| s.bytes)
            .sum()
    }

    /// Number of files described by the NZB.
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// The `title` `<meta>` value, if present.
    pub fn title(&self) -> Option<&str> {
        self.meta.get("title").map(String::as_str)
    }

    /// The `password` `<meta>` value, if present.
    pub fn password(&self) -> Option<&str> {
        self.meta.get("password").map(String::as_str)
    }
}
