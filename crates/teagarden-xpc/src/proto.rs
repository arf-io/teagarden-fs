use crate::error::XpcError;

/// A request sent by an XPC client to the daemon.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum Request {
    /// List the entries directly under a directory prefix.
    List {
        /// Directory prefix to enumerate.
        path: String,
    },
    /// Fetch metadata for a single object.
    Stat {
        /// Key of the object to stat.
        path: String,
    },
    /// Read a byte range of an object's content.
    Download {
        /// Key of the object to read.
        file_id: String,
        /// Byte offset to start reading from.
        offset: u64,
        /// Number of bytes to read; `0` means read to the end.
        length: u64,
    },
    /// Write (create or overwrite) an object's full content.
    Upload {
        /// Destination key to write to.
        path: String,
        /// Object bytes to store.
        data: Vec<u8>,
    },
    /// Remove an object.
    Delete {
        /// Key of the object to delete.
        file_id: String,
    },
    /// Move an object from one key to another (copy-then-delete).
    Rename {
        /// Current key of the object.
        from: String,
        /// New key for the object.
        to: String,
    },
    /// Create a directory by writing a `.keep` sentinel under the prefix.
    CreateDir {
        /// Directory prefix to create.
        path: String,
    },
    /// Request a fresh sync anchor (the current server timestamp).
    SyncAnchor,
    /// List objects changed at or after a previously returned anchor.
    Changes {
        /// Unix-seconds anchor; only objects modified at or after it are returned.
        since: u64,
    },
}

/// A reply sent by the daemon for a [`Request`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum Response {
    /// Directory listing returned for a `List` request.
    Entries(Vec<Entry>),
    /// Metadata returned for a `Stat` request.
    Stat(EntryMeta),
    /// Object bytes returned for a `Download` request.
    Data(Vec<u8>),
    /// Key of the object written by an `Upload` request.
    FileId(String),
    /// Sync anchor (current Unix-seconds timestamp) returned for a `SyncAnchor` request.
    Anchor(u64),
    /// Set of changes returned for a `Changes` request.
    ChangeSet(Vec<Change>),
    /// Success reply for operations that produce no payload.
    Ok,
    /// Human-readable error message describing why a request failed.
    Error(String),
}

/// A single item in a directory listing.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Entry {
    /// Object key uniquely identifying the entry within the volume.
    pub file_id: String,
    /// Display name (last path component of the key).
    pub name: String,
    /// Whether the entry represents a directory rather than a file.
    pub is_dir: bool,
    /// Size of the object in bytes.
    pub size: u64,
    /// Last-modified time in Unix seconds.
    pub modified_secs: u64,
    /// Opaque content-version token used by the File Provider for change tracking.
    pub version_content: Vec<u8>,
    /// Metadata-version counter used by the File Provider for change tracking.
    pub version_meta: u64,
}

/// Metadata for a single object, returned by a `Stat` request.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EntryMeta {
    /// Object key uniquely identifying the item within the volume.
    pub file_id: String,
    /// Display name (last path component of the key).
    pub name: String,
    /// Whether the item represents a directory rather than a file.
    pub is_dir: bool,
    /// Size of the object in bytes.
    pub size: u64,
    /// Last-modified time in Unix seconds.
    pub modified_secs: u64,
    /// Opaque content-version token used by the File Provider for change tracking.
    pub version_content: Vec<u8>,
    /// Metadata-version counter used by the File Provider for change tracking.
    pub version_meta: u64,
}

/// A single change record in a `Changes` result.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Change {
    /// Sequence number ordering this change within the change set.
    pub seq: u64,
    /// Key of the object that changed.
    pub file_id: String,
    /// Kind of change that occurred.
    pub op: ChangeOp,
    /// Time the change occurred, in Unix seconds.
    pub timestamp_secs: u64,
}

/// The kind of change recorded for an object.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum ChangeOp {
    /// The object was newly created.
    Created,
    /// The object's content or metadata was updated.
    Modified,
    /// The object was removed.
    Deleted,
}

/// Serializes a request to its bincode wire representation.
pub fn encode_request(req: &Request) -> Result<Vec<u8>, XpcError> {
    bincode::serialize(req).map_err(|e| XpcError::Encode(e.to_string()))
}

/// Deserializes a request from its bincode wire representation.
pub fn decode_request(buf: &[u8]) -> Result<Request, XpcError> {
    bincode::deserialize(buf).map_err(|e| XpcError::Decode(e.to_string()))
}

/// Serializes a response to its bincode wire representation.
pub fn encode_response(resp: &Response) -> Result<Vec<u8>, XpcError> {
    bincode::serialize(resp).map_err(|e| XpcError::Encode(e.to_string()))
}

/// Deserializes a response from its bincode wire representation.
pub fn decode_response(buf: &[u8]) -> Result<Response, XpcError> {
    bincode::deserialize(buf).map_err(|e| XpcError::Decode(e.to_string()))
}
