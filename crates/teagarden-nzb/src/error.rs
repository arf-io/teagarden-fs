/// Errors produced while parsing, decoding, or downloading an NZB.
#[derive(Debug, thiserror::Error)]
pub enum NzbError {
    /// The NZB XML could not be parsed.
    #[error("XML parse error: {0}")]
    Xml(String),
    /// A yEnc-encoded article body could not be decoded.
    #[error("yEnc decode error: {0}")]
    YencDecode(String),
    /// The NZB is structurally valid XML but semantically invalid (e.g. no files or segments).
    #[error("invalid NZB: {0}")]
    InvalidNzb(String),
    /// The NNTP connection, handshake, or a server response failed.
    #[error("NNTP error: {0}")]
    Nntp(String),
    /// An underlying filesystem or socket I/O operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
