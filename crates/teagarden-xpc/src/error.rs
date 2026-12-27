/// Errors raised by the XPC transport and message codec.
#[derive(Debug, thiserror::Error)]
pub enum XpcError {
    /// Underlying socket or filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A request or response could not be serialized to bytes.
    #[error("encode error: {0}")]
    Encode(String),
    /// A received frame could not be deserialized into a protocol message.
    #[error("decode error: {0}")]
    Decode(String),
    /// An inbound frame's declared length exceeds the maximum allowed size (bytes).
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
}
