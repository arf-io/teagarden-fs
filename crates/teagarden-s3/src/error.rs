use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

/// An S3-protocol error that maps to a standard S3 error code, HTTP status, and
/// XML `<Error>` response body.
#[derive(Debug)]
pub enum S3Error {
    /// The named bucket does not exist (`NoSuchBucket`, 404).
    NoSuchBucket(String),
    /// The named object key does not exist (`NoSuchKey`, 404).
    NoSuchKey(String),
    /// The request is not authorized (`AccessDenied`, 403).
    AccessDenied,
    /// The request was malformed or otherwise invalid (`InvalidRequest`, 400).
    InvalidRequest(String),
    /// A request argument had an invalid value (`InvalidArgument`, 400).
    InvalidArgument(String),
    /// An unexpected server-side failure (`InternalError`, 500).
    InternalError(String),
    /// The gateway is temporarily at its concurrency limit (`SlowDown`, 503).
    SlowDown(String),
    /// The requested operation is not supported by this gateway (`NotImplemented`, 501).
    NotImplemented(String),
    /// The bucket name does not follow the S3 naming rules (`InvalidBucketName`, 400).
    InvalidBucketName(String),
    /// The bucket still holds objects (`BucketNotEmpty`, 409).
    BucketNotEmpty(String),
    /// The multipart upload id is not (or no longer) in progress (`NoSuchUpload`, 404).
    NoSuchUpload(String),
    /// A request body that must be XML was not understood (`MalformedXML`, 400).
    MalformedXml(String),
    /// A part named by CompleteMultipartUpload is missing or its ETag differs
    /// (`InvalidPart`, 400).
    InvalidPart(String),
    /// The parts of CompleteMultipartUpload are not in ascending order
    /// (`InvalidPartOrder`, 400).
    InvalidPartOrder(String),
    /// The requested byte range cannot be satisfied (`InvalidRange`, 416).
    InvalidRange(String),
    /// A precondition header (`If-Match`, `If-Unmodified-Since`) failed
    /// (`PreconditionFailed`, 412).
    PreconditionFailed(String),
}

impl S3Error {
    /// The S3 error code string (e.g. `"NoSuchBucket"`) for the `<Code>` element.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoSuchBucket(_) => "NoSuchBucket",
            Self::NoSuchKey(_) => "NoSuchKey",
            Self::AccessDenied => "AccessDenied",
            Self::InvalidRequest(_) => "InvalidRequest",
            Self::InvalidArgument(_) => "InvalidArgument",
            Self::InternalError(_) => "InternalError",
            Self::SlowDown(_) => "SlowDown",
            Self::NotImplemented(_) => "NotImplemented",
            Self::InvalidBucketName(_) => "InvalidBucketName",
            Self::BucketNotEmpty(_) => "BucketNotEmpty",
            Self::NoSuchUpload(_) => "NoSuchUpload",
            Self::MalformedXml(_) => "MalformedXML",
            Self::InvalidPart(_) => "InvalidPart",
            Self::InvalidPartOrder(_) => "InvalidPartOrder",
            Self::InvalidRange(_) => "InvalidRange",
            Self::PreconditionFailed(_) => "PreconditionFailed",
        }
    }

    /// The HTTP status code S3 clients expect for this error.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::NoSuchBucket(_) | Self::NoSuchKey(_) | Self::NoSuchUpload(_) => {
                StatusCode::NOT_FOUND
            }
            Self::BucketNotEmpty(_) => StatusCode::CONFLICT,
            Self::InvalidRange(_) => StatusCode::RANGE_NOT_SATISFIABLE,
            Self::PreconditionFailed(_) => StatusCode::PRECONDITION_FAILED,
            Self::AccessDenied => StatusCode::FORBIDDEN,
            Self::InvalidRequest(_)
            | Self::InvalidArgument(_)
            | Self::InvalidBucketName(_)
            | Self::MalformedXml(_)
            | Self::InvalidPart(_)
            | Self::InvalidPartOrder(_) => StatusCode::BAD_REQUEST,
            Self::InternalError(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::SlowDown(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::NotImplemented(_) => StatusCode::NOT_IMPLEMENTED,
        }
    }

    /// A human-readable description for the `<Message>` element of the response.
    pub fn message(&self) -> String {
        match self {
            Self::NoSuchBucket(b) => format!("The specified bucket does not exist: {b}"),
            Self::NoSuchKey(k) => format!("The specified key does not exist: {k}"),
            Self::AccessDenied => "Access denied".into(),
            Self::InvalidRequest(m)
            | Self::InvalidArgument(m)
            | Self::MalformedXml(m)
            | Self::InvalidPart(m)
            | Self::InvalidPartOrder(m)
            | Self::InvalidRange(m)
            | Self::PreconditionFailed(m) => m.clone(),
            Self::InvalidBucketName(b) => format!("The specified bucket name is not valid: {b}"),
            Self::BucketNotEmpty(b) => format!("The bucket you tried to delete is not empty: {b}"),
            Self::NoSuchUpload(u) => format!("The specified multipart upload does not exist: {u}"),
            Self::InternalError(m) => m.clone(),
            Self::SlowDown(m) => m.clone(),
            Self::NotImplemented(m) => format!("Not implemented: {m}"),
        }
    }
}

impl IntoResponse for S3Error {
    fn into_response(self) -> Response {
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <Error><Code>{}</Code><Message>{}</Message></Error>",
            self.code(),
            // Messages quote client-supplied keys and names: escape them.
            crate::xml::xml_escape(&self.message())
        );
        (self.status(), [("content-type", "application/xml")], body).into_response()
    }
}
