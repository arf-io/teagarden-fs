//! S3-compatible API gateway for teagarden.
//!
//! Exposes a teagarden volume as an S3-compatible object store. Any S3 client
//! (AWS CLI, boto3, s3cmd, rclone, Cyberduck, etc.) can read and write files
//! through this gateway — the data is encrypted by teagarden and stored on
//! Telegram.
//!
//! # S3 compatibility level
//!
//! Implements the core object API:
//! - `ListBuckets` / `ListObjectsV2`
//! - `GetObject` / `PutObject` / `DeleteObject`
//! - `HeadObject` / `HeadBucket`
//! - `CreateBucket` / `DeleteBucket`
//! - Multipart upload (`CreateMultipartUpload` / `UploadPart` /
//!   `CompleteMultipartUpload` / `AbortMultipartUpload` / `ListParts`), with
//!   in-memory per-upload part state
//! - AWS Signature V4 request authentication
//!
//! Versioning, ACLs, and replication are not implemented.
//!
//! # Quick start
//!
//! ```no_run
//! use teagarden_s3::{S3Gateway, GatewayConfig};
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     let config = GatewayConfig {
//!         bind: "127.0.0.1:9000".parse().unwrap(),
//!         access_key: "teagarden".into(),
//!         secret_key: "changeme".into(),
//!         region: "us-east-1".into(),
//!     };
//!     // S3Gateway::new(volume_handle, config).serve().await?;
//!     Ok(())
//! }
//! ```

#![deny(missing_docs)]

/// AWS Signature V4 request authentication (`Authorization` header; presigned URLs are not supported).
pub mod auth;
/// S3-protocol error types and their HTTP/XML representations.
pub mod error;
/// The gateway server, its configuration, shared state, and axum routing.
pub mod gateway;
/// HTTP request handlers for bucket, object, and multipart operations.
pub mod handlers;
/// Object-key listing, prefix/delimiter rollup, and pagination logic.
pub mod listing;
/// `LocalFsVolumeHandle`, the `VolumeHandle` over a mounted directory (Linux only).
#[cfg(target_os = "linux")]
pub mod local_volume;
/// The `VolumeHandle` abstraction (and, on Linux, its local-filesystem implementation).
pub mod volume;
/// Builders for the XML response bodies returned by S3 operations.
pub mod xml;

pub use gateway::{GatewayConfig, GatewayState, S3Gateway};
#[cfg(target_os = "linux")]
pub use volume::LocalFsVolumeHandle;
pub use volume::{stream_into_object, ObjectMeta, VolumeHandle};
