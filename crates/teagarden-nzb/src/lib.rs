//! NZB-based Usenet retrieval for teagarden.
//!
//! Parses NZB index files, connects to an NNTP (Usenet) server, downloads the
//! referenced article segments, yEnc-decodes them, and reassembles the original
//! files on disk. The crate is organised as a small pipeline: [`parser`] turns
//! NZB XML into an [`NzbDocument`], [`downloader`] fetches and assembles its
//! segments over NNTP using an [`NzbConfig`], and [`yenc`] decodes the article
//! bodies. [`error`] defines the shared [`NzbError`] type.

#![deny(missing_docs)]

/// Server connection and output settings for an NZB download.
pub mod config;
/// NNTP client that fetches, decodes, and reassembles the files in an NZB.
pub mod downloader;
/// The [`NzbError`] type shared across parsing, decoding, and downloading.
pub mod error;
/// NZB XML parsing into a structured [`NzbDocument`] of files and segments.
pub mod parser;
/// yEnc decoder for Usenet article bodies.
pub mod yenc;

pub use config::NzbConfig;
pub use downloader::{DownloadProgress, NzbDownloader};
pub use error::NzbError;
pub use parser::{NzbDocument, NzbFile, NzbSegment};
pub use yenc::{decode_yenc, decode_yenc_multi, YencMeta};
