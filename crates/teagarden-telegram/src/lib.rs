//! Telegram API backend for TeaGarden: uploads and downloads encrypted blocks
//! to a private Telegram channel and manages the associated session and group.
//!
//! The crate exposes a `BlockTransport` trait (in [`client`]) implemented by the
//! real grammers-backed client, an in-memory `mock` transport for tests (compiled
//! only under `cfg(test)` or the `test-util` feature, never in a product build),
//! and a [`multi`] transport that fans operations across several sessions.

#![deny(missing_docs)]

/// Bot-HTTP-API transport for parallel block uploads: uploads through the Bot HTTP
/// API, which does not need an MTProto access hash.
pub mod bot_api;
/// Administrator titles, display names and username checks for storage bots.
pub mod bot_identity;
/// Creating storage bots through @BotFather: reply parsers and the dialog.
pub mod botfather;
/// Real grammers-backed Telegram client and the `BlockTransport` trait.
pub mod client;
/// The client identity sent in `initConnection`, stored once per installation.
pub mod client_profile;
/// Error type and `Result` alias for the transport layer.
pub mod error;
/// Requests that hide the storage group in the user's own Telegram app.
pub mod hide;
mod session;
/// Fixed-high-water raw-topic reads and the watcher's resync cadence.
pub mod topic_poller;
/// Pushed updates as the wake signal for topic watchers.
pub mod topic_watch;
/// Configuration, channel reference, and operation result/stat types.
pub mod types;
/// Which topic of a volume's set an upload goes to.
pub mod upload_topics;

/// In-process fake of the @BotFather conversation, for tests.
///
/// Test-only, like [`mock`]: compiled for this crate's tests or with `test-util`.
#[cfg(any(test, feature = "test-util"))]
pub mod fake_botfather;
/// A local server that speaks MTProto to the real client, for tests.
///
/// Test-only, like [`mock`]: compiled for this crate's tests or with `test-util`.
#[cfg(any(test, feature = "test-util"))]
pub mod fake_telegram;
/// In-memory mock transport used for testing without hitting Telegram.
///
/// Test-only: compiled for this crate's own tests or when a dependent enables the
/// `test-util` feature from its `[dev-dependencies]`. No product build can reach it.
#[cfg(any(test, feature = "test-util"))]
pub mod mock;
/// Round-robin transport that distributes operations across multiple sessions.
pub mod multi;

pub use multi::MultiTransport;

/// Single-connection streaming part pipelines and durable source contract.
pub mod transfer;
/// Random document names and the transparent wire seal every transport applies.
pub mod wire;
