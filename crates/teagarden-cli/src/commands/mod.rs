pub mod auth;
/// `teagarden bot start`: the RBAC Telegram control bot (`bot` feature).
#[cfg(feature = "bot")]
pub mod bot;
pub mod bot_env;
pub mod botfather;
pub mod configure;
pub mod fstab;
pub mod group;
pub mod history;
pub mod key;
#[cfg(feature = "slot-policy")]
pub mod keyslot_policy;
pub mod mfa;
/// Real sharing: `share grant`, `share import`, `share key` (default-on `share` feature).
#[cfg(feature = "share")]
pub mod sharing;
/// Roster verbs of `share` (bookkeeping only), behind the default-off `share-roster` feature.
#[cfg(feature = "share-roster")]
pub mod sharing_roster;
pub mod status;
#[cfg(test)]
pub(crate) mod test_volume;
pub mod utils;
pub mod volume;
pub(crate) mod wire_bootstrap;
pub(crate) mod wire_seal;
pub(crate) mod wire_seal_files;

pub mod decrypt;
/// The TeaGarden encrypted block-device surface (`teagarden dev ...`), behind
/// the default-on `dev` feature.
#[cfg(feature = "dev")]
pub mod dev;
/// `teagarden nzb download`: NZB/Usenet downloads (`nzb` feature).
#[cfg(feature = "nzb")]
pub mod nzb;

// NFS and S3 are Linux-only: their path safety is built on openat2/RESOLVE_BENEATH.
#[cfg(all(feature = "nfs", target_os = "linux"))]
pub mod nfs;
#[cfg(all(feature = "s3", target_os = "linux"))]
pub mod s3;

// The iSCSI library builds everywhere; its CLI command refuses to serve (see the module).
#[cfg(feature = "iscsi")]
pub mod iscsi;

// --- Restored commands (restore/api-services), each behind its own feature ---
/// The dead man's switch (`teagarden deadman ...`), behind the `deadman` feature.
#[cfg(feature = "deadman")]
pub mod deadman;
/// The Prometheus metrics endpoint (`teagarden metrics serve`), behind the `metrics` feature.
#[cfg(feature = "metrics")]
pub mod metrics;
/// The REST API server (`teagarden serve`), behind the `serve` feature.
#[cfg(feature = "serve")]
pub mod serve;
