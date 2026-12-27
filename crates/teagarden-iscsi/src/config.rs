use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Configuration for the iSCSI target: where to listen, which initiators are
/// allowed, and the connection-level safety limits.
///
/// **Deserialize only.** This structure reaches CHAP shared secrets through
/// `InitiatorEntry::credentials`, so it deliberately cannot be serialized — see
/// [`crate::chap::ChapCredential`]. Configs are read, never written.
#[derive(Debug, Clone, Deserialize)]
pub struct IscsiConfig {
    /// TCP address the target listens on (typically port 3260).
    pub bind: SocketAddr,
    /// Access-control list of initiators permitted to connect, matched in order.
    pub allowed_initiators: Vec<InitiatorEntry>,
    /// Maximum concurrent initiator connections (0 = unlimited). DoS backstop:
    /// connections past the cap are refused (dropped) rather than spawned, so a
    /// flood of cheap/hung pre-auth sessions cannot exhaust tasks/fds/memory.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Per-PDU idle timeout in seconds. A connection that does not deliver a
    /// complete iSCSI PDU within this window is dropped — slowloris / no-progress
    /// protection (a client that connects and sends nothing, trickles a partial
    /// BHS, or stalls mid Data-Out must not pin a session task forever). Applies
    /// from the very first login PDU, BEFORE authentication.
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
}

fn default_max_connections() -> usize {
    1024
}

fn default_idle_timeout_secs() -> u64 {
    120
}

impl IscsiConfig {
    /// The per-PDU idle timeout as a `Duration`, floored at 1 s so a misconfigured
    /// zero can't drop every connection before it can be served.
    pub fn idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.idle_timeout_secs.max(1))
    }
}

/// One access-control rule: an initiator IQN and source-IP range, plus the CHAP
/// policy, credentials, and access mode that apply to matching connections.
///
/// **Deserialize only** — it carries a [`crate::chap::ChapCredential`].
#[derive(Debug, Clone, Deserialize)]
pub struct InitiatorEntry {
    /// Initiator IQN to match; `"*"` matches any initiator name.
    pub iqn: String,
    /// Permitted source-address CIDR range (e.g. `"10.0.0.0/8"`).
    pub ip_range: String,
    /// Whether CHAP authentication is required or merely optional for this entry.
    pub chap: ChapMode,
    /// CHAP credentials for this initiator.  Required when `chap == Required`.
    pub credentials: Option<crate::chap::ChapCredential>,
    /// Read/write versus read-only access granted to a matching initiator.
    pub access: AccessMode,
}

/// Whether CHAP authentication is mandatory for an initiator entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ChapMode {
    /// CHAP must succeed; connections that skip or fail it are rejected.
    Required,
    /// CHAP is offered but the initiator may decline it.
    Optional,
}

/// Access level an initiator entry grants to the volume.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum AccessMode {
    /// Both reads and writes are permitted.
    ReadWrite,
    /// Only reads are permitted; writes are rejected.
    ReadOnly,
}

impl Default for IscsiConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:3260".parse().unwrap(),
            allowed_initiators: vec![InitiatorEntry {
                iqn: "*".into(),
                ip_range: "127.0.0.1/32".into(),
                chap: ChapMode::Optional,
                credentials: None,
                access: AccessMode::ReadWrite,
            }],
            max_connections: default_max_connections(),
            idle_timeout_secs: default_idle_timeout_secs(),
        }
    }
}

impl IscsiConfig {
    /// Parse an `IscsiConfig` from a TOML string, mapping parse failures to a
    /// `Config` error.
    pub fn from_toml(s: &str) -> Result<Self, crate::error::IscsiError> {
        toml::from_str(s).map_err(|e| crate::error::IscsiError::Config(e.to_string()))
    }

    /// Returns true if some entry permits an initiator with the given IQN and
    /// source IP to connect.
    pub fn is_allowed(&self, initiator_iqn: &str, ip: &str) -> bool {
        self.find_entry(initiator_iqn, ip).is_some()
    }

    /// Find the first matching entry for `(iqn, ip)`, if any.
    pub fn find_entry(&self, initiator_iqn: &str, ip: &str) -> Option<&InitiatorEntry> {
        // Parse SocketAddr first to handle both "1.2.3.4:3260" (IPv4) and
        // "[::1]:3260" (IPv6). Fall back to bare IpAddr for callers that
        // pass an address without a port.
        let addr: std::net::IpAddr = ip
            .parse::<std::net::SocketAddr>()
            .map(|sa| sa.ip())
            .or_else(|_| ip.parse::<std::net::IpAddr>())
            .ok()?;

        self.allowed_initiators.iter().find(|entry| {
            let iqn_match = entry.iqn == "*" || entry.iqn == initiator_iqn;
            iqn_match && cidr_contains(&entry.ip_range, addr)
        })
    }
}

/// Returns true if `addr` falls within the CIDR range expressed as "a.b.c.d/prefix".
/// Accepts "0.0.0.0/0" as the universal wildcard.
fn cidr_contains(cidr: &str, addr: std::net::IpAddr) -> bool {
    let (net_str, prefix_len) = match cidr.rsplit_once('/') {
        Some(parts) => parts,
        None => return cidr.parse::<std::net::IpAddr>().ok() == Some(addr),
    };
    let prefix_len: u8 = match prefix_len.parse() {
        Ok(n) => n,
        Err(_) => return false,
    };
    let net_addr: std::net::IpAddr = match net_str.parse() {
        Ok(a) => a,
        Err(_) => return false,
    };

    match (net_addr, addr) {
        (std::net::IpAddr::V4(net), std::net::IpAddr::V4(host)) => {
            if prefix_len > 32 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = !0u32 << (32 - prefix_len);
            (u32::from(net) & mask) == (u32::from(host) & mask)
        }
        (std::net::IpAddr::V6(net), std::net::IpAddr::V6(host)) => {
            if prefix_len > 128 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = !0u128 << (128 - prefix_len);
            (u128::from(net) & mask) == (u128::from(host) & mask)
        }
        _ => false, // v4 vs v6 mismatch
    }
}
