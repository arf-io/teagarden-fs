//! Who owns the client end of a local TCP connection.
//!
//! For a connection whose client runs on this host, the kernel's socket table
//! knows the owning uid: `/proc/net/tcp` and `/proc/net/tcp6` carry one row per
//! socket, with the socket's local address, remote address and `uid`. The client's
//! socket is the row whose local address is the peer address the server accepted
//! and whose remote address is the server's own. The answer comes from the kernel,
//! not from anything the client sends.

use std::io;
use std::net::{IpAddr, SocketAddr};

/// How the kernel prints an address in `/proc/net/tcp` (IPv4) and `/proc/net/tcp6`:
/// each 32-bit word of the address in host byte order, in upper-case hex, then the
/// port in hex.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn proc_form(addr: SocketAddr, as_v6: bool) -> Option<String> {
    let port = addr.port();
    match (addr.ip(), as_v6) {
        (IpAddr::V4(ip), false) => Some(format!(
            "{:08X}:{port:04X}",
            u32::from_ne_bytes(ip.octets())
        )),
        (IpAddr::V4(ip), true) => {
            // An IPv4 peer of an IPv6 socket is the v4-mapped address.
            Some(proc_form(
                SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), port),
                true,
            )?)
        }
        (IpAddr::V6(ip), true) => {
            let o = ip.octets();
            let words: String = o
                .chunks(4)
                .map(|c| format!("{:08X}", u32::from_ne_bytes([c[0], c[1], c[2], c[3]])))
                .collect();
            Some(format!("{words}:{port:04X}"))
        }
        (IpAddr::V6(ip), false) => ip
            .to_ipv4_mapped()
            .and_then(|v4| proc_form(SocketAddr::new(IpAddr::V4(v4), port), false)),
    }
}

/// The `uid` of the row in one `/proc/net/tcp{,6}` table whose local address is
/// `local` and remote address is `remote` (both already in kernel form).
pub fn uid_in_table(table: &str, local: &str, remote: &str) -> Option<u32> {
    for line in table.lines().skip(1) {
        // sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode ...
        let mut f = line.split_whitespace();
        let (_sl, l, r) = (f.next()?, f.next()?, f.next()?);
        if l == local && r == remote {
            // st, tx_queue:rx_queue, tr:tm->when, retrnsmt, then uid
            return f.nth(4)?.parse().ok();
        }
    }
    None
}

/// The uid that owns the client socket `client` of a connection accepted by the
/// socket bound at `server`, if that client is a process on this host.
///
/// `Ok(None)` means no local socket matches: the client is on another machine.
/// An error means the socket table could not be read, so the answer is unknown.
#[cfg(target_os = "linux")]
pub fn client_uid(client: SocketAddr, server: SocketAddr) -> io::Result<Option<u32>> {
    let client = SocketAddr::new(client.ip().to_canonical(), client.port());
    let server = SocketAddr::new(server.ip().to_canonical(), server.port());
    for (path, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let (Some(l), Some(r)) = (proc_form(client, v6), proc_form(server, v6)) else {
            continue;
        };
        let table = match std::fs::read_to_string(path) {
            Ok(t) => t,
            // No IPv6 stack: there is nothing to find in that table.
            Err(e) if v6 && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if let Some(uid) = uid_in_table(&table, &l, &r) {
            return Ok(Some(uid));
        }
    }
    Ok(None)
}

/// Other platforms have no socket table this crate can read.
#[cfg(not(target_os = "linux"))]
pub fn client_uid(_client: SocketAddr, _server: SocketAddr) -> io::Result<Option<u32>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the local-uid check needs /proc/net/tcp (Linux)",
    ))
}

/// What to do with a connection under `allowed_uid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Serve it.
    Admit,
    /// Drop it: a local client owned by another uid.
    WrongUser(u32),
    /// Drop it: a loopback client that could not be identified, or the socket
    /// table could not be read. The check fails closed.
    Unknown,
}

/// Apply the `allowed_local_uid` policy to a connection from `client`.
pub fn judge(client: SocketAddr, server: SocketAddr, allowed_uid: u32) -> Verdict {
    match client_uid(client, server) {
        Ok(Some(uid)) if uid == allowed_uid => Verdict::Admit,
        Ok(Some(uid)) => Verdict::WrongUser(uid),
        // Not a socket on this host: a remote client, held by `allowed_clients`.
        // A loopback address that matches no socket is a socket that vanished
        // between accept and lookup, or a namespace we cannot see: refuse.
        Ok(None) if client.ip().to_canonical().is_loopback() => Verdict::Unknown,
        Ok(None) => Verdict::Admit,
        Err(_) => Verdict::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Rows in the exact format of Linux 7.0 /proc/net/tcp and /proc/net/tcp6.
    const TCP4: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:D2A4 0100007F:0801 01 00000000:00000000 00:00000000 00000000  1000        0 5511 1 0000000000000000 20 4 30 10 -1\n\
   1: 0100007F:0801 0100007F:D2A4 01 00000000:00000000 00:00000000 00000000  1001        0 5512 1 0000000000000000 20 4 30 10 -1\n";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0000000000000000FFFF00000100007F:C350 0000000000000000FFFF00000100007F:0801 01 00000000:00000000 00:00000000 00000000   33        0 7 1 0000000000000000 20 4 30 10 -1\n\
   1: 00000000000000000000000001000000:C351 00000000000000000000000001000000:0801 01 00000000:00000000 00:00000000 00000000   34        0 8 1 0000000000000000 20 4 30 10 -1\n";

    #[test]
    fn formats_addresses_as_the_kernel_prints_them() {
        let a: SocketAddr = "127.0.0.1:53924".parse().unwrap();
        assert_eq!(proc_form(a, false).unwrap(), "0100007F:D2A4");
        assert_eq!(
            proc_form(a, true).unwrap(),
            "0000000000000000FFFF00000100007F:D2A4"
        );
        let b: SocketAddr = "[::1]:50001".parse().unwrap();
        assert_eq!(
            proc_form(b, true).unwrap(),
            "00000000000000000000000001000000:C351"
        );
        assert!(proc_form(b, false).is_none());
    }

    #[test]
    fn finds_the_client_row_not_the_server_row() {
        // The client socket is local=ephemeral, remote=server port (uid 1000); the
        // accepted socket is the mirror image (uid 1001, the server's own).
        assert_eq!(
            uid_in_table(TCP4, "0100007F:D2A4", "0100007F:0801"),
            Some(1000)
        );
        assert_eq!(
            uid_in_table(TCP4, "0100007F:0801", "0100007F:D2A4"),
            Some(1001)
        );
        assert_eq!(uid_in_table(TCP4, "0100007F:D2A5", "0100007F:0801"), None);
    }

    #[test]
    fn reads_ipv6_and_v4_mapped_rows() {
        assert_eq!(
            uid_in_table(
                TCP6,
                "0000000000000000FFFF00000100007F:C350",
                "0000000000000000FFFF00000100007F:0801"
            ),
            Some(33)
        );
        assert_eq!(
            uid_in_table(
                TCP6,
                "00000000000000000000000001000000:C351",
                "00000000000000000000000001000000:0801"
            ),
            Some(34)
        );
    }

    #[test]
    fn a_header_only_or_empty_table_finds_nothing() {
        assert_eq!(uid_in_table("", "a", "b"), None);
        assert_eq!(uid_in_table("  sl  local_address\n", "a", "b"), None);
        assert_eq!(uid_in_table("x\ngarbage line\n", "a", "b"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_owner_of_a_real_socket_is_this_process() {
        use std::net::{TcpListener, TcpStream};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = l.local_addr().unwrap();
        let c = TcpStream::connect(server).unwrap();
        let (_s, peer) = l.accept().unwrap();
        assert_eq!(peer, c.local_addr().unwrap());
        let me = unsafe { libc::geteuid() };
        assert_eq!(client_uid(peer, server).unwrap(), Some(me));
        assert_eq!(judge(peer, server, me), Verdict::Admit);
        assert_eq!(
            judge(peer, server, me.wrapping_add(1)),
            Verdict::WrongUser(me)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_loopback_client_with_no_socket_is_unknown_and_a_remote_one_is_admitted() {
        let server: SocketAddr = "127.0.0.1:2049".parse().unwrap();
        let ghost: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert_eq!(judge(ghost, server, 0), Verdict::Unknown);
        let remote: SocketAddr = "192.0.2.7:40000".parse().unwrap();
        assert_eq!(judge(remote, server, 0), Verdict::Admit);
    }
}
