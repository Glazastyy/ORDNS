//! Default ports. Anyone may choose others: delegations and the directory
//! always say which port a server uses. Those that end in 853 and
//! have four digits were unassigned in the
//! IANA registry in December 2026.

use std::net::{IpAddr, SocketAddr};

/// Between nodes, and from clients to them: QUIC over UDP.
pub const NODE: u16 = 4853;
/// Conventional DNS for this host or network, from `stub` and `bridge`: UDP
/// and TCP. Port 53 is often taken, and 5353 belongs to multicast DNS.
pub const DNS: u16 = 5853;
/// NOTIFY from the authoritative server that a zone is copied from: UDP.
pub const NOTIFY: u16 = 6853;
/// DNS over TLS, and over QUIC (RFC 7858 and 9250).
pub const ENCRYPTED: u16 = 853;
/// DNS over HTTPS, among all other traffic of the web.
pub const HTTPS: u16 = 443;
/// DNS over HTTP, for a proxy on this host: TCP.
pub const PROXIED: u16 = 7853;
/// Everybody else's DNS.
pub const CONVENTIONAL: u16 = 53;

/// An address with or without a port.
fn parse(s: &str, port: u16) -> Result<SocketAddr, String> {
    let bare = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(s);
    let ip = bare.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, port));
    ip.or_else(|_| s.parse()).map_err(|_| "expected an IP address, with a port if not the usual one".into())
}

pub fn node(s: &str) -> Result<SocketAddr, String> {
    parse(s, NODE)
}
pub fn dns(s: &str) -> Result<SocketAddr, String> {
    parse(s, DNS)
}
pub fn notify(s: &str) -> Result<SocketAddr, String> {
    parse(s, NOTIFY)
}
pub fn conventional(s: &str) -> Result<SocketAddr, String> {
    parse(s, CONVENTIONAL)
}
pub fn encrypted(s: &str) -> Result<SocketAddr, String> {
    parse(s, ENCRYPTED)
}
pub fn https(s: &str) -> Result<SocketAddr, String> {
    parse(s, HTTPS)
}
pub fn proxied(s: &str) -> Result<SocketAddr, String> {
    parse(s, PROXIED)
}
/// Port zero stands for that of the listening address.
pub fn same(s: &str) -> Result<SocketAddr, String> {
    parse(s, 0)
}

/// What others are told, given where a node listens.
pub fn advertised(listen: SocketAddr, advertise: Option<SocketAddr>) -> anyhow::Result<SocketAddr> {
    let mut a = advertise.unwrap_or(listen);
    if a.port() == 0 {
        a.set_port(listen.port());
    }
    anyhow::ensure!(!a.ip().is_unspecified(), "give the address that others can reach, with --advertise");
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_may_be_left_out() {
        for (s, want) in [
            ("192.0.2.1", "192.0.2.1:4853"),
            ("192.0.2.1:7000", "192.0.2.1:7000"),
            ("2001:db8::1", "[2001:db8::1]:4853"),
            ("[2001:db8::1]", "[2001:db8::1]:4853"),
            ("[2001:db8::1]:7000", "[2001:db8::1]:7000"),
        ] {
            assert_eq!(node(s).unwrap().to_string(), want);
        }
        assert!(node("example.org").is_err() && node("192.0.2.1:").is_err());
        let any = node("0.0.0.0:7000").unwrap();
        assert!(advertised(any, None).is_err());
        assert_eq!(advertised(any, same("192.0.2.1").ok()).unwrap().to_string(), "192.0.2.1:7000");
        assert_eq!(advertised(any, same("192.0.2.1:9").ok()).unwrap().to_string(), "192.0.2.1:9");
    }
}
