//! The PROXY protocol header (HAProxy, v1 and v2) that tuyau writes before the
//! first byte to an upstream that asks for it, so the upstream sees the public
//! client instead of tuyau.

#[cfg(feature = "proxy-protocol")]
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

/// The version of the PROXY protocol header, `"v1"` or `"v2"` in config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ProxyProtocol {
    /// One line of text.
    V1,
    /// Binary.
    V2,
}

#[cfg(feature = "proxy-protocol")]
const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

#[cfg(feature = "proxy-protocol")]
/// Version 2, command PROXY.
const V2_PROXY: u8 = 0x21;
#[cfg(feature = "proxy-protocol")]
const V2_TCP4: u8 = 0x11;
#[cfg(feature = "proxy-protocol")]
const V2_TCP6: u8 = 0x21;

#[cfg(feature = "proxy-protocol")]
impl ProxyProtocol {
    /// The header of a connection from `source` to `destination`, the public
    /// listener that took it.
    pub(crate) fn header(self, source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
        let (source, destination) = same_family(source, destination);
        match self {
            ProxyProtocol::V1 => v1(source, destination),
            ProxyProtocol::V2 => v2(source, destination),
        }
    }
}

#[cfg(feature = "proxy-protocol")]
/// Both addresses in one family, as both versions need: IPv4 when both are
/// IPv4 or IPv4-mapped, else IPv6.
fn same_family(source: SocketAddr, destination: SocketAddr) -> (SocketAddr, SocketAddr) {
    let unmap = |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
    let (source, destination) = (unmap(source), unmap(destination));
    if source.is_ipv4() == destination.is_ipv4() {
        return (source, destination);
    }

    let map = |a: SocketAddr| match a.ip() {
        IpAddr::V4(ip) => SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), a.port()),
        IpAddr::V6(_) => a,
    };
    (map(source), map(destination))
}

#[cfg(feature = "proxy-protocol")]
fn v1(source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    let family = if source.is_ipv4() { "TCP4" } else { "TCP6" };
    format!(
        "PROXY {family} {} {} {} {}\r\n",
        source.ip(),
        destination.ip(),
        source.port(),
        destination.port()
    )
    .into_bytes()
}

#[cfg(feature = "proxy-protocol")]
fn v2(source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    let mut header = V2_SIGNATURE.to_vec();
    header.push(V2_PROXY);
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            header.push(V2_TCP4);
            header.extend_from_slice(&12u16.to_be_bytes());
            header.extend_from_slice(&s.octets());
            header.extend_from_slice(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            header.push(V2_TCP6);
            header.extend_from_slice(&36u16.to_be_bytes());
            header.extend_from_slice(&s.octets());
            header.extend_from_slice(&d.octets());
        }
        _ => unreachable!("same_family gives one family"),
    }
    header.extend_from_slice(&source.port().to_be_bytes());
    header.extend_from_slice(&destination.port().to_be_bytes());
    header
}

#[cfg(all(test, feature = "proxy-protocol"))]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn test_v1_of_ipv4() {
        let header = ProxyProtocol::V1.header(addr("203.0.113.7:50000"), addr("192.0.2.1:443"));

        assert_eq!(header, b"PROXY TCP4 203.0.113.7 192.0.2.1 50000 443\r\n");
    }

    #[test]
    fn test_v1_of_ipv6() {
        let header =
            ProxyProtocol::V1.header(addr("[2001:db8::7]:50000"), addr("[2001:db8::1]:443"));

        assert_eq!(header, b"PROXY TCP6 2001:db8::7 2001:db8::1 50000 443\r\n");
    }

    #[test]
    fn test_an_ipv4_client_on_a_dual_stack_listener_is_ipv4() {
        let header = ProxyProtocol::V1.header(
            addr("[::ffff:203.0.113.7]:50000"),
            addr("[::ffff:192.0.2.1]:443"),
        );

        assert_eq!(header, b"PROXY TCP4 203.0.113.7 192.0.2.1 50000 443\r\n");
    }

    #[test]
    fn test_mixed_families_are_ipv6() {
        let header = ProxyProtocol::V1.header(addr("203.0.113.7:50000"), addr("[2001:db8::1]:443"));

        assert_eq!(
            header,
            b"PROXY TCP6 ::ffff:203.0.113.7 2001:db8::1 50000 443\r\n"
        );
    }

    #[test]
    fn test_v2_of_ipv4() {
        let header = ProxyProtocol::V2.header(addr("203.0.113.7:50000"), addr("192.0.2.1:443"));

        let mut expected = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
        expected.extend_from_slice(&[0x21, 0x11, 0, 12]);
        expected.extend_from_slice(&[203, 0, 113, 7, 192, 0, 2, 1]);
        expected.extend_from_slice(&[0xc3, 0x50, 0x01, 0xbb]);
        assert_eq!(header, expected);
    }

    #[test]
    fn test_v2_of_ipv6() {
        let header =
            ProxyProtocol::V2.header(addr("[2001:db8::7]:50000"), addr("[2001:db8::1]:443"));

        assert_eq!(&header[12..16], &[0x21, 0x21, 0, 36]);
        assert_eq!(header.len(), 16 + 36);
        assert_eq!(&header[48..], &[0xc3, 0x50, 0x01, 0xbb]);
    }
}
