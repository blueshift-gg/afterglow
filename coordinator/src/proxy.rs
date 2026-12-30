//! Client IP behind reverse proxies.
//!
//! By default the client IP is the TCP peer and `X-Forwarded-For` is ignored
//! (anyone can send it). With `trusted_proxies` configured, and only when the
//! peer is one of them, the client IP is the right-most address in
//! `X-Forwarded-For` that is not itself a trusted proxy: every hop right of it
//! was appended by a proxy we trust, and everything left of it was supplied
//! by the client and may be forged.

use std::net::IpAddr;
use std::str::FromStr;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer};

/// An IP network: an address and a prefix length (a bare IP is a /32 or /128).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => mask(
                u128::from(net.to_bits()),
                u128::from(ip.to_bits()),
                self.prefix,
                32,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                mask(net.to_bits(), ip.to_bits(), self.prefix, 128)
            }
            _ => false,
        }
    }
}

/// Whether the top `prefix` of `width` bits of `a` and `b` agree.
fn mask(a: u128, b: u128, prefix: u8, width: u8) -> bool {
    let shift = u32::from(width - prefix);
    shift >= u32::from(width) || (a ^ b) >> shift == 0
}

impl FromStr for Cidr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, Some(p)),
            None => (s, None),
        };
        let addr = IpAddr::from_str(ip)
            .with_context(|| format!("bad trusted proxy {s:?}: expected an IP or CIDR"))?
            .to_canonical();
        let width = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => width,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= width)
                .with_context(|| format!("bad prefix length in trusted proxy {s:?}"))?,
        };
        Ok(Cidr { addr, prefix })
    }
}

/// The configured `trusted_proxies`; empty means "no proxy, use the peer".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<Cidr>);

impl TrustedProxies {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|c| c.contains(ip))
    }

    /// The client IP for a request from `peer` carrying these
    /// `X-Forwarded-For` header values (in order). An entry that is not an
    /// IP ends the search at the last trusted hop. If every entry is
    /// trusted, the left-most one is used.
    pub fn client_ip<'a>(&self, peer: IpAddr, xff: impl IntoIterator<Item = &'a str>) -> IpAddr {
        if !self.contains(peer) {
            return peer;
        }
        let hops: Vec<&str> = xff.into_iter().flat_map(|v| v.split(',')).collect();
        let mut client = peer;
        for hop in hops.iter().rev() {
            let Ok(ip) = IpAddr::from_str(hop.trim()) else {
                return client;
            };
            client = ip;
            if !self.contains(ip) {
                return ip;
            }
        }
        client
    }
}

/// Comma-separated list, e.g. `"10.0.0.0/8, 192.168.1.1"`.
impl FromStr for TrustedProxies {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.trim().is_empty() {
            return Ok(Self::default());
        }
        s.split(',')
            .map(Cidr::from_str)
            .collect::<Result<_>>()
            .map(Self)
    }
}

impl TryFrom<Vec<String>> for TrustedProxies {
    type Error = anyhow::Error;

    fn try_from(v: Vec<String>) -> Result<Self> {
        let mut out = Vec::with_capacity(v.len());
        for s in &v {
            if s.contains(',') {
                bail!("bad trusted proxy {s:?}: one IP or CIDR per entry");
            }
            out.push(s.parse()?);
        }
        Ok(Self(out))
    }
}

impl<'de> Deserialize<'de> for TrustedProxies {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::try_from(Vec::<String>::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_membership() {
        let c: Cidr = "10.1.0.0/16".parse().unwrap();
        assert!(c.contains(ip("10.1.200.3")));
        assert!(!c.contains(ip("10.2.0.1")));
        assert!(c.contains(ip("::ffff:10.1.0.9")), "IPv4-mapped IPv6");
        assert!(!c.contains(ip("::1")));
        assert!("0.0.0.0/0".parse::<Cidr>().unwrap().contains(ip("8.8.8.8")));
        let one: Cidr = "192.168.1.1".parse().unwrap();
        assert!(one.contains(ip("192.168.1.1")) && !one.contains(ip("192.168.1.2")));
        let v6: Cidr = "fd00::/8".parse().unwrap();
        assert!(v6.contains(ip("fd12::1")) && !v6.contains(ip("fe80::1")));
        for bad in ["10.0.0.0/33", "fd00::/129", "nope", "10.0.0.0/x", ""] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn client_ip_is_rightmost_untrusted_hop() {
        let t: TrustedProxies = "10.0.0.0/8, 192.168.1.1".parse().unwrap();
        let proxy = ip("10.0.0.1");
        // Untrusted peer: header ignored.
        assert_eq!(t.client_ip(ip("7.7.7.7"), ["1.2.3.4"]), ip("7.7.7.7"));
        // No header: the proxy itself.
        assert_eq!(t.client_ip(proxy, []), proxy);
        assert_eq!(t.client_ip(proxy, ["1.2.3.4"]), ip("1.2.3.4"));
        // Trusted hops are skipped, forged left entries are not reached.
        assert_eq!(
            t.client_ip(proxy, ["6.6.6.6, 1.2.3.4, 192.168.1.1, 10.9.9.9"]),
            ip("1.2.3.4")
        );
        // Several headers count as one list, in order.
        assert_eq!(
            t.client_ip(proxy, ["6.6.6.6", "1.2.3.4, 10.0.0.2"]),
            ip("1.2.3.4")
        );
        // All trusted: the left-most.
        assert_eq!(t.client_ip(proxy, ["10.0.0.5, 10.0.0.6"]), ip("10.0.0.5"));
        // Garbage stops at the last trusted hop.
        assert_eq!(
            t.client_ip(proxy, ["1.2.3.4, junk, 10.0.0.7"]),
            ip("10.0.0.7")
        );
        assert_eq!(t.client_ip(proxy, ["junk"]), proxy);
        // No trusted proxies: always the peer.
        assert_eq!(
            TrustedProxies::default().client_ip(proxy, ["1.2.3.4"]),
            proxy
        );
    }

    #[test]
    fn parses_lists() {
        let t = TrustedProxies::try_from(vec!["10.0.0.0/8".into(), "::1".into()]).unwrap();
        assert!(t.contains(ip("10.3.3.3")) && t.contains(ip("::1")));
        assert!(TrustedProxies::try_from(vec!["10.0.0.1, 10.0.0.2".into()]).is_err());
        assert!(TrustedProxies::try_from(vec!["bad".into()]).is_err());
        assert!("".parse::<TrustedProxies>().unwrap().is_empty());
    }
}
