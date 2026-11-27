//! Scan targets: a contiguous IPv4 range parsed from user input.
//!
//! Accepted forms:
//! * CIDR: `192.168.1.0/24` (network and broadcast addresses are skipped for
//!   prefixes shorter than /31)
//! * last-octet range: `192.168.1.10-50`
//! * full range: `192.168.1.1-192.168.1.20`
//! * single address: `192.168.1.5`
//!
//! IPv6 ranges are rejected: even a /64 has 2^64 addresses. IPv6 neighbours
//! are discovered passively (neighbour table, mDNS) instead.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::Ipv4Net;

use super::ScopeError;

/// Inclusive IPv4 address range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanTarget {
    start: Ipv4Addr,
    end: Ipv4Addr,
    /// Prefix length when the target was given (or is exactly) a CIDR block.
    prefix: Option<u8>,
}

impl ScanTarget {
    pub fn parse(input: &str) -> Result<Self, ScopeError> {
        let text = input.trim();
        let invalid = || ScopeError::InvalidRange(text.chars().take(80).collect());

        if text.is_empty() {
            return Err(invalid());
        }
        if text.contains(':') {
            return Err(ScopeError::Ipv6RangeUnsupported);
        }

        if let Some((addr, prefix)) = text.split_once('/') {
            let addr: Ipv4Addr = addr.trim().parse().map_err(|_| invalid())?;
            let prefix: u8 = prefix.trim().parse().map_err(|_| invalid())?;
            let net = Ipv4Net::new(addr, prefix).map_err(|_| invalid())?.trunc();
            return Ok(Self::from_net(net));
        }

        if let Some((from, to)) = text.split_once('-') {
            let start: Ipv4Addr = from.trim().parse().map_err(|_| invalid())?;
            let to = to.trim();
            let end: Ipv4Addr = if let Ok(last) = to.parse::<u8>() {
                // "192.168.1.10-50": same first three octets.
                let [a, b, c, _] = start.octets();
                Ipv4Addr::new(a, b, c, last)
            } else {
                to.parse().map_err(|_| invalid())?
            };
            if u32::from(end) < u32::from(start) {
                return Err(invalid());
            }
            return Ok(Self {
                start,
                end,
                prefix: None,
            });
        }

        let ip: Ipv4Addr = text.parse().map_err(|_| invalid())?;
        Ok(Self::single(ip))
    }

    /// A target covering exactly one address.
    pub fn single(ip: Ipv4Addr) -> Self {
        Self {
            start: ip,
            end: ip,
            prefix: Some(32),
        }
    }

    /// The usable hosts of a CIDR block.
    pub fn from_net(net: Ipv4Net) -> Self {
        let (start, end) = if net.prefix_len() >= 31 {
            (net.network(), net.broadcast())
        } else {
            (
                Ipv4Addr::from(u32::from(net.network()) + 1),
                Ipv4Addr::from(u32::from(net.broadcast()) - 1),
            )
        };
        Self {
            start,
            end,
            prefix: Some(net.prefix_len()),
        }
    }

    pub fn start(&self) -> Ipv4Addr {
        self.start
    }

    pub fn end(&self) -> Ipv4Addr {
        self.end
    }

    /// Number of addresses in the range.
    pub fn len(&self) -> u64 {
        u64::from(u32::from(self.end)) - u64::from(u32::from(self.start)) + 1
    }

    /// Always `false`: a parsed range has at least one address.
    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                (u32::from(self.start)..=u32::from(self.end)).contains(&u32::from(v4))
            }
            IpAddr::V6(_) => false,
        }
    }

    /// All addresses in ascending order.
    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> + use<> {
        (u32::from(self.start)..=u32::from(self.end)).map(Ipv4Addr::from)
    }
}

impl fmt::Display for ScanTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.prefix {
            Some(32) => write!(f, "{}", self.start),
            Some(prefix) if prefix >= 31 => write!(f, "{}/{prefix}", self.start),
            Some(prefix) => write!(f, "{}/{prefix}", Ipv4Addr::from(u32::from(self.start) - 1)),
            None => write!(f, "{}-{}", self.start, self.end),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_cidr_without_network_and_broadcast() {
        let t = ScanTarget::parse("192.168.1.77/24").unwrap();
        assert_eq!(t.start(), ip("192.168.1.1"));
        assert_eq!(t.end(), ip("192.168.1.254"));
        assert_eq!(t.len(), 254);
        assert_eq!(t.to_string(), "192.168.1.0/24");
    }

    #[test]
    fn parses_small_cidrs_fully() {
        let t = ScanTarget::parse("10.0.0.4/31").unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(ScanTarget::parse("10.0.0.4/32").unwrap().len(), 1);
    }

    #[test]
    fn parses_octet_and_full_ranges() {
        let short = ScanTarget::parse("192.168.1.10-50").unwrap();
        assert_eq!(
            (short.start(), short.end()),
            (ip("192.168.1.10"), ip("192.168.1.50"))
        );
        assert_eq!(short.len(), 41);

        let full = ScanTarget::parse("10.0.0.250 - 10.0.1.5").unwrap();
        assert_eq!(full.len(), 12);
        assert_eq!(full.to_string(), "10.0.0.250-10.0.1.5");
    }

    #[test]
    fn parses_single_address() {
        let t = ScanTarget::parse(" 192.168.1.5 ").unwrap();
        assert_eq!(t.len(), 1);
        assert!(t.contains("192.168.1.5".parse().unwrap()));
        assert_eq!(t.to_string(), "192.168.1.5");
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "",
            "abc",
            "192.168.1.0/33",
            "192.168.1.50-10",
            "1.2.3.4-300",
            "1.2.3/24",
        ] {
            assert!(
                matches!(ScanTarget::parse(bad), Err(ScopeError::InvalidRange(_))),
                "{bad}"
            );
        }
        assert_eq!(
            ScanTarget::parse("fe80::/64"),
            Err(ScopeError::Ipv6RangeUnsupported)
        );
    }

    #[test]
    fn iterates_addresses_in_order() {
        let t = ScanTarget::parse("192.168.1.254-192.168.2.1").unwrap();
        let all: Vec<_> = t.addresses().map(|a| a.to_string()).collect();
        assert_eq!(
            all,
            [
                "192.168.1.254",
                "192.168.1.255",
                "192.168.2.0",
                "192.168.2.1"
            ]
        );
    }
}
