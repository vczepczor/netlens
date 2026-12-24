//! Classification of IPv4 ranges for the scan scope policy.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;

use super::target::ScanTarget;

/// Address blocks that may be scanned without confirmation ("local").
const LOCAL_BLOCKS: &[(&str, &str)] = &[
    ("10.0.0.0/8", "RFC 1918"),
    ("172.16.0.0/12", "RFC 1918"),
    ("192.168.0.0/16", "RFC 1918"),
    ("169.254.0.0/16", "link-local"),
    ("127.0.0.0/8", "loopback"),
];

/// Shared address space between a provider's NAT and its customers, also
/// used by overlay networks such as Tailscale (RFC 6598).
const SHARED_BLOCK: &str = "100.64.0.0/10";

/// Blocks that never identify scannable unicast hosts.
const FORBIDDEN_BLOCKS: &[&str] = &[
    "0.0.0.0/8",   // "this network"
    "224.0.0.0/4", // multicast
    "240.0.0.0/4", // reserved, includes 255.255.255.255
];

fn net(cidr: &str) -> Option<Ipv4Net> {
    cidr.parse().ok()
}

fn overlaps(target: &ScanTarget, block: &Ipv4Net) -> bool {
    u32::from(target.start()) <= u32::from(block.broadcast())
        && u32::from(block.network()) <= u32::from(target.end())
}

/// How a range relates to the scope policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeClass {
    /// Entirely inside one private/link-local/loopback block.
    Local,
    /// Contains public (or CGNAT) addresses: needs explicit confirmation.
    Public,
    /// Touches multicast/reserved space: never allowed. Holds the first
    /// offending address.
    Forbidden(Ipv4Addr),
}

/// One address inside 100.64.0.0/10: other people's devices may be there,
/// so scanning still needs confirmation, but the internet cannot reach it.
pub fn is_shared_address(ip: Ipv4Addr) -> bool {
    net(SHARED_BLOCK).is_some_and(|block| block.contains(&ip))
}

/// One address inside a private, link-local or loopback block.
pub fn is_local_address(ip: Ipv4Addr) -> bool {
    LOCAL_BLOCKS
        .iter()
        .filter_map(|(c, _)| net(c))
        .any(|block| block.contains(&ip))
}

pub fn classify(target: &ScanTarget) -> RangeClass {
    for block in FORBIDDEN_BLOCKS.iter().filter_map(|c| net(c)) {
        if overlaps(target, &block) {
            let first = u32::from(target.start()).max(u32::from(block.network()));
            return RangeClass::Forbidden(Ipv4Addr::from(first));
        }
    }
    let local = LOCAL_BLOCKS
        .iter()
        .filter_map(|(c, _)| net(c))
        .any(|block| block.contains(&target.start()) && block.contains(&target.end()));
    if local {
        RangeClass::Local
    } else {
        RangeClass::Public
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(s: &str) -> RangeClass {
        classify(&ScanTarget::parse(s).unwrap())
    }

    #[test]
    fn private_ranges_are_local() {
        for s in [
            "192.168.1.0/24",
            "10.0.0.0/16",
            "172.16.5.0/24",
            "172.31.255.1-254",
            "169.254.1.0/24",
            "127.0.0.1",
        ] {
            assert_eq!(class(s), RangeClass::Local, "{s}");
        }
    }

    #[test]
    fn public_and_mixed_ranges_need_confirmation() {
        for s in [
            "8.8.8.8",
            "1.1.1.0/24",
            "100.64.0.0/24",               // CGNAT (e.g. Tailscale)
            "172.15.255.250-172.16.0.5",   // crosses into public space
            "192.167.255.250-192.168.0.5", // crosses into public space
        ] {
            assert_eq!(class(s), RangeClass::Public, "{s}");
        }
    }

    #[test]
    fn multicast_and_reserved_are_forbidden() {
        assert_eq!(
            class("224.0.0.1"),
            RangeClass::Forbidden("224.0.0.1".parse().unwrap())
        );
        assert_eq!(
            class("255.255.255.255"),
            RangeClass::Forbidden("255.255.255.255".parse().unwrap())
        );
        assert!(matches!(class("0.0.0.1-0.0.0.9"), RangeClass::Forbidden(_)));
        assert!(matches!(
            class("223.255.255.250-224.0.0.5"),
            RangeClass::Forbidden(_)
        ));
    }
}
