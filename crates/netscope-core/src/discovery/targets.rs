//! Suggested scan targets derived from this computer's interfaces.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::Serialize;
use specta::Type;

use crate::diag::interfaces::NetInterface;
use crate::scope::{RangeClass, ScanTarget, classify};

/// Largest subnet we suggest; bigger networks are narrowed to the /24
/// around the computer's address (the user can still type a /16).
const NARROWEST_SUGGESTED_PREFIX: u8 = 24;
const WIDEST_SUGGESTED_PREFIX: u8 = 22;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedTarget {
    /// CIDR, e.g. `192.168.1.0/24`.
    pub cidr: String,
    pub interface: String,
    /// This computer's address in that subnet.
    pub address: String,
    pub is_default: bool,
    /// The range is private/local (no confirmation needed).
    pub is_local: bool,
}

/// Subnets of active, non-loopback IPv4 interfaces; the default interface
/// first. Point-to-point (/31, /32) addresses are skipped.
pub fn suggest_targets(interfaces: &[NetInterface]) -> Vec<SuggestedTarget> {
    let mut out: Vec<SuggestedTarget> = Vec::new();
    for iface in interfaces.iter().filter(|i| i.is_up && !i.is_loopback) {
        for addr in &iface.ipv4 {
            let Ok(ip) = addr.address.parse::<Ipv4Addr>() else {
                continue;
            };
            if addr.prefix >= 31 || ip.is_link_local() {
                continue;
            }
            let prefix = if addr.prefix < WIDEST_SUGGESTED_PREFIX {
                NARROWEST_SUGGESTED_PREFIX
            } else {
                addr.prefix
            };
            let Ok(net) = Ipv4Net::new(ip, prefix) else {
                continue;
            };
            let cidr = net.trunc().to_string();
            if out.iter().any(|s| s.cidr == cidr) {
                continue;
            }
            let is_local =
                ScanTarget::parse(&cidr).is_ok_and(|t| classify(&t) == RangeClass::Local);
            out.push(SuggestedTarget {
                cidr,
                interface: iface.display_name.clone(),
                address: ip.to_string(),
                is_default: iface.is_default,
                is_local,
            });
        }
    }
    out.sort_by_key(|s| (!s.is_default, !s.is_local));
    out
}

/// This computer's IPv4 addresses that lie inside `target`.
pub fn local_addresses_in(interfaces: &[NetInterface], target: &ScanTarget) -> Vec<Ipv4Addr> {
    interfaces
        .iter()
        .filter(|i| i.is_up)
        .flat_map(|i| &i.ipv4)
        .filter_map(|a| a.address.parse::<Ipv4Addr>().ok())
        .filter(|ip| target.contains((*ip).into()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::interfaces::IpWithPrefix;

    fn iface(
        name: &str,
        addrs: &[(&str, u8)],
        default: bool,
        up: bool,
        loopback: bool,
    ) -> NetInterface {
        NetInterface {
            index: 1,
            name: name.into(),
            display_name: name.into(),
            description: None,
            kind: "Ethernet".into(),
            mac: None,
            ipv4: addrs
                .iter()
                .map(|(a, p)| IpWithPrefix {
                    address: (*a).into(),
                    prefix: *p,
                })
                .collect(),
            ipv6: vec![],
            is_up: up,
            is_loopback: loopback,
            is_default: default,
            gateway: None,
            dns_servers: vec![],
            mtu: None,
        }
    }

    #[test]
    fn suggests_default_subnet_first_and_skips_noise() {
        let list = vec![
            iface("VPN", &[("10.2.0.2", 32)], false, true, false),
            iface("VMnet", &[("10.0.0.100", 24)], false, true, false),
            iface("Ethernet", &[("192.168.33.160", 24)], true, true, false),
            iface("Loopback", &[("127.0.0.1", 8)], false, true, true),
            iface("Down", &[("172.16.0.5", 24)], false, false, false),
            iface("APIPA", &[("169.254.10.1", 16)], false, true, false),
        ];
        let s = suggest_targets(&list);
        let cidrs: Vec<&str> = s.iter().map(|t| t.cidr.as_str()).collect();
        assert_eq!(cidrs, ["192.168.33.0/24", "10.0.0.0/24"]);
        assert!(s[0].is_default && s[0].is_local);
        assert_eq!(s[0].address, "192.168.33.160");
    }

    #[test]
    fn large_networks_are_narrowed_to_a_slash_24() {
        let s = suggest_targets(&[iface("Corp", &[("10.20.30.40", 16)], true, true, false)]);
        assert_eq!(s[0].cidr, "10.20.30.0/24");
        let s = suggest_targets(&[iface("Office", &[("10.20.30.40", 22)], true, true, false)]);
        assert_eq!(s[0].cidr, "10.20.28.0/22");
    }

    #[test]
    fn public_subnets_are_marked_non_local() {
        let s = suggest_targets(&[iface("CGNAT", &[("100.64.1.5", 24)], false, true, false)]);
        assert!(!s[0].is_local);
    }

    #[test]
    fn finds_local_addresses_inside_target() {
        let list = vec![iface(
            "Ethernet",
            &[("192.168.1.10", 24), ("10.0.0.1", 8)],
            true,
            true,
            false,
        )];
        let target = ScanTarget::parse("192.168.1.0/24").unwrap();
        assert_eq!(
            local_addresses_in(&list, &target),
            vec![Ipv4Addr::new(192, 168, 1, 10)]
        );
    }
}
