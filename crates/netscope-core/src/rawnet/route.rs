//! Which interface reaches a target, and through which next hop.
//!
//! Targets inside a subnet of an interface are reached directly (their own
//! MAC address); anything else goes to the default gateway's MAC.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;

use super::RawError;
use super::packet::MacAddr;
use crate::diag::interfaces::NetInterface;

/// The local side of a raw link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    /// Human-readable interface name (for the UI and errors).
    pub interface: String,
    pub source_ip: Ipv4Addr,
    pub source_mac: MacAddr,
    /// Subnet of `source_ip` (reachable without a router).
    pub network: Ipv4Net,
    /// Default gateway, when this is the default-route interface.
    pub gateway: Option<Ipv4Addr>,
}

impl LinkInfo {
    /// Reachable directly on this link (no router in between).
    pub fn is_on_link(&self, ip: Ipv4Addr) -> bool {
        self.network.contains(&ip) && ip != self.network.network() && ip != self.network.broadcast()
    }

    /// The address whose MAC frames for `target` are sent to.
    pub fn next_hop(&self, target: Ipv4Addr) -> Option<Ipv4Addr> {
        if self.network.contains(&target) {
            Some(target)
        } else {
            self.gateway
        }
    }
}

/// Pick the link for `target`: an interface whose subnet contains it, else
/// the default-route interface with its gateway. Loopback, interfaces
/// without an Ethernet address (VPN tunnels) and this computer's own
/// addresses are rejected.
pub fn link_for_target(
    interfaces: &[NetInterface],
    target: Ipv4Addr,
) -> Result<LinkInfo, RawError> {
    if target.is_loopback() {
        return Err(RawError::NoRoute(target));
    }
    let mut default_link = None;
    for iface in interfaces.iter().filter(|i| i.is_up && !i.is_loopback) {
        let mac = iface
            .mac
            .as_deref()
            .and_then(MacAddr::parse)
            .filter(MacAddr::is_unicast);
        for addr in &iface.ipv4 {
            let Ok(ip) = addr.address.parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(network) = Ipv4Net::new(ip, addr.prefix) else {
                continue;
            };
            if ip == target {
                return Err(RawError::NoRoute(target));
            }
            // A subnet behind a tunnel (no Ethernet address) is reached
            // through that tunnel, never through the Ethernet gateway.
            let Some(mac) = mac else {
                if network.contains(&target) {
                    return Err(RawError::NoRoute(target));
                }
                continue;
            };
            let gateway = iface
                .gateway
                .as_ref()
                .and_then(|g| g.ipv4.iter().find_map(|s| s.parse::<Ipv4Addr>().ok()));
            let info = LinkInfo {
                interface: iface.display_name.clone(),
                source_ip: ip,
                source_mac: mac,
                network: network.trunc(),
                gateway,
            };
            if info.network.contains(&target) {
                return Ok(info);
            }
            if iface.is_default && info.gateway.is_some() && default_link.is_none() {
                default_link = Some(info);
            }
        }
    }
    default_link.ok_or(RawError::NoRoute(target))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::diag::interfaces::{Gateway, IpWithPrefix};

    pub(crate) fn iface(
        name: &str,
        ip: &str,
        prefix: u8,
        mac: Option<&str>,
        gateway: Option<&str>,
    ) -> NetInterface {
        NetInterface {
            index: 1,
            name: name.to_lowercase(),
            display_name: name.to_owned(),
            description: None,
            kind: "Ethernet".to_owned(),
            mac: mac.map(str::to_owned),
            ipv4: vec![IpWithPrefix {
                address: ip.to_owned(),
                prefix,
            }],
            ipv6: vec![],
            is_up: true,
            is_loopback: false,
            is_default: gateway.is_some(),
            gateway: gateway.map(|g| Gateway {
                ipv4: vec![g.to_owned()],
                ipv6: vec![],
                mac: None,
            }),
            dns_servers: vec![],
            mtu: None,
        }
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn on_link_targets_use_their_interface() {
        let list = [
            iface(
                "Wi-Fi",
                "192.168.1.20",
                24,
                Some("02:00:00:00:00:01"),
                Some("192.168.1.1"),
            ),
            iface("Lab", "10.0.5.2", 24, Some("02:00:00:00:00:02"), None),
        ];
        let info = link_for_target(&list, ip("10.0.5.77")).unwrap();
        assert_eq!(info.interface, "Lab");
        assert_eq!(info.source_ip, ip("10.0.5.2"));
        assert_eq!(info.network.to_string(), "10.0.5.0/24");
        assert_eq!(info.next_hop(ip("10.0.5.77")), Some(ip("10.0.5.77")));
        assert!(info.is_on_link(ip("10.0.5.77")));
        assert!(!info.is_on_link(ip("10.0.5.255")));
    }

    #[test]
    fn other_targets_go_through_the_default_gateway() {
        let list = [iface(
            "Wi-Fi",
            "192.168.1.20",
            24,
            Some("02:00:00:00:00:01"),
            Some("192.168.1.1"),
        )];
        let info = link_for_target(&list, ip("172.16.0.9")).unwrap();
        assert_eq!(info.next_hop(ip("172.16.0.9")), Some(ip("192.168.1.1")));
        assert!(!info.is_on_link(ip("172.16.0.9")));
    }

    #[test]
    fn rejects_own_loopback_and_tunnel_addresses() {
        let vpn = iface("VPN", "10.8.0.2", 24, None, Some("10.8.0.1"));
        let wifi = iface("Wi-Fi", "192.168.1.20", 24, Some("02:00:00:00:00:01"), None);
        assert_eq!(
            link_for_target(std::slice::from_ref(&wifi), ip("192.168.1.20")),
            Err(RawError::NoRoute(ip("192.168.1.20")))
        );
        assert!(link_for_target(std::slice::from_ref(&wifi), ip("127.0.0.1")).is_err());
        // Only a tunnel reaches 10.8.0.x and it has no MAC; no default route.
        assert!(link_for_target(&[vpn, wifi], ip("10.8.0.5")).is_err());
    }
}
