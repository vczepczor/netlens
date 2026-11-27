//! Network interfaces, addresses, default gateway and DNS servers.

use std::net::IpAddr;

use serde::Serialize;
use specta::Type;

/// An IP address with its prefix length (e.g. `192.168.1.10/24`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct IpWithPrefix {
    pub address: String,
    pub prefix: u8,
}

/// Default gateway of an interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Gateway {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    /// Gateway MAC address, if the OS resolved it.
    pub mac: Option<String>,
}

/// One network interface as shown on the "My network" screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct NetInterface {
    pub index: u32,
    /// OS identifier (on Windows a GUID-like adapter name).
    pub name: String,
    /// Human-friendly name (e.g. "Wi-Fi", "Ethernet").
    pub display_name: String,
    pub description: Option<String>,
    /// Interface type, e.g. "Ethernet", "Wireless80211", "Loopback".
    pub kind: String,
    pub mac: Option<String>,
    pub ipv4: Vec<IpWithPrefix>,
    pub ipv6: Vec<IpWithPrefix>,
    pub is_up: bool,
    pub is_loopback: bool,
    /// Interface used for the system's default route.
    pub is_default: bool,
    pub gateway: Option<Gateway>,
    pub dns_servers: Vec<String>,
    pub mtu: Option<u32>,
}

/// List all interfaces, the default one first, then active ones, then the
/// rest (loopback last). This is a blocking call — run it off the async
/// runtime (`spawn_blocking`).
pub fn list_interfaces() -> Vec<NetInterface> {
    let mut list: Vec<NetInterface> = netdev::get_interfaces().into_iter().map(convert).collect();
    list.sort_by_key(|i| {
        (
            !i.is_default,
            !i.is_up,
            i.is_loopback,
            i.display_name.clone(),
        )
    });
    list
}

fn convert(iface: netdev::Interface) -> NetInterface {
    let is_up = iface.is_up();
    let is_loopback = iface.is_loopback();
    let mac = iface.mac_addr.and_then(non_zero_mac);
    let gateway = iface.gateway.as_ref().and_then(|gw| {
        let ipv4 = usable_gateway_ips(gw.ipv4.iter().copied().map(IpAddr::V4));
        let ipv6 = usable_gateway_ips(gw.ipv6.iter().copied().map(IpAddr::V6));
        (!ipv4.is_empty() || !ipv6.is_empty()).then(|| Gateway {
            ipv4,
            ipv6,
            mac: non_zero_mac(gw.mac_addr),
        })
    });

    NetInterface {
        index: iface.index,
        display_name: iface
            .friendly_name
            .clone()
            .unwrap_or_else(|| iface.name.clone()),
        name: iface.name,
        description: iface.description,
        kind: iface.if_type.name(),
        mac,
        ipv4: iface
            .ipv4
            .iter()
            .map(|net| IpWithPrefix {
                address: net.addr().to_string(),
                prefix: net.prefix_len(),
            })
            .collect(),
        ipv6: iface
            .ipv6
            .iter()
            .map(|net| IpWithPrefix {
                address: net.addr().to_string(),
                prefix: net.prefix_len(),
            })
            .collect(),
        is_up,
        is_loopback,
        is_default: iface.default,
        gateway,
        dns_servers: iface.dns_servers.iter().map(ToString::to_string).collect(),
        mtu: iface.mtu,
    }
}

/// VPN/tunnel adapters often report `0.0.0.0` / `::` as "gateway" for an
/// on-link default route. That is not a device you can talk to, so drop it.
fn usable_gateway_ips(ips: impl Iterator<Item = IpAddr>) -> Vec<String> {
    ips.filter(|ip| !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .collect()
}

fn non_zero_mac(mac: netdev::MacAddr) -> Option<String> {
    (mac != netdev::MacAddr::zero()).then(|| mac.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unspecified_gateway_addresses_are_dropped() {
        let ips = ["0.0.0.0", "192.168.1.1", "::", "fe80::1"]
            .into_iter()
            .map(|s| s.parse::<IpAddr>().unwrap());
        assert_eq!(usable_gateway_ips(ips), vec!["192.168.1.1", "fe80::1"]);
    }

    #[test]
    fn lists_interfaces_with_loopback_present() {
        let list = list_interfaces();
        // Every OS we support exposes a loopback interface.
        assert!(
            list.iter().any(|i| i.is_loopback),
            "no loopback in {list:?}"
        );
        // Default interface (if any) is sorted first.
        if let Some(pos) = list.iter().position(|i| i.is_default) {
            assert_eq!(pos, 0);
        }
    }
}
