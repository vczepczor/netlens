//! Raw ARP sweep (extended mode): one ARP request to every address of the
//! range. Unlike ping, practically every device on the local segment must
//! answer ARP, so this also finds devices behind a firewall that drops ping.
//!
//! ARP does not cross routers, so the whole range must lie inside a subnet
//! of one of this computer's interfaces.

use std::net::Ipv4Addr;

use crate::diag::interfaces::NetInterface;
use crate::rawnet::{LinkInfo, RawError, link_for_target};
use crate::scope::ScanTarget;

/// Where and whom to ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpSweepPlan {
    pub link: LinkInfo,
    /// Addresses to ask (without this computer's own address and the
    /// network / broadcast addresses).
    pub targets: Vec<Ipv4Addr>,
}

/// Check that the range is on one directly connected subnet and list the
/// addresses to ask.
pub fn plan(target: &ScanTarget, interfaces: &[NetInterface]) -> Result<ArpSweepPlan, RawError> {
    let addresses: Vec<Ipv4Addr> = target.addresses().collect();
    let not_on_link = || RawError::NotOnLink(target.to_string());
    // Any address of the range that is not one of our own picks the link.
    let link = addresses
        .iter()
        .find_map(|ip| {
            link_for_target(interfaces, *ip)
                .ok()
                .filter(|l| l.network.contains(ip))
        })
        .ok_or_else(not_on_link)?;
    if addresses.iter().any(|ip| !link.network.contains(ip)) {
        return Err(not_on_link());
    }
    let own: Vec<Ipv4Addr> = interfaces
        .iter()
        .flat_map(|i| i.ipv4.iter())
        .filter_map(|a| a.address.parse().ok())
        .collect();
    let targets = addresses
        .into_iter()
        .filter(|ip| link.is_on_link(*ip) && !own.contains(ip))
        .collect();
    Ok(ArpSweepPlan { link, targets })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rawnet::route::tests::iface;

    fn wifi() -> NetInterface {
        iface(
            "Wi-Fi",
            "192.168.1.20",
            24,
            Some("02:00:00:00:00:01"),
            Some("192.168.1.1"),
        )
    }

    #[test]
    fn plans_the_local_subnet_without_own_address() {
        let plan = plan(&ScanTarget::parse("192.168.1.0/24").unwrap(), &[wifi()]).unwrap();
        assert_eq!(plan.link.interface, "Wi-Fi");
        assert_eq!(plan.targets.len(), 253);
        assert!(!plan.targets.contains(&"192.168.1.20".parse().unwrap()));
        assert!(!plan.targets.contains(&"192.168.1.0".parse().unwrap()));
        assert!(!plan.targets.contains(&"192.168.1.255".parse().unwrap()));
    }

    #[test]
    fn a_smaller_range_inside_the_subnet_is_fine() {
        let plan = plan(
            &ScanTarget::parse("192.168.1.10-192.168.1.30").unwrap(),
            &[wifi()],
        )
        .unwrap();
        assert_eq!(plan.targets.len(), 20);
    }

    #[test]
    fn ranges_beyond_the_local_subnet_are_rejected() {
        let interfaces = [wifi()];
        for range in ["192.168.0.0/23", "10.0.0.0/24", "192.168.1.20"] {
            let err = plan(&ScanTarget::parse(range).unwrap(), &interfaces).unwrap_err();
            assert_eq!(err.code(), "raw.not_on_link", "{range}");
        }
    }
}
