//! Data model of a discovered device and merging of results from several
//! discovery sources.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use specta::Type;

/// How a host (or a piece of information about it) was found.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Type,
)]
#[serde(rename_all = "camelCase")]
pub enum DiscoverySource {
    /// Answered an ICMP echo (ping sweep).
    Icmp,
    /// Present in the OS ARP/neighbour table or answered an ARP request.
    Arp,
    Mdns,
    Ssdp,
    Netbios,
    /// Reverse DNS (PTR) name.
    Dns,
    /// One of this computer's own addresses.
    Local,
}

impl DiscoverySource {
    pub fn as_str(self) -> &'static str {
        match self {
            DiscoverySource::Icmp => "icmp",
            DiscoverySource::Arp => "arp",
            DiscoverySource::Mdns => "mdns",
            DiscoverySource::Ssdp => "ssdp",
            DiscoverySource::Netbios => "netbios",
            DiscoverySource::Dns => "dns",
            DiscoverySource::Local => "local",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "icmp" => DiscoverySource::Icmp,
            "arp" => DiscoverySource::Arp,
            "mdns" => DiscoverySource::Mdns,
            "ssdp" => DiscoverySource::Ssdp,
            "netbios" => DiscoverySource::Netbios,
            "dns" => DiscoverySource::Dns,
            "local" => DiscoverySource::Local,
            _ => return None,
        })
    }

    /// Preference when choosing a display name (lower = better).
    fn name_rank(self) -> u8 {
        match self {
            DiscoverySource::Mdns => 0,
            DiscoverySource::Netbios => 1,
            DiscoverySource::Dns => 2,
            DiscoverySource::Ssdp => 3,
            DiscoverySource::Icmp | DiscoverySource::Arp | DiscoverySource::Local => 4,
        }
    }
}

/// A name reported for a host by one source.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HostName {
    pub name: String,
    pub source: DiscoverySource,
}

/// A service advertised by the host (mDNS service type, SSDP device).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HostService {
    pub source: DiscoverySource,
    /// e.g. `_ipp._tcp` or the SSDP `ST`/`NT` type.
    pub name: String,
    /// Free text: mDNS instance name, SSDP `SERVER` header, …
    pub detail: Option<String>,
}

/// A discovered device.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Host {
    pub ip: String,
    /// Lower-case, colon separated (`aa:bb:cc:dd:ee:ff`).
    pub mac: Option<String>,
    pub vendor: Option<String>,
    /// Locally administered MAC (privacy/randomized address, typical for phones).
    pub random_mac: bool,
    /// Best name for display, chosen from `names`.
    pub display_name: Option<String>,
    pub names: Vec<HostName>,
    pub sources: Vec<DiscoverySource>,
    pub services: Vec<HostService>,
    /// Ping round-trip time, if it answered ICMP.
    pub latency_ms: Option<f64>,
    /// Unix time in ms; filled in when loaded from the database.
    pub first_seen_ms: Option<f64>,
    pub last_seen_ms: Option<f64>,
}

impl Host {
    pub fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip: ip.to_string(),
            mac: None,
            vendor: None,
            random_mac: false,
            display_name: None,
            names: Vec::new(),
            sources: Vec::new(),
            services: Vec::new(),
            latency_ms: None,
            first_seen_ms: None,
            last_seen_ms: None,
        }
    }

    /// Stable identity across scans: the MAC address when known, else the IP.
    pub fn identity(&self) -> String {
        match &self.mac {
            Some(mac) => format!("mac:{mac}"),
            None => format!("ip:{}", self.ip),
        }
    }

    pub fn add_source(&mut self, source: DiscoverySource) {
        if !self.sources.contains(&source) {
            self.sources.push(source);
            self.sources.sort();
        }
    }

    pub fn add_name(&mut self, name: &str, source: DiscoverySource) {
        let name = name.trim().trim_end_matches('.');
        if name.is_empty() {
            return;
        }
        let entry = HostName {
            name: name.to_owned(),
            source,
        };
        if !self.names.contains(&entry) {
            self.names.push(entry);
            self.names
                .sort_by_key(|n| (n.source.name_rank(), n.name.clone()));
        }
        self.display_name = self.names.first().map(|n| n.name.clone());
    }

    pub fn add_service(&mut self, service: HostService) {
        if !self.services.contains(&service) {
            self.services.push(service);
            self.services.sort();
        }
    }

    /// Set the MAC (normalized) unless one is already known.
    pub fn set_mac(&mut self, mac: &str) {
        if self.mac.is_none()
            && let Some(normalized) = normalize_mac(mac)
        {
            self.random_mac = is_locally_administered(&normalized);
            self.mac = Some(normalized);
        }
    }

    /// Merge information about the same host from another source.
    pub fn merge(&mut self, other: Host) {
        if let Some(mac) = &other.mac {
            self.set_mac(mac);
        }
        if self.vendor.is_none() {
            self.vendor = other.vendor;
        }
        for name in other.names {
            self.add_name(&name.name, name.source);
        }
        for source in other.sources {
            self.add_source(source);
        }
        for service in other.services {
            self.add_service(service);
        }
        if self.latency_ms.is_none() {
            self.latency_ms = other.latency_ms;
        }
    }
}

/// Normalize a MAC address in any common notation (`AA-BB-…`, `aa:bb:…`,
/// `aabb.ccdd.eeff`, `aabbccddeeff`) to `aa:bb:cc:dd:ee:ff`. Returns `None`
/// for malformed, all-zero or broadcast addresses.
pub fn normalize_mac(input: &str) -> Option<String> {
    let hex: String = input.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let separators_ok = input
        .chars()
        .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '-' | '.'));
    if hex.len() != 12 || !separators_ok {
        return None;
    }
    let hex = hex.to_ascii_lowercase();
    if hex == "000000000000" || hex == "ffffffffffff" {
        return None;
    }
    let bytes: Vec<&str> = (0..6).map(|i| &hex[i * 2..i * 2 + 2]).collect();
    Some(bytes.join(":"))
}

/// The "locally administered" bit (second-lowest bit of the first octet):
/// randomized/private MACs used by phones and some virtual adapters.
pub fn is_locally_administered(mac: &str) -> bool {
    u8::from_str_radix(mac.get(0..2).unwrap_or("00"), 16).is_ok_and(|b| b & 0x02 != 0)
}

/// Hosts collected during one scan, keyed by IPv4 address.
#[derive(Debug, Default)]
pub struct HostBook {
    hosts: BTreeMap<u32, Host>,
}

impl HostBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Get or create the entry for `ip`.
    pub fn entry(&mut self, ip: Ipv4Addr) -> &mut Host {
        self.hosts
            .entry(u32::from(ip))
            .or_insert_with(|| Host::new(ip))
    }

    pub fn get(&self, ip: Ipv4Addr) -> Option<&Host> {
        self.hosts.get(&u32::from(ip))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.hosts.contains_key(&u32::from(ip))
    }

    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    pub fn ips(&self) -> Vec<Ipv4Addr> {
        self.hosts.keys().map(|k| Ipv4Addr::from(*k)).collect()
    }

    /// All hosts sorted by IP.
    pub fn into_hosts(self) -> Vec<Host> {
        self.hosts.into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_mac_notations() {
        for input in [
            "AA-BB-CC-00-11-22",
            "aa:bb:cc:00:11:22",
            "aabb.cc00.1122",
            "AABBCC001122",
        ] {
            assert_eq!(
                normalize_mac(input).as_deref(),
                Some("aa:bb:cc:00:11:22"),
                "{input}"
            );
        }
        assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac("ff-ff-ff-ff-ff-ff"), None);
        assert_eq!(normalize_mac("aa:bb:cc"), None);
        assert_eq!(normalize_mac("zz:bb:cc:00:11:22"), None);
    }

    #[test]
    fn detects_randomized_macs() {
        assert!(is_locally_administered("da:a1:19:00:00:01"));
        assert!(is_locally_administered("02:00:00:00:00:01"));
        assert!(!is_locally_administered("6c:4b:90:46:80:ef"));
    }

    #[test]
    fn display_name_prefers_mdns_then_netbios_then_dns() {
        let mut host = Host::new(Ipv4Addr::new(192, 168, 1, 5));
        host.add_name("router.lan.", DiscoverySource::Dns);
        assert_eq!(host.display_name.as_deref(), Some("router.lan"));
        host.add_name("DESKTOP-ABC", DiscoverySource::Netbios);
        assert_eq!(host.display_name.as_deref(), Some("DESKTOP-ABC"));
        host.add_name("Living-Room-TV", DiscoverySource::Mdns);
        assert_eq!(host.display_name.as_deref(), Some("Living-Room-TV"));
        host.add_name("Living-Room-TV", DiscoverySource::Mdns);
        assert_eq!(host.names.len(), 3);
    }

    #[test]
    fn identity_uses_mac_when_known() {
        let mut host = Host::new(Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(host.identity(), "ip:10.0.0.2");
        host.set_mac("6C-4B-90-46-80-EF");
        assert_eq!(host.identity(), "mac:6c:4b:90:46:80:ef");
        // The first MAC wins.
        host.set_mac("aa:aa:aa:aa:aa:aa");
        assert_eq!(host.mac.as_deref(), Some("6c:4b:90:46:80:ef"));
    }

    #[test]
    fn merge_combines_sources_names_and_services() {
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let mut a = Host::new(ip);
        a.add_source(DiscoverySource::Icmp);
        a.latency_ms = Some(3.0);

        let mut b = Host::new(ip);
        b.add_source(DiscoverySource::Arp);
        b.set_mac("02:11:22:33:44:55");
        b.add_name("phone", DiscoverySource::Mdns);
        b.add_service(HostService {
            source: DiscoverySource::Mdns,
            name: "_companion-link._tcp".into(),
            detail: None,
        });

        a.merge(b);
        assert_eq!(a.sources, vec![DiscoverySource::Icmp, DiscoverySource::Arp]);
        assert_eq!(a.mac.as_deref(), Some("02:11:22:33:44:55"));
        assert!(a.random_mac);
        assert_eq!(a.display_name.as_deref(), Some("phone"));
        assert_eq!(a.services.len(), 1);
        assert_eq!(a.latency_ms, Some(3.0));
    }

    #[test]
    fn host_book_keeps_hosts_sorted_by_ip() {
        let mut book = HostBook::new();
        book.entry(Ipv4Addr::new(192, 168, 1, 20))
            .add_source(DiscoverySource::Icmp);
        book.entry(Ipv4Addr::new(192, 168, 1, 3))
            .add_source(DiscoverySource::Arp);
        book.entry(Ipv4Addr::new(192, 168, 1, 20))
            .add_source(DiscoverySource::Arp);
        assert_eq!(book.len(), 2);
        let hosts = book.into_hosts();
        assert_eq!(hosts[0].ip, "192.168.1.3");
        assert_eq!(hosts[1].sources.len(), 2);
    }
}
