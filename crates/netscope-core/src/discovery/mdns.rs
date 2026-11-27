//! mDNS / DNS-SD discovery (Bonjour, Avahi): which service types exist on
//! the network, then their instances with hostnames and addresses.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::Duration;

use mdns_sd::{ServiceDaemon, ServiceEvent, instance_name_unescaped};

use super::sources::SourceRecord;
use super::{DiscoverySource, HostService};

/// DNS-SD meta query: lists every service type on the network.
const META_QUERY: &str = "_services._dns-sd._udp.local.";

/// Common types browsed directly (some devices ignore the meta query).
const WELL_KNOWN_TYPES: &[&str] = &[
    "_airplay._tcp.local.",
    "_companion-link._tcp.local.",
    "_device-info._tcp.local.",
    "_googlecast._tcp.local.",
    "_hap._tcp.local.",
    "_http._tcp.local.",
    "_ipp._tcp.local.",
    "_printer._tcp.local.",
    "_raop._tcp.local.",
    "_smb._tcp.local.",
    "_sonos._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_ssh._tcp.local.",
    "_workstation._tcp.local.",
];

/// Upper bound of service types browsed in one scan.
const MAX_TYPES: usize = 64;

/// Strip `.local.` and trailing dots from an mDNS hostname.
pub fn short_hostname(host: &str) -> String {
    let host = host.trim_end_matches('.');
    host.strip_suffix(".local").unwrap_or(host).to_owned()
}

/// Service type without the domain, e.g. `_ipp._tcp`.
pub fn short_type(ty_domain: &str) -> String {
    ty_domain
        .trim_end_matches('.')
        .trim_end_matches(".local")
        .to_owned()
}

/// Generic hostnames that do not identify a device.
const GENERIC_NAMES: &[&str] = &["android", "localhost", "espressif", "linux", "unknown"];

/// Is `name` useful for people? Rejects UUIDs / serial-like names (a run of
/// 12+ hex digits, e.g. `6e68ad20-1c9e-…`, `BRAVIA-VH1-6e68ad201c9e…`) and
/// generic names such as `Android`.
pub fn is_meaningful_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || GENERIC_NAMES.contains(&trimmed.to_ascii_lowercase().as_str()) {
        return false;
    }
    let mut run = 0;
    for c in trimmed.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run >= 12 {
                return false;
            }
        } else if c != '-' {
            run = 0;
        }
    }
    true
}

/// Convert one resolved service into per-address records.
pub fn records_from_service(
    hostname: &str,
    fullname: &str,
    ty_domain: &str,
    addresses: impl IntoIterator<Item = Ipv4Addr>,
) -> Vec<SourceRecord> {
    // Only the instance part ("Living Room TV"), with `\.` unescaped.
    let instance = instance_name_unescaped(fullname);
    // Prefer the hostname; fall back to the instance name ("SONY KE-65XH9096")
    // when the hostname is a UUID or generic.
    let name = [short_hostname(hostname), instance.clone()]
        .into_iter()
        .find(|n| is_meaningful_name(n));
    addresses
        .into_iter()
        .map(|ip| SourceRecord {
            ip: Some(ip),
            names: name.iter().cloned().collect(),
            services: vec![HostService {
                source: DiscoverySource::Mdns,
                name: short_type(ty_domain),
                detail: (!instance.is_empty()).then(|| instance.clone()),
            }],
            mac: None,
        })
        .collect()
}

/// Browse mDNS for `window` and return what was resolved.
pub async fn browse(window: Duration) -> Vec<SourceRecord> {
    let Ok(daemon) = ServiceDaemon::new() else {
        tracing::warn!("mDNS daemon could not start");
        return Vec::new();
    };

    let mut browsed: HashSet<String> = HashSet::new();
    let mut receivers = Vec::new();
    for ty in std::iter::once(META_QUERY).chain(WELL_KNOWN_TYPES.iter().copied()) {
        if let Ok(rx) = daemon.browse(ty) {
            browsed.insert(ty.to_owned());
            receivers.push(rx);
        }
    }

    // Deduplicate by (ip, service type).
    let mut records: HashMap<(Ipv4Addr, String), SourceRecord> = HashMap::new();
    let deadline = tokio::time::Instant::now() + window;
    while tokio::time::Instant::now() < deadline {
        let mut new_types = Vec::new();
        for rx in &receivers {
            while let Ok(event) = rx.try_recv() {
                match event {
                    // From the meta query: `fullname` is a service type.
                    ServiceEvent::ServiceFound(ty, fullname) if ty == META_QUERY => {
                        if (fullname.ends_with("._tcp.local.")
                            || fullname.ends_with("._udp.local."))
                            && !browsed.contains(&fullname)
                            && browsed.len() < MAX_TYPES
                        {
                            new_types.push(fullname);
                        }
                    }
                    ServiceEvent::ServiceResolved(info) => {
                        for record in records_from_service(
                            info.get_hostname(),
                            info.get_fullname(),
                            &info.ty_domain,
                            info.get_addresses_v4(),
                        ) {
                            if let (Some(ip), Some(service)) = (record.ip, record.services.first())
                            {
                                records.insert((ip, service.name.clone()), record);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for ty in new_types {
            if let Ok(rx) = daemon.browse(&ty) {
                browsed.insert(ty);
                receivers.push(rx);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = daemon.shutdown();
    records.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortens_names_and_types() {
        assert_eq!(short_hostname("Living-Room-TV.local."), "Living-Room-TV");
        assert_eq!(short_hostname("nas.lan."), "nas.lan");
        assert_eq!(short_type("_googlecast._tcp.local."), "_googlecast._tcp");
    }

    #[test]
    fn maps_resolved_service_to_records() {
        let records = records_from_service(
            "Chromecast-1234.local.",
            "Living Room TV._googlecast._tcp.local.",
            "_googlecast._tcp.local.",
            [Ipv4Addr::new(192, 168, 1, 30)],
        );
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.ip, Some(Ipv4Addr::new(192, 168, 1, 30)));
        assert_eq!(r.names, vec!["Chromecast-1234".to_string()]);
        assert_eq!(r.services[0].name, "_googlecast._tcp");
        assert_eq!(r.services[0].detail.as_deref(), Some("Living Room TV"));
    }

    #[test]
    fn rejects_uuid_like_and_generic_names() {
        assert!(!is_meaningful_name("6e68ad20-1c9e-dd39-bff6-6fc3e7261cdc"));
        assert!(!is_meaningful_name(
            "BRAVIA-VH1-6e68ad201c9edd39bff66fc3e7261cdc"
        ));
        assert!(!is_meaningful_name("Android"));
        assert!(!is_meaningful_name(""));
        assert!(is_meaningful_name("Terezky-iPad"));
        assert!(is_meaningful_name("SONY KE-65XH9096"));
        assert!(is_meaningful_name("DESKTOP-ABC123"));
    }

    #[test]
    fn falls_back_to_instance_name_for_uuid_hostnames() {
        let records = records_from_service(
            "6e68ad20-1c9e-dd39-bff6-6fc3e7261cdc.local.",
            "SONY KE-65XH9096._airplay._tcp.local.",
            "_airplay._tcp.local.",
            [Ipv4Addr::new(192, 168, 1, 199)],
        );
        assert_eq!(records[0].names, vec!["SONY KE-65XH9096".to_string()]);

        let none = records_from_service(
            "Android.local.",
            "BRAVIA-VH1-6e68ad201c9edd39bff66fc3e7261cdc._googlecast._tcp.local.",
            "_googlecast._tcp.local.",
            [Ipv4Addr::new(192, 168, 1, 199)],
        );
        assert!(none[0].names.is_empty());
    }

    #[test]
    fn unescapes_dots_in_instance_names() {
        let records = records_from_service(
            "printer.local.",
            r"HP LaserJet M\.1._ipp._tcp.local.",
            "_ipp._tcp.local.",
            [Ipv4Addr::new(10, 0, 0, 9)],
        );
        assert_eq!(
            records[0].services[0].detail.as_deref(),
            Some("HP LaserJet M.1")
        );
    }
}
