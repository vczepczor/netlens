//! Port lists for TCP scans.
//!
//! The lists are curated for NetScope from the IANA service registry and
//! commonly deployed software. They are deliberately **not** derived from
//! Nmap's `nmap-services` frequency data (NPSL-licensed).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use specta::Type;

use crate::scope::ScopeError;

/// Well-known TCP services found on home and small-office networks:
/// remote access, file sharing, web/admin UIs, mail, databases, printers,
/// media servers, IoT/smart-home, virtualization and container APIs.
pub const COMMON_PORTS: &[u16] = &[
    20, 21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 119, 135, 139, 143, 179, 389, 443, 444, 445, 465,
    515, 548, 554, 587, 631, 636, 873, 902, 993, 995, 1080, 1194, 1433, 1434, 1521, 1723, 1883,
    1900, 2049, 2082, 2083, 2086, 2087, 2181, 2222, 2375, 2376, 2379, 3000, 3128, 3268, 3306, 3389,
    3478, 3690, 4369, 4443, 4444, 4840, 5000, 5001, 5060, 5061, 5222, 5357, 5432, 5555, 5601, 5672,
    5800, 5900, 5901, 5984, 5985, 5986, 6000, 6379, 6443, 6667, 7000, 7001, 7070, 7443, 7547, 8000,
    8001, 8008, 8009, 8010, 8060, 8069, 8080, 8081, 8088, 8090, 8096, 8123, 8181, 8200, 8291, 8333,
    8443, 8500, 8554, 8686, 8728, 8800, 8834, 8843, 8880, 8883, 8888, 8989, 9000, 9001, 9042, 9080,
    9090, 9091, 9100, 9200, 9300, 9418, 9443, 9999, 10000, 10250, 11211, 15672, 16992, 16993,
    18080, 25565, 27017, 27018, 32400, 37777, 49152, 50000, 51413, 62078,
];

/// Upper bound of the well-known/system port range scanned by `Extended`.
const SYSTEM_PORTS_END: u16 = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PortProfile {
    /// ~150 well-known services.
    Common,
    /// Ports 1–1024 plus the common list (~1 150 ports).
    Extended,
    /// User list such as `22,80,443,8000-8100`.
    #[serde(rename_all = "camelCase")]
    Custom { ports: String },
}

impl PortProfile {
    /// Resolve the profile to a sorted, de-duplicated port list.
    pub fn ports(&self) -> Result<Vec<u16>, ScopeError> {
        match self {
            PortProfile::Common => Ok(sorted(COMMON_PORTS.iter().copied())),
            PortProfile::Extended => Ok(sorted(
                (1..=SYSTEM_PORTS_END).chain(COMMON_PORTS.iter().copied()),
            )),
            PortProfile::Custom { ports } => parse_ports(ports),
        }
    }
}

fn sorted(ports: impl IntoIterator<Item = u16>) -> Vec<u16> {
    ports
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Parse `22, 80,443,8000-8100`. Ports must be 1–65535; ranges ascending.
pub fn parse_ports(input: &str) -> Result<Vec<u16>, ScopeError> {
    let invalid = || ScopeError::InvalidPorts(input.trim().chars().take(80).collect());
    let mut ports = BTreeSet::new();
    for part in input.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (start, end) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let start: u16 = start.parse().map_err(|_| invalid())?;
        let end: u16 = end.parse().map_err(|_| invalid())?;
        if start == 0 || end < start {
            return Err(invalid());
        }
        ports.extend(start..=end);
    }
    if ports.is_empty() {
        return Err(invalid());
    }
    Ok(ports.into_iter().collect())
}

/// Compact text form of a port list (`1-1024,8080`), readable by
/// [`parse_ports`]. Input order and duplicates do not matter.
pub fn format_port_ranges(ports: &[u16]) -> String {
    let sorted = sorted(ports.iter().copied());
    let mut parts: Vec<String> = Vec::new();
    let mut iter = sorted.into_iter();
    let Some(first) = iter.next() else {
        return String::new();
    };
    let (mut start, mut end) = (first, first);
    let mut push = |start: u16, end: u16| {
        parts.push(if start == end {
            start.to_string()
        } else {
            format!("{start}-{end}")
        });
    };
    for port in iter {
        if u32::from(port) == u32::from(end) + 1 {
            end = port;
        } else {
            push(start, end);
            (start, end) = (port, port);
        }
    }
    push(start, end);
    parts.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_ranges_round_trip() {
        assert_eq!(format_port_ranges(&[]), "");
        assert_eq!(
            format_port_ranges(&[80, 22, 23, 24, 443, 22]),
            "22-24,80,443"
        );
        let extended = PortProfile::Extended.ports().unwrap();
        let text = format_port_ranges(&extended);
        assert!(text.starts_with("1-1024,"));
        assert_eq!(parse_ports(&text).unwrap(), extended);
        assert_eq!(format_port_ranges(&[65535, 65534]), "65534-65535");
    }

    #[test]
    fn common_list_is_sorted_unique_and_reasonable() {
        let ports = PortProfile::Common.ports().unwrap();
        assert_eq!(
            ports.len(),
            COMMON_PORTS.len(),
            "duplicates in COMMON_PORTS"
        );
        assert!(ports.windows(2).all(|w| w[0] < w[1]));
        for must in [22, 80, 443, 445, 3389, 8080] {
            assert!(ports.contains(&must), "{must}");
        }
        assert!((100..200).contains(&ports.len()));
    }

    #[test]
    fn extended_covers_system_ports_and_common() {
        let ports = PortProfile::Extended.ports().unwrap();
        assert!((1..=1024).all(|p| ports.contains(&p)));
        assert!(ports.contains(&8080) && ports.contains(&62078));
        assert!(ports.len() < 1_200);
    }

    #[test]
    fn parses_custom_lists() {
        assert_eq!(parse_ports("22, 80,443").unwrap(), vec![22, 80, 443]);
        assert_eq!(
            parse_ports("8000-8003,22,8001").unwrap(),
            vec![22, 8000, 8001, 8002, 8003]
        );
        assert_eq!(parse_ports("1-65535").unwrap().len(), 65_535);
    }

    #[test]
    fn rejects_bad_custom_lists() {
        for bad in ["", " , ", "0", "70000", "80-22", "http", "22;80", "1-"] {
            assert!(
                matches!(parse_ports(bad), Err(ScopeError::InvalidPorts(_))),
                "{bad:?}"
            );
        }
    }
}
