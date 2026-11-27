//! OS neighbour (ARP / NDP) table: IP → MAC of hosts the system recently
//! talked to. Reading it needs no administrator rights on any OS.
//!
//! Text parsers for Linux `/proc/net/arp` and macOS `arp -an` are pure
//! functions so they are tested on every platform.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::diag::DiagError;
use crate::discovery::host::normalize_mac;

/// One entry of the neighbour table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub ip: IpAddr,
    /// Normalized `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
}

pub trait NeighborTable: Send + Sync + 'static {
    /// Current entries with a resolved, unicast MAC address. Blocking.
    fn neighbors(&self) -> Result<Vec<Neighbor>, DiagError>;
}

/// The neighbour table implementation for the current OS.
pub fn default_neighbor_table() -> Arc<dyn NeighborTable> {
    #[cfg(windows)]
    {
        Arc::new(super::win_neighbors::WindowsNeighbors)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxNeighbors)
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(MacNeighbors)
    }
}

/// Build a neighbour entry, dropping multicast/broadcast/zero MACs.
pub(crate) fn neighbor(ip: IpAddr, mac: &str) -> Option<Neighbor> {
    let mac = normalize_mac(mac)?;
    let first = u8::from_str_radix(mac.get(0..2)?, 16).ok()?;
    if first & 0x01 != 0 {
        return None; // group (multicast/broadcast) address
    }
    Some(Neighbor { ip, mac })
}

/// Parse Linux `/proc/net/arp`:
/// ```text
/// IP address       HW type     Flags       HW address            Mask     Device
/// 192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
/// ```
/// Flags `0x0` means the entry is incomplete.
pub fn parse_proc_net_arp(text: &str) -> Vec<Neighbor> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let ip: Ipv4Addr = cols.first()?.parse().ok()?;
            let flags = u32::from_str_radix(cols.get(2)?.trim_start_matches("0x"), 16).ok()?;
            if flags & 0x2 == 0 {
                return None;
            }
            neighbor(IpAddr::V4(ip), cols.get(3)?)
        })
        .collect()
}

/// Pad macOS-style MACs that drop leading zeros (`0:1a:2b:3:4:5`).
fn pad_mac(mac: &str) -> Option<String> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.is_empty() || p.len() > 2) {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|p| format!("{p:0>2}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// Parse macOS `arp -an`:
/// ```text
/// ? (192.168.1.1) at 0:1a:2b:3c:4d:5e on en0 ifscope [ethernet]
/// ? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]
/// ```
pub fn parse_arp_an(text: &str) -> Vec<Neighbor> {
    text.lines()
        .filter_map(|line| {
            let open = line.find('(')?;
            let close = line[open..].find(')')? + open;
            let ip: Ipv4Addr = line[open + 1..close].parse().ok()?;
            let rest = line[close + 1..].trim_start().strip_prefix("at ")?;
            let mac = rest.split_whitespace().next()?;
            neighbor(IpAddr::V4(ip), &pad_mac(mac)?)
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub struct LinuxNeighbors;

#[cfg(target_os = "linux")]
impl NeighborTable for LinuxNeighbors {
    fn neighbors(&self) -> Result<Vec<Neighbor>, DiagError> {
        let text = std::fs::read_to_string("/proc/net/arp")
            .map_err(|e| DiagError::Io(format!("/proc/net/arp: {e}")))?;
        Ok(parse_proc_net_arp(&text))
    }
}

#[cfg(target_os = "macos")]
pub struct MacNeighbors;

#[cfg(target_os = "macos")]
impl NeighborTable for MacNeighbors {
    fn neighbors(&self) -> Result<Vec<Neighbor>, DiagError> {
        let output = std::process::Command::new("/usr/sbin/arp")
            .arg("-an")
            .output()
            .map_err(|e| DiagError::Io(format!("arp -an: {e}")))?;
        Ok(parse_arp_an(&String::from_utf8_lossy(&output.stdout)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_proc_net_arp() {
        let text = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         AA:BB:CC:DD:EE:01     *        eth0
192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.20     0x1         0x6         aa:bb:cc:dd:ee:14     *        wlan0
garbage line
";
        let n = parse_proc_net_arp(text);
        assert_eq!(
            n,
            vec![
                Neighbor {
                    ip: ip("192.168.1.1"),
                    mac: "aa:bb:cc:dd:ee:01".into()
                },
                Neighbor {
                    ip: ip("192.168.1.20"),
                    mac: "aa:bb:cc:dd:ee:14".into()
                },
            ]
        );
    }

    #[test]
    fn parses_macos_arp_output() {
        let text = "\
? (192.168.1.1) at 0:1a:2b:3c:4d:5e on en0 ifscope [ethernet]
? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]
router.lan (192.168.1.254) at a4:91:b1:2:3:4 on en0 ifscope permanent [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
";
        let n = parse_arp_an(text);
        assert_eq!(
            n,
            vec![
                Neighbor {
                    ip: ip("192.168.1.1"),
                    mac: "00:1a:2b:3c:4d:5e".into()
                },
                Neighbor {
                    ip: ip("192.168.1.254"),
                    mac: "a4:91:b1:02:03:04".into()
                },
            ]
        );
    }

    #[test]
    fn drops_multicast_macs() {
        assert!(neighbor(ip("224.0.0.22"), "01:00:5e:00:00:16").is_none());
        assert!(neighbor(ip("192.168.1.2"), "33:33:00:00:00:01").is_none());
        assert!(neighbor(ip("192.168.1.2"), "6c:4b:90:00:00:01").is_some());
    }

    /// The real table can be read on every OS (it may be empty).
    #[test]
    fn reads_the_system_table() {
        let table = default_neighbor_table();
        let entries = table.neighbors().unwrap();
        assert!(entries.iter().all(|n| n.mac.len() == 17));
    }
}
