//! Packet capture for extended mode: libpcap on Linux/macOS, Npcap on
//! Windows – both loaded at run time, never bundled.
//!
//! [`capture_status`] answers "can NetScope send and receive raw packets
//! right now?" by actually opening a capture on the main interface. That is
//! the only reliable test: Npcap can be restricted to administrators (or
//! not), and on Linux `CAP_NET_RAW` works without root.

mod api;

use std::net::Ipv4Addr;

use serde::Serialize;
use specta::Type;

pub use api::{
    DLT_EN10MB, OpenError, OpenOptions, PcapApi, PcapDevice, PcapHandle, PcapPacket, PcapStats,
    load as load_library,
};

use crate::diag::interfaces::{NetInterface, list_interfaces};

/// Bytes captured per packet while probing (headers only).
const PROBE_SNAPLEN: i32 = 128;
/// Read timeout of the probe handle.
const PROBE_TIMEOUT_MS: i32 = 100;

/// Can raw packets be used, and if not, why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum CaptureStatus {
    /// A capture could be opened on `interface`.
    #[serde(rename_all = "camelCase")]
    Available { library: String, interface: String },
    /// Npcap (Windows) or libpcap (Linux/macOS) is not installed.
    #[serde(rename_all = "camelCase")]
    LibraryMissing { detail: String },
    /// The library is there, but this user may not capture (no admin/root,
    /// Npcap restricted to administrators, no `CAP_NET_RAW`).
    #[serde(rename_all = "camelCase")]
    PermissionDenied { library: String, detail: String },
    /// No interface with an IPv4 address can be captured on.
    #[serde(rename_all = "camelCase")]
    NoInterface { library: String },
    /// Any other libpcap error.
    #[serde(rename_all = "camelCase")]
    Failed { library: String, detail: String },
}

impl CaptureStatus {
    pub fn is_available(&self) -> bool {
        matches!(self, CaptureStatus::Available { .. })
    }
}

/// Probe whether raw packet capture works. Blocking (lists interfaces and
/// opens a capture handle) – call it off the async runtime.
pub fn capture_status(elevated: bool) -> CaptureStatus {
    let api = match api::load() {
        Ok(api) => api,
        Err(detail) => return CaptureStatus::LibraryMissing { detail },
    };
    let library = api.version();
    let devices = match api.devices() {
        Ok(devices) => devices,
        Err(detail) => return CaptureStatus::Failed { library, detail },
    };
    let Some((device, interface)) = pick_device(&devices, &list_interfaces()) else {
        // Npcap restricted to administrators hides its devices from
        // standard users instead of failing.
        return if elevated {
            CaptureStatus::NoInterface { library }
        } else {
            CaptureStatus::PermissionDenied {
                library,
                detail: "no capture devices are visible to this user".to_owned(),
            }
        };
    };
    match api.open(&device.name, PROBE_SNAPLEN, PROBE_TIMEOUT_MS) {
        Ok(_handle) => CaptureStatus::Available { library, interface },
        Err(OpenError::PermissionDenied(detail)) => {
            CaptureStatus::PermissionDenied { library, detail }
        }
        Err(OpenError::Failed { detail, .. } | OpenError::MonitorUnsupported(detail)) => {
            CaptureStatus::Failed { library, detail }
        }
    }
}

/// The capture device of the most relevant interface (default route first,
/// as ordered by [`list_interfaces`]), matched by IPv4 address – pcap device
/// names differ from OS interface names on Windows. Falls back to any device
/// with a non-loopback IPv4 address. Returns the device and a label for the UI.
fn pick_device<'a>(
    devices: &'a [PcapDevice],
    interfaces: &[NetInterface],
) -> Option<(&'a PcapDevice, String)> {
    for iface in interfaces.iter().filter(|i| i.is_up && !i.is_loopback) {
        let addrs: Vec<Ipv4Addr> = iface
            .ipv4
            .iter()
            .filter_map(|a| a.address.parse().ok())
            .collect();
        if let Some(device) = devices
            .iter()
            .find(|d| d.ipv4.iter().any(|ip| addrs.contains(ip)))
        {
            return Some((device, iface.display_name.clone()));
        }
    }
    devices
        .iter()
        .find(|d| {
            d.ipv4
                .iter()
                .any(|ip| !ip.is_loopback() && !ip.is_unspecified())
        })
        .map(|d| {
            let label = if d.description.is_empty() {
                d.name.clone()
            } else {
                d.description.clone()
            };
            (d, label)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::interfaces::IpWithPrefix;

    fn device(name: &str, ips: &[&str]) -> PcapDevice {
        PcapDevice {
            name: name.to_owned(),
            description: format!("{name} adapter"),
            ipv4: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            is_loopback: name.contains("oopback") || name == "lo",
        }
    }

    fn iface(display: &str, ip: &str, is_default: bool) -> NetInterface {
        NetInterface {
            index: 1,
            name: display.to_lowercase(),
            display_name: display.to_owned(),
            description: None,
            kind: "Ethernet".to_owned(),
            mac: None,
            ipv4: vec![IpWithPrefix {
                address: ip.to_owned(),
                prefix: 24,
            }],
            ipv6: vec![],
            is_up: true,
            is_loopback: false,
            is_default,
            gateway: None,
            dns_servers: vec![],
            mtu: None,
        }
    }

    #[test]
    fn picks_the_device_of_the_first_interface_by_address() {
        let devices = [
            device(r"\Device\NPF_Loopback", &["127.0.0.1"]),
            device(r"\Device\NPF_{B}", &["10.8.0.2"]),
            device(r"\Device\NPF_{A}", &["192.168.1.20"]),
        ];
        let interfaces = [
            iface("Wi-Fi", "192.168.1.20", true),
            iface("VPN", "10.8.0.2", false),
        ];
        let (dev, label) = pick_device(&devices, &interfaces).unwrap();
        assert_eq!(dev.name, r"\Device\NPF_{A}");
        assert_eq!(label, "Wi-Fi");
    }

    #[test]
    fn falls_back_to_any_non_loopback_device() {
        let devices = [
            device("lo", &["127.0.0.1"]),
            device("eth1", &["172.16.0.5"]),
        ];
        let (dev, label) = pick_device(&devices, &[]).unwrap();
        assert_eq!(dev.name, "eth1");
        assert_eq!(label, "eth1 adapter");
    }

    #[test]
    fn no_usable_device() {
        assert!(pick_device(&[device("lo", &["127.0.0.1"])], &[]).is_none());
        assert!(pick_device(&[], &[iface("Wi-Fi", "192.168.1.20", true)]).is_none());
    }

    #[test]
    fn status_serializes_with_a_state_tag() {
        let status = CaptureStatus::PermissionDenied {
            library: "libpcap version 1.10.4".into(),
            detail: "socket: Operation not permitted".into(),
        };
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["state"], "permissionDenied");
        assert_eq!(json["library"], "libpcap version 1.10.4");
        assert!(!status.is_available());
    }

    /// Real probe on this machine: never panics, whatever is installed.
    #[test]
    fn probing_the_real_system_never_panics() {
        let status = capture_status(crate::platform::privilege::is_elevated());
        eprintln!("capture status on this host: {status:?}");
    }
}
