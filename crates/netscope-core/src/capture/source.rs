//! Where captured packets come from.
//!
//! [`PacketSource`] hides the difference between a live interface
//! ([`PcapSource`]), a capture file (later) and the scripted mock used in
//! tests, so the recording loop is tested without Npcap or a network.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use specta::Type;

use super::{CaptureError, LinkType, RawPacket};
use crate::diag::interfaces::{NetInterface, list_interfaces};
use crate::platform::pcap::{self, OpenError, OpenOptions, PcapDevice, PcapHandle};

/// Result of asking a source for the next packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    Packet(RawPacket),
    /// Nothing arrived within the read timeout (live sources).
    Timeout,
    /// No more packets (end of a capture file).
    End,
}

/// Counters a source can report on top of what NetScope itself counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceStats {
    /// Dropped by the capture driver because its buffer was full.
    pub dropped: u32,
    /// Dropped by the network interface.
    pub if_dropped: u32,
}

/// What a source noticed while reading (capture files only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SourceNotes {
    /// Packets left out because their interface has another link type.
    pub skipped: u32,
    /// The file ended in the middle of a packet.
    pub truncated: bool,
}

pub trait PacketSource: Send {
    fn link_type(&self) -> LinkType;
    /// Next packet. Live sources return [`Next::Timeout`] regularly so the
    /// caller can check for cancellation.
    fn next(&mut self) -> Result<Next, CaptureError>;
    /// Driver counters, if the source has any.
    fn stats(&mut self) -> Option<SourceStats> {
        None
    }
    /// Problems found in the input so far.
    fn notes(&self) -> SourceNotes {
        SourceNotes::default()
    }
}

/// Read timeout of live handles: bounds how long a stop request waits.
const LIVE_TIMEOUT_MS: i32 = 50;
/// Smallest and largest accepted snapshot length.
pub const MIN_SNAPLEN: u32 = 64;
pub const MAX_SNAPLEN: u32 = 262_144;
/// Longest accepted capture filter expression.
const MAX_FILTER_LEN: usize = 1024;

/// How to record from a live interface.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct LiveOptions {
    /// pcap device name, see [`CaptureInterface::device`].
    pub device: String,
    /// Bytes kept of each packet.
    pub snaplen: u32,
    /// Receive frames addressed to other machines too (off by default).
    pub promiscuous: bool,
    /// BPF capture filter in tcpdump syntax (`port 53`, `host 10.0.0.1`).
    pub filter: Option<String>,
    /// Wi-Fi monitor mode: all 802.11 frames on the adapter's channel,
    /// with a radiotap header. The adapter leaves its network meanwhile.
    #[serde(default)]
    pub monitor: bool,
}

impl LiveOptions {
    fn validate(&self) -> Result<(), CaptureError> {
        if self.device.trim().is_empty() || self.device.contains('\0') {
            return Err(CaptureError::InvalidOptions("no interface".into()));
        }
        if !(MIN_SNAPLEN..=MAX_SNAPLEN).contains(&self.snaplen) {
            return Err(CaptureError::InvalidOptions(format!(
                "snapshot length must be {MIN_SNAPLEN}–{MAX_SNAPLEN} bytes"
            )));
        }
        if let Some(filter) = &self.filter
            && (filter.len() > MAX_FILTER_LEN || filter.contains('\0'))
        {
            return Err(CaptureError::InvalidFilter("filter is too long".into()));
        }
        Ok(())
    }

    /// The filter to compile, `None` when empty.
    fn filter_expression(&self) -> Option<&str> {
        self.filter
            .as_deref()
            .map(str::trim)
            .filter(|f| !f.is_empty())
    }
}

/// A live libpcap / Npcap capture.
pub struct PcapSource {
    handle: PcapHandle,
    link_type: LinkType,
}

/// Open a live capture. Blocking – call it off the async runtime.
pub fn open_live(options: &LiveOptions) -> Result<PcapSource, CaptureError> {
    options.validate()?;
    let api = pcap::load_library().map_err(CaptureError::Unavailable)?;
    let open = OpenOptions {
        snaplen: i32::try_from(options.snaplen).unwrap_or(i32::MAX),
        timeout_ms: LIVE_TIMEOUT_MS,
        promiscuous: options.promiscuous,
        large_buffer: true,
        monitor: options.monitor,
    };
    let mut handle = api
        .open_with(&options.device, &open)
        .map_err(|err| match err {
            OpenError::PermissionDenied(detail) => CaptureError::PermissionDenied(detail),
            OpenError::MonitorUnsupported(detail) => CaptureError::MonitorUnsupported(detail),
            OpenError::Failed { detail, .. } => CaptureError::OpenFailed(detail),
        })?;
    if let Some(filter) = options.filter_expression() {
        handle
            .set_filter(filter)
            .map_err(CaptureError::InvalidFilter)?;
    }
    let link_type = LinkType::from_dlt(handle.datalink());
    Ok(PcapSource { handle, link_type })
}

impl PacketSource for PcapSource {
    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn next(&mut self) -> Result<Next, CaptureError> {
        match self.handle.next_packet().map_err(CaptureError::Io)? {
            Some(packet) => Ok(Next::Packet(RawPacket {
                ts_us: packet.ts_us,
                orig_len: packet.orig_len,
                data: packet.data,
            })),
            None => Ok(Next::Timeout),
        }
    }

    fn stats(&mut self) -> Option<SourceStats> {
        self.handle.stats().map(|s| SourceStats {
            dropped: s.dropped,
            if_dropped: s.if_dropped,
        })
    }
}

/// What kind of capture device this is (the UI shows an icon and a hint).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum InterfaceKind {
    /// A network adapter that matches one of the OS interfaces.
    Adapter,
    /// Linux `any`: all interfaces at once.
    Any,
    Loopback,
    /// Anything else libpcap offers (USB, Bluetooth, dbus, …).
    Other,
}

/// A device the user can record on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CaptureInterface {
    /// pcap device name (`eth0`, `\Device\NPF_{…}`), passed back to start.
    pub device: String,
    /// Friendly name (`Wi-Fi`, `Ethernet`) when the OS interface is known.
    pub label: String,
    /// Driver / adapter description from pcap, may be empty.
    pub description: String,
    pub ipv4: Vec<String>,
    pub kind: InterfaceKind,
    /// Interface of the default route – preselected in the UI.
    pub is_default: bool,
    /// The adapter can do Wi-Fi monitor mode (as its driver reports).
    pub monitor: bool,
}

/// List capture devices. Blocking – call it off the async runtime.
pub fn capture_interfaces() -> Result<Vec<CaptureInterface>, CaptureError> {
    let api = pcap::load_library().map_err(CaptureError::Unavailable)?;
    let devices = api.devices().map_err(CaptureError::Io)?;
    let mut list = describe_devices(&devices, &list_interfaces());
    for interface in &mut list {
        if matches!(
            interface.kind,
            InterfaceKind::Adapter | InterfaceKind::Other
        ) {
            interface.monitor = api.can_monitor(&interface.device);
        }
    }
    Ok(list)
}

/// Match pcap devices to OS interfaces (by IPv4 address – device names
/// differ on Windows) and sort: default route, other adapters, `any`,
/// loopback, the rest.
pub(crate) fn describe_devices(
    devices: &[PcapDevice],
    interfaces: &[NetInterface],
) -> Vec<CaptureInterface> {
    let mut list: Vec<CaptureInterface> = devices
        .iter()
        .map(|device| {
            let os = interfaces.iter().find(|iface| {
                iface.name == device.name
                    || iface.ipv4.iter().any(|a| {
                        a.address
                            .parse::<Ipv4Addr>()
                            .is_ok_and(|ip| device.ipv4.contains(&ip))
                    })
            });
            let kind = if device.name == "any" {
                InterfaceKind::Any
            } else if device.is_loopback || os.is_some_and(|i| i.is_loopback) {
                InterfaceKind::Loopback
            } else if os.is_some() || !device.ipv4.is_empty() {
                InterfaceKind::Adapter
            } else {
                InterfaceKind::Other
            };
            let label = match os {
                Some(iface) => iface.display_name.clone(),
                None if !device.description.is_empty() => device.description.clone(),
                None => device.name.clone(),
            };
            CaptureInterface {
                device: device.name.clone(),
                label,
                description: device.description.clone(),
                ipv4: device.ipv4.iter().map(ToString::to_string).collect(),
                kind,
                is_default: os.is_some_and(|i| i.is_default),
                monitor: false,
            }
        })
        .collect();
    let rank = |i: &CaptureInterface| match (i.is_default, i.kind) {
        (true, _) => 0,
        (false, InterfaceKind::Adapter) => 1,
        (false, InterfaceKind::Any) => 2,
        (false, InterfaceKind::Loopback) => 3,
        (false, InterfaceKind::Other) => 4,
    };
    // Stable: keeps the pcap order inside each group.
    list.sort_by_key(rank);
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::interfaces::IpWithPrefix;

    fn device(name: &str, description: &str, ips: &[&str], is_loopback: bool) -> PcapDevice {
        PcapDevice {
            name: name.to_owned(),
            description: description.to_owned(),
            ipv4: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            is_loopback,
        }
    }

    fn iface(name: &str, display: &str, ip: &str, is_default: bool) -> NetInterface {
        NetInterface {
            index: 1,
            name: name.to_owned(),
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
    fn labels_and_orders_windows_devices() {
        let devices = [
            device(
                r"\Device\NPF_Loopback",
                "Adapter for loopback traffic capture",
                &[],
                true,
            ),
            device(
                r"\Device\NPF_{VPN}",
                "WireGuard Tunnel",
                &["10.8.0.2"],
                false,
            ),
            device(
                r"\Device\NPF_{WIFI}",
                "Intel Wi-Fi 6",
                &["192.168.1.20"],
                false,
            ),
            device(r"\Device\NPF_{BT}", "Bluetooth Device", &[], false),
        ];
        let interfaces = [
            iface("wlan", "Wi-Fi", "192.168.1.20", true),
            iface("wg0", "VPN", "10.8.0.2", false),
        ];
        let list = describe_devices(&devices, &interfaces);
        let labels: Vec<&str> = list.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "Wi-Fi",
                "VPN",
                "Adapter for loopback traffic capture",
                "Bluetooth Device"
            ]
        );
        assert!(list[0].is_default);
        assert_eq!(list[0].device, r"\Device\NPF_{WIFI}");
        assert_eq!(list[0].kind, InterfaceKind::Adapter);
        assert_eq!(list[2].kind, InterfaceKind::Loopback);
        assert_eq!(list[3].kind, InterfaceKind::Other);
    }

    #[test]
    fn recognises_the_linux_any_device() {
        let devices = [
            device(
                "any",
                "Pseudo-device that captures on all interfaces",
                &[],
                false,
            ),
            device("eth0", "", &["192.168.0.5"], false),
            device("lo", "", &["127.0.0.1"], true),
        ];
        let interfaces = [iface("eth0", "eth0", "192.168.0.5", true)];
        let list = describe_devices(&devices, &interfaces);
        let kinds: Vec<InterfaceKind> = list.iter().map(|i| i.kind).collect();
        assert_eq!(
            kinds,
            [
                InterfaceKind::Adapter,
                InterfaceKind::Any,
                InterfaceKind::Loopback
            ]
        );
        assert_eq!(list[1].device, "any");
    }

    #[test]
    fn validates_live_options() {
        let ok = LiveOptions {
            device: "eth0".into(),
            snaplen: 65_535,
            promiscuous: false,
            filter: Some("  ".into()),
            monitor: false,
        };
        assert!(ok.validate().is_ok());
        assert_eq!(ok.filter_expression(), None);

        let bad_snaplen = LiveOptions {
            snaplen: 10,
            ..ok.clone()
        };
        assert_eq!(
            bad_snaplen.validate().unwrap_err().code(),
            "capture.invalid_options"
        );
        let no_device = LiveOptions {
            device: " ".into(),
            ..ok.clone()
        };
        assert!(no_device.validate().is_err());
        let long_filter = LiveOptions {
            filter: Some("port 1 or ".repeat(200)),
            ..ok
        };
        assert_eq!(
            long_filter.validate().unwrap_err().code(),
            "capture.invalid_filter"
        );
    }

    /// Real system: never panics, whatever is installed or allowed.
    #[test]
    fn listing_real_devices_never_panics() {
        match capture_interfaces() {
            Ok(list) => eprintln!("{} capture devices", list.len()),
            Err(err) => eprintln!("capture unavailable: {err}"),
        }
    }
}
