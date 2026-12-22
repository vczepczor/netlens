//! Packet capture ("Wireshark-lite"): record packets from a network
//! interface (or later a capture file) and keep them in memory for viewing.
//!
//! * [`source`] – where packets come from: a live libpcap / Npcap handle,
//!   or a scripted mock in tests ([`PacketSource`]).
//! * [`buffer`] – the packets of the current capture, shared with the UI
//!   commands that read details while recording continues.
//! * [`dissect`] – protocol dissectors: layers, fields with byte offsets,
//!   and the one-line summary of each packet.
//! * [`filter`] – the display filter language (`tcp.port == 443`).
//! * [`stats`] – protocol hierarchy, conversations, packets over time.
//! * [`file`] – read pcap / pcapng files, write pcapng.
//! * [`session`] – the recording loop: limits, cancellation and batched
//!   events for the UI.
//!
//! Live capture needs extended mode (Npcap + administrator on Windows,
//! root or `CAP_NET_RAW` on Linux/macOS). Packet contents are never logged
//! and stay in memory until the user exports them.

pub mod buffer;
pub mod current;
pub mod dissect;
pub mod file;
pub mod filter;
#[cfg(test)]
pub(crate) mod mock;
pub mod session;
pub mod source;
pub mod stats;

use serde::Serialize;
use specta::Type;
use thiserror::Error;

pub use buffer::{CaptureBuffer, CaptureLimits};
pub use current::{
    CaptureInfo, CaptureOrigin, CurrentCapture, FilterOutcome, PacketDetail, Recording,
    check_filter,
};
pub use session::{
    BatchConfig, CaptureEvent, CaptureOutcome, CaptureStats, PacketSummary, StopReason, run_capture,
};
pub use source::{
    CaptureInterface, InterfaceKind, LiveOptions, Next, PacketSource, PcapSource, SourceNotes,
    capture_interfaces, open_live,
};

/// One recorded packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPacket {
    /// Capture time, microseconds since the Unix epoch.
    pub ts_us: i64,
    /// Length on the wire; larger than `data.len()` when the packet was cut
    /// to the snapshot length.
    pub orig_len: u32,
    pub data: Vec<u8>,
}

/// Link-layer header type of a capture, as a pcap `LINKTYPE_*` number (the
/// value stored in pcap / pcapng files).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Type)]
pub struct LinkType(pub u16);

impl LinkType {
    /// BSD loopback (4-byte address family, then IP).
    pub const NULL: Self = Self(0);
    pub const ETHERNET: Self = Self(1);
    /// Bare IPv4 / IPv6 packets without a link header.
    pub const RAW: Self = Self(101);
    pub const IEEE802_11: Self = Self(105);
    /// Linux "cooked" capture (`any` device).
    pub const LINUX_SLL: Self = Self(113);
    /// 802.11 with a radiotap header (Wi-Fi monitor mode).
    pub const IEEE802_11_RADIOTAP: Self = Self(127);
    /// Linux "cooked" capture v2 (`any` device, libpcap ≥ 1.10).
    pub const LINUX_SLL2: Self = Self(276);

    /// Map the `DLT_*` value of a live handle to a `LINKTYPE_*` value.
    /// They are equal except for a few historical numbers.
    pub fn from_dlt(dlt: i32) -> Self {
        match dlt {
            // DLT_RAW is 12 on most systems and 14 on OpenBSD.
            12 | 14 => Self::RAW,
            other => Self(u16::try_from(other).unwrap_or(u16::MAX)),
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CaptureError {
    /// Npcap / libpcap is missing or cannot be loaded.
    #[error("packet capture is not available: {0}")]
    Unavailable(String),
    /// This user may not capture (no administrator / root / CAP_NET_RAW).
    #[error("not allowed to capture: {0}")]
    PermissionDenied(String),
    #[error("cannot open the capture: {0}")]
    OpenFailed(String),
    /// Wi-Fi monitor mode was asked for, but the adapter cannot do it.
    #[error("monitor mode is not supported: {0}")]
    MonitorUnsupported(String),
    /// The capture filter (BPF, tcpdump syntax) does not compile.
    #[error("invalid capture filter: {0}")]
    InvalidFilter(String),
    #[error("invalid capture options: {0}")]
    InvalidOptions(String),
    #[error("capture failed: {0}")]
    Io(String),
    /// Not a pcap / pcapng file, or a damaged one.
    #[error("invalid capture file: {0}")]
    InvalidFile(String),
    /// A recording is running; stop it first.
    #[error("a capture is being recorded")]
    Busy,
    /// No capture is loaded, or the packet number does not exist.
    #[error("no such capture or packet")]
    NotFound,
    /// The user has not confirmed the capture notice yet.
    #[error("the capture notice was not confirmed")]
    NoticeRequired,
    /// Live capture needs extended mode (Npcap / libpcap and rights).
    #[error("live capture needs extended mode")]
    ExtendedModeRequired,
}

impl CaptureError {
    pub fn code(&self) -> &'static str {
        match self {
            CaptureError::Unavailable(_) => "capture.unavailable",
            CaptureError::PermissionDenied(_) => "capture.permission_denied",
            CaptureError::OpenFailed(_) => "capture.open_failed",
            CaptureError::MonitorUnsupported(_) => "capture.monitor_unsupported",
            CaptureError::InvalidFilter(_) => "capture.invalid_filter",
            CaptureError::InvalidOptions(_) => "capture.invalid_options",
            CaptureError::Io(_) => "capture.io",
            CaptureError::InvalidFile(_) => "capture.invalid_file",
            CaptureError::Busy => "capture.busy",
            CaptureError::NotFound => "capture.not_found",
            CaptureError::NoticeRequired => "capture.notice_required",
            CaptureError::ExtendedModeRequired => "capture.extended_mode_required",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_dlt_to_linktype() {
        assert_eq!(LinkType::from_dlt(1), LinkType::ETHERNET);
        assert_eq!(LinkType::from_dlt(12), LinkType::RAW);
        assert_eq!(LinkType::from_dlt(14), LinkType::RAW);
        assert_eq!(LinkType::from_dlt(113), LinkType::LINUX_SLL);
        assert_eq!(LinkType::from_dlt(276), LinkType::LINUX_SLL2);
        assert_eq!(LinkType::from_dlt(127), LinkType::IEEE802_11_RADIOTAP);
        assert_eq!(LinkType::from_dlt(-1), LinkType(u16::MAX));
    }

    #[test]
    fn errors_have_stable_codes() {
        assert_eq!(
            CaptureError::PermissionDenied("x".into()).code(),
            "capture.permission_denied"
        );
        assert_eq!(
            CaptureError::InvalidFilter("x".into()).code(),
            "capture.invalid_filter"
        );
    }
}
