//! Sending and receiving frames. Two separate capture handles are used –
//! one only sends, one only receives (with a BPF filter) – so the two
//! directions can run on different threads without sharing a `pcap_t`.

use super::RawError;
use super::route::LinkInfo;
use crate::platform::pcap::{self, DLT_EN10MB, OpenError, PcapHandle};

/// Read timeout of the receiving handle: how often the receive loop can
/// notice that it should stop.
const RECV_TIMEOUT_MS: i32 = 50;
/// Bytes kept per captured frame: Ethernet + IPv4 + TCP with options.
const RECV_SNAPLEN: i32 = 256;

pub trait FrameSender: Send {
    fn send(&mut self, frame: &[u8]) -> Result<(), RawError>;
}

pub trait FrameReceiver: Send {
    /// Next frame, or `None` after a short timeout without traffic.
    fn recv(&mut self) -> Result<Option<Vec<u8>>, RawError>;
}

/// An open link on one interface.
pub struct Link {
    pub sender: Box<dyn FrameSender>,
    pub receiver: Box<dyn FrameReceiver>,
}

/// Opens links; replaced by a simulated network in tests.
pub trait LinkOpener: Send + Sync {
    /// Open the interface of `link`; the receiver only sees frames matching
    /// the BPF `filter`. Blocking.
    fn open(&self, link: &LinkInfo, filter: &str) -> Result<Link, RawError>;
}

/// Real links through libpcap / Npcap.
#[derive(Debug, Clone, Copy, Default)]
pub struct PcapOpener;

impl LinkOpener for PcapOpener {
    fn open(&self, link: &LinkInfo, filter: &str) -> Result<Link, RawError> {
        let api = pcap::load_library().map_err(RawError::Unavailable)?;
        let devices = api.devices().map_err(RawError::Unavailable)?;
        // pcap device names differ from OS interface names on Windows, the
        // address is the reliable match.
        let device = devices
            .iter()
            .find(|d| d.ipv4.contains(&link.source_ip))
            .ok_or_else(|| {
                RawError::Unavailable(format!("no capture device for {}", link.interface))
            })?;
        let sender = api
            .open(&device.name, RECV_SNAPLEN, RECV_TIMEOUT_MS)
            .map_err(open_error)?;
        if sender.datalink() != DLT_EN10MB {
            return Err(RawError::NotEthernet(link.interface.clone()));
        }
        let mut receiver = api
            .open(&device.name, RECV_SNAPLEN, RECV_TIMEOUT_MS)
            .map_err(open_error)?;
        receiver
            .set_filter(filter)
            .map_err(|e| RawError::Io(format!("filter {filter:?}: {e}")))?;
        Ok(Link {
            sender: Box::new(PcapSender(sender)),
            receiver: Box::new(PcapReceiver(receiver)),
        })
    }
}

fn open_error(err: OpenError) -> RawError {
    match err {
        OpenError::PermissionDenied(detail) => RawError::Unavailable(detail),
        OpenError::Failed { detail, .. } => RawError::Unavailable(detail),
    }
}

struct PcapSender(PcapHandle);

impl FrameSender for PcapSender {
    fn send(&mut self, frame: &[u8]) -> Result<(), RawError> {
        self.0.send(frame).map_err(RawError::Io)
    }
}

struct PcapReceiver(PcapHandle);

impl FrameReceiver for PcapReceiver {
    fn recv(&mut self) -> Result<Option<Vec<u8>>, RawError> {
        self.0.next_frame().map_err(RawError::Io)
    }
}
