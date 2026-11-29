//! Raw packets for extended mode (M7): own Ethernet/ARP/IPv4/TCP frames sent
//! and captured through libpcap / Npcap.
//!
//! * [`packet`] – build and parse frames (pure, tested).
//! * [`route`] – which interface, source address and next hop to use.
//! * [`link`] – send / receive frames (pcap, or a mock in tests).
//! * [`exchange`] – send a list of probes at a rate and collect replies.
//! * [`arp`] – resolve IPv4 → MAC with ARP requests (ARP sweep, SYN scan).
//!
//! Every user-facing scan that uses this module still goes through the
//! scope guard first; nothing here decides *what* may be scanned.

pub mod arp;
pub mod exchange;
pub mod link;
#[cfg(test)]
pub(crate) mod mock;
pub mod packet;
pub mod route;

use std::net::Ipv4Addr;
use std::sync::Arc;

use thiserror::Error;

use crate::diag::interfaces::NetInterface;

pub use link::{Link, LinkOpener, PcapOpener, open_link};
pub use packet::MacAddr;
pub use route::{LinkInfo, link_for_target};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RawError {
    /// Packet capture cannot be used (no Npcap/libpcap, no permission).
    #[error("raw packets are not available: {0}")]
    Unavailable(String),
    /// No interface with an Ethernet address reaches this target, or it is
    /// one of this computer's own addresses.
    #[error("no usable network interface for {0}")]
    NoRoute(Ipv4Addr),
    /// The capture device is not Ethernet (e.g. a VPN tunnel).
    #[error("interface {0} is not an Ethernet interface")]
    NotEthernet(String),
    #[error("packet I/O failed: {0}")]
    Io(String),
    /// ARP does not cross routers: the range must be inside a subnet of
    /// one of this computer's interfaces.
    #[error("{0} is not inside a network directly connected to this computer")]
    NotOnLink(String),
}

impl RawError {
    pub fn code(&self) -> &'static str {
        match self {
            RawError::Unavailable(_) => "raw.unavailable",
            RawError::NoRoute(_) => "raw.no_route",
            RawError::NotEthernet(_) => "raw.not_ethernet",
            RawError::Io(_) => "raw.io",
            RawError::NotOnLink(_) => "raw.not_on_link",
        }
    }
}

/// What a scan needs for raw packets: a link opener and this computer's
/// interfaces. Real pcap and interfaces in the app, simulated in tests.
#[derive(Clone)]
pub struct RawEnv {
    pub opener: Arc<dyn LinkOpener>,
    /// `None` = read the system's interfaces when needed.
    pub interfaces: Option<Vec<NetInterface>>,
}

impl RawEnv {
    /// libpcap / Npcap and the real interfaces.
    pub fn system() -> Self {
        Self {
            opener: Arc::new(PcapOpener),
            interfaces: None,
        }
    }

    pub async fn interfaces(&self) -> Result<Vec<NetInterface>, RawError> {
        match &self.interfaces {
            Some(list) => Ok(list.clone()),
            None => tokio::task::spawn_blocking(crate::diag::interfaces::list_interfaces)
                .await
                .map_err(|e| RawError::Io(e.to_string())),
        }
    }
}
