//! Device discovery: ping sweep, ARP, mDNS, SSDP, NetBIOS, reverse DNS and
//! MAC vendor lookup. Every scan passes the scope guard first.

pub mod host;

pub use host::{DiscoverySource, Host, HostBook, HostName, HostService};
