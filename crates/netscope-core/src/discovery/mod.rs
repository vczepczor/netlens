//! Device discovery: ping sweep, ARP, mDNS, SSDP, NetBIOS, reverse DNS and
//! MAC vendor lookup, plus the raw ARP sweep in extended mode. Every scan
//! passes the scope guard first.

pub mod arp_sweep;
pub mod host;
pub mod mdns;
pub mod netbios;
pub mod oui;
pub mod run;
pub mod sources;
pub mod ssdp;
pub mod sweep;
pub mod targets;
pub mod upnp;

pub use host::{DiscoverySource, Host, HostBook, HostName, HostService};
pub use run::{
    DiscoveryContext, DiscoveryEvent, DiscoveryOptions, DiscoveryPhase, DiscoverySummary, discover,
};
pub use sources::{NameSources, NetworkSources, NoSources};
pub use targets::{SuggestedTarget, local_addresses_in, suggest_targets};
