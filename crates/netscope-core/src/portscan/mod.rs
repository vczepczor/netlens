//! TCP connect scanning, banner grabbing, service probes, TLS inspection.
//! Every scan passes the scope guard first (see `run`).

pub mod connect;
pub mod model;
pub mod ports;
pub mod probe;
pub mod rules;
pub mod run;
pub mod smb;
pub mod ssh;
pub mod tls;
pub mod tls_legacy;

pub use connect::{ConnectOptions, ConnectResult, PortState};
pub use model::PortService;
pub use ports::{COMMON_PORTS, PortProfile, parse_ports};
pub use probe::{HttpInfo, ProbeConfig, ProbeResult};
pub use rules::{Confidence, ServiceInfo};
pub use run::{PortScanEvent, PortScanOptions, PortScanPhase, PortScanSummary, scan_ports};
pub use smb::SmbInfo;
pub use ssh::{KexInit, SshIdent, SshInfo};
pub use tls::{CertificateInfo, TlsInfo, TrustProblem};
