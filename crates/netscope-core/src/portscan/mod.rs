//! TCP connect scanning (or a SYN scan in extended mode), banner grabbing,
//! service probes, TLS inspection. Every scan passes the scope guard first
//! (see `run`).

pub mod confirm;
pub mod connect;
pub mod ftp;
pub mod model;
pub mod os_guess;
pub mod ports;
pub mod probe;
pub mod rules;
pub mod run;
pub mod smb;
pub mod ssh;
pub mod starttls;
pub mod syn;
pub mod tls;
pub mod tls_legacy;
pub mod udp;

pub use connect::{ConnectOptions, ConnectResult, PortState};
pub use ftp::FtpInfo;
pub use model::PortService;
pub use os_guess::{OsFamily, OsGuess};
pub use ports::{COMMON_PORTS, PortProfile, parse_ports};
pub use probe::{HttpInfo, ProbeConfig, ProbeResult};
pub use rules::{Confidence, RULES, ServiceInfo};
pub use run::{
    PortScanEvent, PortScanOptions, PortScanPhase, PortScanSummary, scan_ports, scan_ports_with,
};
pub use smb::SmbInfo;
pub use ssh::{KexInit, SshIdent, SshInfo};
pub use starttls::{StartTlsInfo, StartTlsProtocol};
pub use syn::ScanTechnique;
pub use tls::{CertificateInfo, TlsInfo, TrustProblem};
