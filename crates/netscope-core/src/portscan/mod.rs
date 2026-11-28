//! TCP connect scanning, banner grabbing, service probes, TLS inspection.
//! Every scan passes the scope guard first (see `run`).

pub mod connect;
pub mod ports;

pub use connect::{ConnectOptions, ConnectResult, PortState};
pub use ports::{COMMON_PORTS, PortProfile, parse_ports};
