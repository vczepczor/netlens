//! Network diagnostics: interface info, ping, traceroute, DNS, latency.
//!
//! All diagnostics target a single host and pass through
//! [`crate::scope::diagnostic`] limits before any packet is sent.

mod error;

pub mod dns;
pub mod interfaces;
pub mod ping;
pub mod stats;
pub mod target;
pub mod traceroute;

pub use error::DiagError;
pub use stats::LatencyStats;
pub use target::Target;

use std::time::Duration;

/// Convert a duration to fractional milliseconds for the UI.
pub(crate) fn duration_ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}
