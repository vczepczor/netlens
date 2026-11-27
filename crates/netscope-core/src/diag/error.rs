use thiserror::Error;

/// Errors produced by diagnostics (ping, traceroute, DNS, interfaces).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DiagError {
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    #[error("could not resolve {host}: {reason}")]
    ResolveFailed { host: String, reason: String },
    #[error("ICMP is not available on this system: {0}")]
    IcmpUnavailable(String),
    #[error("{0} over IPv6 is not supported yet")]
    Ipv6Unsupported(&'static str),
    #[error("DNS query failed: {0}")]
    DnsFailed(String),
    #[error("network I/O error: {0}")]
    Io(String),
    #[error("too many diagnostic operations are already running")]
    TooManyOperations,
}

impl DiagError {
    /// Stable i18n code, see [`crate::CoreError::code`].
    pub fn code(&self) -> &'static str {
        match self {
            DiagError::InvalidTarget(_) => "diag.invalid_target",
            DiagError::ResolveFailed { .. } => "diag.resolve_failed",
            DiagError::IcmpUnavailable(_) => "diag.icmp_unavailable",
            DiagError::Ipv6Unsupported(_) => "diag.ipv6_unsupported",
            DiagError::DnsFailed(_) => "diag.dns_failed",
            DiagError::Io(_) => "diag.io",
            DiagError::TooManyOperations => "diag.too_many_operations",
        }
    }
}
