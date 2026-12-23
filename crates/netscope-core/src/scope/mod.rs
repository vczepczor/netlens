//! Scope guard: ensures every scan or diagnostic target is allowed.
//!
//! * **Scans** (address ranges): private/link-local/loopback ranges are
//!   allowed; ranges with public addresses require an explicit user
//!   confirmation, which the caller must record in the audit log
//!   ([`ScopeDecision::PublicConfirmed`]). Multicast/reserved space and ranges
//!   larger than [`scan::MAX_RANGE_SIZE`] are always rejected.
//! * **Diagnostics** (ping, traceroute, DNS) target a single host with hard
//!   limits on count, rate, hops and timeouts. See [`diagnostic`].
//!
//! The guard lives in the core so no frontend can bypass it.

use std::net::IpAddr;

use thiserror::Error;

pub mod diagnostic;
pub(crate) mod range;
pub mod scan;
mod target;

pub use range::{RangeClass, classify};
pub use target::ScanTarget;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScopeError {
    #[error("target {0} is outside the allowed scope")]
    OutOfScope(IpAddr),
    #[error("target {0} requires explicit user confirmation (public address)")]
    RequiresConfirmation(IpAddr),
    #[error("{what} = {value} is outside the allowed range {min}..={max}")]
    LimitExceeded {
        what: &'static str,
        value: u32,
        min: u32,
        max: u32,
    },
    #[error("target {0} is not a single unicast host")]
    NotUnicastHost(IpAddr),
    #[error("invalid address range: {0}")]
    InvalidRange(String),
    #[error("range has {size} addresses, the maximum is {max}")]
    RangeTooLarge { size: u64, max: u64 },
    #[error("scanning IPv6 ranges is not supported")]
    Ipv6RangeUnsupported,
    #[error("invalid port list: {0}")]
    InvalidPorts(String),
    #[error("scan has {probes} probes (hosts x ports), the maximum is {max}")]
    TooManyProbes { probes: u64, max: u64 },
}

impl ScopeError {
    /// Stable i18n code, see [`crate::CoreError::code`].
    pub fn code(&self) -> &'static str {
        match self {
            ScopeError::OutOfScope(_) => "scope.out_of_scope",
            ScopeError::RequiresConfirmation(_) => "scope.requires_confirmation",
            ScopeError::LimitExceeded { .. } => "scope.limit_exceeded",
            ScopeError::NotUnicastHost(_) => "scope.not_unicast_host",
            ScopeError::InvalidRange(_) => "scope.invalid_range",
            ScopeError::RangeTooLarge { .. } => "scope.range_too_large",
            ScopeError::Ipv6RangeUnsupported => "scope.ipv6_range_unsupported",
            ScopeError::InvalidPorts(_) => "scope.invalid_ports",
            ScopeError::TooManyProbes { .. } => "scope.too_many_probes",
        }
    }
}

/// Outcome of a successful scan scope check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeDecision {
    /// Entirely local (private, link-local, loopback).
    Local,
    /// Contains public addresses; the user confirmed authorization. The
    /// caller **must** write an audit log entry.
    PublicConfirmed,
}

/// Validates scan and diagnostic targets.
#[derive(Debug, Default, Clone)]
pub struct ScopeGuard {
    _private: (),
}

impl ScopeGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `target` may be scanned.
    ///
    /// `public_confirmed` is the user's explicit statement that they are
    /// authorized to scan public addresses in the range.
    pub fn check_scan(
        &self,
        target: &ScanTarget,
        public_confirmed: bool,
    ) -> Result<ScopeDecision, ScopeError> {
        if target.len() > scan::MAX_RANGE_SIZE {
            return Err(ScopeError::RangeTooLarge {
                size: target.len(),
                max: scan::MAX_RANGE_SIZE,
            });
        }
        match classify(target) {
            RangeClass::Forbidden(ip) => Err(ScopeError::OutOfScope(IpAddr::V4(ip))),
            RangeClass::Local => Ok(ScopeDecision::Local),
            RangeClass::Public if public_confirmed => Ok(ScopeDecision::PublicConfirmed),
            RangeClass::Public => Err(ScopeError::RequiresConfirmation(IpAddr::V4(target.start()))),
        }
    }

    /// Check whether `target` may be used for a single-host **diagnostic**.
    pub fn check_diagnostic(&self, target: &IpAddr) -> Result<(), ScopeError> {
        diagnostic::check_host(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(s: &str, confirmed: bool) -> Result<ScopeDecision, ScopeError> {
        ScopeGuard::new().check_scan(&ScanTarget::parse(s).unwrap(), confirmed)
    }

    #[test]
    fn local_ranges_pass_without_confirmation() {
        assert_eq!(check("192.168.1.0/24", false), Ok(ScopeDecision::Local));
        assert_eq!(check("10.0.0.0/16", false), Ok(ScopeDecision::Local));
    }

    #[test]
    fn public_ranges_need_confirmation() {
        assert_eq!(
            check("8.8.8.0/24", false),
            Err(ScopeError::RequiresConfirmation("8.8.8.1".parse().unwrap()))
        );
        assert_eq!(
            check("8.8.8.0/24", true),
            Ok(ScopeDecision::PublicConfirmed)
        );
    }

    #[test]
    fn confirmation_does_not_unlock_forbidden_space() {
        assert!(matches!(
            check("224.0.0.0/24", true),
            Err(ScopeError::OutOfScope(_))
        ));
    }

    #[test]
    fn ranges_larger_than_a_slash_16_are_rejected() {
        assert!(check("10.0.0.0/16", false).is_ok());
        assert_eq!(
            check("10.0.0.0/15", true),
            Err(ScopeError::RangeTooLarge {
                size: 131_070,
                max: scan::MAX_RANGE_SIZE
            })
        );
    }

    #[test]
    fn scope_error_display_includes_address() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(
            ScopeError::OutOfScope(addr)
                .to_string()
                .contains("10.0.0.1")
        );
    }

    #[test]
    fn guard_delegates_diagnostic_check() {
        let guard = ScopeGuard::new();
        assert!(guard.check_diagnostic(&"1.1.1.1".parse().unwrap()).is_ok());
        assert!(guard.check_diagnostic(&"0.0.0.0".parse().unwrap()).is_err());
    }
}
