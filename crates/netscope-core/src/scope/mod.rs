//! Scope guard: ensures every scan or diagnostic target is allowed.
//!
//! * Scans of address ranges (M2+) will be limited to local private ranges
//!   unless the user confirms authorization for a public target.
//! * Diagnostics (ping, traceroute, DNS) always target a **single** host. A
//!   single public host is fine (e.g. pinging 8.8.8.8 is ordinary
//!   troubleshooting), but hard limits on count, rate, hops and timeouts keep
//!   them from becoming a scan or a flood. See [`diagnostic`].

use std::net::IpAddr;

use thiserror::Error;

pub mod diagnostic;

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
}

impl ScopeError {
    /// Stable i18n code, see [`crate::CoreError::code`].
    pub fn code(&self) -> &'static str {
        match self {
            ScopeError::OutOfScope(_) => "scope.out_of_scope",
            ScopeError::RequiresConfirmation(_) => "scope.requires_confirmation",
            ScopeError::LimitExceeded { .. } => "scope.limit_exceeded",
            ScopeError::NotUnicastHost(_) => "scope.not_unicast_host",
        }
    }
}

/// Guard that validates whether a target IP may be scanned.
///
/// The range policy (RFC 1918 private ranges, link-local, IPv6 ULA,
/// user-confirmed public targets, per-scan size limits) lands in M2.
#[derive(Debug, Default, Clone)]
pub struct ScopeGuard {
    _private: (),
}

impl ScopeGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `target` is allowed for a **scan** by the current policy.
    ///
    /// Until M2 this always returns `Ok(())` — the policy table does not exist
    /// yet and no scan uses it.
    pub fn check(&self, _target: &IpAddr) -> Result<(), ScopeError> {
        Ok(())
    }

    /// Check whether `target` may be used for a single-host **diagnostic**.
    pub fn check_diagnostic(&self, target: &IpAddr) -> Result<(), ScopeError> {
        diagnostic::check_host(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_stub_allows_everything_for_now() {
        let guard = ScopeGuard::new();
        let target: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(guard.check(&target).is_ok());
    }

    #[test]
    fn scope_error_display_includes_address() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let err = ScopeError::OutOfScope(addr);
        assert!(err.to_string().contains("10.0.0.1"));
    }

    #[test]
    fn guard_delegates_diagnostic_check() {
        let guard = ScopeGuard::new();
        assert!(guard.check_diagnostic(&"1.1.1.1".parse().unwrap()).is_ok());
        assert!(guard.check_diagnostic(&"0.0.0.0".parse().unwrap()).is_err());
    }
}
