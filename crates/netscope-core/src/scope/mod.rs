//! Scope guard: ensures every scan target is within an allowed range.
//!
//! Full implementation lands in M2 (device discovery). This M0 stub exists so
//! callers can depend on the API shape from day one.

use std::net::IpAddr;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScopeError {
    #[error("target {0} is outside the allowed scope")]
    OutOfScope(IpAddr),
    #[error("target {0} requires explicit user confirmation (public address)")]
    RequiresConfirmation(IpAddr),
}

/// Guard that validates whether a target IP may be scanned.
///
/// The real implementation (M2) will check RFC 1918 private ranges, link-local,
/// IPv6 ULA, user-confirmed public targets, and per-scan size limits.
#[derive(Debug, Default, Clone)]
pub struct ScopeGuard {
    _private: (),
}

impl ScopeGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `target` is allowed by the current scope policy.
    ///
    /// In M0 this always returns `Ok(())` — the policy table does not exist
    /// yet. M2 replaces the body with the real check.
    pub fn check(&self, _target: &IpAddr) -> Result<(), ScopeError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_allows_everything_for_now() {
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
}
