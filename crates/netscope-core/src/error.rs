//! Engine-wide error type and its serializable form for the frontend.
//!
//! Every error carries a stable, dotted `code` (e.g. `scope.out_of_scope`).
//! The frontend translates the code via i18n (`errors.<code>`), so the
//! English `message` is only a fallback for logs and the CLI.

use serde::Serialize;
use specta::Type;
use thiserror::Error;

use crate::capture::CaptureError;
use crate::diag::DiagError;
use crate::history::HistoryError;
use crate::platform::elevate::ElevateError;
use crate::rawnet::RawError;
use crate::report::ReportError;
use crate::scheduler::SchedulerError;
use crate::scope::ScopeError;
use crate::security::SecurityError;
use crate::store::StoreError;
use crate::upnp_igd::UpnpError;
use crate::wifi::WifiError;

/// Top-level error returned by `netscope-core` APIs.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Scope(#[from] ScopeError),
    #[error(transparent)]
    Diag(#[from] DiagError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Security(#[from] SecurityError),
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error(transparent)]
    Scheduler(#[from] SchedulerError),
    #[error(transparent)]
    Report(#[from] ReportError),
    #[error(transparent)]
    Elevate(#[from] ElevateError),
    #[error(transparent)]
    Raw(#[from] RawError),
    #[error(transparent)]
    Wifi(#[from] WifiError),
    #[error(transparent)]
    Upnp(#[from] UpnpError),
    #[error(transparent)]
    Capture(#[from] CaptureError),
}

impl CoreError {
    /// Stable machine-readable code used as an i18n key on the frontend.
    pub fn code(&self) -> &'static str {
        match self {
            CoreError::Scope(err) => err.code(),
            CoreError::Diag(err) => err.code(),
            CoreError::Store(err) => err.code(),
            CoreError::Security(err) => err.code(),
            CoreError::History(err) => err.code(),
            CoreError::Scheduler(err) => err.code(),
            CoreError::Report(err) => err.code(),
            CoreError::Elevate(err) => err.code(),
            CoreError::Raw(err) => err.code(),
            CoreError::Wifi(err) => err.code(),
            CoreError::Upnp(err) => err.code(),
            CoreError::Capture(err) => err.code(),
        }
    }
}

/// Serializable error sent over IPC to the frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
pub struct ErrorPayload {
    /// i18n key, see [`CoreError::code`].
    pub code: String,
    /// Human-readable English fallback message.
    pub message: String,
}

impl From<CoreError> for ErrorPayload {
    fn from(err: CoreError) -> Self {
        Self {
            code: err.code().to_owned(),
            message: err.to_string(),
        }
    }
}

impl From<ScopeError> for ErrorPayload {
    fn from(err: ScopeError) -> Self {
        CoreError::from(err).into()
    }
}

impl From<DiagError> for ErrorPayload {
    fn from(err: DiagError) -> Self {
        CoreError::from(err).into()
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn scope_errors_map_to_stable_codes() {
        let addr: IpAddr = "8.8.8.8".parse().unwrap();
        let out = CoreError::from(ScopeError::OutOfScope(addr));
        let confirm = CoreError::from(ScopeError::RequiresConfirmation(addr));
        assert_eq!(out.code(), "scope.out_of_scope");
        assert_eq!(confirm.code(), "scope.requires_confirmation");
    }

    #[test]
    fn diag_errors_map_to_stable_codes() {
        let err = CoreError::from(DiagError::InvalidTarget("a b".into()));
        assert_eq!(err.code(), "diag.invalid_target");
    }

    #[test]
    fn payload_keeps_code_and_message() {
        let addr: IpAddr = "8.8.8.8".parse().unwrap();
        let payload = ErrorPayload::from(ScopeError::OutOfScope(addr));
        assert_eq!(payload.code, "scope.out_of_scope");
        assert!(payload.message.contains("8.8.8.8"));

        let json = serde_json::to_value(&payload).unwrap();
        assert_eq!(json["code"], "scope.out_of_scope");
    }
}
