//! NetScope scanning engine.
//!
//! All network logic lives here, independent of the Tauri shell. Modules are
//! introduced per milestone; see `docs/ROADMAP.md`.

pub mod app_info;
pub mod error;
pub mod ops;
pub mod scope;

pub use app_info::{AppInfo, PrivilegeMode, PrivilegeStatus, app_info, privilege_status};
pub use error::{CoreError, ErrorPayload};

pub mod capture;
pub mod diag;
pub mod discovery;
pub mod file_out;
pub mod history;
pub mod platform;
pub mod portscan;
pub mod rawnet;
pub mod report;
pub mod scheduler;
pub mod security;
pub mod store;
pub mod update;
pub mod upnp_igd;
pub mod wifi;
