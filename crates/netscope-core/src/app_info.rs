//! Basic information about the running engine, shown in the UI header and
//! used by the CLI `info` command, and the privilege status behind the
//! standard / extended mode.

use serde::Serialize;
use specta::Type;

use crate::platform::elevate::can_relaunch_elevated;
use crate::platform::pcap::{CaptureStatus, capture_status};
use crate::platform::privilege::is_elevated;

/// Privilege level the engine runs with.
///
/// `Standard` works without admin/root (TCP connect scan, OS ICMP/ARP APIs).
/// `Extended` means raw packets work (libpcap / Npcap could be opened):
/// SYN scan and raw ARP sweep become available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum PrivilegeMode {
    Standard,
    Extended,
}

impl PrivilegeMode {
    /// Value stored in `scans.privilege_mode`.
    pub fn as_str(self) -> &'static str {
        match self {
            PrivilegeMode::Standard => "standard",
            PrivilegeMode::Extended => "extended",
        }
    }
}

/// Static facts about this build of the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    /// Engine version (workspace version, e.g. `0.1.0`).
    pub version: String,
    /// Operating system family (`windows`, `macos`, `linux`, …).
    pub os: String,
    /// Current privilege mode.
    pub privilege_mode: PrivilegeMode,
}

/// Collect [`AppInfo`] for the current process with the mode from
/// [`privilege_status`] (callers usually cache that probe).
pub fn app_info(privilege_mode: PrivilegeMode) -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        os: std::env::consts::OS.to_owned(),
        privilege_mode,
    }
}

/// Everything the UI needs to explain the current mode and how to get the
/// extended one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegeStatus {
    pub mode: PrivilegeMode,
    /// Runs as administrator (Windows, elevated) or root (Unix).
    pub elevated: bool,
    /// Whether raw packets work, or why not.
    pub capture: CaptureStatus,
    /// The app can relaunch itself as administrator (Windows UAC).
    pub can_restart_elevated: bool,
    /// Operating system family, selects the instructions shown.
    pub os: String,
    /// Path of the running program on Linux/macOS, for the `setcap` / `sudo`
    /// instructions (not sent on Windows, where the UI has a button instead).
    pub executable: Option<String>,
}

/// Detect the privilege status. Blocking (opens a capture handle) – run it
/// off the async runtime and cache the result; it changes only when the app
/// restarts or the user installs Npcap / libpcap.
pub fn privilege_status() -> PrivilegeStatus {
    let elevated = is_elevated();
    let capture = capture_status(elevated);
    let executable = if cfg!(unix) {
        std::env::current_exe()
            .ok()
            .map(|p| p.display().to_string())
    } else {
        None
    };
    PrivilegeStatus {
        mode: mode_for(&capture),
        elevated,
        capture,
        can_restart_elevated: can_relaunch_elevated(elevated),
        os: std::env::consts::OS.to_owned(),
        executable,
    }
}

fn mode_for(capture: &CaptureStatus) -> PrivilegeMode {
    if capture.is_available() {
        PrivilegeMode::Extended
    } else {
        PrivilegeMode::Standard
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_package_version_and_os() {
        let info = app_info(PrivilegeMode::Standard);
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.os, std::env::consts::OS);
        assert_eq!(info.privilege_mode, PrivilegeMode::Standard);
    }

    #[test]
    fn serializes_with_camel_case_keys() {
        let json = serde_json::to_value(app_info(PrivilegeMode::Extended)).unwrap();
        assert_eq!(json["privilegeMode"], "extended");
        assert!(json.get("version").is_some());
    }

    #[test]
    fn extended_mode_only_when_capture_works() {
        let available = CaptureStatus::Available {
            library: "Npcap version 1.80".into(),
            interface: "Wi-Fi".into(),
        };
        let missing = CaptureStatus::LibraryMissing {
            detail: "not found".into(),
        };
        assert_eq!(mode_for(&available), PrivilegeMode::Extended);
        assert_eq!(mode_for(&missing), PrivilegeMode::Standard);
        assert_eq!(PrivilegeMode::Extended.as_str(), "extended");
    }

    #[test]
    fn real_status_is_consistent() {
        let status = privilege_status();
        assert_eq!(
            status.mode == PrivilegeMode::Extended,
            status.capture.is_available()
        );
        assert_eq!(status.executable.is_some(), cfg!(unix));
    }
}
