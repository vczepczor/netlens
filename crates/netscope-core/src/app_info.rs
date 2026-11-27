//! Basic information about the running engine, shown in the UI header and
//! used by the CLI `info` command.

use serde::Serialize;
use specta::Type;

/// Privilege level the engine runs with.
///
/// `Standard` works without admin/root (TCP connect scan, OS ICMP/ARP APIs).
/// `Extended` (admin/root, optionally Npcap on Windows) arrives in M7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum PrivilegeMode {
    Standard,
    Extended,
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

/// Collect [`AppInfo`] for the current process.
///
/// Privilege detection lands in M7; until then the engine always reports
/// [`PrivilegeMode::Standard`].
pub fn app_info() -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        os: std::env::consts::OS.to_owned(),
        privilege_mode: PrivilegeMode::Standard,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_package_version_and_os() {
        let info = app_info();
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.os, std::env::consts::OS);
        assert_eq!(info.privilege_mode, PrivilegeMode::Standard);
    }

    #[test]
    fn serializes_with_camel_case_keys() {
        let json = serde_json::to_value(app_info()).unwrap();
        assert_eq!(json["privilegeMode"], "standard");
        assert!(json.get("version").is_some());
    }
}
