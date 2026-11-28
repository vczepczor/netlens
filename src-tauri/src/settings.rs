//! Settings the backend reads from the frontend's `settings.json`
//! (tauri-plugin-store). Missing or invalid values fall back to defaults.

use netscope_core::scheduler::alerts::AlertSettings;
use netscope_core::security::cve::CveConfig;
use tauri::{AppHandle, Runtime};
use tauri_plugin_store::StoreExt;

/// Same file as `SETTINGS_FILE` in `src/lib/settings.ts`.
const SETTINGS_FILE: &str = "settings.json";
/// Look up CVEs online (NVD, CISA KEV) after each port scan. Default: on.
const KEY_CVE_ONLINE: &str = "cveOnlineLookup";
/// Optional NVD API key (higher rate limit).
const KEY_NVD_API_KEY: &str = "nvdApiKey";
/// Which OS notifications to show (`AlertSettings`).
const KEY_ALERTS: &str = "alerts";
/// UI language (`cs` | `en`), also used for notifications.
const KEY_LANGUAGE: &str = "language";
/// Closing the window keeps NetScope in the tray while schedules are on.
const KEY_HIDE_ON_CLOSE: &str = "hideOnClose";

/// CVE lookup settings for scans.
pub fn cve_config<R: Runtime>(app: &AppHandle<R>) -> CveConfig {
    let mut config = CveConfig::default();
    let Ok(store) = app.store(SETTINGS_FILE) else {
        return config;
    };
    if let Some(online) = store.get(KEY_CVE_ONLINE).and_then(|v| v.as_bool()) {
        config.online = online;
    }
    config.api_key = store
        .get(KEY_NVD_API_KEY)
        .and_then(|v| v.as_str().map(str::trim).map(str::to_owned))
        .filter(|k| !k.is_empty());
    config
}

/// Notification preferences; defaults (all on) when missing or invalid.
pub fn alert_settings<R: Runtime>(app: &AppHandle<R>) -> AlertSettings {
    app.store(SETTINGS_FILE)
        .ok()
        .and_then(|store| store.get(KEY_ALERTS))
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default()
}

/// UI language for texts the backend shows itself (notifications).
pub fn language<R: Runtime>(app: &AppHandle<R>) -> String {
    app.store(SETTINGS_FILE)
        .ok()
        .and_then(|store| store.get(KEY_LANGUAGE))
        .and_then(|v| v.as_str().map(str::to_owned))
        .filter(|l| l == "cs" || l == "en")
        .unwrap_or_else(|| "cs".to_owned())
}

/// Keep running in the tray when the window is closed (default: yes).
pub fn hide_on_close<R: Runtime>(app: &AppHandle<R>) -> bool {
    app.store(SETTINGS_FILE)
        .ok()
        .and_then(|store| store.get(KEY_HIDE_ON_CLOSE))
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}
