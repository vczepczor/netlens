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

/// Check for updates automatically (default: yes). Written by the frontend.
const KEY_AUTO_UPDATE: &str = "autoUpdateCheck";
/// Unix seconds of the last automatic update check. Written by the backend.
const KEY_UPDATE_LAST_CHECK: &str = "updateLastCheck";
/// Version the user was last notified about (one notification per version).
const KEY_UPDATE_NOTIFIED: &str = "updateNotifiedVersion";

/// Whether automatic update checks are on (default: yes).
pub fn auto_update_check<R: Runtime>(app: &AppHandle<R>) -> bool {
    app.store(SETTINGS_FILE)
        .ok()
        .and_then(|store| store.get(KEY_AUTO_UPDATE))
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

/// Unix seconds of the last automatic update check.
pub fn update_last_check<R: Runtime>(app: &AppHandle<R>) -> Option<i64> {
    app.store(SETTINGS_FILE)
        .ok()
        .and_then(|store| store.get(KEY_UPDATE_LAST_CHECK))
        .and_then(|v| v.as_i64())
}

/// Version the user was last notified about.
pub fn update_notified_version<R: Runtime>(app: &AppHandle<R>) -> Option<String> {
    app.store(SETTINGS_FILE)
        .ok()
        .and_then(|store| store.get(KEY_UPDATE_NOTIFIED))
        .and_then(|v| v.as_str().map(str::to_owned))
}

/// Remember an automatic update check (and the version notified about).
pub fn record_update_check<R: Runtime>(app: &AppHandle<R>, now_secs: i64, notified: Option<&str>) {
    let Ok(store) = app.store(SETTINGS_FILE) else {
        return;
    };
    store.set(KEY_UPDATE_LAST_CHECK, now_secs);
    if let Some(version) = notified {
        store.set(KEY_UPDATE_NOTIFIED, version);
    }
    if let Err(err) = store.save() {
        eprintln!("failed to save update check time: {err}");
    }
}

/// Keep running in the tray when the window is closed (default: yes).
pub fn hide_on_close<R: Runtime>(app: &AppHandle<R>) -> bool {
    app.store(SETTINGS_FILE)
        .ok()
        .and_then(|store| store.get(KEY_HIDE_ON_CLOSE))
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

/// The user confirmed the packet capture notice (only capture networks you
/// own or may monitor). Written by the backend only.
const KEY_CAPTURE_NOTICE: &str = "captureNoticeAccepted";

/// Whether the capture notice was confirmed (default: no).
pub fn capture_notice_accepted<R: Runtime>(app: &AppHandle<R>) -> bool {
    app.store(SETTINGS_FILE)
        .ok()
        .and_then(|store| store.get(KEY_CAPTURE_NOTICE))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Remember that the capture notice was confirmed.
pub fn accept_capture_notice<R: Runtime>(app: &AppHandle<R>) -> Result<(), String> {
    let store = app.store(SETTINGS_FILE).map_err(|e| e.to_string())?;
    store.set(KEY_CAPTURE_NOTICE, true);
    store.save().map_err(|e| e.to_string())
}
