//! Settings the backend reads from the frontend's `settings.json`
//! (tauri-plugin-store). Missing or invalid values fall back to defaults.

use netscope_core::security::cve::CveConfig;
use tauri::{AppHandle, Runtime};
use tauri_plugin_store::StoreExt;

/// Same file as `SETTINGS_FILE` in `src/lib/settings.ts`.
const SETTINGS_FILE: &str = "settings.json";
/// Look up CVEs online (NVD, CISA KEV) after each port scan. Default: on.
const KEY_CVE_ONLINE: &str = "cveOnlineLookup";
/// Optional NVD API key (higher rate limit).
const KEY_NVD_API_KEY: &str = "nvdApiKey";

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
