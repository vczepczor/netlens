//! Wi-Fi analysis command.

use netscope_core::wifi::{self, WifiScan};
use netscope_core::{CoreError, ErrorPayload, platform};

/// Nearby Wi-Fi networks and the current connection. `refresh` asks the OS
/// for a fresh scan first (a few seconds); otherwise its cached list.
#[tauri::command]
#[specta::specta]
pub async fn wifi_scan(refresh: bool) -> Result<WifiScan, ErrorPayload> {
    wifi::scan(platform::default_wifi_scanner(), refresh)
        .await
        .map_err(|e| CoreError::from(e).into())
}
