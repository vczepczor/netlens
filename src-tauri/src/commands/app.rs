use netscope_core::{AppInfo, ErrorPayload, PrivilegeStatus};
use tauri::State;

use crate::state::AppState;

/// Return version, OS and privilege mode of the running engine.
#[tauri::command]
#[specta::specta]
pub async fn get_app_info(state: State<'_, AppState>) -> Result<AppInfo, ErrorPayload> {
    let status = privilege_status(&state, false).await?;
    Ok(netscope_core::app_info(status.mode))
}

/// Administrator rights and whether raw packets (extended mode) work.
/// `refresh` probes again, e.g. after the user installed Npcap.
#[tauri::command]
#[specta::specta]
pub async fn get_privilege_status(
    state: State<'_, AppState>,
    refresh: bool,
) -> Result<PrivilegeStatus, ErrorPayload> {
    privilege_status(&state, refresh).await
}

/// Start NetScope again as administrator (Windows UAC prompt) and quit
/// this instance once the user agreed. Running scans stop with it.
#[tauri::command]
#[specta::specta]
pub async fn restart_elevated(app: tauri::AppHandle) -> Result<(), ErrorPayload> {
    use netscope_core::CoreError;
    use netscope_core::platform::elevate;

    let current: Vec<String> = std::env::args().skip(1).collect();
    let args = elevate::relaunch_args(&current, std::process::id());
    // The UAC prompt blocks until it is answered.
    tauri::async_runtime::spawn_blocking(move || elevate::relaunch_elevated(&args))
        .await
        .map_err(|e| {
            ErrorPayload::from(CoreError::from(elevate::ElevateError::Failed(
                e.to_string(),
            )))
        })?
        .map_err(|e| ErrorPayload::from(CoreError::from(e)))?;
    app.exit(0);
    Ok(())
}

/// Cached privilege probe. Two concurrent first calls may both probe; that
/// is harmless and avoids holding a lock across the blocking probe.
pub(crate) async fn privilege_status(
    state: &AppState,
    refresh: bool,
) -> Result<PrivilegeStatus, ErrorPayload> {
    if !refresh && let Some(status) = state.privilege.lock().ok().and_then(|s| s.clone()) {
        return Ok(status);
    }
    let status = tauri::async_runtime::spawn_blocking(netscope_core::privilege_status)
        .await
        .map_err(|e| ErrorPayload {
            code: "privilege.check_failed".into(),
            message: e.to_string(),
        })?;
    if let Ok(mut slot) = state.privilege.lock() {
        *slot = Some(status.clone());
    }
    Ok(status)
}

/// Show a sample notification, so the user can check that the OS allows
/// NetScope's alerts (Focus Assist, notification settings).
#[tauri::command]
#[specta::specta]
pub fn send_test_notification(app: tauri::AppHandle) -> Result<(), netscope_core::ErrorPayload> {
    crate::notify::show_alert(&app, &netscope_core::scheduler::alerts::test_alert())
}

/// Whether NetScope starts (hidden in the tray) after login.
#[tauri::command]
#[specta::specta]
pub fn get_autostart(app: tauri::AppHandle) -> Result<bool, netscope_core::ErrorPayload> {
    use tauri_plugin_autostart::ManagerExt;
    app.autolaunch().is_enabled().map_err(autostart_error)
}

/// Start NetScope after login (hidden in the tray) or stop doing so.
/// Returns the state after the change.
#[tauri::command]
#[specta::specta]
pub fn set_autostart(
    app: tauri::AppHandle,
    enabled: bool,
) -> Result<bool, netscope_core::ErrorPayload> {
    use tauri_plugin_autostart::ManagerExt;
    let autostart = app.autolaunch();
    if enabled {
        autostart.enable()
    } else {
        autostart.disable()
    }
    .map_err(autostart_error)?;
    autostart.is_enabled().map_err(autostart_error)
}

fn autostart_error(err: tauri_plugin_autostart::Error) -> netscope_core::ErrorPayload {
    netscope_core::ErrorPayload {
        code: "autostart.failed".into(),
        message: err.to_string(),
    }
}

/// Re-read language and schedules into the tray icon (after a language
/// change in the UI).
#[tauri::command]
#[specta::specta]
pub fn refresh_tray(app: tauri::AppHandle) {
    crate::tray::refresh(&app);
}
