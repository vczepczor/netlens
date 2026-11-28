use netscope_core::AppInfo;

/// Return version, OS and privilege mode of the running engine.
#[tauri::command]
#[specta::specta]
pub fn get_app_info() -> AppInfo {
    netscope_core::app_info()
}

/// Show a sample notification, so the user can check that the OS allows
/// NetScope's alerts (Focus Assist, notification settings).
#[tauri::command]
#[specta::specta]
pub fn send_test_notification(app: tauri::AppHandle) -> Result<(), netscope_core::ErrorPayload> {
    crate::notify::show_alert(&app, &netscope_core::scheduler::alerts::test_alert())
}
