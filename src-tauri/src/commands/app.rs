use netscope_core::AppInfo;

/// Return version, OS and privilege mode of the running engine.
#[tauri::command]
#[specta::specta]
pub fn get_app_info() -> AppInfo {
    netscope_core::app_info()
}
