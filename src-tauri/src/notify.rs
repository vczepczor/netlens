//! OS notifications (tauri-plugin-notification, sent from Rust – the
//! webview needs no notification permission).

use netscope_core::ErrorPayload;
use netscope_core::scheduler::alerts::Alert;
use tauri::{AppHandle, Runtime};
use tauri_plugin_notification::NotificationExt;

use crate::settings;

/// Show `alert` in the UI language.
pub fn show_alert<R: Runtime>(app: &AppHandle<R>, alert: &Alert) -> Result<(), ErrorPayload> {
    let language = settings::language(app);
    show(app, alert.title(&language), alert.body(&language))
}

/// Show a notification with already translated texts.
pub fn show<R: Runtime>(app: &AppHandle<R>, title: &str, body: &str) -> Result<(), ErrorPayload> {
    app.notification()
        .builder()
        .title(title)
        .body(body)
        .show()
        .map_err(|err| ErrorPayload {
            code: "notification.failed".into(),
            message: err.to_string(),
        })
}
