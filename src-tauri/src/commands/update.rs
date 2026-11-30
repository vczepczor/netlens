//! Automatic updates through tauri-plugin-updater. The plugin downloads
//! `latest.json` from the GitHub release, verifies the installer's minisign
//! signature against the public key in tauri.conf.json and installs it.
//! The webview gets no updater permission: everything goes through these
//! commands.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use netscope_core::ErrorPayload;
use netscope_core::update::{
    UpdateInfo, UpdateProgress, UpdateStatus, ensure_tls_provider, notification_text,
    sanitize_notes, should_auto_check,
};
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_updater::{Update, UpdaterExt};
use tauri_specta::Event;

use crate::state::AppState;
use crate::{notify, settings};

/// Development builds never update themselves (`pnpm tauri dev` would
/// otherwise offer to "update" to the last release).
const UPDATES_ENABLED: bool = !cfg!(debug_assertions);
/// First automatic check after start – do not slow the start down.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(10);
/// How often the background task asks whether a check is due (NetScope
/// may run in the tray for days).
const CHECK_TICK: Duration = Duration::from_secs(60 * 60);
/// Send a progress event at most every this many bytes.
const PROGRESS_STEP: usize = 256 * 1024;

/// Sent to the frontend when a background check found a newer version.
#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAvailableEvent {
    pub info: UpdateInfo,
}

/// Ask the update server whether a newer published release exists.
#[tauri::command]
#[specta::specta]
pub async fn update_check(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateStatus, ErrorPayload> {
    check(&app, &state).await
}

/// The update found by the last check (no network request).
#[tauri::command]
#[specta::specta]
pub fn update_pending(state: State<'_, AppState>) -> Option<UpdateInfo> {
    state
        .pending_update
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().map(update_info))
}

/// Number of running scans and diagnostics an update restart would stop.
#[tauri::command]
#[specta::specta]
pub fn update_running_operations(state: State<'_, AppState>) -> u32 {
    u32::try_from(state.ops.running()).unwrap_or(u32::MAX)
}

/// Download, verify and install the pending update, then restart.
/// On Windows the installer closes NetScope itself.
#[tauri::command]
#[specta::specta]
pub async fn update_install(
    app: AppHandle,
    state: State<'_, AppState>,
    on_progress: Channel<UpdateProgress>,
) -> Result<(), ErrorPayload> {
    let update = state
        .pending_update
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
        .ok_or_else(|| ErrorPayload {
            code: "update.none_pending".into(),
            message: "no update to install – check for updates first".into(),
        })?;

    let mut downloaded = 0usize;
    let mut reported = 0usize;
    let mut started = false;
    update
        .download_and_install(
            |chunk, total| {
                if !started {
                    started = true;
                    let _ = on_progress.send(UpdateProgress::Started {
                        total: total.map(|t| t as f64),
                    });
                }
                downloaded += chunk;
                if downloaded - reported >= PROGRESS_STEP {
                    reported = downloaded;
                    let _ = on_progress.send(UpdateProgress::Progress {
                        downloaded: downloaded as f64,
                    });
                }
            },
            || {
                let _ = on_progress.send(UpdateProgress::Installing);
            },
        )
        .await
        .map_err(update_error)?;

    app.restart()
}

/// Check and remember the result for `update_install`.
async fn check(app: &AppHandle, state: &AppState) -> Result<UpdateStatus, ErrorPayload> {
    let current = app.package_info().version.to_string();
    if !UPDATES_ENABLED {
        return Ok(UpdateStatus::Disabled { current });
    }
    ensure_tls_provider();
    let found = match app.updater().map_err(update_error)?.check().await {
        Ok(found) => found,
        // No published release yet (or the server answered with an error
        // page): nothing to install.
        Err(tauri_plugin_updater::Error::ReleaseNotFound) => None,
        Err(err) => return Err(update_error(err)),
    };
    let status = match &found {
        Some(update) => UpdateStatus::Available(update_info(update)),
        None => UpdateStatus::UpToDate { current },
    };
    if let Ok(mut slot) = state.pending_update.lock() {
        *slot = found;
    }
    Ok(status)
}

fn update_info(update: &Update) -> UpdateInfo {
    UpdateInfo {
        current: update.current_version.clone(),
        version: update.version.clone(),
        date_ms: update
            .date
            .map(|d| (d.unix_timestamp_nanos() / 1_000_000) as f64),
        notes: sanitize_notes(update.body.as_deref()),
    }
}

/// Map plugin errors to codes the UI translates (`errors.update.*`).
fn update_error(err: tauri_plugin_updater::Error) -> ErrorPayload {
    use tauri_plugin_updater::Error as E;
    let code = match &err {
        E::Reqwest(_) | E::Network(_) => "update.offline",
        E::Minisign(_) | E::Base64(_) | E::SignatureUtf8(_) => "update.signature",
        E::UnsupportedArch | E::UnsupportedOs | E::TargetNotFound(_) | E::TargetsNotFound(_) => {
            "update.unsupported"
        }
        _ => "update.failed",
    };
    ErrorPayload {
        code: code.into(),
        message: err.to_string(),
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Background task: check once a day (when enabled in Settings), tell the
/// open UI and show one notification per new version. Errors (offline,
/// GitHub down) are only logged – a check never interrupts the user.
pub fn spawn_auto_check(app: AppHandle) {
    if !UPDATES_ENABLED {
        return;
    }
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(FIRST_CHECK_DELAY).await;
        loop {
            let now = now_secs();
            if should_auto_check(
                settings::auto_update_check(&app),
                settings::update_last_check(&app),
                now,
            ) {
                auto_check_once(&app, now).await;
            }
            tokio::time::sleep(CHECK_TICK).await;
        }
    });
}

async fn auto_check_once(app: &AppHandle, now: i64) {
    let state = app.state::<AppState>();
    match check(app, &state).await {
        Ok(UpdateStatus::Available(info)) => {
            let first_time =
                settings::update_notified_version(app).as_deref() != Some(info.version.as_str());
            settings::record_update_check(app, now, Some(&info.version));
            if let Err(err) = (UpdateAvailableEvent { info: info.clone() }).emit(app) {
                eprintln!("failed to emit update event: {err}");
            }
            if first_time {
                let (title, body) = notification_text(&settings::language(app), &info.version);
                if let Err(err) = notify::show(app, &title, &body) {
                    eprintln!("failed to show update notification: {}", err.message);
                }
            }
        }
        Ok(_) => settings::record_update_check(app, now, None),
        Err(err) => eprintln!("automatic update check failed: {}", err.message),
    }
}
