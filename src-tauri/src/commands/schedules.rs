//! Scheduled scan commands.

use std::sync::Arc;

use netscope_core::scheduler::{self, Schedule, ScheduleSettings, Scheduler, SchedulerError};
use netscope_core::store::Store;
use netscope_core::{CoreError, ErrorPayload};
use tauri::{AppHandle, State};

use crate::tray;

/// All schedules, oldest first.
#[tauri::command]
#[specta::specta]
pub async fn list_schedules(store: State<'_, Store>) -> Result<Vec<Schedule>, ErrorPayload> {
    Ok(store.list_schedules().await.map_err(CoreError::from)?)
}

/// Create (`id = null`) or update a schedule. Public targets are rejected.
#[tauri::command]
#[specta::specta]
pub async fn save_schedule(
    app: AppHandle,
    store: State<'_, Store>,
    scheduler: State<'_, Arc<Scheduler>>,
    id: Option<u32>,
    settings: ScheduleSettings,
) -> Result<Schedule, ErrorPayload> {
    let schedule = scheduler::save_schedule(&store, id, settings).await?;
    scheduler.wake();
    tray::refresh(&app);
    Ok(schedule)
}

/// Turn a schedule on or off.
#[tauri::command]
#[specta::specta]
pub async fn set_schedule_enabled(
    app: AppHandle,
    store: State<'_, Store>,
    scheduler: State<'_, Arc<Scheduler>>,
    id: u32,
    enabled: bool,
) -> Result<Schedule, ErrorPayload> {
    let schedule = scheduler::set_schedule_enabled(&store, id, enabled).await?;
    scheduler.wake();
    tray::refresh(&app);
    Ok(schedule)
}

/// Delete a schedule (its past scans stay in the history).
#[tauri::command]
#[specta::specta]
pub async fn delete_schedule(
    app: AppHandle,
    store: State<'_, Store>,
    id: u32,
) -> Result<bool, ErrorPayload> {
    let deleted = store.delete_schedule(id).await.map_err(CoreError::from)?;
    tray::refresh(&app);
    Ok(deleted)
}

/// Start a schedule now in the background (after any scheduled scan that
/// is already running). Progress arrives as `ScheduleRunEvent`.
#[tauri::command]
#[specta::specta]
pub async fn run_schedule_now(
    store: State<'_, Store>,
    scheduler: State<'_, Arc<Scheduler>>,
    id: u32,
) -> Result<(), ErrorPayload> {
    if store.schedule(id).await.map_err(CoreError::from)?.is_none() {
        return Err(CoreError::from(SchedulerError::NotFound(id)).into());
    }
    let scheduler = scheduler.inner().clone();
    tauri::async_runtime::spawn(async move {
        if let Err(err) = scheduler.run_schedule(id, true).await {
            eprintln!("schedule {id} failed: {err}");
        }
    });
    Ok(())
}
