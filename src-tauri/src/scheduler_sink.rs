//! Connects the engine's scheduler to the desktop app: tells the frontend
//! when a scheduled scan starts and finishes, and shows an OS notification
//! when a finished run found something worth it.

use netscope_core::scheduler::alerts::alert_for_run;
use netscope_core::scheduler::{Schedule, ScheduleRun, ScheduleRunStatus, ScheduleSink};
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::AppHandle;
use tauri_specta::Event;

use crate::{notify, settings, tray};

/// Sent to the frontend when a scheduled scan starts (`status = null`) or
/// finishes, so open screens can refresh.
#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleRunEvent {
    pub schedule_id: u32,
    pub status: Option<ScheduleRunStatus>,
    pub discovery_scan_id: Option<u32>,
    pub port_scan_id: Option<u32>,
}

pub struct TauriScheduleSink {
    app: AppHandle,
}

impl TauriScheduleSink {
    pub fn new(app: AppHandle) -> Self {
        Self { app }
    }

    fn emit(&self, event: ScheduleRunEvent) {
        if let Err(err) = event.emit(&self.app) {
            eprintln!("failed to emit schedule event: {err}");
        }
    }
}

impl ScheduleSink for TauriScheduleSink {
    fn run_started(&self, schedule: &Schedule) {
        self.emit(ScheduleRunEvent {
            schedule_id: schedule.id,
            status: None,
            discovery_scan_id: None,
            port_scan_id: None,
        });
    }

    fn run_finished(&self, run: &ScheduleRun) {
        self.emit(ScheduleRunEvent {
            schedule_id: run.schedule.id,
            status: Some(run.status),
            discovery_scan_id: run.discovery_scan_id,
            port_scan_id: run.port_scan_id,
        });
        tray::refresh(&self.app);
        if let Some(alert) = alert_for_run(run, &settings::alert_settings(&self.app))
            && let Err(err) = notify::show_alert(&self.app, &alert)
        {
            eprintln!("failed to show notification: {}", err.message);
        }
    }
}
