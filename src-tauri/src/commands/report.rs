//! Report export commands.
//!
//! The backend opens the save dialog and writes the file itself, so the
//! webview needs no file-system or dialog permission and can never choose
//! a path to write to. "Open" and "show in folder" act only on the file
//! saved last – the frontend never passes a path.

use std::path::PathBuf;
use std::sync::Mutex;

use netscope_core::report::{self, CsvDataset, ReportError, ReportFormat, ReportOptions};
use netscope_core::store::Store;
use netscope_core::{CoreError, ErrorPayload};
use serde::Serialize;
use specta::Type;
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

/// The file written by the last export.
#[derive(Default)]
pub struct ReportState {
    last: Mutex<Option<PathBuf>>,
}

impl ReportState {
    fn set(&self, path: PathBuf) {
        if let Ok(mut last) = self.last.lock() {
            *last = Some(path);
        }
    }

    fn get(&self) -> Option<PathBuf> {
        self.last.lock().ok().and_then(|last| last.clone())
    }
}

/// A saved report.
#[derive(Debug, Clone, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SavedReport {
    pub file_name: String,
    /// Full path, shown to the user.
    pub path: String,
}

fn error(err: ReportError) -> ErrorPayload {
    CoreError::from(err).into()
}

/// Ask where to save and return the chosen path (`None` = cancelled).
async fn ask_save_path(
    app: &AppHandle,
    window: &WebviewWindow,
    options: &ReportOptions,
    format: ReportFormat,
    file_name: String,
) -> Result<Option<PathBuf>, ErrorPayload> {
    let dialog = app
        .dialog()
        .file()
        .set_parent(window)
        .set_title(report::save_dialog_title(options.language))
        .set_file_name(file_name)
        .add_filter(
            report::file_type_name(options.language, format),
            &[format.extension()],
        );
    // The dialog blocks until the user decides: keep it off the async
    // worker threads.
    let chosen = tauri::async_runtime::spawn_blocking(move || dialog.blocking_save_file())
        .await
        .map_err(|e| error(ReportError::Write(e.to_string())))?;
    match chosen {
        None => Ok(None),
        Some(path) => path
            .into_path()
            .map(Some)
            .map_err(|e| error(ReportError::Write(e.to_string()))),
    }
}

/// Build the report, ask where to save it and write it. `null` when the
/// user cancels the dialog. `dataset` selects the table for CSV.
#[tauri::command]
#[specta::specta]
pub async fn export_report(
    app: AppHandle,
    window: WebviewWindow,
    store: State<'_, Store>,
    reports: State<'_, ReportState>,
    options: ReportOptions,
    format: ReportFormat,
    dataset: CsvDataset,
) -> Result<Option<SavedReport>, ErrorPayload> {
    // Build first: a missing scan is reported before any dialog opens.
    let built = report::build(&store, &options).await?;
    let content = report::render(&built, format, dataset).map_err(error)?;
    let suggested = report::file_name(&built, format, dataset);

    let Some(path) = ask_save_path(&app, &window, &options, format, suggested).await? else {
        return Ok(None);
    };
    write_file(&path, content).await?;
    reports.set(path.clone());
    Ok(Some(SavedReport {
        file_name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        path: path.to_string_lossy().into_owned(),
    }))
}

/// Write the file on a blocking thread (it can be a slow network drive).
async fn write_file(path: &std::path::Path, content: String) -> Result<(), ErrorPayload> {
    let target = path.to_path_buf();
    tauri::async_runtime::spawn_blocking(move || {
        netscope_core::file_out::write_file(&target, content.as_bytes())
    })
    .await
    .map_err(|e| error(ReportError::Write(e.to_string())))?
    .map_err(|e| error(ReportError::Write(e.to_string())))
}

/// Show the HTML report in a print window and open the system print dialog
/// ("Save as PDF"). Nothing is written to disk by NetScope.
#[tauri::command]
#[specta::specta]
pub async fn print_report(
    app: AppHandle,
    store: State<'_, Store>,
    options: ReportOptions,
) -> Result<(), ErrorPayload> {
    let built = report::build(&store, &options).await?;
    let html = report::html::render(&built).map_err(error)?;
    let title = report::print_window_title(&built);
    crate::report_print::open(&app, html, &title).map_err(|e| error(ReportError::Open(e)))
}

/// Open the last saved report with its default application (browser for
/// HTML, spreadsheet for CSV). `false` if nothing was saved yet.
#[tauri::command]
#[specta::specta]
pub fn open_last_report(
    app: AppHandle,
    reports: State<'_, ReportState>,
) -> Result<bool, ErrorPayload> {
    let Some(path) = reports.get() else {
        return Ok(false);
    };
    app.opener()
        .open_path(path.to_string_lossy(), None::<&str>)
        .map_err(|e| error(ReportError::Open(e.to_string())))?;
    Ok(true)
}

/// Show the last saved report in the system file manager. `false` if
/// nothing was saved yet.
#[tauri::command]
#[specta::specta]
pub fn reveal_last_report(
    app: AppHandle,
    reports: State<'_, ReportState>,
) -> Result<bool, ErrorPayload> {
    let Some(path) = reports.get() else {
        return Ok(false);
    };
    app.opener()
        .reveal_item_in_dir(&path)
        .map_err(|e| error(ReportError::Open(e.to_string())))?;
    Ok(true)
}
