//! Scan history commands.

use netscope_core::history::{self, ScanDiff};
use netscope_core::store::{ScanDetail, ScanSummary, Store};
use netscope_core::{CoreError, ErrorPayload};
use tauri::State;

/// Past scans, newest first. `kind` filters (`discovery`, `ports`);
/// `before_id` continues after the last scan of the previous page.
#[tauri::command]
#[specta::specta]
pub async fn list_scans(
    store: State<'_, Store>,
    kind: Option<String>,
    limit: u32,
    before_id: Option<u32>,
) -> Result<Vec<ScanSummary>, ErrorPayload> {
    Ok(store
        .list_scans(kind.as_deref(), limit, before_id)
        .await
        .map_err(CoreError::from)?)
}

/// One scan with its devices, open ports and findings (`null` if unknown).
#[tauri::command]
#[specta::specta]
pub async fn scan_detail(
    store: State<'_, Store>,
    scan_id: u32,
) -> Result<Option<ScanDetail>, ErrorPayload> {
    Ok(store.scan_detail(scan_id).await.map_err(CoreError::from)?)
}

/// Delete a finished scan from the history. `false` if it does not exist
/// or is still running.
#[tauri::command]
#[specta::specta]
pub async fn delete_scan(store: State<'_, Store>, scan_id: u32) -> Result<bool, ErrorPayload> {
    Ok(store.delete_scan(scan_id).await.map_err(CoreError::from)?)
}

/// Changes from `base_scan_id` – or, if `null`, from the previous completed
/// scan of the same kind and target – to scan `scan_id`.
#[tauri::command]
#[specta::specta]
pub async fn scan_diff(
    store: State<'_, Store>,
    scan_id: u32,
    base_scan_id: Option<u32>,
) -> Result<ScanDiff, ErrorPayload> {
    Ok(history::scan_diff(&store, scan_id, base_scan_id).await?)
}
