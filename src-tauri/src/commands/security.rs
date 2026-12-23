//! Security findings, risk score and vulnerability data commands.

use netscope_core::security::cve::{CveRecord, VulnDataStatus};
use netscope_core::security::{
    self, Finding, FindingStatus, SECURITY_RULES, SecurityRule, SecuritySummary, VulnRefreshEvent,
};
use netscope_core::store::{InvasiveChecks, Store};
use netscope_core::{CoreError, ErrorPayload};
use tauri::ipc::Channel;
use tauri::{AppHandle, State};

use crate::settings;
use crate::state::AppState;

/// All findings, most severe first; resolved ones only when asked.
#[tauri::command]
#[specta::specta]
pub async fn list_findings(
    store: State<'_, Store>,
    include_resolved: bool,
) -> Result<Vec<Finding>, ErrorPayload> {
    Ok(store
        .findings(include_resolved)
        .await
        .map_err(CoreError::from)?)
}

/// Unresolved findings of one device.
#[tauri::command]
#[specta::specta]
pub async fn host_findings(
    store: State<'_, Store>,
    ip: String,
) -> Result<Vec<Finding>, ErrorPayload> {
    Ok(store.host_findings(&ip).await.map_err(CoreError::from)?)
}

/// Mark a finding as new, confirmed or ignored.
#[tauri::command]
#[specta::specta]
pub async fn set_finding_status(
    store: State<'_, Store>,
    id: u32,
    status: FindingStatus,
) -> Result<(), ErrorPayload> {
    Ok(security::api::set_status(&store, id, status).await?)
}

/// Risk score and counts.
#[tauri::command]
#[specta::specta]
pub async fn security_summary(store: State<'_, Store>) -> Result<SecuritySummary, ErrorPayload> {
    Ok(security::api::summary(&store).await?)
}

/// Texts, remediation and references of every rule (cs + en).
#[tauri::command]
#[specta::specta]
pub fn security_rules() -> Vec<SecurityRule> {
    SECURITY_RULES.catalog()
}

/// CVE details (CVSS, KEV, description) for a finding.
#[tauri::command]
#[specta::specta]
pub async fn cve_details(
    store: State<'_, Store>,
    ids: Vec<String>,
) -> Result<Vec<CveRecord>, ErrorPayload> {
    Ok(security::api::cve_details(&store, &ids).await?)
}

/// How fresh the offline vulnerability data is.
#[tauri::command]
#[specta::specta]
pub async fn vulnerability_data_status(
    store: State<'_, Store>,
) -> Result<VulnDataStatus, ErrorPayload> {
    Ok(store.vuln_data_status().await.map_err(CoreError::from)?)
}

/// Manually refresh KEV and the NVD answers for the last port scan
/// (always online – the user asked for it). Returns the operation id
/// (cancel with `cancel_operation`); progress arrives on `on_event`.
#[tauri::command]
#[specta::specta]
pub async fn start_vulnerability_refresh(
    app: AppHandle,
    state: State<'_, AppState>,
    store: State<'_, Store>,
    on_event: Channel<VulnRefreshEvent>,
) -> Result<u32, ErrorPayload> {
    let mut config = settings::cve_config(&app);
    config.online = true;
    let op = state.ops.start()?;
    let id = op.id();
    let store = store.inner().clone();
    tauri::async_runtime::spawn(async move {
        let token = op.token().clone();
        let emit = |event: VulnRefreshEvent| {
            if on_event.send(event).is_err() {
                token.cancel();
            }
        };
        if let Err(err) =
            security::api::refresh_vulnerability_data(&store, &config, op.token(), emit).await
        {
            let _ = on_event.send(VulnRefreshEvent::Failed { error: err.into() });
        }
        drop(op);
    });
    Ok(id)
}

/// Which opt-in invasive checks are switched on.
#[tauri::command]
#[specta::specta]
pub async fn invasive_checks(store: State<'_, Store>) -> Result<InvasiveChecks, ErrorPayload> {
    Ok(store.invasive_checks().await.map_err(CoreError::from)?)
}

/// Switch invasive checks on or off; every change is written to the audit
/// log. Scans read the stored value themselves.
#[tauri::command]
#[specta::specta]
pub async fn set_invasive_checks(
    store: State<'_, Store>,
    checks: InvasiveChecks,
) -> Result<InvasiveChecks, ErrorPayload> {
    store
        .set_invasive_checks(checks)
        .await
        .map_err(CoreError::from)?;
    Ok(store.invasive_checks().await.map_err(CoreError::from)?)
}
