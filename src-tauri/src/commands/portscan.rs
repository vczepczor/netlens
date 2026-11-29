//! Port scan commands.

use netscope_core::portscan::run::PORT_SCAN_KIND;
use netscope_core::portscan::{PortScanEvent, PortScanOptions, PortService, scan_ports};
use netscope_core::scope::{ScanTarget, ScopeGuard};
use netscope_core::store::{ScanRecord, Store};
use netscope_core::{CoreError, ErrorPayload};
use serde::Serialize;
use specta::Type;
use tauri::ipc::Channel;
use tauri::{AppHandle, State};

use crate::settings;
use crate::state::AppState;

/// The last saved port scan with its open ports.
#[derive(Debug, Clone, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PortScanResult {
    pub scan: ScanRecord,
    pub services: Vec<PortService>,
}

/// Start a TCP port scan. Returns the operation id; events arrive on
/// `on_event`. Scope errors are returned directly. Known vulnerabilities
/// are looked up afterwards according to the CVE settings.
#[tauri::command]
#[specta::specta]
pub async fn start_port_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    store: State<'_, Store>,
    target: String,
    options: PortScanOptions,
    confirm_public: bool,
    on_event: Channel<PortScanEvent>,
) -> Result<u32, ErrorPayload> {
    let parsed = ScanTarget::parse(&target)?;
    options.validate()?;
    ScopeGuard::new().check_scan(&parsed, confirm_public)?;

    let cve = settings::cve_config(&app);
    let op = state.ops.start()?;
    let id = op.id();
    let store = store.inner().clone();
    tauri::async_runtime::spawn(async move {
        let token = op.token().clone();
        let emit = |event: PortScanEvent| {
            if on_event.send(event).is_err() {
                token.cancel();
            }
        };
        if let Err(err) = scan_ports(
            &target,
            &options,
            confirm_public,
            &store,
            Some(&cve),
            op.token(),
            emit,
        )
        .await
        {
            let _ = on_event.send(PortScanEvent::Failed { error: err.into() });
        }
        drop(op);
    });
    Ok(id)
}

/// The most recent port scan saved in the database, if any.
#[tauri::command]
#[specta::specta]
pub async fn last_port_scan(
    store: State<'_, Store>,
) -> Result<Option<PortScanResult>, ErrorPayload> {
    let Some(scan) = store
        .last_scan(PORT_SCAN_KIND)
        .await
        .map_err(CoreError::from)?
    else {
        return Ok(None);
    };
    let services = store
        .scan_services(scan.id)
        .await
        .map_err(CoreError::from)?;
    Ok(Some(PortScanResult { scan, services }))
}

/// All known services of the host at `ip` (from every port scan).
#[tauri::command]
#[specta::specta]
pub async fn host_services(
    store: State<'_, Store>,
    ip: String,
) -> Result<Vec<PortService>, ErrorPayload> {
    Ok(store.host_services(&ip).await.map_err(CoreError::from)?)
}

/// Coarse OS family of the host at `ip` from its latest SYN scan (always
/// low confidence), if it was ever SYN-scanned.
#[tauri::command]
#[specta::specta]
pub async fn host_os_guess(
    store: State<'_, Store>,
    ip: String,
) -> Result<Option<netscope_core::portscan::OsGuess>, ErrorPayload> {
    Ok(store.os_guess(&ip).await.map_err(CoreError::from)?)
}
