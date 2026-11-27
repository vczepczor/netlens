//! Device discovery commands.

use std::sync::Arc;

use netscope_core::ErrorPayload;
use netscope_core::diag::DiagError;
use netscope_core::diag::interfaces::list_interfaces;
use netscope_core::discovery::{
    self, DiscoveryContext, DiscoveryEvent, DiscoveryOptions, Host, NetworkSources, SuggestedTarget,
};
use netscope_core::scope::{ScanTarget, ScopeGuard};
use netscope_core::store::{ScanRecord, Store};
use serde::Serialize;
use specta::Type;
use tauri::State;
use tauri::ipc::Channel;

use crate::state::AppState;

/// The last saved discovery with its hosts.
#[derive(Debug, Clone, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryResult {
    pub scan: ScanRecord,
    pub hosts: Vec<Host>,
}

async fn interfaces() -> Result<Vec<netscope_core::diag::interfaces::NetInterface>, ErrorPayload> {
    tauri::async_runtime::spawn_blocking(list_interfaces)
        .await
        .map_err(|e| DiagError::Io(e.to_string()).into())
}

/// Scan ranges suggested from this computer's interfaces (default first).
#[tauri::command]
#[specta::specta]
pub async fn suggested_targets() -> Result<Vec<SuggestedTarget>, ErrorPayload> {
    Ok(discovery::suggest_targets(&interfaces().await?))
}

/// Start device discovery. Returns the operation id; events arrive on
/// `on_event`. Scope errors (e.g. a public range without confirmation) are
/// returned directly so the UI can ask the user.
#[tauri::command]
#[specta::specta]
pub async fn start_discovery(
    state: State<'_, AppState>,
    store: State<'_, Store>,
    target: String,
    options: DiscoveryOptions,
    confirm_public: bool,
    on_event: Channel<DiscoveryEvent>,
) -> Result<u32, ErrorPayload> {
    // Fail fast on invalid input; `discover` checks everything again.
    let parsed = ScanTarget::parse(&target)?;
    options.validate()?;
    ScopeGuard::new().check_scan(&parsed, confirm_public)?;

    let interfaces = interfaces().await?;
    let op = state.ops.start()?;
    let id = op.id();
    let ctx = DiscoveryContext {
        prober: state.prober.clone(),
        neighbors: state.neighbors.clone(),
        store: store.inner().clone(),
        sources: Arc::new(NetworkSources::new(discovery::local_addresses_in(
            &interfaces,
            &parsed,
        ))),
        interfaces,
    };

    tauri::async_runtime::spawn(async move {
        let token = op.token().clone();
        let emit = |event: DiscoveryEvent| {
            if on_event.send(event).is_err() {
                token.cancel();
            }
        };
        let result =
            discovery::discover(&target, &options, confirm_public, &ctx, op.token(), emit).await;
        if let Err(err) = result {
            let _ = on_event.send(DiscoveryEvent::Failed { error: err.into() });
        }
        drop(op);
    });
    Ok(id)
}

/// The most recent discovery saved in the database, if any.
#[tauri::command]
#[specta::specta]
pub async fn last_discovery(
    store: State<'_, Store>,
) -> Result<Option<DiscoveryResult>, ErrorPayload> {
    let store = store.inner().clone();
    let Some(scan) = store
        .last_scan(discovery::run::SCAN_KIND)
        .await
        .map_err(netscope_core::CoreError::from)?
    else {
        return Ok(None);
    };
    let hosts = store
        .scan_hosts(scan.id)
        .await
        .map_err(netscope_core::CoreError::from)?;
    Ok(Some(DiscoveryResult { scan, hosts }))
}
