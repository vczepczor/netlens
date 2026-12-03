//! Router UPnP check commands (read-only: lists port mappings).

use netscope_core::store::Store;
use netscope_core::upnp_igd::CheckOptions;
use netscope_core::upnp_igd::run::{self, UpnpCheck, UpnpCheckEvent};
use netscope_core::{CoreError, ErrorPayload};
use tauri::State;
use tauri::ipc::Channel;

use crate::state::AppState;

/// Check the router's UPnP port mappings and save the result. Returns the
/// operation id (cancel with `cancel_operation`); the outcome arrives on
/// `on_event`.
#[tauri::command]
#[specta::specta]
pub async fn start_upnp_check(
    state: State<'_, AppState>,
    store: State<'_, Store>,
    on_event: Channel<UpnpCheckEvent>,
) -> Result<u32, ErrorPayload> {
    let op = state.ops.start()?;
    let id = op.id();
    let store = store.inner().clone();
    tauri::async_runtime::spawn(async move {
        let result = run::run_check(&store, &CheckOptions::default(), op.token()).await;
        let _ = on_event.send(UpnpCheckEvent::from_result(result));
        drop(op);
    });
    Ok(id)
}

/// The most recent router check, if any.
#[tauri::command]
#[specta::specta]
pub async fn last_upnp_check(store: State<'_, Store>) -> Result<Option<UpnpCheck>, ErrorPayload> {
    Ok(store
        .last_upnp_check()
        .await
        .map_err(CoreError::from)?
        .map(UpnpCheck::from))
}
