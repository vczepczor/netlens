//! Diagnostics commands: interfaces, ping, traceroute, DNS.
//!
//! Long operations return an operation id immediately and stream progress
//! through a `Channel`; `cancel_operation(id)` stops them.

use netscope_core::ErrorPayload;
use netscope_core::diag::dns::{self, Dns, DnsAnswer, DnsQuery};
use netscope_core::diag::interfaces::{self, NetInterface};
use netscope_core::diag::ping::{self, PingEvent, PingOptions};
use netscope_core::diag::traceroute::{self, TraceEvent, TracerouteOptions};
use netscope_core::diag::{DiagError, Target};
use tauri::State;
use tauri::ipc::Channel;

use crate::state::AppState;

/// Network interfaces with addresses, gateway and DNS servers.
#[tauri::command]
#[specta::specta]
pub async fn list_interfaces() -> Result<Vec<NetInterface>, ErrorPayload> {
    tauri::async_runtime::spawn_blocking(interfaces::list_interfaces)
        .await
        .map_err(|e| DiagError::Io(e.to_string()).into())
}

/// Start a ping. Returns the operation id; events arrive on `on_event`.
#[tauri::command]
#[specta::specta]
pub fn start_ping(
    state: State<'_, AppState>,
    target: String,
    options: PingOptions,
    on_event: Channel<PingEvent>,
) -> Result<u32, ErrorPayload> {
    // Validate synchronously so input errors are returned directly.
    let target = Target::parse(&target)?;
    options.validate()?;
    let op = state.ops.start()?;
    let id = op.id();
    let prober = state.prober.clone();

    tauri::async_runtime::spawn(async move {
        let token = op.token().clone();
        let emit = |event: PingEvent| {
            // The window is gone: stop the work.
            if on_event.send(event).is_err() {
                token.cancel();
            }
        };
        let result = match Dns::system(true) {
            Ok(dns) => ping::ping_target(&target, &options, &dns, prober, op.token(), emit).await,
            Err(err) => Err(err.into()),
        };
        if let Err(err) = result {
            let _ = on_event.send(PingEvent::Failed { error: err.into() });
        }
        drop(op);
    });
    Ok(id)
}

/// Start a traceroute. Returns the operation id; events arrive on `on_event`.
#[tauri::command]
#[specta::specta]
pub fn start_traceroute(
    state: State<'_, AppState>,
    target: String,
    options: TracerouteOptions,
    on_event: Channel<TraceEvent>,
) -> Result<u32, ErrorPayload> {
    let target = Target::parse(&target)?;
    options.validate()?;
    let op = state.ops.start()?;
    let id = op.id();
    let prober = state.prober.clone();

    tauri::async_runtime::spawn(async move {
        let token = op.token().clone();
        let emit = |event: TraceEvent| {
            if on_event.send(event).is_err() {
                token.cancel();
            }
        };
        let result = match Dns::system(true) {
            Ok(dns) => {
                traceroute::trace_target(&target, &options, &dns, prober, op.token(), emit).await
            }
            Err(err) => Err(err.into()),
        };
        if let Err(err) = result {
            let _ = on_event.send(TraceEvent::Failed { error: err.into() });
        }
        drop(op);
    });
    Ok(id)
}

/// Run one DNS query (system resolver or a chosen server).
#[tauri::command]
#[specta::specta]
pub async fn dns_lookup(query: DnsQuery) -> Result<DnsAnswer, ErrorPayload> {
    let resolver = dns::resolver_for(&query)?;
    Ok(resolver.query(&query.name, query.record_type).await?)
}

/// Cancel a running ping/traceroute. Returns `false` if it already finished.
#[tauri::command]
#[specta::specta]
pub fn cancel_operation(state: State<'_, AppState>, id: u32) -> bool {
    state.ops.cancel(id)
}
