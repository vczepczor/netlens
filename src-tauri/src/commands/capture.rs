//! Packet capture commands ("Wireshark-lite").
//!
//! The packets stay in the backend (`AppState::capture`): while recording,
//! the webview receives short rows in batches; details, display-filter
//! results and statistics are computed here on request. Capture files are
//! opened and saved through dialogs the backend shows itself, so the
//! webview never chooses a path.
//!
//! Live capture is allowed only after the user confirmed the capture
//! notice and in extended mode; every live capture is written to the audit
//! log (with a note when promiscuous mode is on).

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use netscope_core::capture::filter::FilterError;
use netscope_core::capture::source::MAX_SNAPLEN;
use netscope_core::capture::stats::CaptureStatistics;
use netscope_core::capture::{
    BatchConfig, CaptureError, CaptureEvent, CaptureInfo, CaptureInterface, CaptureLimits,
    CaptureOrigin, FilterOutcome, LiveOptions, PacketDetail, PacketSource, PacketSummary,
    Recording, check_filter,
};
use netscope_core::store::Store;
use netscope_core::{CoreError, ErrorPayload};
use serde::Serialize;
use specta::Type;
use tauri::ipc::Channel;
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::commands::app::privilege_status;
use crate::settings;
use crate::state::AppState;

/// What the Capture screen needs when it opens.
#[derive(Debug, Clone, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CaptureState {
    /// The user confirmed the capture notice.
    pub notice_accepted: bool,
    /// The capture kept from earlier, if any.
    pub info: Option<CaptureInfo>,
    /// Operation to cancel to stop a running recording. A reloaded window
    /// no longer receives its events, so it stops the recording instead.
    pub op_id: Option<u32>,
}

/// Result of a successful export.
#[derive(Debug, Clone, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SavedCapture {
    pub file_name: String,
    pub packets: u32,
}

fn fail(err: CaptureError) -> ErrorPayload {
    ErrorPayload::from(CoreError::from(err))
}

/// Run blocking capture work off the async runtime.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, CaptureError> + Send + 'static,
) -> Result<T, ErrorPayload> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| fail(CaptureError::Io(e.to_string())))?
        .map_err(fail)
}

/// Record on a blocking thread, streaming events to the webview. A closed
/// channel (window gone, screen left) stops the recording.
fn spawn_recording(
    recording: Recording,
    mut source: Box<dyn PacketSource>,
    op: netscope_core::ops::Operation,
    on_event: Channel<CaptureEvent>,
) {
    tauri::async_runtime::spawn_blocking(move || {
        let token = op.token().clone();
        let mut emit = |event: CaptureEvent| {
            if on_event.send(event).is_err() {
                token.cancel();
            }
        };
        // The outcome reached the webview as Finished / Failed.
        let _ = recording.run(
            source.as_mut(),
            &CaptureLimits::default(),
            &BatchConfig::default(),
            op.token(),
            &mut emit,
        );
        drop(op);
    });
}

fn is_english<R: tauri::Runtime>(app: &AppHandle<R>) -> bool {
    settings::language(app) == "en"
}

/// Audit note of a live capture: modes that see other devices' traffic,
/// and the capture filter.
fn audit_details(promiscuous: bool, monitor: bool, filter: Option<&str>) -> Option<String> {
    let mut parts = Vec::new();
    if promiscuous {
        parts.push("promiscuous".to_owned());
    }
    if monitor {
        parts.push("monitor mode".to_owned());
    }
    if let Some(filter) = filter {
        parts.push(format!("filter: {filter}"));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// Notice state and the capture kept from earlier.
#[tauri::command]
#[specta::specta]
pub async fn capture_state(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CaptureState, ErrorPayload> {
    let current = state.capture.clone();
    let info = blocking(move || Ok(current.info())).await?;
    let op_id = info
        .as_ref()
        .filter(|i| i.recording)
        .map(|_| state.capture_op.load(Ordering::Relaxed));
    Ok(CaptureState {
        notice_accepted: settings::capture_notice_accepted(&app),
        op_id,
        info,
    })
}

/// The user confirmed: they capture only on networks they own or may
/// monitor. Stored in the settings and the audit log.
#[tauri::command]
#[specta::specta]
pub async fn accept_capture_notice(
    app: AppHandle,
    store: State<'_, Store>,
) -> Result<(), ErrorPayload> {
    store
        .audit("capture.notice_accepted", "", None)
        .await
        .map_err(|e| ErrorPayload::from(CoreError::from(e)))?;
    settings::accept_capture_notice(&app).map_err(|e| fail(CaptureError::Io(e)))
}

/// Interfaces packets can be recorded on (needs Npcap / libpcap).
#[tauri::command]
#[specta::specta]
pub async fn capture_interfaces() -> Result<Vec<CaptureInterface>, ErrorPayload> {
    blocking(netscope_core::capture::capture_interfaces).await
}

/// Start recording on an interface. Returns the operation id; stop with
/// `cancel_operation`. Events: `started`, `packets` (batches), then
/// `finished` or `failed`.
#[tauri::command]
#[specta::specta]
pub async fn start_capture(
    app: AppHandle,
    state: State<'_, AppState>,
    store: State<'_, Store>,
    options: LiveOptions,
    on_event: Channel<CaptureEvent>,
) -> Result<u32, ErrorPayload> {
    // Enforced here, not only in the UI.
    if !settings::capture_notice_accepted(&app) {
        return Err(fail(CaptureError::NoticeRequired));
    }
    if !privilege_status(&state, false)
        .await?
        .capture
        .is_available()
    {
        return Err(fail(CaptureError::ExtendedModeRequired));
    }
    state.capture.ensure_idle().map_err(fail)?;

    let live = options.clone();
    let (source, interface) = blocking(move || {
        let interface = netscope_core::capture::capture_interfaces()
            .ok()
            .and_then(|list| list.into_iter().find(|i| i.device == live.device))
            .map_or_else(|| live.device.clone(), |i| i.label);
        let source = netscope_core::capture::open_live(&live)?;
        Ok((source, interface))
    })
    .await?;

    let filter = options
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|f| !f.is_empty())
        .map(str::to_owned);
    let details = audit_details(options.promiscuous, options.monitor, filter.as_deref());
    store
        .audit("capture.live", &interface, details.as_deref())
        .await
        .map_err(|e| ErrorPayload::from(CoreError::from(e)))?;

    let op = state.ops.start()?;
    let id = op.id();
    state.capture_op.store(id, Ordering::Relaxed);
    let recording = state
        .capture
        .begin(
            source.link_type(),
            CaptureOrigin::Live {
                interface,
                promiscuous: options.promiscuous,
                monitor: options.monitor,
                filter,
            },
            options.snaplen,
        )
        .map_err(fail)?;
    spawn_recording(recording, Box::new(source), op, on_event);
    Ok(id)
}

/// Ask for a pcap / pcapng file and load it like a recording (same
/// events). `null` when the user cancels the dialog.
#[tauri::command]
#[specta::specta]
pub async fn open_capture_file(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    on_event: Channel<CaptureEvent>,
) -> Result<Option<u32>, ErrorPayload> {
    state.capture.ensure_idle().map_err(fail)?;
    let english = is_english(&app);
    let dialog = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title(if english {
            "Open capture file"
        } else {
            "Otevřít záznam paketů"
        })
        .add_filter(
            if english {
                "Packet capture"
            } else {
                "Záznam paketů"
            },
            &["pcapng", "pcap", "cap"],
        );
    let Some(path) = pick(move || dialog.blocking_pick_file()).await? else {
        return Ok(None);
    };
    let name = file_name(&path);
    let source = blocking(move || netscope_core::capture::file::open_file(&path)).await?;

    let op = state.ops.start()?;
    let id = op.id();
    state.capture_op.store(id, Ordering::Relaxed);
    let recording = state
        .capture
        .begin(
            source.link_type(),
            CaptureOrigin::File { name },
            MAX_SNAPLEN,
        )
        .map_err(fail)?;
    spawn_recording(recording, Box::new(source), op, on_event);
    Ok(Some(id))
}

/// Run a blocking file dialog and turn its answer into a path.
async fn pick(
    show: impl FnOnce() -> Option<tauri_plugin_dialog::FilePath> + Send + 'static,
) -> Result<Option<PathBuf>, ErrorPayload> {
    let chosen = tauri::async_runtime::spawn_blocking(show)
        .await
        .map_err(|e| fail(CaptureError::Io(e.to_string())))?;
    chosen
        .map(|p| {
            p.into_path()
                .map_err(|e| fail(CaptureError::Io(e.to_string())))
        })
        .transpose()
}

fn file_name(path: &std::path::Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Ask where to save and write the capture as pcapng. `null` when the user
/// cancels the dialog. Not possible while recording.
#[tauri::command]
#[specta::specta]
pub async fn export_capture(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<Option<SavedCapture>, ErrorPayload> {
    // Fail before the dialog opens.
    let current = state.capture.clone();
    let info = blocking(move || current.info().ok_or(CaptureError::NotFound)).await?;
    if info.recording {
        return Err(fail(CaptureError::Busy));
    }
    if info.packets == 0 {
        return Err(fail(CaptureError::NotFound));
    }

    let english = is_english(&app);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64() * 1000.0);
    let stamp = netscope_core::scheduler::format_local_ms(now, "%Y%m%d-%H%M%S")
        .unwrap_or_else(|| "capture".into());
    let dialog = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title(if english {
            "Export capture"
        } else {
            "Exportovat záznam paketů"
        })
        .set_file_name(format!("netscope-{stamp}.pcapng"))
        .add_filter("pcapng", &["pcapng"]);
    let Some(path) = pick(move || dialog.blocking_save_file()).await? else {
        return Ok(None);
    };

    let current = state.capture.clone();
    let target = path.clone();
    let packets = blocking(move || {
        let file = std::fs::File::create(&target).map_err(|e| CaptureError::Io(e.to_string()))?;
        let mut out = std::io::BufWriter::new(file);
        let result = current.export(&mut out);
        if result.is_err() {
            drop(out);
            // Do not leave a half-written file behind.
            let _ = std::fs::remove_file(&target);
        }
        result
    })
    .await?;
    Ok(Some(SavedCapture {
        file_name: file_name(&path),
        packets,
    }))
}

/// Forget the current capture (not while recording).
#[tauri::command]
#[specta::specta]
pub async fn clear_capture(state: State<'_, AppState>) -> Result<(), ErrorPayload> {
    let current = state.capture.clone();
    blocking(move || current.clear()).await
}

/// Packet-list rows `from..from + count` (at most 10 000 per call).
#[tauri::command]
#[specta::specta]
pub async fn capture_summaries(
    state: State<'_, AppState>,
    from: u32,
    count: u32,
) -> Result<Vec<PacketSummary>, ErrorPayload> {
    let current = state.capture.clone();
    blocking(move || current.summaries(from, count)).await
}

/// Layers, fields and bytes of one packet.
#[tauri::command]
#[specta::specta]
pub async fn capture_packet_detail(
    state: State<'_, AppState>,
    index: u32,
) -> Result<PacketDetail, ErrorPayload> {
    let current = state.capture.clone();
    blocking(move || current.packet_detail(index)).await
}

/// Run a display filter over packets `from..`; a wrong filter comes back as
/// `invalid` with the error position.
#[tauri::command]
#[specta::specta]
pub async fn capture_filter(
    state: State<'_, AppState>,
    filter: String,
    from: u32,
) -> Result<FilterOutcome, ErrorPayload> {
    let current = state.capture.clone();
    blocking(move || current.filter(&filter, from)).await
}

/// Check a display filter while the user types (no packets involved).
#[tauri::command]
#[specta::specta]
pub fn check_capture_filter(filter: String) -> Option<FilterError> {
    check_filter(&filter)
}

/// Protocol hierarchy, conversations and packets over time.
#[tauri::command]
#[specta::specta]
pub async fn capture_statistics(
    state: State<'_, AppState>,
) -> Result<CaptureStatistics, ErrorPayload> {
    let current = state.capture.clone();
    blocking(move || current.statistics()).await
}

#[cfg(test)]
mod tests {
    use super::audit_details;

    #[test]
    fn audit_notes_name_every_mode() {
        assert_eq!(audit_details(false, false, None), None);
        assert_eq!(
            audit_details(true, true, Some("port 53")).as_deref(),
            Some("promiscuous; monitor mode; filter: port 53")
        );
        assert_eq!(
            audit_details(false, true, None).as_deref(),
            Some("monitor mode")
        );
    }
}
