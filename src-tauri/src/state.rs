use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};

use netscope_core::PrivilegeStatus;
use netscope_core::capture::CurrentCapture;
use netscope_core::ops::OperationRegistry;
use netscope_core::platform::{self, IcmpProber, NeighborTable};

/// Shared state managed by Tauri (`app.manage`). The database (`Store`) is
/// managed separately because it is opened asynchronously during setup.
pub struct AppState {
    /// Running long operations, cancellable by id.
    pub ops: Arc<OperationRegistry>,
    /// ICMP implementation for this OS.
    pub prober: Arc<dyn IcmpProber>,
    /// ARP/neighbour table for this OS.
    pub neighbors: Arc<dyn NeighborTable>,
    /// Last privilege / packet-capture probe (see `commands::app`). Changes
    /// only on restart or when the user installs Npcap, so it is cached.
    pub privilege: Mutex<Option<PrivilegeStatus>>,
    /// Update found by the last check, installed on the user's request.
    pub pending_update: Mutex<Option<tauri_plugin_updater::Update>>,
    /// The packet capture shown on the Capture screen (in memory only).
    pub capture: Arc<CurrentCapture>,
    /// Operation id of the last recording, so a reloaded window can stop it.
    pub capture_op: AtomicU32,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            ops: OperationRegistry::new(),
            prober: platform::default_prober(),
            neighbors: platform::default_neighbor_table(),
            privilege: Mutex::new(None),
            pending_update: Mutex::new(None),
            capture: CurrentCapture::new(),
            capture_op: AtomicU32::new(0),
        }
    }
}
