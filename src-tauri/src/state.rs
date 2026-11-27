use std::sync::Arc;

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
}

impl AppState {
    pub fn new() -> Self {
        Self {
            ops: OperationRegistry::new(),
            prober: platform::default_prober(),
            neighbors: platform::default_neighbor_table(),
        }
    }
}
