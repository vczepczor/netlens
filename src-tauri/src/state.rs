use std::sync::Arc;

use netscope_core::ops::OperationRegistry;
use netscope_core::platform::{self, IcmpProber};

/// Shared state managed by Tauri (`app.manage`).
pub struct AppState {
    /// Running long operations, cancellable by id.
    pub ops: Arc<OperationRegistry>,
    /// ICMP implementation for this OS.
    pub prober: Arc<dyn IcmpProber>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            ops: OperationRegistry::new(),
            prober: platform::default_prober(),
        }
    }
}
