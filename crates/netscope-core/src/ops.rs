//! Registry of running long operations (ping, traceroute, later scans), so
//! the UI can cancel them by id and the number running at once is bounded.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio_util::sync::CancellationToken;

use crate::diag::DiagError;

/// Upper bound of operations running at the same time.
pub const MAX_CONCURRENT_OPERATIONS: usize = 8;

#[derive(Debug, Default)]
pub struct OperationRegistry {
    next_id: AtomicU32,
    running: Mutex<HashMap<u32, CancellationToken>>,
}

/// Handle of a running operation. Dropping it unregisters the operation.
#[derive(Debug)]
pub struct Operation {
    id: u32,
    token: CancellationToken,
    registry: Arc<OperationRegistry>,
}

impl Operation {
    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn token(&self) -> &CancellationToken {
        &self.token
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        self.registry.lock().remove(&self.id);
    }
}

impl OperationRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Lock the map; a poisoned lock is still usable (the map stays valid).
    fn lock(&self) -> MutexGuard<'_, HashMap<u32, CancellationToken>> {
        self.running
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Register a new operation.
    pub fn start(self: &Arc<Self>) -> Result<Operation, DiagError> {
        let mut running = self.lock();
        if running.len() >= MAX_CONCURRENT_OPERATIONS {
            return Err(DiagError::TooManyOperations);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let token = CancellationToken::new();
        running.insert(id, token.clone());
        Ok(Operation {
            id,
            token,
            registry: Arc::clone(self),
        })
    }

    /// Cancel an operation. Returns `false` if it is no longer running.
    pub fn cancel(&self, id: u32) -> bool {
        match self.lock().get(&id) {
            Some(token) => {
                token.cancel();
                true
            }
            None => false,
        }
    }

    /// Number of operations currently running.
    pub fn running(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_cancel_and_drop() {
        let registry = OperationRegistry::new();
        let op = registry.start().unwrap();
        assert_eq!(registry.running(), 1);
        assert!(!op.token().is_cancelled());

        assert!(registry.cancel(op.id()));
        assert!(op.token().is_cancelled());

        let id = op.id();
        drop(op);
        assert_eq!(registry.running(), 0);
        assert!(!registry.cancel(id));
    }

    #[test]
    fn ids_are_unique() {
        let registry = OperationRegistry::new();
        let a = registry.start().unwrap();
        let b = registry.start().unwrap();
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn limits_concurrent_operations() {
        let registry = OperationRegistry::new();
        let ops: Vec<_> = (0..MAX_CONCURRENT_OPERATIONS)
            .map(|_| registry.start().unwrap())
            .collect();
        assert_eq!(registry.start().unwrap_err(), DiagError::TooManyOperations);
        drop(ops);
        assert!(registry.start().is_ok());
    }
}
