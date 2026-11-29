//! A simulated network for tests: every sent frame is handed to a
//! responder closure whose answers appear on the receiving side.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use super::RawError;
use super::link::{FrameReceiver, FrameSender, Link, LinkOpener};
use super::route::LinkInfo;

type Responder = dyn Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync;

#[derive(Default)]
struct Shared {
    queue: Mutex<VecDeque<Vec<u8>>>,
    ready: Condvar,
    sent: Mutex<Vec<Vec<u8>>>,
    filters: Mutex<Vec<String>>,
}

#[derive(Clone)]
pub struct MockNetwork {
    responder: Arc<Responder>,
    shared: Arc<Shared>,
}

impl MockNetwork {
    pub fn new(responder: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync + 'static) -> Self {
        Self {
            responder: Arc::new(responder),
            shared: Arc::new(Shared::default()),
        }
    }

    pub fn link(&self) -> Link {
        Link {
            sender: Box::new(MockSender(self.clone())),
            receiver: Box::new(MockReceiver(self.shared.clone())),
        }
    }

    /// Every frame sent so far.
    pub fn sent(&self) -> Vec<Vec<u8>> {
        self.shared
            .sent
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    /// BPF filters passed to [`LinkOpener::open`].
    pub fn filters(&self) -> Vec<String> {
        self.shared
            .filters
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }
}

impl LinkOpener for MockNetwork {
    fn open(&self, _link: &LinkInfo, filter: &str) -> Result<Link, RawError> {
        if let Ok(mut filters) = self.shared.filters.lock() {
            filters.push(filter.to_owned());
        }
        Ok(self.link())
    }
}

struct MockSender(MockNetwork);

impl FrameSender for MockSender {
    fn send(&mut self, frame: &[u8]) -> Result<(), RawError> {
        let replies = (self.0.responder)(frame);
        let shared = &self.0.shared;
        if let Ok(mut sent) = shared.sent.lock() {
            sent.push(frame.to_vec());
        }
        if let Ok(mut queue) = shared.queue.lock() {
            queue.extend(replies);
        }
        shared.ready.notify_all();
        Ok(())
    }
}

struct MockReceiver(Arc<Shared>);

impl FrameReceiver for MockReceiver {
    fn recv(&mut self) -> Result<Option<Vec<u8>>, RawError> {
        let queue = self
            .0
            .queue
            .lock()
            .map_err(|e| RawError::Io(e.to_string()))?;
        let (mut queue, _) = self
            .0
            .ready
            .wait_timeout_while(queue, Duration::from_millis(10), |q| q.is_empty())
            .map_err(|e| RawError::Io(e.to_string()))?;
        Ok(queue.pop_front())
    }
}

/// An opener that always fails like a machine without Npcap.
pub struct UnavailableOpener;

impl LinkOpener for UnavailableOpener {
    fn open(&self, _link: &LinkInfo, _filter: &str) -> Result<Link, RawError> {
        Err(RawError::Unavailable("wpcap.dll not found".into()))
    }
}
