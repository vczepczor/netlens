//! Scripted packet source for tests: no Npcap, no network.

use std::collections::VecDeque;

use tokio_util::sync::CancellationToken;

use super::source::{Next, PacketSource, SourceStats};
use super::{CaptureError, LinkType, RawPacket};

/// One scripted step of a [`MockSource`].
#[derive(Debug, Clone)]
pub enum Step {
    Packet(RawPacket),
    Timeout,
    Fail(CaptureError),
    /// Cancel the token (as if the user pressed Stop), then time out.
    Cancel,
}

/// Plays back its steps, then reports the end (or times out forever when
/// `live` is set, like an idle interface).
pub struct MockSource {
    steps: VecDeque<Step>,
    live: bool,
    token: Option<CancellationToken>,
    stats: Option<SourceStats>,
    pub reads: usize,
}

impl MockSource {
    pub fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            live: false,
            token: None,
            stats: None,
            reads: 0,
        }
    }

    /// Ethernet packets of the given lengths, 1 ms apart.
    pub fn packets(lengths: &[usize]) -> Self {
        Self::new(
            lengths
                .iter()
                .enumerate()
                .map(|(i, &len)| Step::Packet(packet(1_000_000 + i as i64 * 1_000, len))),
        )
    }

    pub fn live(mut self) -> Self {
        self.live = true;
        self
    }

    pub fn cancelling(mut self, token: CancellationToken) -> Self {
        self.token = Some(token);
        self
    }

    pub fn with_stats(mut self, stats: SourceStats) -> Self {
        self.stats = Some(stats);
        self
    }
}

pub fn packet(ts_us: i64, len: usize) -> RawPacket {
    RawPacket {
        ts_us,
        orig_len: len as u32,
        data: vec![0x42; len],
    }
}

impl PacketSource for MockSource {
    fn link_type(&self) -> LinkType {
        LinkType::ETHERNET
    }

    fn next(&mut self) -> Result<Next, CaptureError> {
        self.reads += 1;
        match self.steps.pop_front() {
            Some(Step::Packet(p)) => Ok(Next::Packet(p)),
            Some(Step::Timeout) => Ok(Next::Timeout),
            Some(Step::Fail(err)) => Err(err),
            Some(Step::Cancel) => {
                if let Some(token) = &self.token {
                    token.cancel();
                }
                Ok(Next::Timeout)
            }
            None if self.live => Ok(Next::Timeout),
            None => Ok(Next::End),
        }
    }

    fn stats(&mut self) -> Option<SourceStats> {
        self.stats
    }
}
