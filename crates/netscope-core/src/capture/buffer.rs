//! The packets of the current capture, kept in memory.
//!
//! The recording loop appends whole batches; UI commands read single
//! packets (detail view) or iterate over all of them (filter, statistics)
//! while recording continues. A read-write lock lets many readers in at once.

use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::{LinkType, RawPacket};

/// Fixed bookkeeping cost counted per packet on top of its bytes.
pub const PACKET_OVERHEAD_BYTES: usize = 48;

/// When the recording stops by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureLimits {
    pub max_packets: usize,
    /// Memory for packet data (plus [`PACKET_OVERHEAD_BYTES`] each).
    pub max_bytes: usize,
}

impl Default for CaptureLimits {
    fn default() -> Self {
        Self {
            max_packets: 100_000,
            max_bytes: 256 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    packets: Vec<RawPacket>,
    stored_bytes: usize,
}

#[derive(Debug)]
pub struct CaptureBuffer {
    link_type: LinkType,
    inner: RwLock<Inner>,
}

impl CaptureBuffer {
    pub fn new(link_type: LinkType) -> Self {
        Self {
            link_type,
            inner: RwLock::new(Inner::default()),
        }
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// Memory a packet takes in the buffer.
    pub fn cost(packet: &RawPacket) -> usize {
        packet.data.len() + PACKET_OVERHEAD_BYTES
    }

    // A poisoned lock still holds a valid list (pushes are all-or-nothing).
    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Append packets; returns the index of the first one.
    pub fn append(&self, packets: Vec<RawPacket>) -> usize {
        let mut inner = self.write();
        let first = inner.packets.len();
        inner.stored_bytes += packets.iter().map(Self::cost).sum::<usize>();
        inner.packets.extend(packets);
        first
    }

    pub fn len(&self) -> usize {
        self.read().packets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stored_bytes(&self) -> usize {
        self.read().stored_bytes
    }

    /// A copy of one packet (for the detail view).
    pub fn get(&self, index: usize) -> Option<RawPacket> {
        self.read().packets.get(index).cloned()
    }

    /// Time of the first packet, the zero of the "Time" column.
    pub fn first_ts_us(&self) -> Option<i64> {
        self.read().packets.first().map(|p| p.ts_us)
    }

    /// Run `f` over all packets under one read lock (filter, statistics,
    /// export). Keep `f` free of blocking calls: recording waits meanwhile.
    pub fn with_packets<R>(&self, f: impl FnOnce(&[RawPacket]) -> R) -> R {
        f(&self.read().packets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(ts_us: i64, len: usize) -> RawPacket {
        RawPacket {
            ts_us,
            orig_len: len as u32,
            data: vec![0xab; len],
        }
    }

    #[test]
    fn appends_and_reads_packets() {
        let buffer = CaptureBuffer::new(LinkType::ETHERNET);
        assert!(buffer.is_empty());
        assert_eq!(buffer.append(vec![packet(10, 60), packet(20, 100)]), 0);
        assert_eq!(buffer.append(vec![packet(30, 40)]), 2);
        assert_eq!(buffer.len(), 3);
        assert_eq!(buffer.get(1).unwrap().ts_us, 20);
        assert!(buffer.get(3).is_none());
        assert_eq!(buffer.first_ts_us(), Some(10));
        assert_eq!(buffer.stored_bytes(), 200 + 3 * PACKET_OVERHEAD_BYTES);
        let total: usize = buffer.with_packets(|p| p.iter().map(|p| p.data.len()).sum());
        assert_eq!(total, 200);
    }
}
