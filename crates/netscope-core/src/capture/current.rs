//! The capture the user is looking at: at most one, recorded live or read
//! from a file, kept in memory until it is cleared or replaced.
//!
//! The UI only ever holds short [`PacketSummary`] rows. Everything else –
//! the dissection of one packet, the display filter, statistics, export –
//! is computed here on request, so the webview stays fast with 100 000
//! packets.

use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::Serialize;
use specta::Type;
use tokio_util::sync::CancellationToken;

use super::buffer::{CaptureBuffer, CaptureLimits};
use super::dissect::{Dissection, dissect, link_type_name};
use super::file::write_pcapng;
use super::filter::{DisplayFilter, FilterError, PacketView};
use super::session::{
    BatchConfig, CaptureEvent, CaptureOutcome, PacketSummary, StopReason, relative_seconds,
    run_capture, summary_row,
};
use super::source::{PacketSource, SourceNotes};
use super::stats::{CaptureStatistics, StatsCollector};
use super::{CaptureError, LinkType};
use crate::error::{CoreError, ErrorPayload};
use crate::file_out::SafeFile;

/// Most rows returned by one [`CurrentCapture::summaries`] call.
pub const MAX_SUMMARIES_PER_CALL: u32 = 10_000;
/// Packets dissected per read lock (display filter, statistics), so a long
/// run does not stall recording for long.
const CHUNK: usize = 2048;
/// Threads of one display filter run at most.
const MAX_FILTER_THREADS: usize = 4;

/// Where the packets came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum CaptureOrigin {
    /// Recorded from a network interface.
    #[serde(rename_all = "camelCase")]
    Live {
        /// Friendly interface name (`Wi-Fi`).
        interface: String,
        promiscuous: bool,
        /// Wi-Fi monitor mode.
        #[serde(default)]
        monitor: bool,
        /// BPF capture filter, if any.
        filter: Option<String>,
    },
    /// Read from a pcap / pcapng file.
    #[serde(rename_all = "camelCase")]
    File {
        /// File name without the folder.
        name: String,
    },
}

/// State of the current capture, for restoring the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CaptureInfo {
    pub origin: CaptureOrigin,
    pub link_type: LinkType,
    /// Readable link type (`Ethernet`, `Linux cooked (SLL)`).
    pub link_name: String,
    pub snaplen: u32,
    pub packets: u32,
    /// Bytes on the wire of all packets.
    pub bytes: f64,
    pub recording: bool,
    /// Why recording ended; `None` while recording or after a failure.
    pub stop_reason: Option<StopReason>,
    pub notes: SourceNotes,
}

/// Everything the detail view shows for one packet.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PacketDetail {
    pub index: u32,
    /// Capture time, milliseconds since the Unix epoch.
    pub timestamp_ms: f64,
    /// Seconds since the first packet.
    pub time: f64,
    pub dissection: Dissection,
    /// The recorded bytes, for the hex view.
    pub data: Vec<u8>,
}

/// Result of running a display filter.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum FilterOutcome {
    /// `indices` of the matching packets among those from `from` up to
    /// `scanned` (exclusive). Call again with `from = scanned` for packets
    /// recorded later. An empty filter matches everything.
    #[serde(rename_all = "camelCase")]
    Matched { indices: Vec<u32>, scanned: u32 },
    /// The filter text is wrong; nothing was filtered.
    #[serde(rename_all = "camelCase")]
    Invalid { error: FilterError },
}

/// Indices in `from..end` matching `filter`, ascending. Dissecting takes
/// most of the time, so a few threads share the work chunk by chunk.
fn matching(buffer: &CaptureBuffer, filter: &DisplayFilter, from: usize, end: usize) -> Vec<u32> {
    let link = buffer.link_type();
    let next = AtomicUsize::new(from);
    let work = || {
        let mut found = Vec::new();
        loop {
            let start = next.fetch_add(CHUNK, Ordering::Relaxed);
            if start >= end {
                return found;
            }
            buffer.with_packets(|all| {
                let chunk = all.get(start..(start + CHUNK).min(end)).unwrap_or(&[]);
                for (index, packet) in (start..).zip(chunk) {
                    let dissection = dissect(link, &packet.data, packet.orig_len);
                    if filter.matches(&PacketView {
                        dissection: &dissection,
                        data: &packet.data,
                        number: u32::try_from(index + 1).unwrap_or(u32::MAX),
                    }) {
                        found.push(u32::try_from(index).unwrap_or(u32::MAX));
                    }
                }
            });
        }
    };
    // Half of the processor at most: recording and the UI need the rest.
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get() / 2);
    let threads = (end - from)
        .div_ceil(CHUNK)
        .min(cores.clamp(1, MAX_FILTER_THREADS));
    let mut found = std::thread::scope(|scope| {
        let helpers: Vec<_> = (1..threads)
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok())
            .collect();
        let mut found = work();
        for helper in helpers {
            match helper.join() {
                Ok(part) => found.extend(part),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        found
    });
    found.sort_unstable();
    found
}

/// Check a display filter without running it (validation while typing).
pub fn check_filter(text: &str) -> Option<FilterError> {
    DisplayFilter::parse(text).err()
}

#[derive(Debug)]
struct Loaded {
    generation: u64,
    buffer: Arc<CaptureBuffer>,
    /// Statistics of the packets counted so far; each request adds only
    /// those that arrived since.
    stats: Arc<Mutex<StatsCollector>>,
    origin: CaptureOrigin,
    snaplen: u32,
    recording: bool,
    stop_reason: Option<StopReason>,
    notes: SourceNotes,
}

#[derive(Debug, Default)]
struct Slot {
    next_generation: u64,
    loaded: Option<Loaded>,
}

/// Holder of the current capture. Share it behind an `Arc`.
#[derive(Debug, Default)]
pub struct CurrentCapture {
    slot: Mutex<Slot>,
}

/// A recording that owns the current capture until it finishes. Dropping
/// it (also after a panic) marks the capture as no longer recording.
#[derive(Debug)]
pub struct Recording {
    current: Arc<CurrentCapture>,
    generation: u64,
    buffer: Arc<CaptureBuffer>,
}

impl CurrentCapture {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    // The slot stays consistent even if a holder panicked.
    fn lock(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Fails with [`CaptureError::Busy`] while a recording runs.
    pub fn ensure_idle(&self) -> Result<(), CaptureError> {
        match &self.lock().loaded {
            Some(loaded) if loaded.recording => Err(CaptureError::Busy),
            _ => Ok(()),
        }
    }

    /// Replace the current capture with an empty one that `Recording`
    /// fills. The previous packets are dropped.
    pub fn begin(
        self: &Arc<Self>,
        link_type: LinkType,
        origin: CaptureOrigin,
        snaplen: u32,
    ) -> Result<Recording, CaptureError> {
        let mut slot = self.lock();
        if slot.loaded.as_ref().is_some_and(|l| l.recording) {
            return Err(CaptureError::Busy);
        }
        slot.next_generation += 1;
        let generation = slot.next_generation;
        let buffer = Arc::new(CaptureBuffer::new(link_type));
        slot.loaded = Some(Loaded {
            generation,
            buffer: Arc::clone(&buffer),
            stats: Arc::new(Mutex::new(StatsCollector::new(link_type))),
            origin,
            snaplen,
            recording: true,
            stop_reason: None,
            notes: SourceNotes::default(),
        });
        Ok(Recording {
            current: Arc::clone(self),
            generation,
            buffer,
        })
    }

    /// Forget the current capture (frees its memory).
    pub fn clear(&self) -> Result<(), CaptureError> {
        let mut slot = self.lock();
        if slot.loaded.as_ref().is_some_and(|l| l.recording) {
            return Err(CaptureError::Busy);
        }
        slot.loaded = None;
        Ok(())
    }

    pub fn info(&self) -> Option<CaptureInfo> {
        let slot = self.lock();
        let loaded = slot.loaded.as_ref()?;
        let (packets, bytes) = loaded.buffer.with_packets(|all| {
            (
                all.len(),
                all.iter().map(|p| f64::from(p.orig_len)).sum::<f64>(),
            )
        });
        Some(CaptureInfo {
            origin: loaded.origin.clone(),
            link_type: loaded.buffer.link_type(),
            link_name: link_type_name(loaded.buffer.link_type()).to_owned(),
            snaplen: loaded.snaplen,
            packets: u32::try_from(packets).unwrap_or(u32::MAX),
            bytes,
            recording: loaded.recording,
            stop_reason: loaded.stop_reason,
            notes: loaded.notes,
        })
    }

    /// The buffer of the current capture (shared, so no lock is held
    /// while the caller works with it).
    fn buffer(&self) -> Result<Arc<CaptureBuffer>, CaptureError> {
        self.lock()
            .loaded
            .as_ref()
            .map(|l| Arc::clone(&l.buffer))
            .ok_or(CaptureError::NotFound)
    }

    /// Packet-list rows `from..from + count` (fewer at the end), e.g. to
    /// show the capture again after the user left the screen.
    pub fn summaries(&self, from: u32, count: u32) -> Result<Vec<PacketSummary>, CaptureError> {
        let buffer = self.buffer()?;
        let count = count.min(MAX_SUMMARIES_PER_CALL) as usize;
        let from = from as usize;
        Ok(buffer.with_packets(|all| {
            let zero = all.first().map_or(0, |p| p.ts_us);
            all.iter()
                .enumerate()
                .skip(from)
                .take(count)
                .map(|(index, p)| summary_row(buffer.link_type(), index, zero, p))
                .collect()
        }))
    }

    /// Dissect one packet for the detail view.
    pub fn packet_detail(&self, index: u32) -> Result<PacketDetail, CaptureError> {
        let buffer = self.buffer()?;
        let zero = buffer.first_ts_us().unwrap_or(0);
        let packet = buffer.get(index as usize).ok_or(CaptureError::NotFound)?;
        Ok(PacketDetail {
            index,
            timestamp_ms: packet.ts_us as f64 / 1000.0,
            time: relative_seconds(packet.ts_us, zero),
            dissection: dissect(buffer.link_type(), &packet.data, packet.orig_len),
            data: packet.data,
        })
    }

    /// Run a display filter over the packets from index `from` on.
    pub fn filter(&self, text: &str, from: u32) -> Result<FilterOutcome, CaptureError> {
        let filter = match DisplayFilter::parse(text) {
            Ok(filter) => filter,
            Err(error) => return Ok(FilterOutcome::Invalid { error }),
        };
        let buffer = self.buffer()?;
        let end = buffer.len();
        let from = (from as usize).min(end);
        let Some(filter) = filter else {
            return Ok(FilterOutcome::Matched {
                indices: (from..end).filter_map(|i| u32::try_from(i).ok()).collect(),
                scanned: u32::try_from(end).unwrap_or(u32::MAX),
            });
        };
        let indices = matching(&buffer, &filter, from, end);
        Ok(FilterOutcome::Matched {
            indices,
            scanned: u32::try_from(end).unwrap_or(u32::MAX),
        })
    }

    /// Protocol hierarchy, conversations and traffic over time.
    pub fn statistics(&self) -> Result<CaptureStatistics, CaptureError> {
        let (buffer, stats) = {
            let slot = self.lock();
            let loaded = slot.loaded.as_ref().ok_or(CaptureError::NotFound)?;
            (Arc::clone(&loaded.buffer), Arc::clone(&loaded.stats))
        };
        // Only whole packets are counted, so the totals stay usable even if
        // a holder panicked.
        let mut stats = stats.lock().unwrap_or_else(|p| p.into_inner());
        // Packets recorded meanwhile wait for the next call.
        let end = buffer.len();
        while stats.count() < end {
            let start = stats.count();
            buffer.with_packets(|all| {
                let chunk = all.get(start..(start + CHUNK).min(end)).unwrap_or(&[]);
                chunk.iter().for_each(|packet| stats.add(packet));
            });
        }
        Ok(stats.snapshot())
    }

    /// Save the capture as pcapng. A file that is already there is replaced
    /// only when everything was written.
    pub fn export_to(&self, target: &Path) -> Result<u32, CaptureError> {
        let io = |e: std::io::Error| CaptureError::Io(e.to_string());
        let mut file = SafeFile::create(target).map_err(io)?;
        let packets = self.export(&mut file)?;
        file.commit().map_err(io)?;
        Ok(packets)
    }

    /// Write the capture as pcapng. Only when not recording (the file
    /// would miss packets arriving meanwhile).
    pub fn export<W: Write>(&self, out: &mut W) -> Result<u32, CaptureError> {
        let (buffer, snaplen) = {
            let slot = self.lock();
            let loaded = slot.loaded.as_ref().ok_or(CaptureError::NotFound)?;
            if loaded.recording {
                return Err(CaptureError::Busy);
            }
            (Arc::clone(&loaded.buffer), loaded.snaplen)
        };
        buffer.with_packets(|all| {
            if all.is_empty() {
                return Err(CaptureError::NotFound);
            }
            // The interface name is left out: adapter GUIDs and names are
            // not needed to analyse the packets.
            write_pcapng(out, buffer.link_type(), snaplen, None, all)
                .and_then(|()| out.flush())
                .map_err(|e| CaptureError::Io(e.to_string()))?;
            Ok(u32::try_from(all.len()).unwrap_or(u32::MAX))
        })
    }

    fn finish(&self, generation: u64, reason: Option<StopReason>, notes: SourceNotes) {
        let mut slot = self.lock();
        if let Some(loaded) = slot.loaded.as_mut()
            && loaded.generation == generation
            && loaded.recording
        {
            loaded.recording = false;
            loaded.stop_reason = reason;
            loaded.notes = notes;
        }
    }
}

impl Recording {
    /// Record from `source` until it ends, a limit is hit or `token` is
    /// cancelled, then emit `Finished` (or `Failed`). Blocking – run it on
    /// a blocking thread. Packets read before an error are kept.
    pub fn run(
        self,
        source: &mut dyn PacketSource,
        limits: &CaptureLimits,
        batch: &BatchConfig,
        token: &CancellationToken,
        emit: &mut dyn FnMut(CaptureEvent),
    ) -> Result<CaptureOutcome, CaptureError> {
        let result = run_capture(source, &self.buffer, limits, batch, token, emit);
        let notes = source.notes();
        match &result {
            Ok(outcome) => {
                self.current
                    .finish(self.generation, Some(outcome.reason), notes);
                emit(CaptureEvent::Finished {
                    reason: outcome.reason,
                    stats: outcome.stats,
                });
            }
            Err(err) => {
                self.current.finish(self.generation, None, notes);
                emit(CaptureEvent::Failed {
                    error: ErrorPayload::from(CoreError::from(err.clone())),
                });
            }
        }
        result
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        // No-op after `run`; covers a recording that never ran.
        self.current
            .finish(self.generation, None, SourceNotes::default());
    }
}

#[cfg(test)]
mod tests;
