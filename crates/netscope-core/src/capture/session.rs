//! The recording loop.
//!
//! Packets are read one by one but reported to the UI in **batches** (every
//! [`BatchConfig::interval`] or [`BatchConfig::max_packets`]), because one
//! IPC message per packet would flood the webview at thousands of packets
//! per second. The full packets go to the [`CaptureBuffer`]; events carry
//! only short summaries.

use std::time::{Duration, Instant};

use serde::Serialize;
use specta::Type;
use tokio_util::sync::CancellationToken;

use super::buffer::{CaptureBuffer, CaptureLimits};
use super::dissect::summarize;
use super::source::{Next, PacketSource, SourceStats};
use super::{CaptureError, LinkType, RawPacket};
use crate::error::ErrorPayload;

/// How often the UI hears about new packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchConfig {
    pub interval: Duration,
    pub max_packets: usize,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_millis(100),
            max_packets: 500,
        }
    }
}

/// One row of the packet list.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PacketSummary {
    /// Position in the capture, starting at 0 (the UI shows `index + 1`).
    pub index: u32,
    /// Seconds since the first packet of the capture.
    pub time: f64,
    /// Length on the wire.
    pub length: u32,
    /// Bytes recorded (less than `length` when cut by the snapshot length).
    pub captured: u32,
    pub source: String,
    pub destination: String,
    pub protocol: String,
    pub info: String,
}

/// Counters shown while recording.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CaptureStats {
    pub packets: u32,
    /// Bytes on the wire.
    pub bytes: f64,
    /// Memory used by the recorded packets.
    pub stored_bytes: f64,
    /// Dropped by the capture driver (buffer full).
    pub dropped: u32,
    /// Dropped by the network interface.
    pub if_dropped: u32,
    /// Seconds since recording started.
    pub elapsed: f64,
}

/// Why recording ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum StopReason {
    /// The user pressed Stop (or the window closed).
    Cancelled,
    PacketLimit,
    MemoryLimit,
    /// All packets of a capture file were read.
    EndOfInput,
}

#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum CaptureEvent {
    #[serde(rename_all = "camelCase")]
    Started {
        link_type: LinkType,
        /// Wall-clock start, milliseconds since the Unix epoch.
        started_ms: f64,
    },
    #[serde(rename_all = "camelCase")]
    Packets {
        packets: Vec<PacketSummary>,
        stats: CaptureStats,
    },
    #[serde(rename_all = "camelCase")]
    Finished {
        reason: StopReason,
        stats: CaptureStats,
    },
    #[serde(rename_all = "camelCase")]
    Failed { error: ErrorPayload },
}

#[derive(Debug, Clone, PartialEq)]
pub struct CaptureOutcome {
    pub reason: StopReason,
    pub stats: CaptureStats,
}

/// Packets read but not yet handed to the buffer and the UI.
struct Pending {
    packets: Vec<RawPacket>,
    since: Instant,
}

/// Counters kept by the loop.
struct Counters {
    started: Instant,
    packets: usize,
    wire_bytes: u64,
    stored_bytes: usize,
    first_ts_us: Option<i64>,
    source: SourceStats,
}

impl Counters {
    fn stats(&self) -> CaptureStats {
        CaptureStats {
            packets: u32::try_from(self.packets).unwrap_or(u32::MAX),
            bytes: self.wire_bytes as f64,
            stored_bytes: self.stored_bytes as f64,
            dropped: self.source.dropped,
            if_dropped: self.source.if_dropped,
            elapsed: self.started.elapsed().as_secs_f64(),
        }
    }
}

/// Record from `source` into `buffer` until cancelled, a limit is hit or
/// the source ends. Blocking – run it on a blocking thread.
///
/// The buffer may already hold packets (it must be empty for a new
/// capture; the caller decides). On error, the packets read so far stay in
/// the buffer and were reported to the UI.
pub fn run_capture(
    source: &mut dyn PacketSource,
    buffer: &CaptureBuffer,
    limits: &CaptureLimits,
    batch: &BatchConfig,
    token: &CancellationToken,
    emit: &mut dyn FnMut(CaptureEvent),
) -> Result<CaptureOutcome, CaptureError> {
    let mut counters = Counters {
        started: Instant::now(),
        packets: buffer.len(),
        wire_bytes: 0,
        stored_bytes: buffer.stored_bytes(),
        first_ts_us: buffer.first_ts_us(),
        source: SourceStats::default(),
    };
    let mut pending = Pending {
        packets: Vec::new(),
        since: Instant::now(),
    };
    emit(CaptureEvent::Started {
        link_type: source.link_type(),
        started_ms: now_ms(),
    });

    let result = loop {
        if token.is_cancelled() {
            break Ok(StopReason::Cancelled);
        }
        let packet = match source.next() {
            Ok(Next::Packet(packet)) => Some(packet),
            Ok(Next::Timeout) => None,
            Ok(Next::End) => break Ok(StopReason::EndOfInput),
            Err(err) => break Err(err),
        };
        if let Some(packet) = packet {
            if counters.packets >= limits.max_packets {
                break Ok(StopReason::PacketLimit);
            }
            let cost = CaptureBuffer::cost(&packet);
            if counters.stored_bytes + cost > limits.max_bytes {
                break Ok(StopReason::MemoryLimit);
            }
            counters.packets += 1;
            counters.stored_bytes += cost;
            counters.wire_bytes += u64::from(packet.orig_len);
            counters.first_ts_us.get_or_insert(packet.ts_us);
            if pending.packets.is_empty() {
                pending.since = Instant::now();
            }
            pending.packets.push(packet);
        }
        let due = !pending.packets.is_empty()
            && (pending.packets.len() >= batch.max_packets
                || pending.since.elapsed() >= batch.interval);
        if due {
            flush(source, buffer, &mut pending, &mut counters, emit);
        }
    };

    // Whatever happened, the packets read so far are kept and shown.
    flush(source, buffer, &mut pending, &mut counters, emit);
    result.map(|reason| CaptureOutcome {
        reason,
        stats: counters.stats(),
    })
}

/// The packet-list row of packet `index`; `zero_us` is the time of the
/// first packet of the capture.
pub(crate) fn summary_row(
    link: LinkType,
    index: usize,
    zero_us: i64,
    packet: &RawPacket,
) -> PacketSummary {
    let columns = summarize(link, &packet.data, packet.orig_len);
    PacketSummary {
        index: u32::try_from(index).unwrap_or(u32::MAX),
        time: relative_seconds(packet.ts_us, zero_us),
        length: packet.orig_len,
        captured: u32::try_from(packet.data.len()).unwrap_or(u32::MAX),
        source: columns.source,
        destination: columns.destination,
        protocol: columns.protocol,
        info: columns.info,
    }
}

/// Seconds between two capture timestamps (µs).
pub(crate) fn relative_seconds(ts_us: i64, zero_us: i64) -> f64 {
    ts_us.saturating_sub(zero_us) as f64 / 1_000_000.0
}

fn now_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64() * 1000.0)
}

/// Hand pending packets to the buffer and report their summaries.
fn flush(
    source: &mut dyn PacketSource,
    buffer: &CaptureBuffer,
    pending: &mut Pending,
    counters: &mut Counters,
    emit: &mut dyn FnMut(CaptureEvent),
) {
    if pending.packets.is_empty() {
        return;
    }
    if let Some(stats) = source.stats() {
        counters.source = stats;
    }
    let packets = std::mem::take(&mut pending.packets);
    let zero = counters.first_ts_us.unwrap_or(0);
    let base = buffer.len();
    let summaries: Vec<PacketSummary> = packets
        .iter()
        .enumerate()
        .map(|(i, p)| summary_row(buffer.link_type(), base + i, zero, p))
        .collect();
    buffer.append(packets);
    emit(CaptureEvent::Packets {
        packets: summaries,
        stats: counters.stats(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::mock::{MockSource, Step, packet};

    fn record(
        source: &mut MockSource,
        limits: CaptureLimits,
        batch: BatchConfig,
        token: &CancellationToken,
    ) -> (
        CaptureBuffer,
        Vec<CaptureEvent>,
        Result<CaptureOutcome, CaptureError>,
    ) {
        let buffer = CaptureBuffer::new(LinkType::ETHERNET);
        let mut events = Vec::new();
        let result = run_capture(source, &buffer, &limits, &batch, token, &mut |e| {
            events.push(e)
        });
        (buffer, events, result)
    }

    fn batch_sizes(events: &[CaptureEvent]) -> Vec<usize> {
        events
            .iter()
            .filter_map(|e| match e {
                CaptureEvent::Packets { packets, .. } => Some(packets.len()),
                _ => None,
            })
            .collect()
    }

    fn summaries(events: &[CaptureEvent]) -> Vec<PacketSummary> {
        events
            .iter()
            .flat_map(|e| match e {
                CaptureEvent::Packets { packets, .. } => packets.clone(),
                _ => vec![],
            })
            .collect()
    }

    fn slow_batches() -> BatchConfig {
        BatchConfig {
            interval: Duration::from_secs(3600),
            max_packets: 2,
        }
    }

    #[test]
    fn records_all_packets_in_batches() {
        let mut source = MockSource::packets(&[60, 70, 80, 90, 100]);
        let (buffer, events, result) = record(
            &mut source,
            CaptureLimits::default(),
            slow_batches(),
            &CancellationToken::new(),
        );
        let outcome = result.unwrap();
        assert_eq!(outcome.reason, StopReason::EndOfInput);
        assert_eq!(outcome.stats.packets, 5);
        assert_eq!(outcome.stats.bytes, 400.0);
        assert_eq!(buffer.len(), 5);
        // Two full batches, then the rest when the input ends.
        assert_eq!(batch_sizes(&events), [2, 2, 1]);

        let rows = summaries(&events);
        let indices: Vec<u32> = rows.iter().map(|r| r.index).collect();
        assert_eq!(indices, [0, 1, 2, 3, 4]);
        assert_eq!(rows[0].time, 0.0);
        assert!((rows[4].time - 0.004).abs() < 1e-9);
        assert_eq!(rows[2].length, 80);
        // Mock frames are Ethernet with an unknown EtherType 0x4242.
        assert_eq!(rows[0].protocol, "0x4242");
        assert_eq!(rows[0].source, "42:42:42:42:42:42");
    }

    #[test]
    fn flushes_by_time_on_an_idle_interface() {
        let token = CancellationToken::new();
        let mut source = MockSource::new([
            Step::Packet(packet(5, 60)),
            Step::Timeout,
            Step::Timeout,
            Step::Cancel,
        ])
        .live()
        .cancelling(token.clone());
        let batch = BatchConfig {
            interval: Duration::ZERO,
            max_packets: 500,
        };
        let (_, events, result) = record(&mut source, CaptureLimits::default(), batch, &token);
        assert_eq!(result.unwrap().reason, StopReason::Cancelled);
        // The single packet was reported right away, not held back.
        assert!(matches!(events[0], CaptureEvent::Started { .. }));
        assert!(matches!(events[1], CaptureEvent::Packets { .. }));
        assert_eq!(batch_sizes(&events), [1]);
    }

    #[test]
    fn stops_at_the_packet_limit() {
        let mut source = MockSource::packets(&[60; 10]);
        let limits = CaptureLimits {
            max_packets: 3,
            ..CaptureLimits::default()
        };
        let (buffer, events, result) = record(
            &mut source,
            limits,
            slow_batches(),
            &CancellationToken::new(),
        );
        assert_eq!(result.unwrap().reason, StopReason::PacketLimit);
        assert_eq!(buffer.len(), 3);
        assert_eq!(summaries(&events).len(), 3);
    }

    #[test]
    fn stops_at_the_memory_limit() {
        let mut source = MockSource::packets(&[1000, 1000, 1000]);
        let limits = CaptureLimits {
            max_packets: 100,
            max_bytes: 2500,
        };
        let (buffer, _, result) = record(
            &mut source,
            limits,
            slow_batches(),
            &CancellationToken::new(),
        );
        assert_eq!(result.unwrap().reason, StopReason::MemoryLimit);
        assert_eq!(buffer.len(), 2);
        assert!(buffer.stored_bytes() <= 2500);
    }

    #[test]
    fn stops_when_cancelled() {
        let token = CancellationToken::new();
        let mut source = MockSource::new([
            Step::Packet(packet(1, 60)),
            Step::Cancel,
            Step::Packet(packet(2, 60)),
        ])
        .live()
        .cancelling(token.clone());
        let (buffer, events, result) = record(
            &mut source,
            CaptureLimits::default(),
            slow_batches(),
            &token,
        );
        assert_eq!(result.unwrap().reason, StopReason::Cancelled);
        assert_eq!(buffer.len(), 1);
        // The packet held back for the batch is still reported.
        assert_eq!(batch_sizes(&events), [1]);
        assert_eq!(source.reads, 2);
    }

    #[test]
    fn keeps_packets_read_before_an_error() {
        let mut source = MockSource::new([
            Step::Packet(packet(1, 60)),
            Step::Fail(CaptureError::Io("adapter removed".into())),
        ]);
        let (buffer, events, result) = record(
            &mut source,
            CaptureLimits::default(),
            slow_batches(),
            &CancellationToken::new(),
        );
        assert_eq!(result.unwrap_err().code(), "capture.io");
        assert_eq!(buffer.len(), 1);
        assert_eq!(batch_sizes(&events), [1]);
    }

    #[test]
    fn reports_driver_drops() {
        let mut source = MockSource::packets(&[60, 60]).with_stats(SourceStats {
            dropped: 7,
            if_dropped: 1,
        });
        let (_, events, result) = record(
            &mut source,
            CaptureLimits::default(),
            slow_batches(),
            &CancellationToken::new(),
        );
        assert_eq!(result.unwrap().stats.dropped, 7);
        let CaptureEvent::Packets { stats, .. } = &events[1] else {
            panic!("expected a batch");
        };
        assert_eq!(stats.if_dropped, 1);
    }

    #[test]
    fn events_serialize_with_a_type_tag() {
        let event = CaptureEvent::Finished {
            reason: StopReason::PacketLimit,
            stats: CaptureStats::default(),
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["type"], "finished");
        assert_eq!(json["reason"], "packetLimit");
        assert_eq!(json["stats"]["storedBytes"], 0.0);
    }
}
