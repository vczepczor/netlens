use std::io::Cursor;

use super::*;
use crate::capture::dissect::build::{IP_A, IP_B, MAC_A, MAC_B, eth, ipv4, tcp_syn_frame, udp};
use crate::capture::file::FileSource;
use crate::capture::mock::{MockSource, Step};
use crate::capture::{Next, RawPacket};

fn dns_frame() -> Vec<u8> {
    eth(
        MAC_B,
        MAC_A,
        0x0800,
        &ipv4(17, IP_A, IP_B, &udp(51000, 53, &[0; 12])),
    )
}

fn raw(i: usize, data: Vec<u8>) -> RawPacket {
    RawPacket {
        ts_us: 1_700_000_000_000_000 + i as i64 * 1_000,
        orig_len: data.len() as u32,
        data,
    }
}

/// tcp, udp, tcp, udp, …
fn mixed(count: usize) -> MockSource {
    MockSource::new((0..count).map(|i| {
        let data = if i % 2 == 0 {
            tcp_syn_frame()
        } else {
            dns_frame()
        };
        Step::Packet(raw(i, data))
    }))
}

fn file_origin() -> CaptureOrigin {
    CaptureOrigin::File {
        name: "test.pcapng".into(),
    }
}

/// Record `source` into `current` and return the events.
fn record(current: &Arc<CurrentCapture>, mut source: MockSource) -> Vec<CaptureEvent> {
    let recording = current
        .begin(LinkType::ETHERNET, file_origin(), 65_535)
        .unwrap();
    let mut events = Vec::new();
    let _ = recording.run(
        &mut source,
        &CaptureLimits::default(),
        &BatchConfig::default(),
        &CancellationToken::new(),
        &mut |e| events.push(e),
    );
    events
}

#[test]
fn records_and_reports_finished() {
    let current = CurrentCapture::new();
    let events = record(&current, mixed(4));
    assert!(matches!(events.first(), Some(CaptureEvent::Started { .. })));
    assert!(matches!(
        events.last(),
        Some(CaptureEvent::Finished {
            reason: StopReason::EndOfInput,
            ..
        })
    ));
    let info = current.info().unwrap();
    assert_eq!(info.packets, 4);
    assert!(!info.recording);
    assert_eq!(info.stop_reason, Some(StopReason::EndOfInput));
    assert_eq!(info.link_name, "Ethernet");
    assert_eq!(info.origin, file_origin());
}

#[test]
fn busy_while_recording() {
    let current = CurrentCapture::new();
    assert!(current.info().is_none());
    let recording = current
        .begin(LinkType::ETHERNET, file_origin(), 100)
        .unwrap();
    assert!(current.info().unwrap().recording);
    assert_eq!(current.ensure_idle(), Err(CaptureError::Busy));
    assert_eq!(
        current
            .begin(LinkType::ETHERNET, file_origin(), 100)
            .unwrap_err(),
        CaptureError::Busy
    );
    assert_eq!(current.clear(), Err(CaptureError::Busy));
    assert_eq!(
        current.export(&mut Vec::new()).unwrap_err(),
        CaptureError::Busy
    );
    // Dropping an unused recording frees the slot.
    drop(recording);
    assert_eq!(current.ensure_idle(), Ok(()));
    assert_eq!(current.clear(), Ok(()));
    assert!(current.info().is_none());
}

#[test]
fn new_capture_replaces_the_old_one() {
    let current = CurrentCapture::new();
    record(&current, mixed(6));
    record(&current, mixed(2));
    assert_eq!(current.info().unwrap().packets, 2);
}

#[test]
fn summaries_by_range() {
    let current = CurrentCapture::new();
    record(&current, mixed(5));
    let rows = current.summaries(1, 2).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].index, 1);
    assert_eq!(rows[0].protocol, "DNS");
    assert_eq!(rows[1].index, 2);
    assert_eq!(rows[1].protocol, "TCP");
    assert!((rows[1].time - 0.002).abs() < 1e-9);
    assert!(current.summaries(10, 5).unwrap().is_empty());
}

#[test]
fn packet_detail_dissects_one_packet() {
    let current = CurrentCapture::new();
    assert_eq!(
        current.packet_detail(0).unwrap_err(),
        CaptureError::NotFound
    );
    record(&current, mixed(3));
    let detail = current.packet_detail(2).unwrap();
    assert_eq!(detail.index, 2);
    assert_eq!(detail.data, tcp_syn_frame());
    assert!(detail.dissection.has_layer("tcp"));
    assert!((detail.time - 0.002).abs() < 1e-9);
    assert!((detail.timestamp_ms - 1_700_000_000_002.0).abs() < 1e-3);
    assert_eq!(
        current.packet_detail(3).unwrap_err(),
        CaptureError::NotFound
    );
}

#[test]
fn filter_matches_and_continues_from_an_index() {
    let current = CurrentCapture::new();
    record(&current, mixed(5));
    let FilterOutcome::Matched { indices, scanned } = current.filter("tcp", 0).unwrap() else {
        panic!("filter should parse");
    };
    assert_eq!(indices, vec![0, 2, 4]);
    assert_eq!(scanned, 5);
    let FilterOutcome::Matched { indices, .. } = current.filter("udp.port == 53", 2).unwrap()
    else {
        panic!("filter should parse");
    };
    assert_eq!(indices, vec![3]);
    // An empty filter keeps everything; a start past the end finds nothing.
    let FilterOutcome::Matched { indices, .. } = current.filter("  ", 0).unwrap() else {
        panic!("empty filter");
    };
    assert_eq!(indices.len(), 5);
    let FilterOutcome::Matched { indices, scanned } = current.filter("tcp", 99).unwrap() else {
        panic!("filter should parse");
    };
    assert!(indices.is_empty());
    assert_eq!(scanned, 5);
}

#[test]
fn filter_spans_several_chunks() {
    let current = CurrentCapture::new();
    record(&current, mixed(CHUNK * 2 + 7));
    let FilterOutcome::Matched { indices, scanned } = current.filter("dns", 0).unwrap() else {
        panic!("filter should parse");
    };
    assert_eq!(indices.len(), CHUNK + 3);
    assert_eq!(scanned as usize, CHUNK * 2 + 7);
    assert!(indices.iter().all(|i| i % 2 == 1));
}

#[test]
fn invalid_filter_is_reported_not_failed() {
    let current = CurrentCapture::new();
    record(&current, mixed(1));
    let outcome = current.filter("ip.src = 1.2.3.4", 0).unwrap();
    let FilterOutcome::Invalid { error } = outcome else {
        panic!("filter should be rejected");
    };
    assert_eq!(
        error.kind,
        crate::capture::filter::FilterErrorKind::SingleEquals
    );
    assert!(check_filter("tcp.port == 443").is_none());
    assert!(check_filter("tcp.port ==").is_some());
}

#[test]
fn statistics_cover_all_packets() {
    let current = CurrentCapture::new();
    assert_eq!(current.statistics().unwrap_err(), CaptureError::NotFound);
    record(&current, mixed(4));
    let stats = current.statistics().unwrap();
    assert_eq!(stats.protocols.packets, 4);

    // Several chunks give the same result as one.
    let count = 2 * CHUNK + 7;
    record(&current, mixed(count));
    let stats = current.statistics().unwrap();
    assert_eq!(stats.protocols.packets as usize, count);
    let counted: u32 = stats.io.points.iter().map(|p| p.packets).sum();
    assert_eq!(counted as usize, count);
    // Asking again adds only new packets, here none.
    assert_eq!(current.statistics().unwrap(), stats);
}

#[test]
fn a_failed_export_keeps_the_previous_file() {
    let target =
        std::env::temp_dir().join(format!("netscope-export-{}.pcapng", std::process::id()));
    std::fs::write(&target, b"older recording").unwrap();
    let current = CurrentCapture::new();
    record(&current, mixed(0));
    assert_eq!(
        current.export_to(&target).unwrap_err(),
        CaptureError::NotFound
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"older recording");

    record(&current, mixed(3));
    assert_eq!(current.export_to(&target).unwrap(), 3);
    assert!(std::fs::read(&target).unwrap().len() > 100);
    std::fs::remove_file(&target).unwrap();
}

#[test]
fn export_round_trips_through_pcapng() {
    let current = CurrentCapture::new();
    record(&current, mixed(3));
    let mut file = Vec::new();
    assert_eq!(current.export(&mut file).unwrap(), 3);

    let mut source = FileSource::new(Cursor::new(file)).unwrap();
    assert_eq!(source.link_type(), LinkType::ETHERNET);
    let mut read = Vec::new();
    while let Next::Packet(p) = source.next().unwrap() {
        read.push(p);
    }
    let expected: Vec<RawPacket> = (0..3)
        .map(|i| {
            raw(
                i,
                if i % 2 == 0 {
                    tcp_syn_frame()
                } else {
                    dns_frame()
                },
            )
        })
        .collect();
    assert_eq!(read, expected);
}

#[test]
fn export_needs_packets() {
    let current = CurrentCapture::new();
    assert_eq!(
        current.export(&mut Vec::new()).unwrap_err(),
        CaptureError::NotFound
    );
    record(&current, MockSource::new([]));
    assert_eq!(
        current.export(&mut Vec::new()).unwrap_err(),
        CaptureError::NotFound
    );
}

#[test]
fn failure_keeps_packets_and_reports_failed() {
    let current = CurrentCapture::new();
    let source = MockSource::new([
        Step::Packet(raw(0, tcp_syn_frame())),
        Step::Fail(CaptureError::Io("adapter removed".into())),
    ]);
    let events = record(&current, source);
    let Some(CaptureEvent::Failed { error }) = events.last() else {
        panic!("expected a Failed event, got {events:?}");
    };
    assert_eq!(error.code, "capture.io");
    let info = current.info().unwrap();
    assert_eq!(info.packets, 1);
    assert!(!info.recording);
    assert_eq!(info.stop_reason, None);
}

#[test]
fn file_notes_reach_the_info() {
    let mut file = Vec::new();
    write_pcapng(
        &mut file,
        LinkType::ETHERNET,
        65_535,
        None,
        &[raw(0, tcp_syn_frame()), raw(1, dns_frame())],
    )
    .unwrap();
    file.truncate(file.len() - 10);
    let mut source = FileSource::new(Cursor::new(file)).unwrap();

    let current = CurrentCapture::new();
    let recording = current
        .begin(source.link_type(), file_origin(), 65_535)
        .unwrap();
    recording
        .run(
            &mut source,
            &CaptureLimits::default(),
            &BatchConfig::default(),
            &CancellationToken::new(),
            &mut |_| {},
        )
        .unwrap();
    let info = current.info().unwrap();
    assert_eq!(info.packets, 1);
    assert!(info.notes.truncated);
}
