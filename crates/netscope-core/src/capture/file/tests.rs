use std::io::Cursor;

use tokio_util::sync::CancellationToken;

use super::*;
use crate::capture::{BatchConfig, CaptureBuffer, CaptureLimits, StopReason, run_capture};

fn packet(ts_us: i64, len: usize, orig_len: u32) -> RawPacket {
    RawPacket {
        ts_us,
        orig_len,
        data: (0..len).map(|i| i as u8).collect(),
    }
}

fn sample() -> Vec<RawPacket> {
    vec![
        packet(1_700_000_000_000_001, 60, 60),
        packet(1_700_000_000_500_000, 61, 61),
        packet(1_700_000_001_000_000, 63, 1500), // cut by the snaplen
        packet(1_700_000_002_000_000, 64, 64),
    ]
}

fn written(packets: &[RawPacket]) -> Vec<u8> {
    let mut out = Vec::new();
    write_pcapng(&mut out, LinkType::ETHERNET, 65_535, Some("eth0"), packets).unwrap();
    out
}

fn read_all<R: Read + Send>(source: &mut FileSource<R>) -> Vec<RawPacket> {
    let mut packets = Vec::new();
    loop {
        match source.next().unwrap() {
            Next::Packet(p) => packets.push(p),
            Next::End => return packets,
            Next::Timeout => panic!("files never time out"),
        }
    }
}

#[test]
fn pcapng_round_trip() {
    let bytes = written(&sample());
    let mut source = FileSource::new(Cursor::new(bytes)).unwrap();
    assert_eq!(source.link_type(), LinkType::ETHERNET);
    assert_eq!(read_all(&mut source), sample());
    assert!(!source.truncated());
}

#[test]
fn pcapng_layout_follows_the_format() {
    let bytes = written(&sample());
    assert_eq!(&bytes[..4], &[0x0a, 0x0d, 0x0d, 0x0a]);
    assert_eq!(&bytes[8..12], &[0x4d, 0x3c, 0x2b, 0x1a]);
    // Walk the blocks: lengths are multiples of 4 and repeated at the end.
    let mut at = 0;
    let mut kinds = Vec::new();
    while at < bytes.len() {
        let kind = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let len = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        assert_eq!(len % 4, 0);
        let trailer =
            u32::from_le_bytes(bytes[at + len - 4..at + len].try_into().unwrap()) as usize;
        assert_eq!(trailer, len);
        kinds.push(kind);
        at += len;
    }
    assert_eq!(at, bytes.len());
    assert_eq!(
        kinds,
        [
            BLOCK_SHB, BLOCK_IDB, BLOCK_EPB, BLOCK_EPB, BLOCK_EPB, BLOCK_EPB
        ]
    );
}

/// Classic pcap, built by hand.
fn classic(big_endian: bool, nanos: bool, packets: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let w32 = |out: &mut Vec<u8>, v: u32| {
        out.extend_from_slice(&if big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        })
    };
    let w16 = |out: &mut Vec<u8>, v: u16| {
        out.extend_from_slice(&if big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        })
    };
    let mut out = Vec::new();
    w32(&mut out, if nanos { 0xa1b2_3c4d } else { 0xa1b2_c3d4 });
    w16(&mut out, 2);
    w16(&mut out, 4);
    w32(&mut out, 0);
    w32(&mut out, 0);
    w32(&mut out, 65_535);
    w32(&mut out, 1); // Ethernet
    for (sec, frac, data) in packets {
        w32(&mut out, *sec);
        w32(&mut out, *frac);
        w32(&mut out, data.len() as u32);
        w32(&mut out, data.len() as u32);
        out.extend_from_slice(data);
    }
    out
}

#[test]
fn classic_pcap_in_both_byte_orders_and_resolutions() {
    let micro = classic(false, false, &[(10, 250, &[1, 2, 3]), (11, 0, &[4])]);
    let mut source = FileSource::new(Cursor::new(micro)).unwrap();
    let packets = read_all(&mut source);
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].ts_us, 10_000_250);
    assert_eq!(packets[0].data, [1, 2, 3]);

    let nano = classic(true, true, &[(10, 250_000, &[9; 70])]);
    let mut source = FileSource::new(Cursor::new(nano)).unwrap();
    assert_eq!(source.link_type(), LinkType::ETHERNET);
    let packets = read_all(&mut source);
    assert_eq!(packets[0].ts_us, 10_000_250);
    assert_eq!(packets[0].data.len(), 70);
}

fn be_block(kind: u32, body: &[u8]) -> Vec<u8> {
    let total = (12 + body.len()) as u32;
    let mut out = kind.to_be_bytes().to_vec();
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&total.to_be_bytes());
    out
}

#[test]
fn big_endian_pcapng_with_nanoseconds_and_mixed_interfaces() {
    let mut shb = vec![0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0];
    shb.extend_from_slice(&(-1i64).to_be_bytes());
    // Interface 0: Ethernet with if_tsresol = 9 (nanoseconds).
    let mut idb0 = vec![0, 1, 0, 0, 0, 0, 0xff, 0xff];
    idb0.extend_from_slice(&[0, 9, 0, 1, 9, 0, 0, 0, 0, 0, 0, 0]);
    // Interface 1: raw IP – its packets are left out.
    let idb1 = vec![0, 101, 0, 0, 0, 0, 0xff, 0xff];
    let epb = |iface: u32, ts: u64, data: &[u8]| {
        let mut body = iface.to_be_bytes().to_vec();
        body.extend_from_slice(&((ts >> 32) as u32).to_be_bytes());
        body.extend_from_slice(&(ts as u32).to_be_bytes());
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(data);
        body.extend(std::iter::repeat_n(0, (4 - data.len() % 4) % 4));
        be_block(BLOCK_EPB, &body)
    };
    let mut file = be_block(BLOCK_SHB, &shb);
    file.extend(be_block(BLOCK_IDB, &idb0));
    file.extend(be_block(BLOCK_IDB, &idb1));
    file.extend(epb(0, 5_000_000_123, &[0xaa; 14]));
    file.extend(epb(1, 6_000_000_000, &[0x45; 20]));
    file.extend(be_block(0x0000_0005, &[0; 8])); // statistics block, ignored
    let mut spb = 3u32.to_be_bytes().to_vec();
    spb.extend_from_slice(&[1, 2, 3, 0]);
    file.extend(be_block(BLOCK_SIMPLE_PACKET, &spb));

    let mut source = FileSource::new(Cursor::new(file)).unwrap();
    assert_eq!(source.link_type(), LinkType::ETHERNET);
    let packets = read_all(&mut source);
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].ts_us, 5_000_000);
    assert_eq!(packets[1].data, [1, 2, 3]);
    assert_eq!(source.skipped(), 1);
}

#[test]
fn rejects_files_that_are_not_captures() {
    let code = |bytes: &[u8]| {
        FileSource::new(Cursor::new(bytes.to_vec()))
            .err()
            .map(|e| e.code())
    };
    assert_eq!(code(b""), Some("capture.invalid_file"));
    assert_eq!(code(b"PK\x03\x04 zip file"), Some("capture.invalid_file"));
    // A block length of almost 4 GiB is refused before allocating.
    let mut huge = BLOCK_SHB.to_le_bytes().to_vec();
    huge.extend_from_slice(&0xffff_fff0u32.to_le_bytes());
    huge.extend_from_slice(&[0x4d, 0x3c, 0x2b, 0x1a]);
    assert_eq!(code(&huge), Some("capture.invalid_file"));
    assert_eq!(
        open_file(Path::new("does/not/exist.pcapng"))
            .err()
            .map(|e| e.code()),
        Some("capture.io")
    );
}

#[test]
fn files_cut_anywhere_end_early_without_panicking() {
    let bytes = written(&sample());
    for len in 0..bytes.len() {
        let Ok(mut source) = FileSource::new(Cursor::new(bytes[..len].to_vec())) else {
            continue;
        };
        let mut count = 0;
        loop {
            match source.next() {
                Ok(Next::Packet(_)) => count += 1,
                Ok(Next::End) | Err(_) => break,
                Ok(Next::Timeout) => unreachable!(),
            }
        }
        assert!(count < sample().len());
    }
    // Cut inside the last packet block: three packets and a truncated flag.
    let mut source = FileSource::new(Cursor::new(bytes[..bytes.len() - 10].to_vec())).unwrap();
    assert_eq!(read_all(&mut source).len(), 3);
    assert!(source.truncated());
}

#[test]
fn random_bytes_after_a_valid_header_never_panic() {
    let header = written(&[]);
    let mut state = 0xdead_beef_cafe_f00d_u64;
    for _ in 0..2000 {
        let mut bytes = header.clone();
        let len = {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % 300) as usize
        };
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.push(state as u8);
        }
        if let Ok(mut source) = FileSource::new(Cursor::new(bytes)) {
            for _ in 0..1000 {
                match source.next() {
                    Ok(Next::Packet(_)) => {}
                    _ => break,
                }
            }
        }
    }
}

#[test]
fn a_file_is_recorded_like_a_live_capture() {
    let mut source = FileSource::new(Cursor::new(written(&sample()))).unwrap();
    let buffer = CaptureBuffer::new(source.link_type());
    let mut events = 0;
    let outcome = run_capture(
        &mut source,
        &buffer,
        &CaptureLimits::default(),
        &BatchConfig::default(),
        &CancellationToken::new(),
        &mut |_| events += 1,
    )
    .unwrap();
    assert_eq!(outcome.reason, StopReason::EndOfInput);
    assert_eq!(buffer.len(), 4);
    assert!(events >= 2);
}
