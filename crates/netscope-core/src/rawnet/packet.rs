//! Building and parsing the few frames extended mode needs: Ethernet II,
//! ARP (request / reply) and IPv4 + TCP (SYN out, SYN-ACK / RST back).
//!
//! Own code, no packet library: everything is bounds-checked and parsing
//! untrusted frames never panics (fuzz-like tests below).

use std::fmt;
use std::net::Ipv4Addr;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETH_HEADER: usize = 14;
/// Minimum Ethernet frame without the FCS (shorter frames are padded).
const ETH_MIN_FRAME: usize = 60;
const IPPROTO_TCP: u8 = 6;
const IPV4_HEADER: usize = 20;
/// TTL of the probes NetScope sends.
pub const PROBE_TTL: u8 = 64;

/// TCP flags.
pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const ACK: u8 = 0x10;
}

/// A 48-bit Ethernet address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const BROADCAST: MacAddr = MacAddr([0xff; 6]);
    pub const ZERO: MacAddr = MacAddr([0; 6]);

    /// Parse `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`.
    pub fn parse(text: &str) -> Option<MacAddr> {
        let mut out = [0u8; 6];
        let mut parts = text.split([':', '-']);
        for byte in &mut out {
            let part = parts.next()?;
            if part.len() != 2 {
                return None;
            }
            *byte = u8::from_str_radix(part, 16).ok()?;
        }
        parts.next().is_none().then_some(MacAddr(out))
    }

    /// Unicast and not all zeros – usable as a destination.
    pub fn is_unicast(&self) -> bool {
        self.0[0] & 1 == 0 && *self != MacAddr::ZERO
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// One's-complement sum used by IPv4 and TCP (RFC 1071) over several parts.
pub fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &byte in *part {
            match odd.take() {
                Some(high) => sum += u32::from(u16::from_be_bytes([high, byte])),
                None => odd = Some(byte),
            }
        }
    }
    if let Some(high) = odd {
        sum += u32::from(u16::from_be_bytes([high, 0]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Ethernet II frame, padded to the minimum length.
pub fn ethernet_frame(dst: MacAddr, src: MacAddr, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity((ETH_HEADER + payload.len()).max(ETH_MIN_FRAME));
    frame.extend_from_slice(&dst.0);
    frame.extend_from_slice(&src.0);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    if frame.len() < ETH_MIN_FRAME {
        frame.resize(ETH_MIN_FRAME, 0);
    }
    frame
}

/// A parsed Ethernet header (one 802.1Q tag is skipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ethernet<'a> {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: u16,
    pub payload: &'a [u8],
}

pub fn parse_ethernet(frame: &[u8]) -> Option<Ethernet<'_>> {
    let dst = MacAddr(frame.get(0..6)?.try_into().ok()?);
    let src = MacAddr(frame.get(6..12)?.try_into().ok()?);
    let mut ethertype = be16(frame, 12)?;
    let mut offset = ETH_HEADER;
    if ethertype == ETHERTYPE_VLAN {
        ethertype = be16(frame, 16)?;
        offset += 4;
    }
    Some(Ethernet {
        dst,
        src,
        ethertype,
        payload: frame.get(offset..)?,
    })
}

/// Broadcast "who has `target_ip`? tell `src_ip`" request.
pub fn arp_request(src_mac: MacAddr, src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let mut arp = Vec::with_capacity(28);
    arp.extend_from_slice(&1u16.to_be_bytes()); // hardware: Ethernet
    arp.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // protocol: IPv4
    arp.push(6);
    arp.push(4);
    arp.extend_from_slice(&1u16.to_be_bytes()); // operation: request
    arp.extend_from_slice(&src_mac.0);
    arp.extend_from_slice(&src_ip.octets());
    arp.extend_from_slice(&MacAddr::ZERO.0);
    arp.extend_from_slice(&target_ip.octets());
    ethernet_frame(MacAddr::BROADCAST, src_mac, ETHERTYPE_ARP, &arp)
}

/// Fields of an ARP packet (request or reply).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arp {
    /// 1 = request, 2 = reply.
    pub operation: u16,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

impl Arp {
    pub const REQUEST: u16 = 1;
    pub const REPLY: u16 = 2;
}

/// Build an ARP reply frame (used by tests and the mock network).
pub fn arp_reply(
    sender_mac: MacAddr,
    sender_ip: Ipv4Addr,
    target_mac: MacAddr,
    target_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut arp = Vec::with_capacity(28);
    arp.extend_from_slice(&1u16.to_be_bytes());
    arp.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    arp.push(6);
    arp.push(4);
    arp.extend_from_slice(&Arp::REPLY.to_be_bytes());
    arp.extend_from_slice(&sender_mac.0);
    arp.extend_from_slice(&sender_ip.octets());
    arp.extend_from_slice(&target_mac.0);
    arp.extend_from_slice(&target_ip.octets());
    ethernet_frame(target_mac, sender_mac, ETHERTYPE_ARP, &arp)
}

/// Parse an Ethernet/IPv4 ARP packet.
pub fn parse_arp(frame: &[u8]) -> Option<Arp> {
    let eth = parse_ethernet(frame)?;
    if eth.ethertype != ETHERTYPE_ARP {
        return None;
    }
    let p = eth.payload;
    if be16(p, 0)? != 1 || be16(p, 2)? != ETHERTYPE_IPV4 || *p.get(4)? != 6 || *p.get(5)? != 4 {
        return None;
    }
    Some(Arp {
        operation: be16(p, 6)?,
        sender_mac: MacAddr(p.get(8..14)?.try_into().ok()?),
        sender_ip: ipv4_at(p, 14)?,
        target_mac: MacAddr(p.get(18..24)?.try_into().ok()?),
        target_ip: ipv4_at(p, 24)?,
    })
}

/// One TCP SYN probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SynProbe {
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ip_id: u16,
}

/// Ethernet + IPv4 + TCP SYN with the options of a normal connect (MSS,
/// SACK permitted, timestamps, window scale), so the reply shows the
/// device's own option order (used for the OS guess).
pub fn tcp_syn_frame(probe: &SynProbe) -> Vec<u8> {
    let ts = probe.seq.to_be_bytes();
    let options = [
        2, 4, 0x05, 0xb4, // MSS 1460
        4, 2, // SACK permitted
        8, 10, ts[0], ts[1], ts[2], ts[3], 0, 0, 0, 0, // timestamps
        1, // NOP
        3, 3, 7, // window scale 7
    ];
    let tcp = tcp_segment(
        probe.src_ip,
        probe.dst_ip,
        TcpFields {
            src_port: probe.src_port,
            dst_port: probe.dst_port,
            seq: probe.seq,
            ack: 0,
            flags: tcp_flags::SYN,
            window: 64_240,
            options: &options,
        },
    );
    let ip = ipv4_packet(probe.src_ip, probe.dst_ip, probe.ip_id, PROBE_TTL, &tcp);
    ethernet_frame(probe.dst_mac, probe.src_mac, ETHERTYPE_IPV4, &ip)
}

/// Fields for [`tcp_segment`].
#[derive(Debug, Clone, Copy)]
pub struct TcpFields<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    /// Raw options, padded to a multiple of 4 by the caller.
    pub options: &'a [u8],
}

/// TCP header (no payload) with a valid checksum.
pub fn tcp_segment(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, fields: TcpFields<'_>) -> Vec<u8> {
    let header_len = 20 + fields.options.len();
    let mut tcp = Vec::with_capacity(header_len);
    tcp.extend_from_slice(&fields.src_port.to_be_bytes());
    tcp.extend_from_slice(&fields.dst_port.to_be_bytes());
    tcp.extend_from_slice(&fields.seq.to_be_bytes());
    tcp.extend_from_slice(&fields.ack.to_be_bytes());
    tcp.push(((header_len / 4) as u8) << 4);
    tcp.push(fields.flags);
    tcp.extend_from_slice(&fields.window.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent pointer
    tcp.extend_from_slice(fields.options);
    let checksum = internet_checksum(&[&pseudo_header(src_ip, dst_ip, tcp.len()), &tcp]);
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
    tcp
}

/// IPv4 header (no options, "don't fragment") followed by `payload`.
pub fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, id: u16, ttl: u8, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(IPV4_HEADER + payload.len()).unwrap_or(u16::MAX);
    let mut ip = Vec::with_capacity(usize::from(total));
    ip.push(0x45);
    ip.push(0);
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&id.to_be_bytes());
    ip.extend_from_slice(&0x4000u16.to_be_bytes());
    ip.push(ttl);
    ip.push(IPPROTO_TCP);
    ip.extend_from_slice(&[0, 0]);
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    let checksum = internet_checksum(&[&ip]);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    ip.extend_from_slice(payload);
    ip
}

fn pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, tcp_len: usize) -> [u8; 12] {
    let mut p = [0u8; 12];
    p[0..4].copy_from_slice(&src.octets());
    p[4..8].copy_from_slice(&dst.octets());
    p[9] = IPPROTO_TCP;
    p[10..12].copy_from_slice(&u16::try_from(tcp_len).unwrap_or(u16::MAX).to_be_bytes());
    p
}

/// A TCP segment received from a scanned host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPacket {
    pub src_mac: MacAddr,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub ttl: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    /// Raw TCP options (used for the OS guess).
    pub options: Vec<u8>,
}

impl TcpPacket {
    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag == flag
    }
}

/// Parse Ethernet + IPv4 + TCP. Fragments and malformed headers → `None`.
pub fn parse_tcp(frame: &[u8]) -> Option<TcpPacket> {
    let eth = parse_ethernet(frame)?;
    if eth.ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = eth.payload;
    let first = *ip.first()?;
    let ihl = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || ihl < IPV4_HEADER || *ip.get(9)? != IPPROTO_TCP {
        return None;
    }
    // More fragments or a fragment offset: not a complete first segment.
    if be16(ip, 6)? & 0x3fff != 0 {
        return None;
    }
    let total = usize::from(be16(ip, 2)?);
    let ip = ip.get(..total.min(ip.len()))?;
    let tcp = ip.get(ihl..)?;
    let data_offset = usize::from(*tcp.get(12)? >> 4) * 4;
    if data_offset < 20 {
        return None;
    }
    Some(TcpPacket {
        src_mac: eth.src,
        src_ip: ipv4_at(ip, 12)?,
        dst_ip: ipv4_at(ip, 16)?,
        ttl: *ip.get(8)?,
        src_port: be16(tcp, 0)?,
        dst_port: be16(tcp, 2)?,
        seq: be32(tcp, 4)?,
        ack: be32(tcp, 8)?,
        flags: *tcp.get(13)?,
        window: be16(tcp, 14)?,
        options: tcp.get(20..data_offset)?.to_vec(),
    })
}

/// Build a complete reply frame (tests and the mock network).
pub fn tcp_reply_frame(
    src_mac: MacAddr,
    dst_mac: MacAddr,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ttl: u8,
    fields: TcpFields<'_>,
) -> Vec<u8> {
    let tcp = tcp_segment(src_ip, dst_ip, fields);
    let ip = ipv4_packet(src_ip, dst_ip, 0, ttl, &tcp);
    ethernet_frame(dst_mac, src_mac, ETHERTYPE_IPV4, &ip)
}

fn be16(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

fn be32(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

fn ipv4_at(buf: &[u8], at: usize) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(octets))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x0a]);
    const MAC_B: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x0b]);

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn mac_parse_and_display() {
        let mac = MacAddr::parse("AA-bb-cc-01-02-03").unwrap();
        assert_eq!(mac.to_string(), "aa:bb:cc:01:02:03");
        assert_eq!(MacAddr::parse(&mac.to_string()), Some(mac));
        assert!(MacAddr::parse("aa:bb:cc:01:02").is_none());
        assert!(MacAddr::parse("aa:bb:cc:01:02:03:04").is_none());
        assert!(MacAddr::parse("aa:bb:cc:01:02:zz").is_none());
        assert!(!MacAddr::BROADCAST.is_unicast());
        assert!(!MacAddr::ZERO.is_unicast());
        assert!(MAC_A.is_unicast());
    }

    #[test]
    fn checksum_of_a_known_ipv4_header() {
        // Example header from RFC 1071 discussions / Wikipedia: checksum b861.
        let header = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(internet_checksum(&[&header]), 0xb861);
        // Split across parts with an odd boundary gives the same result.
        assert_eq!(internet_checksum(&[&header[..7], &header[7..]]), 0xb861);
    }

    #[test]
    fn arp_request_and_reply_round_trip() {
        let request = arp_request(MAC_A, ip("192.168.1.10"), ip("192.168.1.1"));
        assert_eq!(request.len(), 60);
        let parsed = parse_arp(&request).unwrap();
        assert_eq!(parsed.operation, Arp::REQUEST);
        assert_eq!(parsed.sender_ip, ip("192.168.1.10"));
        assert_eq!(parsed.target_ip, ip("192.168.1.1"));
        assert_eq!(parse_ethernet(&request).unwrap().dst, MacAddr::BROADCAST);

        let reply = arp_reply(MAC_B, ip("192.168.1.1"), MAC_A, ip("192.168.1.10"));
        let parsed = parse_arp(&reply).unwrap();
        assert_eq!(parsed.operation, Arp::REPLY);
        assert_eq!(parsed.sender_mac, MAC_B);
        assert_eq!(parsed.sender_ip, ip("192.168.1.1"));
        assert!(parse_tcp(&reply).is_none());
    }

    #[test]
    fn syn_frame_has_valid_checksums_and_parses_back() {
        let probe = SynProbe {
            src_mac: MAC_A,
            dst_mac: MAC_B,
            src_ip: ip("192.168.1.10"),
            dst_ip: ip("192.168.1.1"),
            src_port: 40_000,
            dst_port: 443,
            seq: 0xdead_beef,
            ip_id: 7,
        };
        let frame = tcp_syn_frame(&probe);
        let ip_packet = &frame[ETH_HEADER..];
        assert_eq!(internet_checksum(&[&ip_packet[..IPV4_HEADER]]), 0);
        // The frame is padded to 60 bytes; the IP total length tells the end.
        let total = usize::from(u16::from_be_bytes([ip_packet[2], ip_packet[3]]));
        let tcp = &ip_packet[IPV4_HEADER..total];
        let pseudo = pseudo_header(probe.src_ip, probe.dst_ip, tcp.len());
        assert_eq!(internet_checksum(&[&pseudo, tcp]), 0);

        let parsed = parse_tcp(&frame).unwrap();
        assert_eq!(parsed.src_port, 40_000);
        assert_eq!(parsed.dst_port, 443);
        assert_eq!(parsed.seq, 0xdead_beef);
        assert!(parsed.has(tcp_flags::SYN));
        assert!(!parsed.has(tcp_flags::ACK));
        assert_eq!(parsed.ttl, PROBE_TTL);
        assert_eq!(parsed.options.len(), 20);
        assert_eq!(&parsed.options[..6], &[2, 4, 0x05, 0xb4, 4, 2]);
    }

    #[test]
    fn parses_a_syn_ack_reply() {
        let frame = tcp_reply_frame(
            MAC_B,
            MAC_A,
            ip("192.168.1.1"),
            ip("192.168.1.10"),
            128,
            TcpFields {
                src_port: 443,
                dst_port: 40_000,
                seq: 1,
                ack: 0xdead_bef0,
                flags: tcp_flags::SYN | tcp_flags::ACK,
                window: 8192,
                options: &[2, 4, 0x05, 0xb4],
            },
        );
        let reply = parse_tcp(&frame).unwrap();
        assert!(reply.has(tcp_flags::SYN | tcp_flags::ACK));
        assert_eq!(reply.ack, 0xdead_bef0);
        assert_eq!(reply.ttl, 128);
        assert_eq!(reply.window, 8192);
        assert_eq!(reply.src_mac, MAC_B);
    }

    #[test]
    fn fragments_are_ignored() {
        let mut frame = tcp_syn_frame(&SynProbe {
            src_mac: MAC_A,
            dst_mac: MAC_B,
            src_ip: ip("10.0.0.1"),
            dst_ip: ip("10.0.0.2"),
            src_port: 1,
            dst_port: 2,
            seq: 3,
            ip_id: 4,
        });
        frame[ETH_HEADER + 6] = 0x20; // more fragments
        assert!(parse_tcp(&frame).is_none());
    }

    #[test]
    fn truncated_or_garbage_frames_never_panic() {
        let syn = tcp_syn_frame(&SynProbe {
            src_mac: MAC_A,
            dst_mac: MAC_B,
            src_ip: ip("10.0.0.1"),
            dst_ip: ip("10.0.0.2"),
            src_port: 1,
            dst_port: 2,
            seq: 3,
            ip_id: 4,
        });
        let arp = arp_reply(MAC_B, ip("10.0.0.2"), MAC_A, ip("10.0.0.1"));
        for frame in [&syn, &arp] {
            for len in 0..frame.len() {
                let _ = parse_tcp(&frame[..len]);
                let _ = parse_arp(&frame[..len]);
            }
        }
        // Hostile header lengths.
        let mut bad = syn.clone();
        bad[ETH_HEADER] = 0x4f; // IHL 60 bytes
        let _ = parse_tcp(&bad);
        let mut bad = syn;
        bad[ETH_HEADER + IPV4_HEADER + 12] = 0xf0; // data offset 60 bytes
        assert!(parse_tcp(&bad).is_none());
        let noise: Vec<u8> = (0..200u16).map(|i| (i * 37 % 251) as u8).collect();
        let _ = parse_tcp(&noise);
        let _ = parse_arp(&noise);
    }

    #[test]
    fn vlan_tag_is_skipped() {
        let arp = arp_reply(MAC_B, ip("10.0.0.2"), MAC_A, ip("10.0.0.1"));
        let mut tagged = arp[..12].to_vec();
        tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x05]);
        tagged.extend_from_slice(&arp[12..]);
        assert_eq!(parse_arp(&tagged).unwrap().sender_ip, ip("10.0.0.2"));
    }
}
