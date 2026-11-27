//! Building and parsing ICMP echo packets (pure functions, testable on every
//! OS). Used by the unprivileged-socket implementation on Linux/macOS.

use std::net::IpAddr;
use std::time::Duration;

use super::EchoOutcome;

/// ICMP message types we care about (IPv4, IPv6).
#[derive(Debug, Clone, Copy)]
pub(crate) struct IcmpTypes {
    pub echo_request: u8,
    pub echo_reply: u8,
    pub dest_unreachable: u8,
    pub time_exceeded: u8,
}

pub(crate) const ICMPV4: IcmpTypes = IcmpTypes {
    echo_request: 8,
    echo_reply: 0,
    dest_unreachable: 3,
    time_exceeded: 11,
};

pub(crate) const ICMPV6: IcmpTypes = IcmpTypes {
    echo_request: 128,
    echo_reply: 129,
    dest_unreachable: 1,
    time_exceeded: 3,
};

/// Length of a fixed IPv6 header (embedded in ICMPv6 error messages).
const IPV6_HEADER_LEN: usize = 40;
/// Length of the ICMP header (type, code, checksum, identifier, sequence).
const ICMP_HEADER_LEN: usize = 8;

pub(crate) fn types(ipv6: bool) -> IcmpTypes {
    if ipv6 { ICMPV6 } else { ICMPV4 }
}

/// RFC 1071 Internet checksum.
pub(crate) fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, rest) = data.as_chunks::<2>();
    for pair in pairs {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    if let [last] = rest {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an echo request. For IPv6 the kernel fills in the checksum
/// (it depends on the pseudo-header), so it is left as zero.
pub(crate) fn build_echo_request(ipv6: bool, ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(ICMP_HEADER_LEN + payload.len());
    packet.push(types(ipv6).echo_request);
    packet.push(0); // code
    packet.extend_from_slice(&[0, 0]); // checksum placeholder
    packet.extend_from_slice(&ident.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(payload);
    if !ipv6 {
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *data.get(offset)?,
        *data.get(offset + 1)?,
    ]))
}

/// Skip an IPv4 header if the datagram starts with one (macOS delivers it on
/// ICMP datagram sockets, Linux does not).
fn strip_ipv4_header(data: &[u8]) -> Option<&[u8]> {
    match data.first() {
        Some(b) if b >> 4 == 4 => data.get(usize::from(b & 0x0f) * 4..),
        Some(_) => Some(data),
        None => None,
    }
}

/// Parse a received ICMP datagram and decide whether it answers our request
/// with sequence `seq` (and identifier `ident`, when the OS preserves it).
/// Returns `None` for unrelated packets, which the caller ignores.
pub(crate) fn parse_reply(
    data: &[u8],
    ipv6: bool,
    ident: Option<u16>,
    seq: u16,
    from: Option<IpAddr>,
    rtt: Duration,
) -> Option<EchoOutcome> {
    let icmp = if ipv6 { data } else { strip_ipv4_header(data)? };
    let t = types(ipv6);
    let msg_type = *icmp.first()?;

    let matches = |packet: &[u8]| -> Option<bool> {
        let seq_ok = read_u16(packet, 6)? == seq;
        let ident_ok = ident.is_none_or(|id| read_u16(packet, 4) == Some(id));
        Some(seq_ok && ident_ok)
    };

    if msg_type == t.echo_reply {
        return matches(icmp)?.then_some(EchoOutcome::Reply { from: from?, rtt });
    }

    if msg_type == t.time_exceeded || msg_type == t.dest_unreachable {
        // Error messages quote the original IP header + our ICMP header.
        let quoted = icmp.get(ICMP_HEADER_LEN..)?;
        let original = if ipv6 {
            quoted.get(IPV6_HEADER_LEN..)?
        } else {
            strip_ipv4_header(quoted)?
        };
        if !matches(original)? {
            return None;
        }
        return Some(if msg_type == t.time_exceeded {
            EchoOutcome::TtlExpired { from: from?, rtt }
        } else {
            EchoOutcome::Unreachable { from }
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(5);

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn checksum_matches_rfc1071_example() {
        // Example from RFC 1071 section 3.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), !0xddf2);
    }

    #[test]
    fn built_ipv4_request_has_valid_checksum() {
        let packet = build_echo_request(false, 0x1234, 7, b"abc");
        assert_eq!(packet[0], 8);
        assert_eq!(read_u16(&packet, 4), Some(0x1234));
        assert_eq!(read_u16(&packet, 6), Some(7));
        // A packet including its checksum sums to zero.
        assert_eq!(checksum(&packet), 0);
    }

    #[test]
    fn ipv6_request_leaves_checksum_to_kernel() {
        let packet = build_echo_request(true, 1, 2, b"x");
        assert_eq!(packet[0], 128);
        assert_eq!(&packet[2..4], &[0, 0]);
    }

    #[test]
    fn parses_echo_reply_without_ip_header_linux_style() {
        let mut reply = build_echo_request(false, 99, 3, b"data");
        reply[0] = 0; // echo reply
        let out = parse_reply(&reply, false, None, 3, ip("10.0.0.1"), RTT);
        assert_eq!(
            out,
            Some(EchoOutcome::Reply {
                from: "10.0.0.1".parse().unwrap(),
                rtt: RTT
            })
        );
        // Different sequence → not ours.
        assert_eq!(
            parse_reply(&reply, false, None, 4, ip("10.0.0.1"), RTT),
            None
        );
    }

    #[test]
    fn parses_echo_reply_with_ip_header_macos_style_and_checks_ident() {
        let mut reply = build_echo_request(false, 42, 1, b"data");
        reply[0] = 0;
        let mut datagram = vec![0x45; 1];
        datagram.extend_from_slice(&[0u8; 19]); // rest of a 20-byte IPv4 header
        datagram.extend_from_slice(&reply);
        assert!(matches!(
            parse_reply(&datagram, false, Some(42), 1, ip("1.1.1.1"), RTT),
            Some(EchoOutcome::Reply { .. })
        ));
        assert_eq!(
            parse_reply(&datagram, false, Some(43), 1, ip("1.1.1.1"), RTT),
            None
        );
    }

    #[test]
    fn parses_time_exceeded_quoting_our_request() {
        let original = build_echo_request(false, 5, 9, b"");
        let mut msg = vec![11, 0, 0, 0, 0, 0, 0, 0]; // time exceeded header
        msg.push(0x45);
        msg.extend_from_slice(&[0u8; 19]); // quoted IPv4 header
        msg.extend_from_slice(&original[..8]); // quoted ICMP header
        let out = parse_reply(&msg, false, None, 9, ip("192.168.1.1"), RTT);
        assert_eq!(
            out,
            Some(EchoOutcome::TtlExpired {
                from: "192.168.1.1".parse().unwrap(),
                rtt: RTT
            })
        );
    }

    #[test]
    fn parses_icmpv6_unreachable() {
        let original = build_echo_request(true, 5, 2, b"");
        let mut msg = vec![1, 0, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(&[0u8; 40]); // quoted IPv6 header
        msg.extend_from_slice(&original[..8]);
        let out = parse_reply(&msg, true, None, 2, ip("fe80::1"), RTT);
        assert_eq!(
            out,
            Some(EchoOutcome::Unreachable {
                from: ip("fe80::1")
            })
        );
    }

    #[test]
    fn ignores_truncated_and_unrelated_packets() {
        assert_eq!(parse_reply(&[], false, None, 1, None, RTT), None);
        assert_eq!(parse_reply(&[0, 0, 0], false, None, 1, None, RTT), None);
        assert_eq!(
            parse_reply(&[8, 0, 0, 0, 0, 0, 0, 1], false, None, 1, None, RTT),
            None
        );
    }
}
