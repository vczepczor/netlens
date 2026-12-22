use std::net::Ipv6Addr;

use super::build::*;
use super::*;

fn find<'a>(dissection: &'a Dissection, key: &str) -> &'a Field {
    fn search<'a>(fields: &'a [Field], key: &str) -> Option<&'a Field> {
        fields.iter().find_map(|f| {
            if f.key == key {
                Some(f)
            } else {
                search(&f.children, key)
            }
        })
    }
    dissection
        .layers
        .iter()
        .find_map(|l| search(&l.fields, key))
        .unwrap_or_else(|| panic!("no field {key}"))
}

fn protocols(dissection: &Dissection) -> Vec<&'static str> {
    dissection.layers.iter().map(|l| l.protocol).collect()
}

fn ethernet(data: &[u8]) -> Dissection {
    dissect(LinkType::ETHERNET, data, data.len() as u32)
}

/// Every layer and field must stay inside the captured bytes (the hex view
/// relies on it).
fn assert_ranges_inside(dissection: &Dissection, len: usize) {
    fn check(field: &Field, len: u32) {
        assert!(
            field.offset + field.length <= len,
            "field {} at {}+{} outside {len}",
            field.key,
            field.offset,
            field.length
        );
        for child in &field.children {
            check(child, len);
        }
    }
    let len = len as u32;
    for layer in &dissection.layers {
        assert!(
            layer.offset + layer.length <= len,
            "layer {} outside",
            layer.protocol
        );
        for field in &layer.fields {
            check(field, len);
        }
    }
}

#[test]
fn tcp_syn_over_ethernet() {
    let frame = tcp_syn_frame();
    let d = ethernet(&frame);
    assert_eq!(protocols(&d), ["frame", "eth", "ip", "tcp"]);
    assert_eq!(d.summary.source, "192.168.1.20");
    assert_eq!(d.summary.destination, "1.1.1.1");
    assert_eq!(d.summary.protocol, "TCP");
    assert_eq!(
        d.summary.info,
        "49852 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 WS=256 SACK_PERM"
    );

    let sport = find(&d, "tcp.srcport");
    assert_eq!((sport.offset, sport.length), (34, 2));
    assert_eq!(sport.value, Value::UInt(49852));
    let ttl = find(&d, "ip.ttl");
    assert_eq!((ttl.offset, ttl.display.as_str()), (22, "64"));
    assert_eq!(find(&d, "tcp.flags.syn").value, Value::Bool(true));
    assert_eq!(find(&d, "tcp.flags.ack").display, "Not set");
    assert_eq!(find(&d, "tcp.flags").display, "0x002 (SYN)");
    assert_eq!(find(&d, "eth.type").display, "0x0800 (IPv4)");
    assert_eq!(find(&d, "ip.proto").display, "TCP (6)");
    assert!(find(&d, "ip.flags.df").value == Value::Bool(true));
    assert_eq!(find(&d, "tcp.options.mss_val").display, "1460 bytes");
    let src = find(&d, "eth.src");
    assert!(src.display.starts_with("00:11:22:33:44:55"));
    assert_eq!(src.value, Value::Mac(MAC_A));
    assert_eq!(
        d.layers[0].title,
        "Frame: 66 bytes on wire (528 bits), 66 bytes captured"
    );
    assert!(d.layers.iter().all(|l| !l.malformed));
}

#[test]
fn tcp_payload_becomes_data() {
    let frame = eth(
        MAC_B,
        MAC_A,
        0x0800,
        &ipv4(
            6,
            IP_A,
            IP_B,
            &tcp(50000, 8080, 100, 200, 0x18, &[], b"hello"),
        ),
    );
    let d = ethernet(&frame);
    assert_eq!(protocols(&d), ["frame", "eth", "ip", "tcp", "data"]);
    assert_eq!(
        d.summary.info,
        "50000 → 8080 [PSH, ACK] Seq=100 Ack=200 Win=64240 Len=5"
    );
    let data = d.layers.last().unwrap();
    assert_eq!((data.offset, data.length), (54, 5));
}

#[test]
fn arp_request_reply_and_announcement() {
    let request = eth(
        [0xff; 6],
        MAC_A,
        0x0806,
        &arp(1, MAC_A, IP_A, [0; 6], [192, 168, 1, 1]),
    );
    let d = ethernet(&request);
    assert_eq!(d.summary.protocol, "ARP");
    assert_eq!(d.summary.info, "Who has 192.168.1.1? Tell 192.168.1.20");
    assert_eq!(d.summary.destination, "ff:ff:ff:ff:ff:ff");
    assert_eq!(find(&d, "eth.dst").display, "ff:ff:ff:ff:ff:ff (Broadcast)");

    let reply = eth(
        MAC_A,
        MAC_B,
        0x0806,
        &arp(2, MAC_B, [192, 168, 1, 1], MAC_A, IP_A),
    );
    assert_eq!(
        ethernet(&reply).summary.info,
        "192.168.1.1 is at 66:77:88:99:aa:bb"
    );

    let announce = eth([0xff; 6], MAC_A, 0x0806, &arp(1, MAC_A, IP_A, [0; 6], IP_A));
    assert_eq!(
        ethernet(&announce).summary.info,
        "ARP Announcement for 192.168.1.20"
    );
}

#[test]
fn vlan_tagged_udp() {
    let mut tagged = vec![0x60, 0x0a, 0x08, 0x00]; // PRI 3, VLAN 10, IPv4
    tagged.extend_from_slice(&ipv4(17, IP_A, IP_B, &udp(5353, 5353, &[1, 2, 3])));
    let frame = eth(MAC_B, MAC_A, 0x8100, &tagged);
    let d = ethernet(&frame);
    assert_eq!(protocols(&d), ["frame", "eth", "vlan", "ip", "udp", "data"]);
    assert_eq!(find(&d, "vlan.id").value, Value::UInt(10));
    assert_eq!(find(&d, "vlan.priority").value, Value::UInt(3));
    assert_eq!(d.summary.protocol, "UDP");
    assert_eq!(d.summary.info, "5353 → 5353 Len=3");
}

#[test]
fn ethernet_padding_is_not_payload() {
    let mut frame = eth(
        MAC_B,
        MAC_A,
        0x0800,
        &ipv4(17, IP_A, IP_B, &udp(1000, 2000, &[])),
    );
    frame.resize(60, 0);
    let d = ethernet(&frame);
    assert_eq!(protocols(&d), ["frame", "eth", "ip", "udp"]);
    assert_eq!(d.summary.info, "1000 → 2000 Len=0");
}

#[test]
fn ipv6_hop_by_hop_and_neighbor_solicitation() {
    let src: Ipv6Addr = "fe80::2".parse().unwrap();
    let target: Ipv6Addr = "fe80::1".parse().unwrap();
    let mut ns = vec![0, 0, 0, 0];
    ns.extend_from_slice(&target.octets());
    ns.extend_from_slice(&[1, 1]);
    ns.extend_from_slice(&MAC_A);
    let mut payload = vec![58, 0, 1, 4, 0, 0, 0, 0]; // hop-by-hop, PadN
    payload.extend_from_slice(&icmp(135, 0, &ns));
    let frame = eth(
        MAC_B,
        MAC_A,
        0x86dd,
        &ipv6(0, src, "ff02::1:ff00:1".parse().unwrap(), &payload),
    );
    let d = ethernet(&frame);
    assert_eq!(protocols(&d), ["frame", "eth", "ipv6", "icmpv6"]);
    assert_eq!(d.summary.protocol, "ICMPv6");
    assert_eq!(d.summary.info, "Neighbor Solicitation for fe80::1");
    assert_eq!(d.summary.source, "fe80::2");
    assert_eq!(d.layers[2].length, 48);
    assert_eq!(find(&d, "ipv6.hopopts").length, 8);
    assert_eq!(find(&d, "icmpv6.opt.linkaddr.src").value, Value::Mac(MAC_A));
}

#[test]
fn neighbor_advertisement_names_flags_and_address() {
    let target: Ipv6Addr = "fe80::1".parse().unwrap();
    let mut na = vec![0x60, 0, 0, 0]; // solicited + override
    na.extend_from_slice(&target.octets());
    na.extend_from_slice(&[2, 1]);
    na.extend_from_slice(&MAC_B);
    let frame = eth(
        MAC_A,
        MAC_B,
        0x86dd,
        &ipv6(58, target, "fe80::2".parse().unwrap(), &icmp(136, 0, &na)),
    );
    assert_eq!(
        ethernet(&frame).summary.info,
        "Neighbor Advertisement fe80::1 (sol, ovr) is at 66:77:88:99:aa:bb"
    );
}

#[test]
fn icmp_echo_and_unreachable() {
    let echo = eth(
        MAC_B,
        MAC_A,
        0x0800,
        &ipv4(1, IP_A, IP_B, &icmp(8, 0, &[0, 1, 0, 5, 0xaa])),
    );
    let d = ethernet(&echo);
    assert_eq!(d.summary.protocol, "ICMP");
    assert_eq!(
        d.summary.info,
        "Echo (ping) request id=0x0001, seq=5, ttl=64"
    );

    let unreachable = eth(
        MAC_A,
        MAC_B,
        0x0800,
        &ipv4(1, IP_B, IP_A, &icmp(3, 3, &[0; 32])),
    );
    let d = ethernet(&unreachable);
    assert_eq!(d.summary.info, "Destination unreachable (Port unreachable)");
    assert_eq!(find(&d, "icmp.original").length, 28);
}

#[test]
fn later_ipv4_fragments_are_not_dissected_further() {
    let mut packet = ipv4(17, IP_A, IP_B, &[0; 40]);
    packet[6..8].copy_from_slice(&185u16.to_be_bytes()); // offset 1480
    let d = ethernet(&eth(MAC_B, MAC_A, 0x0800, &packet));
    assert_eq!(protocols(&d), ["frame", "eth", "ip", "data"]);
    assert!(
        d.summary
            .info
            .starts_with("Fragmented IP protocol (proto=UDP 17, off=1480")
    );
}

#[test]
fn tso_packets_with_zero_length_are_still_dissected() {
    let mut packet = ipv4(6, IP_A, IP_B, &tcp(1, 2, 0, 0, 0x10, &[], &[0; 10]));
    packet[2..4].copy_from_slice(&[0, 0]);
    let d = ethernet(&eth(MAC_B, MAC_A, 0x0800, &packet));
    assert_eq!(d.summary.protocol, "TCP");
    assert!(find(&d, "ip.len").display.contains("segmentation offload"));
}

#[test]
fn linux_cooked_captures() {
    let mut v2 = vec![0x08, 0x00, 0, 0, 0, 0, 0, 2, 0, 1, 4, 6];
    v2.extend_from_slice(&MAC_A);
    v2.extend_from_slice(&[0, 0]);
    v2.extend_from_slice(&ipv4(17, IP_A, IP_B, &udp(40000, 53, &[0; 12])));
    let d = dissect(LinkType::LINUX_SLL2, &v2, v2.len() as u32);
    // 12 zero bytes to port 53 form an empty DNS header.
    assert_eq!(protocols(&d), ["frame", "sll", "ip", "udp", "dns"]);
    assert_eq!(find(&d, "sll.ifindex").value, Value::UInt(2));
    assert_eq!(find(&d, "sll.pkttype").display, "Sent by us (4)");
    assert_eq!(find(&d, "sll.src").value, Value::Mac(MAC_A));
    assert_eq!(d.summary.source, "192.168.1.20");

    let mut v1 = vec![0, 0, 0, 1, 0, 6];
    v1.extend_from_slice(&MAC_B);
    v1.extend_from_slice(&[0, 0, 0x08, 0x06]);
    v1.extend_from_slice(&arp(2, MAC_B, IP_B, MAC_A, IP_A));
    let d = dissect(LinkType::LINUX_SLL, &v1, v1.len() as u32);
    assert_eq!(protocols(&d), ["frame", "sll", "arp"]);
    assert_eq!(d.summary.info, "1.1.1.1 is at 66:77:88:99:aa:bb");
}

#[test]
fn loopback_and_raw_ip() {
    let mut little = vec![2, 0, 0, 0];
    little.extend_from_slice(&ipv4(17, [127, 0, 0, 1], [127, 0, 0, 1], &udp(1, 2, &[])));
    let d = dissect(LinkType::NULL, &little, little.len() as u32);
    assert_eq!(protocols(&d), ["frame", "null", "ip", "udp"]);
    assert_eq!(find(&d, "null.family").display, "IPv4 (2)");

    let lo: Ipv6Addr = "::1".parse().unwrap();
    let mut big = vec![0, 0, 0, 24];
    big.extend_from_slice(&ipv6(17, lo, lo, &udp(1, 2, &[])));
    let d = dissect(LinkType::NULL, &big, big.len() as u32);
    assert_eq!(protocols(&d), ["frame", "null", "ipv6", "udp"]);

    let raw = ipv6(17, lo, lo, &udp(3, 4, &[]));
    let d = dissect(LinkType::RAW, &raw, raw.len() as u32);
    assert_eq!(protocols(&d), ["frame", "ipv6", "udp"]);
    assert_eq!(d.summary.info, "3 → 4 Len=0");
}

#[test]
fn ieee_8023_with_llc() {
    let mut llc = vec![0x42, 0x42, 0x03];
    llc.extend_from_slice(&[0; 35]);
    let frame = eth([0x01, 0x80, 0xc2, 0, 0, 0], MAC_A, llc.len() as u16, &llc);
    let d = ethernet(&frame);
    assert_eq!(protocols(&d), ["frame", "eth", "llc", "data"]);
    assert_eq!(d.summary.protocol, "STP");
}

#[test]
fn unknown_ethertypes_are_named_when_known() {
    let frame = eth([0x01, 0x80, 0xc2, 0, 0, 0x0e], MAC_A, 0x88cc, &[0; 20]);
    let d = ethernet(&frame);
    assert_eq!(d.summary.protocol, "LLDP");
    assert_eq!(protocols(&d), ["frame", "eth", "data"]);
}

#[test]
fn truncated_headers_are_marked_malformed() {
    let frame = tcp_syn_frame();
    let cut = &frame[..44]; // inside the TCP header
    let d = ethernet(cut);
    let tcp = d.layers.last().unwrap();
    assert_eq!(tcp.protocol, "tcp");
    assert!(tcp.malformed);
    assert_eq!(d.summary.info, "Truncated TCP header");
    assert_ranges_inside(&d, cut.len());

    let d = ethernet(&frame[..10]);
    assert!(d.layers[1].malformed);
}

#[test]
fn unsupported_link_types_show_data() {
    // LINKTYPE_USER0: whatever a private tool put there.
    let d = dissect(LinkType(147), &[0; 30], 30);
    assert_eq!(protocols(&d), ["frame", "data"]);
    assert_eq!(d.summary.protocol, "Unknown link type");
}

#[test]
fn serializes_without_typed_values() {
    let d = ethernet(&tcp_syn_frame());
    let json = serde_json::to_value(&d).unwrap();
    let field = &json["layers"][3]["fields"][0];
    assert_eq!(field["key"], "tcp.srcport");
    assert_eq!(field["display"], "49852");
    assert!(field.get("value").is_none());
    assert_eq!(json["summary"]["protocol"], "TCP");
}

/// Deterministic pseudo-random bytes (xorshift), no extra crate needed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn fixtures() -> Vec<(LinkType, Vec<u8>)> {
    use super::wlan_tests::{beacon, data_to_ap, protected_qos, radiotap_header};
    let v6: Ipv6Addr = "fe80::1".parse().unwrap();
    let mut ns = vec![0; 20];
    ns.extend_from_slice(&[1, 1, 1, 2, 3, 4, 5, 6, 3, 4]);
    let mut radio_beacon = radiotap_header(0x10);
    radio_beacon.extend(beacon(b"home"));
    radio_beacon.extend_from_slice(&[1, 2, 3, 4]);
    vec![
        (LinkType::IEEE802_11_RADIOTAP, radio_beacon),
        (LinkType::IEEE802_11, data_to_ap()),
        (LinkType::IEEE802_11, protected_qos()),
        (LinkType::ETHERNET, tcp_syn_frame()),
        (
            LinkType::ETHERNET,
            eth([0xff; 6], MAC_A, 0x0806, &arp(1, MAC_A, IP_A, [0; 6], IP_B)),
        ),
        (
            LinkType::ETHERNET,
            eth(MAC_B, MAC_A, 0x86dd, &ipv6(58, v6, v6, &icmp(135, 0, &ns))),
        ),
        (
            LinkType::ETHERNET,
            eth(
                MAC_B,
                MAC_A,
                0x0800,
                &ipv4(1, IP_A, IP_B, &icmp(8, 0, &[0; 8])),
            ),
        ),
        (
            LinkType::RAW,
            ipv6(
                0,
                v6,
                v6,
                &[17, 0, 1, 4, 0, 0, 0, 0, 0, 1, 0, 2, 0, 8, 0, 0],
            ),
        ),
    ]
}

#[test]
fn every_truncation_of_valid_packets_is_safe() {
    for (link, packet) in fixtures() {
        for len in 0..=packet.len() {
            let d = dissect(link, &packet[..len], packet.len() as u32);
            assert_ranges_inside(&d, len);
        }
    }
}

#[test]
fn random_and_mutated_bytes_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let links = [
        LinkType::ETHERNET,
        LinkType::LINUX_SLL,
        LinkType::LINUX_SLL2,
        LinkType::NULL,
        LinkType::RAW,
        LinkType::IEEE802_11,
        LinkType::IEEE802_11_RADIOTAP,
    ];
    for i in 0..6000 {
        let link = links[i % links.len()];
        let len = (rng.next() % 200) as usize;
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        assert_ranges_inside(&dissect(link, &data, len as u32), len);
    }
    // Flip a few bytes of valid packets to reach the deeper layers.
    for (link, packet) in fixtures() {
        for _ in 0..2000 {
            let mut data = packet.clone();
            for _ in 0..3 {
                let at = (rng.next() as usize) % data.len();
                data[at] = rng.next() as u8;
            }
            assert_ranges_inside(&dissect(link, &data, data.len() as u32), data.len());
        }
    }
}
