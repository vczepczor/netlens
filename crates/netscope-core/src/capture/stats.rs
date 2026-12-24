//! Statistics over a capture: protocol hierarchy, conversations and
//! packets over time.

use std::collections::HashMap;

use serde::Serialize;
use specta::Type;

use super::dissect::{Field, Value, dissect};
use super::{LinkType, RawPacket};

/// Most points of the packets-over-time graph (the interval grows instead).
const MAX_IO_POINTS: usize = 3600;
/// Conversations returned per kind at most (the busiest).
const MAX_CONVERSATIONS: usize = 500;

#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CaptureStatistics {
    /// Root is `frame`: every packet.
    pub protocols: ProtocolNode,
    pub conversations: Vec<Conversation>,
    pub io: IoGraph,
    /// Seconds from the first to the last packet.
    pub duration: f64,
}

/// One protocol in the hierarchy, e.g. frame › eth › ip › tcp › tls.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolNode {
    pub protocol: String,
    pub packets: u32,
    /// Bytes on the wire of the packets containing this protocol.
    pub bytes: f64,
    pub children: Vec<ProtocolNode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ConversationKind {
    Ethernet,
    Ip,
    Tcp,
    Udp,
}

/// Traffic between two endpoints (order-independent: `a` sorts first).
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Conversation {
    pub kind: ConversationKind,
    /// `192.168.1.20`, `192.168.1.20:49852`, `[fe80::1]:546` or a MAC.
    pub a: String,
    pub b: String,
    pub packets_a_to_b: u32,
    pub bytes_a_to_b: f64,
    pub packets_b_to_a: u32,
    pub bytes_b_to_a: f64,
    /// Seconds since the first packet of the capture.
    pub start: f64,
    pub duration: f64,
}

/// Packets and bytes per time interval.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct IoGraph {
    /// Seconds per point (1 unless the capture is very long).
    pub interval: f64,
    pub points: Vec<IoPoint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct IoPoint {
    pub time: f64,
    pub packets: u32,
    pub bytes: f64,
}

impl ProtocolNode {
    fn new(protocol: &str) -> Self {
        Self {
            protocol: protocol.to_owned(),
            packets: 0,
            bytes: 0.0,
            children: Vec::new(),
        }
    }

    /// Count a packet along the path of its layers.
    fn add(&mut self, path: &[&str], bytes: f64) {
        self.packets += 1;
        self.bytes += bytes;
        let Some((first, rest)) = path.split_first() else {
            return;
        };
        let index = match self.children.iter().position(|c| c.protocol == *first) {
            Some(index) => index,
            None => {
                self.children.push(ProtocolNode::new(first));
                self.children.len() - 1
            }
        };
        self.children[index].add(rest, bytes);
    }

    fn sort(&mut self) {
        self.children.sort_by_key(|c| std::cmp::Reverse(c.packets));
        for child in &mut self.children {
            child.sort();
        }
    }
}

/// Endpoints of a packet for one conversation kind. `fields` are all
/// fields of its dissection.
fn endpoints(fields: &[&Field], kind: ConversationKind) -> Option<(String, String)> {
    let value = |key: &str| fields.iter().find(|f| f.key == key).map(|f| &f.value);
    let text = |v: &Value| v.to_string();
    let ips = || match (value("ip.src"), value("ip.dst")) {
        (Some(s), Some(d)) => Some((text(s), text(d))),
        _ => match (value("ipv6.src"), value("ipv6.dst")) {
            (Some(s), Some(d)) => Some((format!("[{}]", text(s)), format!("[{}]", text(d)))),
            _ => None,
        },
    };
    match kind {
        // Wi-Fi frames count by transmitter and receiver.
        ConversationKind::Ethernet => match (value("eth.src"), value("eth.dst")) {
            (Some(s), Some(d)) => Some((text(s), text(d))),
            _ => match (value("wlan.ta"), value("wlan.ra")) {
                (Some(s), Some(d)) => Some((text(s), text(d))),
                _ => None,
            },
        },
        ConversationKind::Ip => ips().map(|(s, d)| {
            (
                s.trim_matches(['[', ']']).to_owned(),
                d.trim_matches(['[', ']']).to_owned(),
            )
        }),
        ConversationKind::Tcp | ConversationKind::Udp => {
            let prefix = if kind == ConversationKind::Tcp {
                "tcp"
            } else {
                "udp"
            };
            let sport = value(&format!("{prefix}.srcport"))?;
            let dport = value(&format!("{prefix}.dstport"))?;
            let (s, d) = ips()?;
            Some((
                format!("{s}:{}", text(sport)),
                format!("{d}:{}", text(dport)),
            ))
        }
    }
}

/// Running totals of one conversation (see [`Conversation`]).
#[derive(Debug)]
struct ConversationAcc {
    packets_a_to_b: u32,
    bytes_a_to_b: f64,
    packets_b_to_a: u32,
    bytes_b_to_a: f64,
    start: f64,
    last: f64,
}

const KINDS: [ConversationKind; 4] = [
    ConversationKind::Ethernet,
    ConversationKind::Ip,
    ConversationKind::Tcp,
    ConversationKind::Udp,
];

/// Collects statistics packet by packet, so the caller can feed a large
/// capture in parts, let the recording continue in between and add only the
/// new packets next time.
#[derive(Debug)]
pub struct StatsCollector {
    link: LinkType,
    /// Packets added so far.
    count: usize,
    /// Time (µs) of the first packet.
    first: Option<i64>,
    /// Latest packet, seconds since the first one (packets of a file need
    /// not be in order).
    last: f64,
    root: ProtocolNode,
    /// Packets and bytes per second since the first packet.
    seconds: HashMap<u64, (u32, f64)>,
    conversations: HashMap<(ConversationKind, String, String), ConversationAcc>,
}

impl StatsCollector {
    pub fn new(link: LinkType) -> Self {
        Self {
            link,
            count: 0,
            first: None,
            last: 0.0,
            root: ProtocolNode::new("frame"),
            seconds: HashMap::new(),
            conversations: HashMap::new(),
        }
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn add(&mut self, packet: &RawPacket) {
        let d = dissect(self.link, &packet.data, packet.orig_len);
        let bytes = f64::from(packet.orig_len);
        let first = *self.first.get_or_insert(packet.ts_us);
        let time = packet.ts_us.saturating_sub(first).max(0) as f64 / 1_000_000.0;
        self.count += 1;
        self.last = self.last.max(time);

        let path: Vec<&str> = d.layers.iter().skip(1).map(|l| l.protocol).collect();
        self.root.add(&path, bytes);

        let second = self.seconds.entry(time as u64).or_default();
        second.0 += 1;
        second.1 += bytes;

        let fields = d.fields();
        for kind in KINDS {
            let Some((src, dst)) = endpoints(&fields, kind) else {
                continue;
            };
            let forward = src <= dst;
            let (a, b) = if forward { (src, dst) } else { (dst, src) };
            let acc = self
                .conversations
                .entry((kind, a, b))
                .or_insert(ConversationAcc {
                    packets_a_to_b: 0,
                    bytes_a_to_b: 0.0,
                    packets_b_to_a: 0,
                    bytes_b_to_a: 0.0,
                    start: time,
                    last: time,
                });
            if forward {
                acc.packets_a_to_b += 1;
                acc.bytes_a_to_b += bytes;
            } else {
                acc.packets_b_to_a += 1;
                acc.bytes_b_to_a += bytes;
            }
            acc.start = acc.start.min(time);
            acc.last = acc.last.max(time);
        }
    }

    /// Packets and bytes over time; long captures get wider intervals.
    fn io_graph(&self) -> IoGraph {
        // Whole seconds, so the counted seconds can be added up.
        let interval = (self.last / MAX_IO_POINTS as f64).ceil().max(1.0) as u64;
        let slots = self.seconds.keys().max().map_or(0, |s| s / interval + 1);
        let mut points: Vec<IoPoint> = (0..slots)
            .map(|i| IoPoint {
                time: (i * interval) as f64,
                packets: 0,
                bytes: 0.0,
            })
            .collect();
        for (second, (packets, bytes)) in &self.seconds {
            if let Some(point) = points.get_mut((second / interval) as usize) {
                point.packets += packets;
                point.bytes += bytes;
            }
        }
        IoGraph {
            interval: interval as f64,
            points,
        }
    }

    /// The statistics of all packets added so far.
    pub fn snapshot(&self) -> CaptureStatistics {
        let mut protocols = self.root.clone();
        protocols.sort();
        let mut list: Vec<Conversation> = self
            .conversations
            .iter()
            .map(|((kind, a, b), acc)| Conversation {
                kind: *kind,
                a: a.clone(),
                b: b.clone(),
                packets_a_to_b: acc.packets_a_to_b,
                bytes_a_to_b: acc.bytes_a_to_b,
                packets_b_to_a: acc.packets_b_to_a,
                bytes_b_to_a: acc.bytes_b_to_a,
                start: acc.start,
                duration: acc.last - acc.start,
            })
            .collect();
        list.sort_by(|x, y| {
            (x.kind as u8)
                .cmp(&(y.kind as u8))
                .then(
                    (y.bytes_a_to_b + y.bytes_b_to_a).total_cmp(&(x.bytes_a_to_b + x.bytes_b_to_a)),
                )
                // Equal traffic: a stable order between refreshes.
                .then_with(|| (&x.a, &x.b).cmp(&(&y.a, &y.b)))
        });
        let mut per_kind: HashMap<ConversationKind, usize> = HashMap::new();
        list.retain(|c| {
            let count = per_kind.entry(c.kind).or_default();
            *count += 1;
            *count <= MAX_CONVERSATIONS
        });

        CaptureStatistics {
            protocols,
            conversations: list,
            io: self.io_graph(),
            duration: self.last,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::dissect::build::*;

    fn statistics(link: LinkType, packets: &[RawPacket]) -> CaptureStatistics {
        let mut stats = StatsCollector::new(link);
        packets.iter().for_each(|p| stats.add(p));
        stats.snapshot()
    }

    fn packet(ts_us: i64, data: Vec<u8>) -> RawPacket {
        RawPacket {
            ts_us,
            orig_len: data.len() as u32,
            data,
        }
    }

    fn sample() -> Vec<RawPacket> {
        let syn = tcp_syn_frame();
        let reply = eth(
            MAC_A,
            MAC_B,
            0x0800,
            &ipv4(6, IP_B, IP_A, &tcp(443, 49852, 0, 1, 0x12, &[], &[])),
        );
        let dns = eth(
            MAC_B,
            MAC_A,
            0x0800,
            &ipv4(17, IP_A, IP_B, &udp(51000, 53, &[0; 12])),
        );
        let arp_frame = eth([0xff; 6], MAC_A, 0x0806, &arp(1, MAC_A, IP_A, [0; 6], IP_B));
        vec![
            packet(1_000_000, syn),
            packet(1_200_000, reply),
            packet(2_500_000, dns),
            packet(4_000_000, arp_frame),
        ]
    }

    #[test]
    fn wifi_conversations_use_transmitter_and_receiver() {
        use crate::capture::dissect::wlan_tests::{BSSID, data_to_ap};
        let stats = statistics(LinkType::IEEE802_11, &[packet(0, data_to_ap())]);
        let link = stats
            .conversations
            .iter()
            .find(|c| c.kind == ConversationKind::Ethernet)
            .expect("link-layer conversation");
        assert!([&link.a, &link.b].contains(&&crate::rawnet::MacAddr(BSSID).to_string()));
        let wlan = stats
            .protocols
            .children
            .iter()
            .find(|c| c.protocol == "wlan");
        assert_eq!(wlan.map(|c| c.packets), Some(1));
    }

    #[test]
    fn protocol_hierarchy() {
        let stats = statistics(LinkType::ETHERNET, &sample());
        let root = &stats.protocols;
        assert_eq!((root.protocol.as_str(), root.packets), ("frame", 4));
        let eth = &root.children[0];
        assert_eq!((eth.protocol.as_str(), eth.packets), ("eth", 4));
        let ip = eth.children.iter().find(|c| c.protocol == "ip").unwrap();
        assert_eq!(ip.packets, 3);
        // Sorted by packets: tcp (2) before udp (1).
        assert_eq!(ip.children[0].protocol, "tcp");
        assert_eq!(ip.children[1].protocol, "udp");
        assert_eq!(ip.children[1].children[0].protocol, "dns");
        assert_eq!(
            root.bytes,
            sample().iter().map(|p| f64::from(p.orig_len)).sum::<f64>()
        );
    }

    #[test]
    fn conversations_join_both_directions() {
        let stats = statistics(LinkType::ETHERNET, &sample());
        let tcp: Vec<&Conversation> = stats
            .conversations
            .iter()
            .filter(|c| c.kind == ConversationKind::Tcp)
            .collect();
        assert_eq!(tcp.len(), 1);
        let c = tcp[0];
        assert_eq!(
            (c.a.as_str(), c.b.as_str()),
            ("1.1.1.1:443", "192.168.1.20:49852")
        );
        assert_eq!((c.packets_a_to_b, c.packets_b_to_a), (1, 1));
        assert!((c.duration - 0.2).abs() < 1e-9);

        let ip: Vec<&Conversation> = stats
            .conversations
            .iter()
            .filter(|c| c.kind == ConversationKind::Ip)
            .collect();
        assert_eq!(ip.len(), 1);
        assert_eq!(ip[0].packets_a_to_b + ip[0].packets_b_to_a, 3);
        let eth = stats
            .conversations
            .iter()
            .filter(|c| c.kind == ConversationKind::Ethernet)
            .count();
        assert_eq!(eth, 2); // A<->B and A->broadcast
    }

    #[test]
    fn io_graph_per_second() {
        let stats = statistics(LinkType::ETHERNET, &sample());
        assert_eq!(stats.duration, 3.0);
        assert_eq!(stats.io.interval, 1.0);
        let counts: Vec<u32> = stats.io.points.iter().map(|p| p.packets).collect();
        assert_eq!(counts, [2, 1, 0, 1]);
    }

    #[test]
    fn long_captures_use_wider_intervals() {
        let packets = vec![
            packet(0, tcp_syn_frame()),
            packet(7_200_000_000, tcp_syn_frame()),
        ];
        let stats = statistics(LinkType::ETHERNET, &packets);
        assert_eq!(stats.io.interval, 2.0);
        assert!(stats.io.points.len() <= MAX_IO_POINTS + 1);
    }

    #[test]
    fn empty_capture() {
        let stats = statistics(LinkType::ETHERNET, &[]);
        assert_eq!(stats.protocols.packets, 0);
        assert!(stats.conversations.is_empty());
        assert!(stats.io.points.is_empty());
    }
}
