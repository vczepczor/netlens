//! SYN scan (extended mode): send only the first packet of the TCP
//! handshake. SYN-ACK = open, RST = closed, nothing = filtered. The
//! connection is never completed – the operating system answers the SYN-ACK
//! with a RST by itself, because no socket of ours expects it.
//!
//! Replies are matched by a per-scan "cookie": the sequence number of each
//! SYN is a keyed hash of the target address and port, and a reply counts
//! only when it acknowledges exactly that number + 1. Stray or spoofed
//! packets are ignored.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use specta::Type;
use tokio_util::sync::CancellationToken;

use super::connect::PortState;
use crate::diag::interfaces::NetInterface;
use crate::rawnet::arp::{self, ArpOptions};
use crate::rawnet::exchange::{ProbePlan, exchange};
use crate::rawnet::packet::{SynProbe, parse_tcp, tcp_flags, tcp_syn_frame};
use crate::rawnet::{Link, LinkInfo, MacAddr, RawError, link_for_target};

/// How open ports are found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ScanTechnique {
    /// Normal `connect()` – works without administrator rights.
    #[default]
    Connect,
    /// Raw SYN packets – extended mode only.
    Syn,
}

/// Which hosts can be SYN-scanned over one link, and which fall back to a
/// TCP connect scan (loopback, own addresses, VPN tunnels, other links).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynPlan {
    pub link: Option<LinkInfo>,
    pub raw_hosts: Vec<Ipv4Addr>,
    pub fallback_hosts: Vec<Ipv4Addr>,
}

pub fn plan(hosts: &[Ipv4Addr], interfaces: &[NetInterface]) -> SynPlan {
    let mut link: Option<LinkInfo> = None;
    let mut raw_hosts = Vec::new();
    let mut fallback_hosts = Vec::new();
    for &host in hosts {
        match (link_for_target(interfaces, host), &link) {
            (Ok(info), None) => {
                link = Some(info);
                raw_hosts.push(host);
            }
            (Ok(info), Some(chosen)) if info.source_ip == chosen.source_ip => raw_hosts.push(host),
            _ => fallback_hosts.push(host),
        }
    }
    SynPlan {
        link,
        raw_hosts,
        fallback_hosts,
    }
}

/// Per-scan secret for sequence-number cookies and the source port.
#[derive(Clone)]
pub struct SynKey {
    state: RandomState,
}

impl SynKey {
    pub fn new() -> Self {
        Self {
            state: RandomState::new(),
        }
    }

    fn cookie(&self, ip: Ipv4Addr, port: u16) -> u32 {
        (self.state.hash_one((u32::from(ip), port)) & 0xffff_ffff) as u32
    }

    /// Source port of all probes of this scan (40000–59999).
    pub fn source_port(&self) -> u16 {
        40_000 + (self.state.hash_one("source-port") % 20_000) as u16
    }

    fn ip_id(&self, ip: Ipv4Addr, port: u16) -> u16 {
        (self.state.hash_one((port, u32::from(ip))) & 0xffff) as u16
    }
}

impl Default for SynKey {
    fn default() -> Self {
        Self::new()
    }
}

/// BPF filter for the receiving handle: ARP (next-hop lookup) and TCP to
/// our probe port.
pub fn capture_filter(link: &LinkInfo, source_port: u16) -> String {
    format!(
        "arp or (tcp and dst host {} and dst port {source_port})",
        link.source_ip
    )
}

/// A port that answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynHit {
    pub addr: SocketAddr,
    pub state: PortState,
    pub rtt: Duration,
    /// Raw reply details, used for the OS guess.
    pub ttl: u8,
    pub window: u16,
    pub options: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SynOptions {
    pub rate_per_second: u32,
    /// Wait for late answers after the last probe of a round.
    pub timeout: Duration,
}

/// Run the SYN scan for `hosts` × `ports` on `link`. `on_hit` gets every
/// open or closed port once; `on_progress(done)` counts probes of the first
/// round (hosts that did not answer ARP count as done at once).
#[allow(clippy::too_many_arguments)]
pub async fn syn_scan(
    link: Link,
    info: &LinkInfo,
    key: &SynKey,
    hosts: &[Ipv4Addr],
    ports: &[u16],
    options: SynOptions,
    cancel: &CancellationToken,
    mut on_hit: impl FnMut(SynHit),
    mut on_progress: impl FnMut(u64),
) -> Result<bool, RawError> {
    // 1. MAC of every next hop (the host itself or the gateway).
    let mut hops: Vec<Ipv4Addr> = hosts.iter().filter_map(|h| info.next_hop(*h)).collect();
    hops.sort_unstable();
    hops.dedup();
    let resolved = arp::resolve(
        link,
        info,
        &hops,
        ArpOptions {
            rate_per_second: options.rate_per_second,
            linger: options.timeout.min(Duration::from_secs(1)),
            retry: true,
        },
        cancel,
        |_, _| {},
        |_, _| {},
    )
    .await?;
    if resolved.cancelled {
        return Ok(true);
    }
    let macs = resolved.found;
    let mut link = resolved.link;

    // 2. Probes in port-major order (spreads the load over hosts).
    let mut probes: Vec<(Ipv4Addr, u16, MacAddr)> = Vec::new();
    let mut unreachable: u64 = 0;
    for &port in ports {
        for &host in hosts {
            match info.next_hop(host).and_then(|hop| macs.get(&hop)) {
                Some(mac) => probes.push((host, port, *mac)),
                None => unreachable += 1,
            }
        }
    }
    on_progress(unreachable);

    let source_port = key.source_port();
    let wanted: HashSet<Ipv4Addr> = hosts.iter().copied().collect();
    let answered: Mutex<HashSet<(Ipv4Addr, u16)>> = Mutex::new(HashSet::new());
    let mut pending = probes;
    for round in 0..2 {
        if pending.is_empty() {
            break;
        }
        let frames: Vec<Vec<u8>> = pending
            .iter()
            .map(|&(ip, port, mac)| {
                tcp_syn_frame(&SynProbe {
                    src_mac: info.source_mac,
                    dst_mac: mac,
                    src_ip: info.source_ip,
                    dst_ip: ip,
                    src_port: source_port,
                    dst_port: port,
                    seq: key.cookie(ip, port),
                    ip_id: key.ip_id(ip, port),
                })
            })
            .collect();
        let sent_at: Mutex<HashMap<(Ipv4Addr, u16), Instant>> = Mutex::new(HashMap::new());
        let order: Vec<(Ipv4Addr, u16)> = pending.iter().map(|&(ip, port, _)| (ip, port)).collect();
        let parse_key = key.clone();
        let me = info.source_ip;
        let hosts_filter = wanted.clone();
        let result = exchange(
            link,
            ProbePlan {
                frames,
                rate_per_second: options.rate_per_second,
                linger: options.timeout,
            },
            cancel,
            move |frame| classify(frame, me, source_port, &hosts_filter, &parse_key),
            |(addr, state, ttl, window, options): Reply| {
                let IpAddr::V4(ip) = addr.ip() else {
                    return;
                };
                let first = answered
                    .lock()
                    .map(|mut a| a.insert((ip, addr.port())))
                    .unwrap_or(false);
                if !first {
                    return;
                }
                let rtt = sent_at
                    .lock()
                    .ok()
                    .and_then(|s| s.get(&(ip, addr.port())).map(Instant::elapsed))
                    .unwrap_or_default();
                on_hit(SynHit {
                    addr,
                    state,
                    rtt,
                    ttl,
                    window,
                    options,
                });
            },
            |n| {
                let index = usize::try_from(n).unwrap_or(usize::MAX).saturating_sub(1);
                if let (Some(probe), Ok(mut sent)) = (order.get(index), sent_at.lock()) {
                    sent.insert(*probe, Instant::now());
                }
                if round == 0 {
                    on_progress(unreachable + n);
                }
            },
        )
        .await?;
        link = result.link;
        if result.cancelled {
            return Ok(true);
        }
        // Silent ports get one more SYN (a lost packet is not "filtered").
        let done = answered.lock().map(|a| a.clone()).unwrap_or_default();
        pending.retain(|(ip, port, _)| !done.contains(&(*ip, *port)));
    }
    Ok(false)
}

type Reply = (SocketAddr, PortState, u8, u16, Vec<u8>);

/// A reply to one of our probes: right addresses and the expected cookie.
fn classify(
    frame: &[u8],
    me: Ipv4Addr,
    source_port: u16,
    hosts: &HashSet<Ipv4Addr>,
    key: &SynKey,
) -> Option<Reply> {
    let tcp = parse_tcp(frame)?;
    if tcp.dst_ip != me || tcp.dst_port != source_port || !hosts.contains(&tcp.src_ip) {
        return None;
    }
    if !tcp.has(tcp_flags::ACK) || tcp.ack != key.cookie(tcp.src_ip, tcp.src_port).wrapping_add(1) {
        return None;
    }
    let state = if tcp.has(tcp_flags::SYN) {
        PortState::Open
    } else if tcp.has(tcp_flags::RST) {
        PortState::Closed
    } else {
        return None;
    };
    Some((
        SocketAddr::new(IpAddr::V4(tcp.src_ip), tcp.src_port),
        state,
        tcp.ttl,
        tcp.window,
        tcp.options,
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::rawnet::arp::tests::{lan, mac_of};
    use crate::rawnet::mock::MockNetwork;
    use crate::rawnet::packet::{Arp, TcpFields, arp_reply, parse_arp, parse_tcp, tcp_reply_frame};
    use crate::rawnet::route::tests::iface;

    /// Simulated LAN: `alive` hosts answer ARP; `open` ports SYN-ACK,
    /// every other port of an alive host RSTs, except `silent` ports.
    pub(crate) fn lan_network(
        alive: &'static [&'static str],
        open: &'static [u16],
        silent: &'static [u16],
        ttl: u8,
    ) -> MockNetwork {
        MockNetwork::new(move |frame| {
            let is_alive =
                |ip: Ipv4Addr| alive.iter().any(|a| a.parse::<Ipv4Addr>().ok() == Some(ip));
            if let Some(req) = parse_arp(frame) {
                if req.operation == Arp::REQUEST && is_alive(req.target_ip) {
                    return vec![arp_reply(
                        mac_of(req.target_ip),
                        req.target_ip,
                        req.sender_mac,
                        req.sender_ip,
                    )];
                }
                return vec![];
            }
            let Some(syn) = parse_tcp(frame) else {
                return vec![];
            };
            if silent.contains(&syn.dst_port) {
                return vec![];
            }
            let flags = if open.contains(&syn.dst_port) {
                tcp_flags::SYN | tcp_flags::ACK
            } else {
                tcp_flags::RST | tcp_flags::ACK
            };
            vec![tcp_reply_frame(
                mac_of(syn.dst_ip),
                syn.src_mac,
                syn.dst_ip,
                syn.src_ip,
                ttl,
                TcpFields {
                    src_port: syn.dst_port,
                    dst_port: syn.src_port,
                    seq: 1000,
                    ack: syn.seq.wrapping_add(1),
                    flags,
                    window: 64_240,
                    options: &[2, 4, 5, 0xb4],
                },
            )]
        })
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn opts() -> SynOptions {
        SynOptions {
            rate_per_second: 10_000,
            timeout: Duration::from_millis(50),
        }
    }

    #[tokio::test]
    async fn finds_open_and_closed_ports() {
        let net = lan_network(&["192.168.1.5"], &[22, 80], &[], 64);
        let mut hits = Vec::new();
        let mut progress = 0;
        let cancelled = syn_scan(
            net.link(),
            &lan(),
            &SynKey::new(),
            &[ip("192.168.1.5"), ip("192.168.1.6")],
            &[22, 80, 443],
            opts(),
            &CancellationToken::new(),
            |h| hits.push(h),
            |n| progress = n,
        )
        .await
        .unwrap();
        assert!(!cancelled);
        hits.sort_by_key(|h| h.addr.port());
        let states: Vec<(u16, PortState)> = hits.iter().map(|h| (h.addr.port(), h.state)).collect();
        assert_eq!(
            states,
            [
                (22, PortState::Open),
                (80, PortState::Open),
                (443, PortState::Closed)
            ]
        );
        assert_eq!(hits[0].ttl, 64);
        // .6 never answered ARP: its 3 probes count as done without a SYN.
        assert_eq!(progress, 6);
        let syns = net.sent().iter().filter(|f| parse_tcp(f).is_some()).count();
        assert_eq!(syns, 3);
    }

    #[tokio::test]
    async fn silent_ports_are_retried_once_and_stay_unreported() {
        let net = lan_network(&["192.168.1.5"], &[22], &[8080], 64);
        let mut hits = Vec::new();
        syn_scan(
            net.link(),
            &lan(),
            &SynKey::new(),
            &[ip("192.168.1.5")],
            &[22, 8080],
            opts(),
            &CancellationToken::new(),
            |h| hits.push(h),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(hits.len(), 1);
        let to_8080 = net
            .sent()
            .iter()
            .filter_map(|f| parse_tcp(f))
            .filter(|t| t.dst_port == 8080)
            .count();
        assert_eq!(to_8080, 2, "first round + one retry");
    }

    #[tokio::test]
    async fn replies_with_a_wrong_cookie_are_ignored() {
        // Answers every SYN with a SYN-ACK that acknowledges the wrong number.
        let net = MockNetwork::new(|frame| {
            if let Some(req) = parse_arp(frame) {
                return vec![arp_reply(
                    mac_of(req.target_ip),
                    req.target_ip,
                    req.sender_mac,
                    req.sender_ip,
                )];
            }
            let Some(syn) = parse_tcp(frame) else {
                return vec![];
            };
            vec![tcp_reply_frame(
                mac_of(syn.dst_ip),
                syn.src_mac,
                syn.dst_ip,
                syn.src_ip,
                64,
                TcpFields {
                    src_port: syn.dst_port,
                    dst_port: syn.src_port,
                    seq: 1,
                    ack: syn.seq.wrapping_add(2),
                    flags: tcp_flags::SYN | tcp_flags::ACK,
                    window: 1,
                    options: &[],
                },
            )]
        });
        let mut hits = 0;
        syn_scan(
            net.link(),
            &lan(),
            &SynKey::new(),
            &[ip("192.168.1.5")],
            &[22],
            opts(),
            &CancellationToken::new(),
            |_| hits += 1,
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(hits, 0);
    }

    #[tokio::test]
    async fn off_link_hosts_go_through_the_gateway_mac() {
        let net = lan_network(&["192.168.1.1"], &[443], &[], 120);
        let mut hits = Vec::new();
        syn_scan(
            net.link(),
            &lan(),
            &SynKey::new(),
            &[ip("172.16.5.5")],
            &[443],
            opts(),
            &CancellationToken::new(),
            |h| hits.push(h),
            |_| {},
        )
        .await
        .unwrap();
        let syn = net.sent().iter().find_map(|f| parse_tcp(f)).unwrap();
        assert_eq!(syn.dst_ip, ip("172.16.5.5"));
        let frame_dst = crate::rawnet::packet::parse_ethernet(&net.sent()[net.sent().len() - 1])
            .unwrap()
            .dst;
        assert_eq!(frame_dst, mac_of(ip("192.168.1.1")));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].state, PortState::Open);
    }

    #[tokio::test]
    async fn cancellation_stops_before_any_syn() {
        let net = lan_network(&["192.168.1.5"], &[22], &[], 64);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let cancelled = syn_scan(
            net.link(),
            &lan(),
            &SynKey::new(),
            &[ip("192.168.1.5")],
            &[22],
            opts(),
            &cancel,
            |_| {},
            |_| {},
        )
        .await
        .unwrap();
        assert!(cancelled);
        assert!(net.sent().iter().all(|f| parse_tcp(f).is_none()));
    }

    #[test]
    fn plan_splits_raw_and_fallback_hosts() {
        let interfaces = [
            iface(
                "Wi-Fi",
                "192.168.1.20",
                24,
                Some("02:00:00:00:00:01"),
                Some("192.168.1.1"),
            ),
            iface("VPN", "10.8.0.2", 24, None, None),
        ];
        let plan = plan(
            &[
                ip("192.168.1.5"),
                ip("192.168.1.20"),
                ip("127.0.0.1"),
                ip("10.8.0.7"),
                ip("8.8.8.8"),
            ],
            &interfaces,
        );
        assert_eq!(
            plan.link.as_ref().map(|l| l.interface.as_str()),
            Some("Wi-Fi")
        );
        // 8.8.8.8 goes through the Wi-Fi gateway; 10.8.0.7 would need the
        // tunnel; own address and loopback are connect-scanned.
        assert_eq!(plan.raw_hosts, [ip("192.168.1.5"), ip("8.8.8.8")]);
        assert_eq!(
            plan.fallback_hosts,
            [ip("192.168.1.20"), ip("127.0.0.1"), ip("10.8.0.7")]
        );
    }

    #[test]
    fn cookies_depend_on_address_port_and_key() {
        let a = SynKey::new();
        let b = SynKey::new();
        assert_eq!(a.cookie(ip("10.0.0.1"), 22), a.cookie(ip("10.0.0.1"), 22));
        assert_ne!(a.cookie(ip("10.0.0.1"), 22), a.cookie(ip("10.0.0.1"), 23));
        assert_ne!(a.cookie(ip("10.0.0.1"), 22), b.cookie(ip("10.0.0.1"), 22));
        assert!((40_000..60_000).contains(&a.source_port()));
        let link = lan();
        assert_eq!(
            capture_filter(&link, 41_234),
            "arp or (tcp and dst host 192.168.1.10 and dst port 41234)"
        );
    }
}
