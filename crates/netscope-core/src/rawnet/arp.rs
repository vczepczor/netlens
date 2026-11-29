//! ARP over raw frames: ask "who has 192.168.1.x?" for many addresses and
//! collect the answers. Used by the ARP sweep (device discovery) and by the
//! SYN scan (MAC of the target or gateway).
//!
//! ARP only works on the local segment, so every address must be on the
//! link (see [`LinkInfo::is_on_link`]).

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use super::exchange::{ProbePlan, exchange};
use super::link::Link;
use super::packet::{Arp, MacAddr, arp_request, parse_arp};
use super::route::LinkInfo;
use super::{LinkOpener, RawError};

/// BPF filter for the receiving handle.
pub const ARP_FILTER: &str = "arp";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpOptions {
    pub rate_per_second: u32,
    /// How long to wait for late answers after the last request.
    pub linger: Duration,
    /// Ask addresses that did not answer once more.
    pub retry: bool,
}

/// Resolve `targets` on `link`. `on_found(ip, mac)` is called once per
/// answering address, `on_sent(n, total)` with the requests sent so far.
/// Returns the found addresses and whether it was cancelled.
pub async fn resolve(
    opener: Arc<dyn LinkOpener>,
    info: &LinkInfo,
    targets: &[Ipv4Addr],
    options: ArpOptions,
    cancel: &CancellationToken,
    mut on_found: impl FnMut(Ipv4Addr, MacAddr),
    mut on_sent: impl FnMut(u64, u64),
) -> Result<(HashMap<Ipv4Addr, MacAddr>, bool), RawError> {
    let wanted: HashSet<Ipv4Addr> = targets
        .iter()
        .copied()
        .filter(|ip| info.is_on_link(*ip))
        .collect();
    if wanted.len() != targets.len() {
        let off_link = targets.iter().find(|ip| !wanted.contains(ip)).copied();
        return Err(RawError::NoRoute(off_link.unwrap_or(Ipv4Addr::UNSPECIFIED)));
    }
    let mut found: HashMap<Ipv4Addr, MacAddr> = HashMap::new();
    if targets.is_empty() {
        return Ok((found, false));
    }
    let link = open_link(opener, info, ARP_FILTER).await?;
    let rounds = if options.retry { 2 } else { 1 };
    let total = targets.len() as u64 * rounds;
    let mut link = Some(link);
    let mut sent_before = 0u64;
    let mut cancelled = false;
    for round in 0..rounds {
        let pending: Vec<Ipv4Addr> = targets
            .iter()
            .copied()
            .filter(|ip| !found.contains_key(ip))
            .collect();
        if pending.is_empty() || cancelled {
            break;
        }
        let frames = pending
            .iter()
            .map(|ip| arp_request(info.source_mac, info.source_ip, *ip))
            .collect();
        let me = info.source_ip;
        let filter = wanted.clone();
        let Some(current) = link.take() else { break };
        let result = exchange(
            current,
            ProbePlan {
                frames,
                rate_per_second: options.rate_per_second,
                linger: options.linger,
            },
            cancel,
            move |frame| {
                let arp = parse_arp(frame)?;
                (arp.operation == Arp::REPLY
                    && arp.target_ip == me
                    && filter.contains(&arp.sender_ip)
                    && arp.sender_mac.is_unicast())
                .then_some((arp.sender_ip, arp.sender_mac))
            },
            |(ip, mac)| {
                if let std::collections::hash_map::Entry::Vacant(slot) = found.entry(ip) {
                    slot.insert(mac);
                    on_found(ip, mac);
                }
            },
            |n| on_sent(sent_before + n, total),
        )
        .await?;
        sent_before += pending.len() as u64;
        cancelled = result.cancelled;
        link = Some(result.link);
        if round + 1 == rounds {
            on_sent(total, total);
        }
    }
    Ok((found, cancelled))
}

/// Open a link off the async runtime (listing and opening pcap devices
/// blocks for a moment).
pub async fn open_link(
    opener: Arc<dyn LinkOpener>,
    info: &LinkInfo,
    filter: &str,
) -> Result<Link, RawError> {
    let info = info.clone();
    let filter = filter.to_owned();
    tokio::task::spawn_blocking(move || opener.open(&info, &filter))
        .await
        .map_err(|e| RawError::Io(format!("open task failed: {e}")))?
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ipnet::Ipv4Net;

    use super::*;
    use crate::rawnet::mock::{MockNetwork, UnavailableOpener};
    use crate::rawnet::packet::arp_reply;

    pub(crate) fn lan() -> LinkInfo {
        LinkInfo {
            interface: "Ethernet".into(),
            source_ip: "192.168.1.10".parse().unwrap(),
            source_mac: MacAddr([2, 0, 0, 0, 0, 0x10]),
            network: "192.168.1.0/24".parse::<Ipv4Net>().unwrap(),
            gateway: Some("192.168.1.1".parse().unwrap()),
        }
    }

    pub(crate) fn mac_of(ip: Ipv4Addr) -> MacAddr {
        MacAddr([2, 0, 0, 0, 1, ip.octets()[3]])
    }

    /// Hosts in `alive` answer ARP requests for their address.
    pub(crate) fn arp_network(alive: &'static [&'static str]) -> MockNetwork {
        MockNetwork::new(move |frame| {
            let Some(req) = parse_arp(frame) else {
                return vec![];
            };
            let ip = req.target_ip;
            if req.operation == Arp::REQUEST
                && alive.iter().any(|a| a.parse::<Ipv4Addr>().ok() == Some(ip))
            {
                vec![arp_reply(mac_of(ip), ip, req.sender_mac, req.sender_ip)]
            } else {
                vec![]
            }
        })
    }

    fn options() -> ArpOptions {
        ArpOptions {
            rate_per_second: 10_000,
            linger: Duration::from_millis(50),
            retry: false,
        }
    }

    fn ips(list: &[&str]) -> Vec<Ipv4Addr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[tokio::test]
    async fn finds_answering_hosts_only() {
        let net = arp_network(&["192.168.1.1", "192.168.1.50"]);
        let targets = ips(&["192.168.1.1", "192.168.1.2", "192.168.1.50"]);
        let mut events = Vec::new();
        let (found, cancelled) = resolve(
            Arc::new(net.clone()),
            &lan(),
            &targets,
            options(),
            &CancellationToken::new(),
            |ip, mac| events.push((ip, mac)),
            |_, _| {},
        )
        .await
        .unwrap();
        assert!(!cancelled);
        assert_eq!(found.len(), 2);
        assert_eq!(
            found[&ips(&["192.168.1.50"])[0]],
            mac_of(ips(&["192.168.1.50"])[0])
        );
        assert_eq!(events.len(), 2);
        assert_eq!(net.filters(), vec![ARP_FILTER.to_owned()]);
    }

    #[tokio::test]
    async fn retry_asks_only_silent_hosts_again() {
        let net = arp_network(&["192.168.1.1"]);
        let targets = ips(&["192.168.1.1", "192.168.1.2"]);
        let mut last = (0, 0);
        resolve(
            Arc::new(net.clone()),
            &lan(),
            &targets,
            ArpOptions {
                retry: true,
                ..options()
            },
            &CancellationToken::new(),
            |_, _| {},
            |n, t| last = (n, t),
        )
        .await
        .unwrap();
        // 2 requests in round one, 1 in round two.
        assert_eq!(net.sent().len(), 3);
        assert_eq!(last, (4, 4));
    }

    #[tokio::test]
    async fn ignores_spoofed_and_unrelated_replies() {
        let me = lan();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let net = MockNetwork::new(move |frame| {
            counter.fetch_add(1, Ordering::Relaxed);
            let Some(req) = parse_arp(frame) else {
                return vec![];
            };
            vec![
                // Reply for an address we did not ask about.
                arp_reply(
                    MacAddr([2, 9, 9, 9, 9, 9]),
                    "192.168.1.99".parse().unwrap(),
                    req.sender_mac,
                    req.sender_ip,
                ),
                // Reply addressed to someone else.
                arp_reply(
                    MacAddr([2, 8, 8, 8, 8, 8]),
                    req.target_ip,
                    req.sender_mac,
                    "192.168.1.77".parse().unwrap(),
                ),
                // Broadcast "MAC" in a reply.
                arp_reply(
                    MacAddr::BROADCAST,
                    req.target_ip,
                    req.sender_mac,
                    req.sender_ip,
                ),
            ]
        });
        let (found, _) = resolve(
            Arc::new(net.clone()),
            &me,
            &ips(&["192.168.1.5"]),
            options(),
            &CancellationToken::new(),
            |_, _| {},
            |_, _| {},
        )
        .await
        .unwrap();
        assert!(found.is_empty());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn off_link_targets_are_rejected() {
        let net = arp_network(&[]);
        let err = resolve(
            Arc::new(net.clone()),
            &lan(),
            &ips(&["10.0.0.1"]),
            options(),
            &CancellationToken::new(),
            |_, _| {},
            |_, _| {},
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "raw.no_route");
        assert!(net.sent().is_empty());
    }

    #[tokio::test]
    async fn missing_capture_library_is_an_error() {
        let err = resolve(
            Arc::new(UnavailableOpener),
            &lan(),
            &ips(&["192.168.1.1"]),
            options(),
            &CancellationToken::new(),
            |_, _| {},
            |_, _| {},
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "raw.unavailable");
    }
}
