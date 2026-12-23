//! The UDP engine against mock servers on 127.0.0.1.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// Test protocol: request `id ++ "ping"`, answer `id ++ "pong"`.
fn ping(id: u16) -> Vec<u8> {
    let mut request = id.to_be_bytes().to_vec();
    request.extend_from_slice(b"ping");
    request
}

fn pong(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    if answer.get(..2) != Some(&id.to_be_bytes()[..]) || answer.get(2..) != Some(b"pong") {
        return false;
    }
    reply.banner = Some("pong".into());
    true
}

fn version(id: u16) -> Vec<u8> {
    let mut request = id.to_be_bytes().to_vec();
    request.extend_from_slice(b"version");
    request
}

fn version_answer(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    let Some(rest) = answer.strip_prefix(&id.to_be_bytes()[..]) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return false;
    };
    reply.version = Some(text.to_owned());
    reply.info.fact("test.version", text);
    true
}

static PING: UdpProbe = UdpProbe {
    port: 9,
    service: "ping",
    exchanges: &[Exchange {
        build: ping,
        parse: pong,
    }],
};

static PING_VERSION: UdpProbe = UdpProbe {
    port: 9,
    service: "ping",
    exchanges: &[
        Exchange {
            build: ping,
            parse: pong,
        },
        Exchange {
            build: version,
            parse: version_answer,
        },
    ],
};

#[derive(Clone, Copy)]
enum Behaviour {
    /// Answer every request properly.
    Pong,
    /// Send garbage and a wrong id first, then the real answer.
    StrayFirst,
    /// Read requests, never answer.
    Silent,
    /// Answer only the second copy of a request (the first is "lost").
    DropFirst,
}

/// A mock server; returns its address and a counter of received datagrams.
async fn server(behaviour: Behaviour) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let count = received.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let n = count.fetch_add(1, Ordering::SeqCst);
            let request = &buf[..len];
            let (id, body) = request.split_at(2.min(len));
            let mut answer = id.to_vec();
            if body == b"ping" {
                answer.extend_from_slice(b"pong");
            } else if body == b"version" {
                answer.extend_from_slice(b"1.2.3");
            }
            match behaviour {
                Behaviour::Pong => {}
                Behaviour::StrayFirst => {
                    let _ = socket.send_to(b"\xff\xffpong", peer).await;
                    let _ = socket.send_to(b"garbage", peer).await;
                }
                Behaviour::Silent => continue,
                Behaviour::DropFirst if n == 0 => continue,
                Behaviour::DropFirst => {}
            }
            let _ = socket.send_to(&answer, peer).await;
        }
    });
    (addr, received)
}

async fn closed_port() -> SocketAddr {
    // Bind and drop: nothing listens there afterwards.
    UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
}

fn opts(timeout_ms: u64, retries: u32) -> UdpOptions {
    UdpOptions {
        concurrency: 16,
        rate_per_second: 1_000,
        timeout: Duration::from_millis(timeout_ms),
        retries,
    }
}

#[tokio::test]
async fn open_port_answers_in_its_protocol() {
    let (addr, received) = server(Behaviour::Pong).await;
    let result = probe_one(addr, &PING, opts(2_000, 1)).await;
    assert_eq!(result.state, UdpState::Open);
    assert_eq!(result.reply.unwrap().banner.as_deref(), Some("pong"));
    assert_eq!(received.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn later_exchanges_add_details() {
    let (addr, received) = server(Behaviour::Pong).await;
    let result = probe_one(addr, &PING_VERSION, opts(2_000, 1)).await;
    let reply = result.reply.unwrap();
    assert_eq!(reply.banner.as_deref(), Some("pong"));
    assert_eq!(reply.version.as_deref(), Some("1.2.3"));
    assert_eq!(reply.info.facts[0].key, "test.version");
    assert_eq!(received.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn stray_datagrams_and_wrong_ids_are_ignored() {
    let (addr, _) = server(Behaviour::StrayFirst).await;
    let result = probe_one(addr, &PING, opts(2_000, 0)).await;
    assert_eq!(result.state, UdpState::Open);
}

#[tokio::test]
async fn silence_is_not_reported_as_open() {
    let (addr, received) = server(Behaviour::Silent).await;
    let result = probe_one(addr, &PING, opts(150, 1)).await;
    assert_eq!(result.state, UdpState::NoReply);
    assert!(result.reply.is_none());
    // The request was sent again once.
    assert_eq!(received.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_lost_request_is_retried() {
    let (addr, _) = server(Behaviour::DropFirst).await;
    assert_eq!(
        probe_one(addr, &PING, opts(200, 0)).await.state,
        UdpState::NoReply
    );
    let (addr, _) = server(Behaviour::DropFirst).await;
    assert_eq!(
        probe_one(addr, &PING, opts(200, 1)).await.state,
        UdpState::Open
    );
}

#[tokio::test]
async fn port_unreachable_means_closed() {
    let addr = closed_port().await;
    let result = probe_one(addr, &PING, opts(2_000, 1)).await;
    assert_eq!(result.state, UdpState::Closed);
}

#[tokio::test]
async fn scans_many_targets_and_reports_progress() {
    let (open, _) = server(Behaviour::Pong).await;
    let closed = closed_port().await;
    let mut states = Vec::new();
    let mut last = 0;
    let cancelled = udp_scan(
        [(open, &PING), (closed, &PING), (open, &PING_VERSION)],
        opts(2_000, 0),
        &CancellationToken::new(),
        |result, done| {
            states.push((result.addr == open, result.state));
            last = done;
        },
    )
    .await
    .unwrap();
    assert!(!cancelled);
    assert_eq!(last, 3);
    states.sort_by_key(|(is_open, _)| !*is_open);
    assert_eq!(
        states,
        [
            (true, UdpState::Open),
            (true, UdpState::Open),
            (false, UdpState::Closed)
        ]
    );
}

#[tokio::test]
async fn cancellation_stops_early() {
    let (addr, _) = server(Behaviour::Silent).await;
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut count = 0;
    let targets: Vec<_> = std::iter::repeat_n((addr, &PING), 500).collect();
    let cancelled = udp_scan(targets, opts(1_000, 0), &cancel, |_, _| count += 1)
        .await
        .unwrap();
    assert!(cancelled);
    assert!(count < 500);
}

#[test]
fn answered_probes_become_udp_services() {
    use crate::portscan::PortService;
    use crate::portscan::rules::Confidence;
    let dns = probe_for(53).unwrap();
    let mut reply = UdpReply {
        product: Some("dnsmasq".into()),
        version: Some("2.90".into()),
        banner: Some("dnsmasq-2.90".into()),
        ..UdpReply::default()
    };
    reply.info.dns_recursion = Some(true);
    let result = UdpResult {
        addr: "192.168.1.1:53".parse().unwrap(),
        probe: dns,
        state: UdpState::Open,
        rtt: Duration::from_millis(3),
        reply: Some(reply),
    };
    let service = PortService::from_udp(&result).unwrap();
    assert_eq!((service.port, service.protocol.as_str()), (53, "udp"));
    assert_eq!(service.service.name.as_deref(), Some("dns"));
    assert_eq!(service.service.confidence, Confidence::High);
    assert_eq!(service.udp.unwrap().dns_recursion, Some(true));

    let silent = UdpResult {
        state: UdpState::NoReply,
        reply: None,
        ..result
    };
    assert!(PortService::from_udp(&silent).is_none());
}
