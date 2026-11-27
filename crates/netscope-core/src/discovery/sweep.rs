//! Ping sweep: probe every address of a range with bounded concurrency and a
//! rate limit.
//!
//! When ICMP is not available (Linux without `ping_group_range`), each
//! address gets one empty UDP datagram to the discard port (9) instead. It
//! gets no answer, but the OS must ARP-resolve the address to send it, so
//! live hosts show up in the neighbour table afterwards.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;

use crate::diag::DiagError;
use crate::platform::{self, EchoOutcome, EchoRequest, IcmpProber};

/// UDP "discard" service port used to trigger ARP resolution.
const DISCARD_PORT: u16 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepOptions {
    pub concurrency: u32,
    pub rate_per_second: u32,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepMethod {
    Icmp,
    /// ICMP unavailable: nudge the ARP cache with a UDP datagram.
    ArpNudge,
}

/// Pick ICMP if the OS allows it, otherwise the ARP nudge.
pub async fn select_method(prober: &Arc<dyn IcmpProber>) -> Result<SweepMethod, DiagError> {
    match platform::check_available(prober.clone(), false).await {
        Ok(()) => Ok(SweepMethod::Icmp),
        Err(DiagError::IcmpUnavailable(reason)) => {
            tracing::info!(%reason, "ICMP unavailable, sweep uses ARP nudge");
            Ok(SweepMethod::ArpNudge)
        }
        Err(other) => Err(other),
    }
}

/// Probe all `addresses`. `on_probe(ip, rtt, done)` is called for every
/// finished probe (`rtt` is `Some` when the host answered). Returns `true`
/// when the sweep was cancelled.
pub async fn ping_sweep(
    addresses: impl IntoIterator<Item = Ipv4Addr>,
    options: SweepOptions,
    method: SweepMethod,
    prober: Arc<dyn IcmpProber>,
    cancel: &CancellationToken,
    mut on_probe: impl FnMut(Ipv4Addr, Option<Duration>, u32),
) -> Result<bool, DiagError> {
    let semaphore = Arc::new(Semaphore::new(options.concurrency.max(1) as usize));
    let period = Duration::from_secs_f64(1.0 / f64::from(options.rate_per_second.max(1)));
    let mut ticker = interval(period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let udp = match method {
        SweepMethod::ArpNudge => Some(Arc::new(
            UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| DiagError::Io(e.to_string()))?,
        )),
        SweepMethod::Icmp => None,
    };

    let mut tasks: JoinSet<(Ipv4Addr, Option<Duration>)> = JoinSet::new();
    let mut done: u32 = 0;
    let mut cancelled = false;
    let mut handle = |result: Result<(Ipv4Addr, Option<Duration>), tokio::task::JoinError>| {
        if let Ok((ip, rtt)) = result {
            done += 1;
            on_probe(ip, rtt, done);
        }
    };

    for (seq, ip) in addresses.into_iter().enumerate() {
        while let Some(result) = tasks.try_join_next() {
            handle(result);
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => { cancelled = true; break; }
            _ = ticker.tick() => {}
        }
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => { cancelled = true; break; }
            permit = semaphore.clone().acquire_owned() => {
                permit.map_err(|e| DiagError::Io(e.to_string()))?
            }
        };

        let prober = prober.clone();
        let udp = udp.clone();
        let seq = u16::try_from(seq % usize::from(u16::MAX)).unwrap_or(0);
        tasks.spawn(async move {
            let _permit = permit;
            let rtt = match udp {
                Some(socket) => {
                    let _ = socket
                        .send_to(&[], SocketAddr::new(IpAddr::V4(ip), DISCARD_PORT))
                        .await;
                    None
                }
                None => {
                    let request = EchoRequest {
                        dest: IpAddr::V4(ip),
                        ttl: None,
                        timeout: options.timeout,
                        seq,
                    };
                    match platform::echo(prober, request).await {
                        Ok(EchoOutcome::Reply { from, rtt }) if from == IpAddr::V4(ip) => Some(rtt),
                        _ => None,
                    }
                }
            };
            (ip, rtt)
        });
    }

    if cancelled {
        tasks.abort_all();
    }
    while let Some(result) = tasks.join_next().await {
        handle(result);
    }
    // A short pause lets the OS finish ARP resolution of nudged addresses.
    if method == SweepMethod::ArpNudge && !cancelled {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(cancelled)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Answers for a fixed set of addresses and tracks peak concurrency.
    struct FakeNet {
        alive: HashSet<IpAddr>,
        in_flight: AtomicUsize,
        peak: AtomicUsize,
        seen: Mutex<Vec<IpAddr>>,
    }

    impl IcmpProber for FakeNet {
        fn check_available(&self, _ipv6: bool) -> Result<(), DiagError> {
            Ok(())
        }
        fn echo_blocking(&self, r: &EchoRequest) -> Result<EchoOutcome, DiagError> {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(5));
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.seen.lock().unwrap().push(r.dest);
            Ok(if self.alive.contains(&r.dest) {
                EchoOutcome::Reply {
                    from: r.dest,
                    rtt: Duration::from_millis(2),
                }
            } else {
                EchoOutcome::Timeout
            })
        }
    }

    fn fake(alive: &[&str]) -> Arc<FakeNet> {
        Arc::new(FakeNet {
            alive: alive.iter().map(|s| s.parse().unwrap()).collect(),
            in_flight: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
        })
    }

    fn addrs(n: u8) -> Vec<Ipv4Addr> {
        (1..=n).map(|i| Ipv4Addr::new(192, 168, 1, i)).collect()
    }

    #[tokio::test]
    async fn reports_alive_hosts_and_progress() {
        let net = fake(&["192.168.1.3", "192.168.1.7"]);
        let opts = SweepOptions {
            concurrency: 4,
            rate_per_second: 500,
            timeout: Duration::from_millis(200),
        };
        let mut alive = Vec::new();
        let mut last_done = 0;
        let cancelled = ping_sweep(
            addrs(10),
            opts,
            SweepMethod::Icmp,
            net.clone(),
            &CancellationToken::new(),
            |ip, rtt, done| {
                if rtt.is_some() {
                    alive.push(ip);
                }
                last_done = done;
            },
        )
        .await
        .unwrap();

        assert!(!cancelled);
        alive.sort();
        assert_eq!(
            alive,
            vec![Ipv4Addr::new(192, 168, 1, 3), Ipv4Addr::new(192, 168, 1, 7)]
        );
        assert_eq!(last_done, 10);
        assert_eq!(net.seen.lock().unwrap().len(), 10);
    }

    #[tokio::test]
    async fn respects_the_concurrency_limit() {
        let net = fake(&[]);
        let opts = SweepOptions {
            concurrency: 3,
            rate_per_second: 500,
            timeout: Duration::from_millis(200),
        };
        ping_sweep(
            addrs(30),
            opts,
            SweepMethod::Icmp,
            net.clone(),
            &CancellationToken::new(),
            |_, _, _| {},
        )
        .await
        .unwrap();
        assert!(
            net.peak.load(Ordering::SeqCst) <= 3,
            "peak {}",
            net.peak.load(Ordering::SeqCst)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limit_spaces_out_probes() {
        let net = fake(&[]);
        let opts = SweepOptions {
            concurrency: 50,
            rate_per_second: 10,
            timeout: Duration::from_millis(200),
        };
        let start = tokio::time::Instant::now();
        ping_sweep(
            addrs(11),
            opts,
            SweepMethod::Icmp,
            net,
            &CancellationToken::new(),
            |_, _, _| {},
        )
        .await
        .unwrap();
        // 11 probes at 10/s: the last one starts after ~1 s.
        assert!(
            start.elapsed() >= Duration::from_millis(990),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn cancellation_stops_the_sweep() {
        let net = fake(&[]);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let opts = SweepOptions {
            concurrency: 4,
            rate_per_second: 100,
            timeout: Duration::from_millis(200),
        };
        let cancelled = ping_sweep(
            addrs(200),
            opts,
            SweepMethod::Icmp,
            net.clone(),
            &cancel,
            |_, _, _| {},
        )
        .await
        .unwrap();
        assert!(cancelled);
        assert!(net.seen.lock().unwrap().len() < 200);
    }
}
