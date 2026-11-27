//! Ping: ICMP echo with automatic fallback to TCP connect ("TCP ping").

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use specta::Type;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use super::dns::Dns;
use super::{DiagError, LatencyStats, Target, duration_ms, stats};
use crate::platform::{self, EchoOutcome, EchoRequest, IcmpProber};
use crate::scope::{ScopeError, diagnostic as limits};
use crate::{CoreError, ErrorPayload};

/// TCP port used when ICMP is unavailable (HTTPS is open on most hosts).
pub const DEFAULT_TCP_PORT: u16 = 443;

/// How to probe the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PingMethod {
    /// ICMP when the OS allows it, otherwise TCP to port 443.
    Auto,
    Icmp,
    Tcp {
        port: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PingOptions {
    pub count: u32,
    pub interval_ms: u32,
    pub timeout_ms: u32,
    pub method: PingMethod,
}

impl Default for PingOptions {
    fn default() -> Self {
        Self {
            count: 4,
            interval_ms: 1000,
            timeout_ms: 2000,
            method: PingMethod::Auto,
        }
    }
}

impl PingOptions {
    /// Enforce the diagnostic limits from the scope guard.
    pub fn validate(&self) -> Result<(), ScopeError> {
        limits::check_range("count", self.count, &limits::PING_COUNT)?;
        limits::check_range("intervalMs", self.interval_ms, &limits::PING_INTERVAL_MS)?;
        limits::check_range("timeoutMs", self.timeout_ms, &limits::TIMEOUT_MS)?;
        if let PingMethod::Tcp { port } = self.method {
            limits::check_range("port", u32::from(port), &(1..=65_535))?;
        }
        Ok(())
    }
}

/// Probe method actually used for a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ProbeMethod {
    Icmp,
    Tcp,
}

/// Progress events streamed to the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum PingEvent {
    #[serde(rename_all = "camelCase")]
    Started {
        target: String,
        address: String,
        method: ProbeMethod,
        /// TCP port when `method` is `tcp`.
        port: Option<u16>,
    },
    #[serde(rename_all = "camelCase")]
    Reply { seq: u32, from: String, rtt_ms: f64 },
    #[serde(rename_all = "camelCase")]
    Timeout { seq: u32 },
    #[serde(rename_all = "camelCase")]
    Unreachable { seq: u32, from: Option<String> },
    #[serde(rename_all = "camelCase")]
    Finished {
        stats: LatencyStats,
        cancelled: bool,
    },
    /// The operation failed (e.g. the hostname could not be resolved).
    #[serde(rename_all = "camelCase")]
    Failed { error: ErrorPayload },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Icmp,
    Tcp(u16),
}

/// Resolve `target`, check scope and limits, then run the ping.
pub async fn ping_target(
    target: &Target,
    options: &PingOptions,
    dns: &Dns,
    prober: Arc<dyn IcmpProber>,
    cancel: &CancellationToken,
    emit: impl FnMut(PingEvent),
) -> Result<LatencyStats, CoreError> {
    options.validate()?;
    let dest = dns.resolve(target).await?;
    limits::check_host(&dest)?;
    Ok(run(&target.to_string(), dest, options, prober, cancel, emit).await?)
}

/// Ping an already resolved and validated address.
pub async fn run(
    label: &str,
    dest: IpAddr,
    options: &PingOptions,
    prober: Arc<dyn IcmpProber>,
    cancel: &CancellationToken,
    mut emit: impl FnMut(PingEvent),
) -> Result<LatencyStats, DiagError> {
    let method = select_method(dest, options.method, &prober).await?;
    emit(PingEvent::Started {
        target: label.to_owned(),
        address: dest.to_string(),
        method: match method {
            Method::Icmp => ProbeMethod::Icmp,
            Method::Tcp(_) => ProbeMethod::Tcp,
        },
        port: match method {
            Method::Icmp => None,
            Method::Tcp(port) => Some(port),
        },
    });

    let timeout = Duration::from_millis(u64::from(options.timeout_ms));
    let interval = Duration::from_millis(u64::from(options.interval_ms));
    let mut rtts = Vec::new();
    let mut sent = 0;
    let mut cancelled = false;

    for seq in 1..=options.count {
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => { cancelled = true; break; }
            outcome = probe(method, dest, seq, timeout, &prober) => outcome?,
        };
        sent += 1;

        match outcome {
            EchoOutcome::Reply { from, rtt } => {
                rtts.push(rtt);
                emit(PingEvent::Reply {
                    seq,
                    from: from.to_string(),
                    rtt_ms: duration_ms(rtt),
                });
            }
            EchoOutcome::Timeout => emit(PingEvent::Timeout { seq }),
            EchoOutcome::Unreachable { from } => emit(PingEvent::Unreachable {
                seq,
                from: from.map(|ip| ip.to_string()),
            }),
            EchoOutcome::TtlExpired { from, .. } => emit(PingEvent::Unreachable {
                seq,
                from: Some(from.to_string()),
            }),
        }

        if seq < options.count {
            tokio::select! {
                biased;
                () = cancel.cancelled() => { cancelled = true; break; }
                () = tokio::time::sleep(interval) => {}
            }
        }
    }

    let stats = stats::compute(sent, &rtts);
    emit(PingEvent::Finished {
        stats: stats.clone(),
        cancelled,
    });
    Ok(stats)
}

async fn select_method(
    dest: IpAddr,
    requested: PingMethod,
    prober: &Arc<dyn IcmpProber>,
) -> Result<Method, DiagError> {
    match requested {
        PingMethod::Tcp { port } => Ok(Method::Tcp(port)),
        PingMethod::Icmp => {
            platform::check_available(prober.clone(), dest.is_ipv6()).await?;
            Ok(Method::Icmp)
        }
        PingMethod::Auto => match platform::check_available(prober.clone(), dest.is_ipv6()).await {
            Ok(()) => Ok(Method::Icmp),
            Err(DiagError::IcmpUnavailable(reason)) => {
                tracing::info!(%reason, "ICMP unavailable, falling back to TCP ping");
                Ok(Method::Tcp(DEFAULT_TCP_PORT))
            }
            Err(other) => Err(other),
        },
    }
}

async fn probe(
    method: Method,
    dest: IpAddr,
    seq: u32,
    timeout: Duration,
    prober: &Arc<dyn IcmpProber>,
) -> Result<EchoOutcome, DiagError> {
    match method {
        Method::Icmp => {
            let request = EchoRequest {
                dest,
                ttl: None,
                timeout,
                seq: u16::try_from(seq).unwrap_or(u16::MAX),
            };
            platform::echo(prober.clone(), request).await
        }
        Method::Tcp(port) => Ok(tcp_probe(SocketAddr::new(dest, port), timeout).await),
    }
}

/// One TCP connect attempt. A refused connection still proves the host is up
/// (it answered with RST), so it counts as a reply.
pub async fn tcp_probe(addr: SocketAddr, timeout: Duration) -> EchoOutcome {
    let start = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => EchoOutcome::Reply {
            from: addr.ip(),
            rtt: start.elapsed(),
        },
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => EchoOutcome::Reply {
            from: addr.ip(),
            rtt: start.elapsed(),
        },
        Ok(Err(_)) => EchoOutcome::Unreachable { from: None },
        Err(_) => EchoOutcome::Timeout,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::net::TcpListener;

    use super::*;

    /// Fake ICMP: answers according to a script of outcomes.
    struct FakeIcmp {
        available: bool,
        outcomes: Mutex<Vec<EchoOutcome>>,
    }

    impl FakeIcmp {
        fn new(outcomes: Vec<EchoOutcome>) -> Arc<Self> {
            Arc::new(Self {
                available: true,
                outcomes: Mutex::new(outcomes.into_iter().rev().collect()),
            })
        }
    }

    impl IcmpProber for FakeIcmp {
        fn check_available(&self, _ipv6: bool) -> Result<(), DiagError> {
            if self.available {
                Ok(())
            } else {
                Err(DiagError::IcmpUnavailable("fake".into()))
            }
        }
        fn echo_blocking(&self, _request: &EchoRequest) -> Result<EchoOutcome, DiagError> {
            Ok(self
                .outcomes
                .lock()
                .unwrap()
                .pop()
                .unwrap_or(EchoOutcome::Timeout))
        }
    }

    fn fast(count: u32) -> PingOptions {
        PingOptions {
            count,
            interval_ms: 200,
            timeout_ms: 500,
            method: PingMethod::Auto,
        }
    }

    const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    #[tokio::test(start_paused = true)]
    async fn emits_events_and_stats_from_icmp_outcomes() {
        let reply = |ms| EchoOutcome::Reply {
            from: LOCAL,
            rtt: Duration::from_millis(ms),
        };
        let prober = FakeIcmp::new(vec![reply(10), EchoOutcome::Timeout, reply(30)]);
        let mut events = Vec::new();
        let stats = run(
            "localhost",
            LOCAL,
            &fast(3),
            prober,
            &CancellationToken::new(),
            |e| events.push(e),
        )
        .await
        .unwrap();

        assert!(matches!(
            events[0],
            PingEvent::Started {
                method: ProbeMethod::Icmp,
                ..
            }
        ));
        assert!(matches!(events[1], PingEvent::Reply { seq: 1, .. }));
        assert!(matches!(events[2], PingEvent::Timeout { seq: 2 }));
        assert!(matches!(events[3], PingEvent::Reply { seq: 3, .. }));
        assert!(matches!(
            events[4],
            PingEvent::Finished {
                cancelled: false,
                ..
            }
        ));
        assert_eq!(stats.sent, 3);
        assert_eq!(stats.received, 2);
        assert_eq!(stats.avg_ms, Some(20.0));
    }

    #[tokio::test]
    async fn auto_falls_back_to_tcp_when_icmp_unavailable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { while let Ok((_s, _)) = listener.accept().await {} });
        let prober: Arc<dyn IcmpProber> = Arc::new(FakeIcmp {
            available: false,
            outcomes: Mutex::new(Vec::new()),
        });
        let options = PingOptions {
            method: PingMethod::Tcp { port },
            ..fast(1)
        };
        let mut events = Vec::new();
        let stats = run(
            "localhost",
            LOCAL,
            &options,
            prober.clone(),
            &CancellationToken::new(),
            |e| events.push(e),
        )
        .await
        .unwrap();
        assert_eq!(stats.received, 1);
        assert!(matches!(
            events[0],
            PingEvent::Started { method: ProbeMethod::Tcp, port: Some(p), .. } if p == port
        ));

        // Auto picks TCP on the default port when ICMP is unavailable.
        let method = select_method(LOCAL, PingMethod::Auto, &prober)
            .await
            .unwrap();
        assert_eq!(method, Method::Tcp(DEFAULT_TCP_PORT));
    }

    #[tokio::test]
    async fn tcp_probe_counts_open_and_closed_ports_as_alive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        tokio::spawn(async move { while let Ok((_s, _)) = listener.accept().await {} });
        assert!(matches!(
            tcp_probe(open, Duration::from_secs(2)).await,
            EchoOutcome::Reply { .. }
        ));

        // Bind then drop to get a (very likely) closed port.
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(matches!(
            tcp_probe(closed, Duration::from_secs(5)).await,
            EchoOutcome::Reply { .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_stops_early_and_reports_partial_stats() {
        let prober = FakeIcmp::new(vec![]);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut events = Vec::new();
        let stats = run("x", LOCAL, &fast(100), prober, &cancel, |e| events.push(e))
            .await
            .unwrap();
        assert_eq!(stats.sent, 0);
        assert!(matches!(
            events.last(),
            Some(PingEvent::Finished {
                cancelled: true,
                ..
            })
        ));
    }

    #[test]
    fn options_are_validated_against_limits() {
        assert!(PingOptions::default().validate().is_ok());
        assert!(
            PingOptions {
                count: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            PingOptions {
                interval_ms: 10,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            PingOptions {
                timeout_ms: 60_000,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            PingOptions {
                method: PingMethod::Tcp { port: 0 },
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}
