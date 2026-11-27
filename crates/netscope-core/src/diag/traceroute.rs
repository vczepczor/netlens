//! Traceroute: ICMP echo with increasing TTL. Each router that drops the
//! packet answers "time exceeded", revealing one hop of the path.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use specta::Type;
use tokio_util::sync::CancellationToken;

use super::dns::Dns;
use super::{DiagError, Target, duration_ms};
use crate::platform::{self, EchoOutcome, EchoRequest, IcmpProber};
use crate::scope::{ScopeError, diagnostic as limits};
use crate::{CoreError, ErrorPayload};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct TracerouteOptions {
    pub max_hops: u32,
    pub timeout_ms: u32,
    pub probes_per_hop: u32,
    /// Look up hostnames (PTR) of the hops.
    pub resolve_hostnames: bool,
}

impl Default for TracerouteOptions {
    fn default() -> Self {
        Self {
            max_hops: 30,
            timeout_ms: 2000,
            probes_per_hop: 3,
            resolve_hostnames: true,
        }
    }
}

impl TracerouteOptions {
    pub fn validate(&self) -> Result<(), ScopeError> {
        limits::check_range("maxHops", self.max_hops, &limits::MAX_HOPS)?;
        limits::check_range("timeoutMs", self.timeout_ms, &limits::TIMEOUT_MS)?;
        limits::check_range("probesPerHop", self.probes_per_hop, &limits::PROBES_PER_HOP)?;
        Ok(())
    }
}

/// One line of the traceroute output.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct TraceHop {
    pub ttl: u32,
    /// Router that answered (`None` = no answer, shown as `*`).
    pub address: Option<String>,
    pub hostname: Option<String>,
    /// Round-trip time per probe; `None` = that probe timed out.
    pub rtts_ms: Vec<Option<f64>>,
    /// The destination itself answered at this hop.
    pub is_destination: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum TraceEvent {
    #[serde(rename_all = "camelCase")]
    Started {
        target: String,
        address: String,
        max_hops: u32,
    },
    #[serde(rename_all = "camelCase")]
    Hop { hop: TraceHop },
    #[serde(rename_all = "camelCase")]
    Finished { reached: bool, cancelled: bool },
    /// The operation failed (e.g. the hostname could not be resolved).
    #[serde(rename_all = "camelCase")]
    Failed { error: ErrorPayload },
}

/// Resolve `target`, check scope and limits, then trace the route.
pub async fn trace_target(
    target: &Target,
    options: &TracerouteOptions,
    dns: &Dns,
    prober: Arc<dyn IcmpProber>,
    cancel: &CancellationToken,
    emit: impl FnMut(TraceEvent),
) -> Result<bool, CoreError> {
    options.validate()?;
    let dest = dns.resolve(target).await?;
    limits::check_host(&dest)?;
    let reverse = options.resolve_hostnames.then_some(dns);
    Ok(run(
        &target.to_string(),
        dest,
        options,
        prober,
        reverse,
        cancel,
        emit,
    )
    .await?)
}

/// Trace the route to an already resolved and validated address.
/// Returns whether the destination was reached.
pub async fn run(
    label: &str,
    dest: IpAddr,
    options: &TracerouteOptions,
    prober: Arc<dyn IcmpProber>,
    reverse_dns: Option<&Dns>,
    cancel: &CancellationToken,
    mut emit: impl FnMut(TraceEvent),
) -> Result<bool, DiagError> {
    if dest.is_ipv6() {
        return Err(DiagError::Ipv6Unsupported("traceroute"));
    }
    platform::check_available(prober.clone(), false).await?;

    emit(TraceEvent::Started {
        target: label.to_owned(),
        address: dest.to_string(),
        max_hops: options.max_hops,
    });

    let timeout = Duration::from_millis(u64::from(options.timeout_ms));
    let mut reached = false;
    let mut cancelled = false;
    let mut seq: u16 = 0;

    'hops: for ttl in 1..=options.max_hops {
        let mut address: Option<IpAddr> = None;
        let mut rtts = Vec::new();
        let mut is_destination = false;

        for _ in 0..options.probes_per_hop {
            seq = seq.wrapping_add(1);
            let request = EchoRequest {
                dest,
                ttl: Some(u8::try_from(ttl).unwrap_or(u8::MAX)),
                timeout,
                seq,
            };
            let outcome = tokio::select! {
                biased;
                () = cancel.cancelled() => { cancelled = true; break 'hops; }
                outcome = platform::echo(prober.clone(), request) => outcome?,
            };
            match outcome {
                EchoOutcome::Reply { from, rtt } => {
                    address.get_or_insert(from);
                    rtts.push(Some(duration_ms(rtt)));
                    is_destination = true;
                }
                EchoOutcome::TtlExpired { from, rtt } => {
                    address.get_or_insert(from);
                    rtts.push(Some(duration_ms(rtt)));
                }
                EchoOutcome::Unreachable { from } => {
                    if let Some(from) = from {
                        address.get_or_insert(from);
                    }
                    rtts.push(None);
                }
                EchoOutcome::Timeout => rtts.push(None),
            }
        }

        let hostname = match (reverse_dns, address) {
            (Some(dns), Some(ip)) => tokio::select! {
                biased;
                () = cancel.cancelled() => None,
                name = dns.reverse(ip) => name,
            },
            _ => None,
        };

        emit(TraceEvent::Hop {
            hop: TraceHop {
                ttl,
                address: address.map(|ip| ip.to_string()),
                hostname,
                rtts_ms: rtts,
                is_destination,
            },
        });

        if is_destination {
            reached = true;
            break;
        }
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
    }

    emit(TraceEvent::Finished { reached, cancelled });
    Ok(reached)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    /// Fake network: routers 10.0.0.1 and 10.0.0.2, destination at hop 3;
    /// hop 2 drops one probe.
    struct FakePath;

    impl IcmpProber for FakePath {
        fn check_available(&self, _ipv6: bool) -> Result<(), DiagError> {
            Ok(())
        }
        fn echo_blocking(&self, r: &EchoRequest) -> Result<EchoOutcome, DiagError> {
            let rtt = Duration::from_millis(u64::from(r.ttl.unwrap_or(0)) * 10);
            Ok(match r.ttl {
                Some(1) => EchoOutcome::TtlExpired {
                    from: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    rtt,
                },
                Some(2) if r.seq.is_multiple_of(3) => EchoOutcome::Timeout,
                Some(2) => EchoOutcome::TtlExpired {
                    from: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    rtt,
                },
                _ => EchoOutcome::Reply { from: r.dest, rtt },
            })
        }
    }

    const DEST: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    #[tokio::test]
    async fn traces_hops_until_destination() {
        let mut events = Vec::new();
        let reached = run(
            "example",
            DEST,
            &TracerouteOptions {
                resolve_hostnames: false,
                ..Default::default()
            },
            Arc::new(FakePath),
            None,
            &CancellationToken::new(),
            |e| events.push(e),
        )
        .await
        .unwrap();

        assert!(reached);
        let hops: Vec<&TraceHop> = events
            .iter()
            .filter_map(|e| match e {
                TraceEvent::Hop { hop } => Some(hop),
                _ => None,
            })
            .collect();
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].address.as_deref(), Some("10.0.0.1"));
        assert_eq!(hops[1].rtts_ms.iter().filter(|r| r.is_none()).count(), 1);
        assert!(hops[2].is_destination);
        assert_eq!(hops[2].address.as_deref(), Some("192.0.2.1"));
        assert!(matches!(
            events.last(),
            Some(TraceEvent::Finished {
                reached: true,
                cancelled: false
            })
        ));
    }

    #[tokio::test]
    async fn cancelled_trace_reports_cancelled() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut events = Vec::new();
        let reached = run(
            "x",
            DEST,
            &TracerouteOptions::default(),
            Arc::new(FakePath),
            None,
            &cancel,
            |e| events.push(e),
        )
        .await
        .unwrap();
        assert!(!reached);
        assert!(matches!(
            events.last(),
            Some(TraceEvent::Finished {
                cancelled: true,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn ipv6_is_rejected_for_now() {
        let err = run(
            "v6",
            "2001:db8::1".parse().unwrap(),
            &TracerouteOptions::default(),
            Arc::new(FakePath),
            None,
            &CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(err, DiagError::Ipv6Unsupported("traceroute"));
    }

    /// Real traceroute to localhost: one hop, the destination itself.
    #[tokio::test]
    async fn real_trace_to_localhost() {
        let mut events = Vec::new();
        let result = run(
            "localhost",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &TracerouteOptions {
                max_hops: 3,
                resolve_hostnames: false,
                probes_per_hop: 1,
                timeout_ms: 1000,
            },
            platform::default_prober(),
            None,
            &CancellationToken::new(),
            |e| events.push(e),
        )
        .await;
        match result {
            Ok(reached) => assert!(reached, "events: {events:?}"),
            Err(DiagError::IcmpUnavailable(reason)) => {
                eprintln!("ICMP unavailable, skipping: {reason}")
            }
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn options_are_validated() {
        assert!(TracerouteOptions::default().validate().is_ok());
        assert!(
            TracerouteOptions {
                max_hops: 64,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            TracerouteOptions {
                probes_per_hop: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}
