//! Discovery orchestrator: scope check → audit → sweep → neighbour table →
//! name/service sources → vendor lookup → save. Streams progress events.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use specta::Type;
use tokio_util::sync::CancellationToken;

use super::arp_sweep::{self, ArpSweepPlan};
use super::sources::NameSources;
use super::sweep::{self, SweepOptions};
use super::{DiscoverySource, Host, HostBook, oui};
use crate::diag::interfaces::NetInterface;
use crate::diag::{DiagError, duration_ms};
use crate::platform::{IcmpProber, NeighborTable};
use crate::rawnet::arp::{self, ARP_FILTER, ArpOptions};
use crate::rawnet::{Link, LinkOpener, PcapOpener, open_link};
use crate::scope::{ScanTarget, ScopeDecision, ScopeError, ScopeGuard, scan as limits};
use crate::store::{ScanStatus, Store};
use crate::{CoreError, ErrorPayload, PrivilegeMode};

pub const SCAN_KIND: &str = "discovery";

/// Which discovery methods to use and how fast to probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryOptions {
    pub ping: bool,
    pub arp: bool,
    pub mdns: bool,
    pub ssdp: bool,
    pub netbios: bool,
    pub reverse_dns: bool,
    /// Raw ARP request to every address (extended mode, local subnet only).
    #[serde(default)]
    pub arp_sweep: bool,
    pub concurrency: u32,
    pub rate_per_second: u32,
    pub timeout_ms: u32,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            ping: true,
            arp: true,
            mdns: true,
            ssdp: true,
            netbios: true,
            reverse_dns: true,
            arp_sweep: false,
            concurrency: limits::DEFAULT_CONCURRENCY,
            rate_per_second: limits::DEFAULT_RATE_PER_SECOND,
            timeout_ms: limits::DEFAULT_TIMEOUT_MS,
        }
    }
}

impl DiscoveryOptions {
    pub fn validate(&self) -> Result<(), ScopeError> {
        use crate::scope::diagnostic::check_range;
        check_range("concurrency", self.concurrency, &limits::CONCURRENCY)?;
        check_range(
            "ratePerSecond",
            self.rate_per_second,
            &limits::RATE_PER_SECOND,
        )?;
        check_range("timeoutMs", self.timeout_ms, &limits::TIMEOUT_MS)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum DiscoveryPhase {
    /// Raw ARP requests (extended mode).
    ArpSweep,
    Sweep,
    Neighbors,
    Mdns,
    Ssdp,
    Netbios,
    ReverseDns,
    Saving,
}

#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum DiscoveryEvent {
    #[serde(rename_all = "camelCase")]
    Started {
        scan_id: u32,
        target: String,
        total: u32,
    },
    #[serde(rename_all = "camelCase")]
    Progress {
        phase: DiscoveryPhase,
        done: u32,
        total: u32,
    },
    /// A host was found or its information changed (replace by `ip`).
    #[serde(rename_all = "camelCase")]
    Host { host: Host },
    #[serde(rename_all = "camelCase")]
    Finished {
        scan_id: u32,
        host_count: u32,
        cancelled: bool,
    },
    #[serde(rename_all = "camelCase")]
    Failed { error: ErrorPayload },
}

/// Everything discovery needs from the outside world (injectable for tests).
#[derive(Clone)]
pub struct DiscoveryContext {
    pub prober: Arc<dyn IcmpProber>,
    pub neighbors: Arc<dyn NeighborTable>,
    pub store: Store,
    /// This computer's interfaces (own addresses and MACs).
    pub interfaces: Vec<NetInterface>,
    /// Name/service sources (mDNS, SSDP, NetBIOS, reverse DNS).
    pub sources: Arc<dyn NameSources>,
    /// Raw packet links for the ARP sweep (pcap; simulated in tests).
    pub raw: Arc<dyn LinkOpener>,
}

impl DiscoveryContext {
    /// Context with this computer's interfaces and the real network name
    /// sources, for scanning `target`.
    pub async fn for_target(
        prober: Arc<dyn IcmpProber>,
        neighbors: Arc<dyn NeighborTable>,
        store: Store,
        target: &ScanTarget,
    ) -> Result<Self, CoreError> {
        // Reading interfaces calls blocking OS APIs.
        let interfaces = tokio::task::spawn_blocking(crate::diag::interfaces::list_interfaces)
            .await
            .map_err(|e| DiagError::Io(e.to_string()))?;
        let local = super::local_addresses_in(&interfaces, target);
        Ok(Self {
            prober,
            neighbors,
            store,
            sources: Arc::new(super::NetworkSources::new(local)),
            interfaces,
            raw: Arc::new(PcapOpener),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiscoverySummary {
    pub scan_id: u32,
    pub hosts: Vec<Host>,
    pub cancelled: bool,
}

/// Validate the request (scope guard + limits), record public-scan
/// confirmations in the audit log, then run the discovery.
pub async fn discover(
    target_text: &str,
    options: &DiscoveryOptions,
    public_confirmed: bool,
    ctx: &DiscoveryContext,
    cancel: &CancellationToken,
    mut emit: impl FnMut(DiscoveryEvent) + Send,
) -> Result<DiscoverySummary, CoreError> {
    let target = ScanTarget::parse(target_text)?;
    options.validate()?;
    let decision = ScopeGuard::new().check_scan(&target, public_confirmed)?;
    if decision == ScopeDecision::PublicConfirmed {
        ctx.store
            .audit(
                "confirm_public_scan",
                &target.to_string(),
                Some("user confirmed authorization to scan public addresses"),
            )
            .await?;
    }

    // The ARP sweep fails before anything is recorded when the range is not
    // on a local subnet or raw packets are unavailable.
    let arp_link = if options.arp_sweep {
        let plan = arp_sweep::plan(&target, &ctx.interfaces)?;
        let link = open_link(ctx.raw.clone(), &plan.link, ARP_FILTER).await?;
        Some((plan, link))
    } else {
        None
    };
    let mode = if arp_link.is_some() {
        PrivilegeMode::Extended
    } else {
        PrivilegeMode::Standard
    };

    let options_json = serde_json::to_string(options).unwrap_or_default();
    let scan_id = ctx
        .store
        .begin_scan(SCAN_KIND, &target.to_string(), mode.as_str(), &options_json)
        .await?;
    let total = u32::try_from(target.len()).unwrap_or(u32::MAX);
    emit(DiscoveryEvent::Started {
        scan_id,
        target: target.to_string(),
        total,
    });

    let result = run_phases(&target, options, ctx, arp_link, cancel, &mut emit).await;
    let (book, cancelled) = match result {
        Ok(r) => r,
        Err(err) => {
            let _ = ctx.store.finish_scan(scan_id, ScanStatus::Failed).await;
            return Err(err);
        }
    };

    emit(DiscoveryEvent::Progress {
        phase: DiscoveryPhase::Saving,
        done: 0,
        total: u32::try_from(book.len()).unwrap_or(u32::MAX),
    });
    let hosts = book.into_hosts();
    for host in &hosts {
        ctx.store.save_host(scan_id, host).await?;
    }
    let status = if cancelled {
        ScanStatus::Cancelled
    } else {
        ScanStatus::Completed
    };
    ctx.store.finish_scan(scan_id, status).await?;

    emit(DiscoveryEvent::Finished {
        scan_id,
        host_count: u32::try_from(hosts.len()).unwrap_or(u32::MAX),
        cancelled,
    });
    Ok(DiscoverySummary {
        scan_id,
        hosts,
        cancelled,
    })
}

/// Emit `Host` events for the given addresses.
fn emit_hosts(
    book: &HostBook,
    ips: impl IntoIterator<Item = Ipv4Addr>,
    emit: &mut impl FnMut(DiscoveryEvent),
) {
    for ip in ips {
        if let Some(host) = book.get(ip) {
            emit(DiscoveryEvent::Host { host: host.clone() });
        }
    }
}

async fn run_phases(
    target: &ScanTarget,
    options: &DiscoveryOptions,
    ctx: &DiscoveryContext,
    arp_link: Option<(ArpSweepPlan, Link)>,
    cancel: &CancellationToken,
    emit: &mut (impl FnMut(DiscoveryEvent) + Send),
) -> Result<(HostBook, bool), CoreError> {
    let mut book = HostBook::new();
    let total = u32::try_from(target.len()).unwrap_or(u32::MAX);

    // This computer's own addresses inside the range.
    for iface in &ctx.interfaces {
        for addr in &iface.ipv4 {
            if let Ok(ip) = addr.address.parse::<Ipv4Addr>()
                && target.contains(IpAddr::V4(ip))
            {
                let host = book.entry(ip);
                host.add_source(DiscoverySource::Local);
                if let Some(mac) = &iface.mac {
                    host.set_mac(mac);
                }
            }
        }
    }

    // 0. Raw ARP sweep (extended mode).
    let mut cancelled = false;
    if let Some((plan, link)) = arp_link {
        let shared = Mutex::new((&mut book, &mut *emit));
        let outcome = arp::resolve(
            link,
            &plan.link,
            &plan.targets,
            ArpOptions {
                rate_per_second: options.rate_per_second,
                linger: Duration::from_millis(u64::from(options.timeout_ms)),
                retry: true,
            },
            cancel,
            |ip, mac| {
                if let Ok(mut guard) = shared.lock() {
                    let (book, emit) = &mut *guard;
                    let host = book.entry(ip);
                    host.add_source(DiscoverySource::Arp);
                    host.set_mac(&mac.to_string());
                    let host = host.clone();
                    emit(DiscoveryEvent::Host { host });
                }
            },
            |done, total| {
                if (done % 16 == 0 || done == total)
                    && let Ok(mut guard) = shared.lock()
                {
                    (guard.1)(DiscoveryEvent::Progress {
                        phase: DiscoveryPhase::ArpSweep,
                        done: u32::try_from(done).unwrap_or(u32::MAX),
                        total: u32::try_from(total).unwrap_or(u32::MAX),
                    });
                }
            },
        )
        .await?;
        cancelled = outcome.cancelled;
    }

    // 1. Ping sweep.
    if options.ping && !cancelled {
        let method = sweep::select_method(&ctx.prober).await?;
        let sweep_opts = SweepOptions {
            concurrency: options.concurrency,
            rate_per_second: options.rate_per_second,
            timeout: Duration::from_millis(u64::from(options.timeout_ms)),
        };
        cancelled = sweep::ping_sweep(
            target.addresses(),
            sweep_opts,
            method,
            ctx.prober.clone(),
            cancel,
            |ip, rtt, done| {
                if let Some(rtt) = rtt {
                    let host = book.entry(ip);
                    host.add_source(DiscoverySource::Icmp);
                    host.latency_ms = Some(duration_ms(rtt));
                    emit(DiscoveryEvent::Host { host: host.clone() });
                }
                if done % 16 == 0 || done == total {
                    emit(DiscoveryEvent::Progress {
                        phase: DiscoveryPhase::Sweep,
                        done,
                        total,
                    });
                }
            },
        )
        .await?;
    }

    // 2. Neighbour (ARP) table: finds hosts that ignore ping, adds MACs.
    if options.arp && !cancelled {
        emit(DiscoveryEvent::Progress {
            phase: DiscoveryPhase::Neighbors,
            done: 0,
            total: 1,
        });
        let table = ctx.neighbors.clone();
        let neighbors = tokio::task::spawn_blocking(move || table.neighbors())
            .await
            .map_err(|e| DiagError::Io(e.to_string()))??;
        let mut changed = BTreeSet::new();
        for n in neighbors {
            if let IpAddr::V4(ip) = n.ip
                && target.contains(n.ip)
            {
                let host = book.entry(ip);
                host.add_source(DiscoverySource::Arp);
                host.set_mac(&n.mac);
                changed.insert(ip);
            }
        }
        emit_hosts(&book, changed, emit);
    }

    // 3. Names and services (mDNS, SSDP, NetBIOS, reverse DNS).
    if !cancelled {
        cancelled = super::sources::enrich(
            &mut book,
            target,
            options,
            ctx.sources.as_ref(),
            cancel,
            emit,
        )
        .await;
    }

    // 4. Vendor from MAC.
    let ips = book.ips();
    for ip in &ips {
        let host = book.entry(*ip);
        if host.vendor.is_none()
            && let Some(mac) = &host.mac
        {
            host.vendor = oui::vendor(mac).map(str::to_owned);
        }
    }
    emit_hosts(&book, ips, emit);

    Ok((book, cancelled || cancel.is_cancelled()))
}

#[cfg(test)]
mod tests {
    use crate::diag::interfaces::IpWithPrefix;
    use crate::discovery::NoSources;
    use crate::platform::{EchoOutcome, EchoRequest, Neighbor};

    use super::*;

    /// 192.168.1.2 answers ping; the router .1 ignores ping.
    struct FakeIcmp;
    impl IcmpProber for FakeIcmp {
        fn check_available(&self, _: bool) -> Result<(), DiagError> {
            Ok(())
        }
        fn echo_blocking(&self, r: &EchoRequest) -> Result<EchoOutcome, DiagError> {
            Ok(if r.dest == IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)) {
                EchoOutcome::Reply {
                    from: r.dest,
                    rtt: Duration::from_millis(4),
                }
            } else {
                EchoOutcome::Timeout
            })
        }
    }

    struct FakeArp;
    impl NeighborTable for FakeArp {
        fn neighbors(&self) -> Result<Vec<Neighbor>, DiagError> {
            Ok(vec![
                Neighbor {
                    ip: "192.168.1.1".parse().unwrap(),
                    mac: "00:50:56:00:00:01".into(),
                },
                Neighbor {
                    ip: "192.168.1.2".parse().unwrap(),
                    mac: "b8:27:eb:00:00:02".into(),
                },
                Neighbor {
                    ip: "10.9.9.9".parse().unwrap(),
                    mac: "00:50:56:00:00:09".into(),
                },
            ])
        }
    }

    fn own_interface() -> NetInterface {
        NetInterface {
            index: 1,
            name: "eth0".into(),
            display_name: "Ethernet".into(),
            description: None,
            kind: "Ethernet".into(),
            mac: Some("6c:4b:90:00:00:04".into()),
            ipv4: vec![IpWithPrefix {
                address: "192.168.1.4".into(),
                prefix: 29,
            }],
            ipv6: vec![],
            is_up: true,
            is_loopback: false,
            is_default: true,
            gateway: None,
            dns_servers: vec![],
            mtu: None,
        }
    }

    async fn context() -> DiscoveryContext {
        DiscoveryContext {
            prober: Arc::new(FakeIcmp),
            neighbors: Arc::new(FakeArp),
            store: Store::in_memory().await.unwrap(),
            interfaces: vec![own_interface()],
            sources: Arc::new(NoSources),
            raw: Arc::new(crate::rawnet::mock::UnavailableOpener),
        }
    }

    fn fast() -> DiscoveryOptions {
        DiscoveryOptions {
            rate_per_second: 500,
            timeout_ms: 200,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn finds_hosts_from_ping_arp_and_own_interfaces() {
        let ctx = context().await;
        let mut events = Vec::new();
        let summary = discover(
            "192.168.1.0/29",
            &fast(),
            false,
            &ctx,
            &CancellationToken::new(),
            |e| events.push(e),
        )
        .await
        .unwrap();

        let ips: Vec<&str> = summary.hosts.iter().map(|h| h.ip.as_str()).collect();
        assert_eq!(ips, ["192.168.1.1", "192.168.1.2", "192.168.1.4"]);

        let router = &summary.hosts[0];
        assert_eq!(
            router.sources,
            vec![DiscoverySource::Arp],
            "router found only via ARP"
        );
        assert_eq!(router.vendor.as_deref(), Some("VMware, Inc."));

        let pi = &summary.hosts[1];
        assert_eq!(
            pi.sources,
            vec![DiscoverySource::Icmp, DiscoverySource::Arp]
        );
        assert_eq!(pi.latency_ms, Some(4.0));
        assert_eq!(pi.vendor.as_deref(), Some("Raspberry Pi Foundation"));

        let me = &summary.hosts[2];
        assert_eq!(me.sources, vec![DiscoverySource::Local]);
        assert_eq!(me.mac.as_deref(), Some("6c:4b:90:00:00:04"));

        assert!(matches!(
            events.first(),
            Some(DiscoveryEvent::Started { total: 6, .. })
        ));
        assert!(matches!(
            events.last(),
            Some(DiscoveryEvent::Finished {
                host_count: 3,
                cancelled: false,
                ..
            })
        ));

        // Persisted.
        let last = ctx.store.last_scan(SCAN_KIND).await.unwrap().unwrap();
        assert_eq!(last.id, summary.scan_id);
        assert_eq!(last.status, ScanStatus::Completed);
        assert_eq!(ctx.store.scan_hosts(last.id).await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn public_range_requires_confirmation_and_is_audited() {
        let ctx = context().await;
        let options = DiscoveryOptions {
            ping: false,
            arp: false,
            ..fast()
        };
        let err = discover(
            "1.1.1.0/30",
            &options,
            false,
            &ctx,
            &CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "scope.requires_confirmation");
        assert!(
            ctx.store.last_scan(SCAN_KIND).await.unwrap().is_none(),
            "no scan started"
        );
        assert!(ctx.store.audit_entries(10).await.unwrap().is_empty());

        discover(
            "1.1.1.0/30",
            &options,
            true,
            &ctx,
            &CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap();
        let audit = ctx.store.audit_entries(10).await.unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].action, "confirm_public_scan");
        assert_eq!(audit[0].target, "1.1.1.0/30");
    }

    #[tokio::test]
    async fn invalid_targets_and_options_are_rejected_before_scanning() {
        let ctx = context().await;
        let cancel = CancellationToken::new();
        let bad = |t: &'static str, o: DiscoveryOptions| {
            let ctx = ctx.clone();
            let cancel = cancel.clone();
            async move {
                discover(t, &o, true, &ctx, &cancel, |_| {})
                    .await
                    .unwrap_err()
                    .code()
            }
        };
        assert_eq!(bad("10.0.0.0/8", fast()).await, "scope.range_too_large");
        assert_eq!(bad("224.0.0.0/24", fast()).await, "scope.out_of_scope");
        assert_eq!(bad("not-a-range", fast()).await, "scope.invalid_range");
        assert_eq!(
            bad(
                "192.168.1.0/24",
                DiscoveryOptions {
                    rate_per_second: 10_000,
                    ..fast()
                }
            )
            .await,
            "scope.limit_exceeded"
        );
        assert!(ctx.store.last_scan(SCAN_KIND).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn cancelled_scan_is_saved_as_cancelled() {
        let ctx = context().await;
        let cancel = CancellationToken::new();
        cancel.cancel();
        let summary = discover("192.168.1.0/24", &fast(), false, &ctx, &cancel, |_| {})
            .await
            .unwrap();
        assert!(summary.cancelled);
        let last = ctx.store.last_scan(SCAN_KIND).await.unwrap().unwrap();
        assert_eq!(last.status, ScanStatus::Cancelled);
    }

    fn sweep_only() -> DiscoveryOptions {
        DiscoveryOptions {
            ping: false,
            arp: false,
            mdns: false,
            ssdp: false,
            netbios: false,
            reverse_dns: false,
            arp_sweep: true,
            ..fast()
        }
    }

    #[tokio::test]
    async fn arp_sweep_finds_silent_hosts_in_extended_mode() {
        use crate::rawnet::arp::tests::{arp_network, mac_of};

        let net = arp_network(&["192.168.1.3", "192.168.1.6"]);
        let ctx = DiscoveryContext {
            raw: Arc::new(net.clone()),
            ..context().await
        };
        let mut events = Vec::new();
        let summary = discover(
            "192.168.1.0/29",
            &sweep_only(),
            false,
            &ctx,
            &CancellationToken::new(),
            |e| events.push(e),
        )
        .await
        .unwrap();

        let ips: Vec<&str> = summary.hosts.iter().map(|h| h.ip.as_str()).collect();
        assert_eq!(ips, ["192.168.1.3", "192.168.1.4", "192.168.1.6"]);
        let silent = &summary.hosts[0];
        assert_eq!(silent.sources, vec![DiscoverySource::Arp]);
        let expected_mac = mac_of("192.168.1.3".parse().unwrap()).to_string();
        assert_eq!(silent.mac.as_deref(), Some(expected_mac.as_str()));
        // Own address (.4) is never asked; network/broadcast neither.
        assert_eq!(net.sent().len(), 5 + 3, "5 requests, then 3 retries");
        assert_eq!(net.filters(), vec!["arp".to_owned()]);
        assert!(events.iter().any(|e| matches!(
            e,
            DiscoveryEvent::Progress {
                phase: DiscoveryPhase::ArpSweep,
                ..
            }
        )));
        assert_eq!(
            ctx.store
                .scan_privilege_mode(summary.scan_id)
                .await
                .unwrap()
                .as_deref(),
            Some("extended")
        );
    }

    #[tokio::test]
    async fn arp_sweep_without_raw_packets_fails_before_the_scan_starts() {
        let ctx = context().await;
        let err = discover(
            "192.168.1.0/29",
            &sweep_only(),
            false,
            &ctx,
            &CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "raw.unavailable");
        assert!(ctx.store.last_scan(SCAN_KIND).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn arp_sweep_only_on_a_local_subnet() {
        let ctx = DiscoveryContext {
            raw: Arc::new(crate::rawnet::arp::tests::arp_network(&[])),
            ..context().await
        };
        let err = discover(
            "192.168.2.0/29",
            &sweep_only(),
            false,
            &ctx,
            &CancellationToken::new(),
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "raw.not_on_link");
    }

    #[test]
    fn old_saved_options_without_arp_sweep_still_parse() {
        let json = r#"{"ping":true,"arp":true,"mdns":true,"ssdp":true,"netbios":true,"reverseDns":true,"concurrency":64,"ratePerSecond":200,"timeoutMs":1000}"#;
        let options: DiscoveryOptions = serde_json::from_str(json).unwrap();
        assert!(!options.arp_sweep);
    }
}
