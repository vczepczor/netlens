//! Name and service sources: mDNS, SSDP, NetBIOS and reverse DNS.
//!
//! [`NameSources`] abstracts the network so the orchestration in [`enrich`]
//! can be tested with fakes. Methods return boxed futures, which keeps the
//! trait usable as `dyn NameSources` without extra crates.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use tokio_util::sync::CancellationToken;

use super::run::{DiscoveryEvent, DiscoveryOptions, DiscoveryPhase};
use super::{DiscoverySource, HostBook, HostService};
use super::{mdns, netbios, ssdp};
use crate::diag::dns::Dns;
use crate::scope::ScanTarget;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How long to listen for mDNS / SSDP answers.
pub const LISTEN_WINDOW: Duration = Duration::from_secs(3);
/// Timeout of one NetBIOS status query.
pub const NETBIOS_TIMEOUT: Duration = Duration::from_millis(800);
/// Parallel NetBIOS / reverse-DNS lookups.
const LOOKUP_CONCURRENCY: usize = 32;

/// Information one source reported about one address.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SourceRecord {
    pub ip: Option<Ipv4Addr>,
    pub names: Vec<String>,
    pub services: Vec<HostService>,
    pub mac: Option<String>,
}

pub trait NameSources: Send + Sync + 'static {
    /// Listen for mDNS answers for `window`.
    fn mdns(&self, window: Duration) -> BoxFuture<'_, Vec<SourceRecord>>;
    /// Send an SSDP M-SEARCH and collect answers for `window`.
    fn ssdp(&self, window: Duration) -> BoxFuture<'_, Vec<SourceRecord>>;
    /// NetBIOS node status (name, MAC) of one host.
    fn netbios(&self, ip: Ipv4Addr, timeout: Duration) -> BoxFuture<'_, Option<SourceRecord>>;
    /// PTR name of one host.
    fn reverse_dns(&self, ip: Ipv4Addr) -> BoxFuture<'_, Option<String>>;
}

/// No-op sources (used when every source is disabled, and in tests).
pub struct NoSources;

impl NameSources for NoSources {
    fn mdns(&self, _: Duration) -> BoxFuture<'_, Vec<SourceRecord>> {
        Box::pin(async { Vec::new() })
    }
    fn ssdp(&self, _: Duration) -> BoxFuture<'_, Vec<SourceRecord>> {
        Box::pin(async { Vec::new() })
    }
    fn netbios(&self, _: Ipv4Addr, _: Duration) -> BoxFuture<'_, Option<SourceRecord>> {
        Box::pin(async { None })
    }
    fn reverse_dns(&self, _: Ipv4Addr) -> BoxFuture<'_, Option<String>> {
        Box::pin(async { None })
    }
}

/// The real network: mDNS, SSDP, NetBIOS (UDP 137) and reverse DNS.
pub struct NetworkSources {
    dns: Option<Dns>,
    /// Local IPv4 addresses to send SSDP searches from (one per LAN).
    local_ipv4: Vec<Ipv4Addr>,
}

impl NetworkSources {
    /// `local_ipv4`: this computer's addresses inside the scanned range.
    pub fn new(local_ipv4: Vec<Ipv4Addr>) -> Self {
        Self {
            dns: Dns::system(true).ok(),
            local_ipv4,
        }
    }
}

impl NameSources for NetworkSources {
    fn mdns(&self, window: Duration) -> BoxFuture<'_, Vec<SourceRecord>> {
        Box::pin(mdns::browse(window))
    }

    fn ssdp(&self, window: Duration) -> BoxFuture<'_, Vec<SourceRecord>> {
        Box::pin(ssdp::search(ssdp::SSDP_MULTICAST, &self.local_ipv4, window))
    }

    fn netbios(&self, ip: Ipv4Addr, timeout: Duration) -> BoxFuture<'_, Option<SourceRecord>> {
        Box::pin(netbios::lookup(ip, netbios::NETBIOS_PORT, timeout))
    }

    fn reverse_dns(&self, ip: Ipv4Addr) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            match &self.dns {
                Some(dns) => dns.reverse(IpAddr::V4(ip)).await,
                None => None,
            }
        })
    }
}

/// Merge records into the book (only addresses inside the target range).
/// Returns the addresses that changed.
fn merge(
    book: &mut HostBook,
    target: &ScanTarget,
    records: Vec<SourceRecord>,
    source: DiscoverySource,
) -> BTreeSet<Ipv4Addr> {
    let mut changed = BTreeSet::new();
    for record in records {
        let Some(ip) = record.ip else { continue };
        if !target.contains(IpAddr::V4(ip)) {
            continue;
        }
        let host = book.entry(ip);
        host.add_source(source);
        for name in &record.names {
            host.add_name(name, source);
        }
        for service in record.services {
            host.add_service(service);
        }
        if let Some(mac) = &record.mac {
            host.set_mac(mac);
        }
        changed.insert(ip);
    }
    changed
}

fn emit_changed(
    book: &HostBook,
    changed: BTreeSet<Ipv4Addr>,
    emit: &mut impl FnMut(DiscoveryEvent),
) {
    for ip in changed {
        if let Some(host) = book.get(ip) {
            emit(DiscoveryEvent::Host { host: host.clone() });
        }
    }
}

/// Run the enabled name/service sources and merge their results.
/// Returns `true` when cancelled.
pub async fn enrich(
    book: &mut HostBook,
    target: &ScanTarget,
    options: &DiscoveryOptions,
    sources: &dyn NameSources,
    cancel: &CancellationToken,
    emit: &mut (impl FnMut(DiscoveryEvent) + Send),
) -> bool {
    // mDNS and SSDP are listen windows: run them at the same time.
    if options.mdns || options.ssdp {
        let phase = if options.mdns {
            DiscoveryPhase::Mdns
        } else {
            DiscoveryPhase::Ssdp
        };
        emit(DiscoveryEvent::Progress {
            phase,
            done: 0,
            total: 1,
        });
        let mdns = async {
            if options.mdns {
                sources.mdns(LISTEN_WINDOW).await
            } else {
                Vec::new()
            }
        };
        let ssdp = async {
            if options.ssdp {
                sources.ssdp(LISTEN_WINDOW).await
            } else {
                Vec::new()
            }
        };
        let (mdns, ssdp) = tokio::select! {
            biased;
            () = cancel.cancelled() => return true,
            r = async { tokio::join!(mdns, ssdp) } => r,
        };
        let mut changed = merge(book, target, mdns, DiscoverySource::Mdns);
        changed.extend(merge(book, target, ssdp, DiscoverySource::Ssdp));
        emit_changed(book, changed, emit);
    }

    if options.netbios {
        let ips = book.ips();
        let records = lookup_all(&ips, DiscoveryPhase::Netbios, cancel, emit, |ip| {
            sources.netbios(ip, NETBIOS_TIMEOUT)
        })
        .await;
        let Some(records) = records else { return true };
        let changed = merge(
            book,
            target,
            records.into_iter().flatten().collect(),
            DiscoverySource::Netbios,
        );
        emit_changed(book, changed, emit);
    }

    if options.reverse_dns {
        let ips = book.ips();
        let names = lookup_all(&ips, DiscoveryPhase::ReverseDns, cancel, emit, |ip| {
            sources.reverse_dns(ip)
        })
        .await;
        let Some(names) = names else { return true };
        let records = ips
            .iter()
            .zip(names)
            .filter_map(|(ip, name)| {
                name.map(|n| SourceRecord {
                    ip: Some(*ip),
                    names: vec![n],
                    ..Default::default()
                })
            })
            .collect();
        let changed = merge(book, target, records, DiscoverySource::Dns);
        emit_changed(book, changed, emit);
    }

    cancel.is_cancelled()
}

/// Run `lookup` for every address with bounded concurrency, keeping the
/// input order. Returns `None` when cancelled.
async fn lookup_all<'a, T>(
    ips: &[Ipv4Addr],
    phase: DiscoveryPhase,
    cancel: &CancellationToken,
    emit: &mut impl FnMut(DiscoveryEvent),
    lookup: impl Fn(Ipv4Addr) -> BoxFuture<'a, Option<T>>,
) -> Option<Vec<Option<T>>> {
    let total = u32::try_from(ips.len()).unwrap_or(u32::MAX);
    emit(DiscoveryEvent::Progress {
        phase,
        done: 0,
        total,
    });
    let mut results: Vec<Option<T>> = Vec::with_capacity(ips.len());
    results.resize_with(ips.len(), || None);

    // The lookups borrow `sources`, so they are polled on this task.
    let mut pending = stream::iter(ips.iter().copied().enumerate())
        .map(|(index, ip)| {
            let fut = lookup(ip);
            async move { (index, fut.await) }
        })
        .buffer_unordered(LOOKUP_CONCURRENCY);

    let mut done = 0u32;
    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            next = pending.next() => next,
        };
        let Some((index, value)) = next else { break };
        results[index] = value;
        done += 1;
        emit(DiscoveryEvent::Progress { phase, done, total });
    }
    Some(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fake network with fixed answers per source.
    struct FakeSources;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 1, last)
    }

    impl NameSources for FakeSources {
        fn mdns(&self, _: Duration) -> BoxFuture<'_, Vec<SourceRecord>> {
            Box::pin(async {
                vec![
                    SourceRecord {
                        ip: Some(ip(30)),
                        names: vec!["Living-Room-TV".into()],
                        services: vec![HostService {
                            source: DiscoverySource::Mdns,
                            name: "_googlecast._tcp".into(),
                            detail: Some("Living Room TV".into()),
                        }],
                        mac: None,
                    },
                    // Outside the scanned range: ignored.
                    SourceRecord {
                        ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
                        ..Default::default()
                    },
                ]
            })
        }
        fn ssdp(&self, _: Duration) -> BoxFuture<'_, Vec<SourceRecord>> {
            Box::pin(async {
                vec![SourceRecord {
                    ip: Some(ip(1)),
                    services: vec![HostService {
                        source: DiscoverySource::Ssdp,
                        name: "urn:schemas-upnp-org:device:InternetGatewayDevice:1".into(),
                        detail: Some("Linux UPnP/1.0".into()),
                    }],
                    ..Default::default()
                }]
            })
        }
        fn netbios(&self, addr: Ipv4Addr, _: Duration) -> BoxFuture<'_, Option<SourceRecord>> {
            Box::pin(async move {
                (addr == ip(20)).then(|| SourceRecord {
                    ip: Some(addr),
                    names: vec!["DESKTOP-ABC".into()],
                    mac: Some("6c:4b:90:00:00:20".into()),
                    ..Default::default()
                })
            })
        }
        fn reverse_dns(&self, addr: Ipv4Addr) -> BoxFuture<'_, Option<String>> {
            Box::pin(async move { (addr == ip(1)).then(|| "router.lan.".to_string()) })
        }
    }

    #[tokio::test]
    async fn merges_all_sources_into_hosts() {
        let target = ScanTarget::parse("192.168.1.0/24").unwrap();
        let mut book = HostBook::new();
        book.entry(ip(1)).add_source(DiscoverySource::Arp);
        book.entry(ip(20)).add_source(DiscoverySource::Icmp);

        let mut events = Vec::new();
        let cancelled = enrich(
            &mut book,
            &target,
            &DiscoveryOptions::default(),
            &FakeSources,
            &CancellationToken::new(),
            &mut |e| events.push(e),
        )
        .await;
        assert!(!cancelled);

        let router = book.get(ip(1)).unwrap();
        assert_eq!(router.display_name.as_deref(), Some("router.lan"));
        assert!(router.sources.contains(&DiscoverySource::Ssdp));
        assert_eq!(router.services.len(), 1);

        let pc = book.get(ip(20)).unwrap();
        assert_eq!(pc.display_name.as_deref(), Some("DESKTOP-ABC"));
        assert_eq!(pc.mac.as_deref(), Some("6c:4b:90:00:00:20"));

        let tv = book.get(ip(30)).expect("mDNS-only host is added");
        assert_eq!(tv.display_name.as_deref(), Some("Living-Room-TV"));
        assert!(book.get(Ipv4Addr::new(10, 0, 0, 1)).is_none());

        assert!(events.iter().any(|e| matches!(
            e,
            DiscoveryEvent::Progress {
                phase: DiscoveryPhase::Netbios,
                ..
            }
        )));
    }

    #[tokio::test]
    async fn disabled_sources_are_skipped() {
        let target = ScanTarget::parse("192.168.1.0/24").unwrap();
        let mut book = HostBook::new();
        book.entry(ip(1));
        let options = DiscoveryOptions {
            mdns: false,
            ssdp: false,
            netbios: false,
            reverse_dns: false,
            ..Default::default()
        };
        enrich(
            &mut book,
            &target,
            &options,
            &FakeSources,
            &CancellationToken::new(),
            &mut |_| {},
        )
        .await;
        assert!(book.get(ip(1)).unwrap().names.is_empty());
        assert_eq!(book.len(), 1);
    }
}
