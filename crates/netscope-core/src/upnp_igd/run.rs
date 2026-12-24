//! Run a router check and save it: history entry, result, findings.

use std::net::Ipv4Addr;

use serde::Serialize;
use specta::Type;
use tokio_util::sync::CancellationToken;

use super::{CheckOptions, RouterUpnp, assess, check_router};
use crate::diag::interfaces::{NetInterface, list_interfaces};
use crate::error::{CoreError, ErrorPayload};
use crate::store::{ScanCoverage, ScanStatus, Store, StoredUpnpCheck};

/// `scans.kind` of router checks.
pub const SCAN_KIND: &str = "upnp";

/// A saved router check as shown in the app.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct UpnpCheck {
    pub scan_id: u32,
    pub checked_ms: f64,
    pub router: RouterUpnp,
}

/// Outcome of a router check started from the app. Like every streaming
/// operation it ends with `finished` or `failed` (cancelled =
/// `failed` with code `upnp.cancelled`).
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum UpnpCheckEvent {
    #[serde(rename_all = "camelCase")]
    Finished { check: UpnpCheck },
    #[serde(rename_all = "camelCase")]
    Failed { error: ErrorPayload },
}

impl UpnpCheckEvent {
    /// Event for the result of [`run_check`].
    pub fn from_result(result: Result<UpnpCheck, CoreError>) -> Self {
        match result {
            Ok(check) => UpnpCheckEvent::Finished { check },
            Err(err) => UpnpCheckEvent::Failed { error: err.into() },
        }
    }
}

impl From<StoredUpnpCheck> for UpnpCheck {
    fn from(c: StoredUpnpCheck) -> Self {
        Self {
            scan_id: c.scan_id,
            checked_ms: c.checked_ms,
            router: c.router,
        }
    }
}

/// Default gateway of the default interface and every local IPv4 address
/// of active, non-loopback interfaces (where the SSDP search is sent from).
pub fn network_context(interfaces: &[NetInterface]) -> (Option<Ipv4Addr>, Vec<Ipv4Addr>) {
    let gateway = interfaces
        .iter()
        .filter(|i| i.is_up && !i.is_loopback)
        .filter_map(|i| i.gateway.as_ref())
        .flat_map(|g| g.ipv4.iter())
        .find_map(|ip| ip.parse().ok());
    let local = interfaces
        .iter()
        .filter(|i| i.is_up && !i.is_loopback)
        .flat_map(|i| i.ipv4.iter())
        .filter_map(|a| a.address.parse().ok())
        .collect();
    (gateway, local)
}

/// Check the router of the current network and save the result.
pub async fn run_check(
    store: &Store,
    options: &CheckOptions,
    cancel: &CancellationToken,
) -> Result<UpnpCheck, CoreError> {
    let interfaces = tokio::task::spawn_blocking(list_interfaces)
        .await
        .unwrap_or_default();
    let (gateway, local) = network_context(&interfaces);
    run_check_with(store, gateway, &local, options, cancel).await
}

/// [`run_check`] with a given network (tests use a fake router).
/// A cancelled check is not saved.
pub async fn run_check_with(
    store: &Store,
    gateway: Option<Ipv4Addr>,
    local_ipv4: &[Ipv4Addr],
    options: &CheckOptions,
    cancel: &CancellationToken,
) -> Result<UpnpCheck, CoreError> {
    let router = check_router(gateway, local_ipv4, options, cancel).await?;
    tracing::info!(
        found = router.found,
        mappings = router.mappings.len(),
        complete = router.complete,
        "router UPnP check finished"
    );

    let target = router
        .router_ip
        .clone()
        .or_else(|| gateway.map(|g| g.to_string()))
        .unwrap_or_else(|| "-".to_owned());
    let scan_id = store
        .begin_scan(SCAN_KIND, &target, "standard", "{}")
        .await?;
    let saved = store.save_upnp_check(scan_id, &router).await?;

    // There is one router: when its list was read completely, UPnP findings
    // not seen any more are resolved. Silence says something only about the
    // current gateway – at home it may still have its mappings while the
    // computer is on another network.
    let findings = assess::assess(&saved);
    let silent: Option<Vec<String>> =
        (!saved.found).then(|| gateway.iter().map(ToString::to_string).collect());
    let coverage = saved.complete.then_some(ScanCoverage {
        hosts: silent.as_deref(),
        ports: None,
        udp_ports: None,
        keep_rules: &[],
        only_rules: Some(&assess::RULE_IDS),
    });
    store.save_findings(scan_id, &findings, coverage).await?;
    store.finish_scan(scan_id, ScanStatus::Completed).await?;

    Ok(store
        .last_upnp_check()
        .await?
        .map(UpnpCheck::from)
        .unwrap_or(UpnpCheck {
            scan_id,
            checked_ms: crate::store::now_ms() as f64,
            router: saved,
        }))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::portscan::Confidence;
    use crate::security::{Evidence, EvidenceKey, Finding, FindingStatus, Severity};
    use crate::upnp_igd::tests::{fake_igd, mapping_xml};

    fn options(ssdp_dest: std::net::SocketAddr) -> CheckOptions {
        CheckOptions {
            ssdp_dest,
            ssdp_window: Duration::from_millis(400),
            ssdp_attempts: 2,
            request_timeout: Duration::from_secs(2),
            max_entries: 256,
        }
    }

    async fn check(store: &Store, mappings: Vec<String>) -> UpnpCheck {
        let (ssdp, _) = fake_igd(mappings).await;
        run_check_with(
            store,
            None,
            &[Ipv4Addr::LOCALHOST],
            &options(ssdp),
            &CancellationToken::new(),
        )
        .await
        .unwrap()
    }

    fn port_finding(port: u16) -> Finding {
        Finding {
            id: None,
            rule_id: "rdp-exposed".into(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            host_ip: "127.0.0.1".into(),
            port: Some(port),
            protocol: Some("tcp".into()),
            evidence: vec![Evidence::new(EvidenceKey::Port, format!("{port}/tcp"))],
            notes: Vec::new(),
            cve_ids: Vec::new(),
            kev: false,
            status: FindingStatus::New,
            first_seen_ms: None,
            last_seen_ms: None,
        }
    }

    #[tokio::test]
    async fn saves_the_check_with_findings_and_history() {
        let store = Store::in_memory().await.unwrap();
        let first = check(
            &store,
            vec![
                mapping_xml(3389, "192.168.1.20", 1),
                mapping_xml(8080, "192.168.1.30", 1),
            ],
        )
        .await;
        assert!(first.router.found);
        assert_eq!(first.router.mappings.len(), 2);

        let scan = store.last_scan(SCAN_KIND).await.unwrap().unwrap();
        assert_eq!(scan.id, first.scan_id);
        assert_eq!(scan.target, "127.0.0.1");
        assert_eq!(scan.status, ScanStatus::Completed);

        let open = store.findings(false).await.unwrap();
        let rules: Vec<&str> = open.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(open.len(), 2);
        assert!(rules.contains(&assess::RISKY_PORT_MAPPING_RULE_ID));
        assert!(rules.contains(&assess::PORT_MAPPING_RULE_ID));
    }

    #[tokio::test]
    async fn a_closed_mapping_resolves_only_its_upnp_finding() {
        let store = Store::in_memory().await.unwrap();
        // A port scan finding on the router's port 3389 must survive.
        let ports = store
            .begin_scan("ports", "127.0.0.1", "standard", "{}")
            .await
            .unwrap();
        store
            .save_findings(ports, &[port_finding(3389)], None)
            .await
            .unwrap();

        check(&store, vec![mapping_xml(3389, "192.168.1.20", 1)]).await;
        let second = check(&store, vec![mapping_xml(8080, "192.168.1.30", 1)]).await;
        assert!(second.router.mappings[0].is_new);

        let all = store.findings(true).await.unwrap();
        let status = |rule: &str, port: u16| {
            all.iter()
                .find(|f| f.rule_id == rule && f.port == Some(port))
                .map(|f| f.status)
        };
        assert_eq!(
            status(assess::RISKY_PORT_MAPPING_RULE_ID, 3389),
            Some(FindingStatus::Resolved)
        );
        assert_eq!(
            status(assess::PORT_MAPPING_RULE_ID, 8080),
            Some(FindingStatus::New)
        );
        assert_eq!(status("rdp-exposed", 3389), Some(FindingStatus::New));
    }

    #[tokio::test]
    async fn silence_resolves_only_findings_of_the_current_gateway() {
        let store = Store::in_memory().await.unwrap();
        check(&store, vec![mapping_xml(3389, "192.168.1.20", 1)]).await;
        let open = async || store.findings(false).await.unwrap().len();
        assert_eq!(open().await, 1);

        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (gateway, still_open) in [
            (None, 1),
            (Some(Ipv4Addr::new(10, 0, 0, 1)), 1),
            (Some(Ipv4Addr::LOCALHOST), 0),
        ] {
            run_check_with(
                &store,
                gateway,
                &[Ipv4Addr::LOCALHOST],
                &options(silent.local_addr().unwrap()),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
            assert_eq!(open().await, still_open, "{gateway:?}");
        }
    }

    #[tokio::test]
    async fn uses_the_gateway_and_local_addresses() {
        let iface = |up: bool, loopback: bool, ip: &str, gw: Option<&str>| NetInterface {
            index: 1,
            name: "x".into(),
            display_name: "x".into(),
            description: None,
            kind: "Ethernet".into(),
            mac: None,
            ipv4: vec![crate::diag::interfaces::IpWithPrefix {
                address: ip.into(),
                prefix: 24,
            }],
            ipv6: Vec::new(),
            is_up: up,
            is_loopback: loopback,
            is_default: gw.is_some(),
            gateway: gw.map(|g| crate::diag::interfaces::Gateway {
                ipv4: vec![g.into()],
                ipv6: Vec::new(),
                mac: None,
            }),
            dns_servers: Vec::new(),
            mtu: None,
        };
        let (gateway, local) = network_context(&[
            iface(true, false, "192.168.1.10", Some("192.168.1.1")),
            iface(false, false, "10.0.0.5", None),
            iface(true, true, "127.0.0.1", None),
        ]);
        assert_eq!(gateway, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(local, vec![Ipv4Addr::new(192, 168, 1, 10)]);
    }
}
