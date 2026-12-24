//! Assemble a [`Report`] from the database. Reads only – never touches the
//! network.

use std::collections::HashMap;

use super::ReportError;
use super::model::{
    REPORT_FORMAT, REPORT_SCHEMA_VERSION, Report, ReportFinding, ReportHost, ReportOptions,
    ReportScan,
};
use super::texts::pick;
use crate::CoreError;
use crate::discovery::Host;
use crate::history::{self, ScanDiff};
use crate::portscan::PortService;
use crate::portscan::run::PORT_SCAN_KIND;
use crate::security::{EvidenceKey, Finding, SECURITY_RULES, score};
use crate::store::{ScanStatus, Store, now_ms};

/// Build the report described by `options`.
pub async fn build(store: &Store, options: &ReportOptions) -> Result<Report, CoreError> {
    let record = match options.scan_id {
        Some(id) => store.scan(id).await?.ok_or(ReportError::NotFound(id))?,
        None => store
            .last_completed_scan(PORT_SCAN_KIND)
            .await?
            .ok_or(ReportError::NoScan)?,
    };
    if record.status == ScanStatus::Running {
        return Err(ReportError::Running(record.id).into());
    }
    let scan_id = record.id;
    let port_scan = record.kind == PORT_SCAN_KIND;

    let (hosts, mut services, all_findings) = if port_scan {
        (
            store.port_scan_hosts(scan_id).await?,
            store.scan_services(scan_id).await?,
            store.scan_findings(scan_id).await?,
        )
    } else {
        (store.scan_hosts(scan_id).await?, Vec::new(), Vec::new())
    };

    // `scan_services` returns the latest identification of each service;
    // a report about an older scan shows what that scan saw.
    let snapshots: HashMap<(String, u16, String), _> = store
        .service_snapshots(scan_id)
        .await?
        .into_iter()
        .filter(|s| s.snapshot)
        .map(|s| ((s.ip, s.port, s.protocol), s.label))
        .collect();
    for svc in &mut services {
        if let Some(label) = snapshots.get(&(svc.ip.clone(), svc.port, svc.protocol.clone())) {
            svc.service.name = label.name.clone();
            svc.service.product = label.product.clone();
            svc.service.version = label.version.clone();
        }
        if !options.include_banners {
            strip_banner(svc);
        }
        if options.redact_mac
            && let Some(udp) = &mut svc.udp
        {
            // An SNMP engine ID is usually built from the MAC address.
            udp.facts.retain(|f| f.key != "snmp.engineId");
        }
    }

    let summary = port_scan.then(|| score::summarize(&all_findings));
    let findings: Vec<ReportFinding> = all_findings
        .into_iter()
        .filter(|f| options.include_inactive_findings || f.status.is_open())
        .map(|f| report_finding(f, options))
        .collect();

    let mut hosts: Vec<ReportHost> = hosts
        .into_iter()
        .map(|h| report_host(h, &services, options))
        .collect();
    if let Some(summary) = &summary {
        for host in &mut hosts {
            host.risk = summary.hosts.iter().find(|r| r.ip == host.ip).cloned();
        }
    }

    let diff = if options.include_diff {
        let mut diff = history::scan_diff(store, scan_id, None).await?;
        if options.redact_mac {
            redact_diff(&mut diff);
        }
        Some(diff)
    } else {
        None
    };

    Ok(Report {
        format: REPORT_FORMAT,
        schema_version: REPORT_SCHEMA_VERSION,
        generator: format!("NetScope {}", env!("CARGO_PKG_VERSION")),
        generated_ms: now_ms() as f64,
        options: options.clone(),
        scan: ReportScan {
            privilege_mode: store
                .scan_privilege_mode(scan_id)
                .await?
                .unwrap_or_else(|| "standard".to_owned()),
            record,
        },
        summary,
        hosts,
        services,
        findings,
        diff,
    })
}

/// Remove raw greetings (they can reveal internal names or software).
fn strip_banner(svc: &mut PortService) {
    svc.banner = None;
    if let Some(ssh) = &mut svc.ssh {
        // The comment (often the distribution and its patch level) is part
        // of the greeting; product and version stay.
        ssh.ident.comment = None;
        ssh.ident.raw = format!("SSH-{}-{}", ssh.ident.proto_version, ssh.ident.software);
    }
    if let Some(udp) = &mut svc.udp {
        // Names, URLs and software strings the service told about itself.
        udp.facts.clear();
    }
}

fn report_host(host: Host, services: &[PortService], options: &ReportOptions) -> ReportHost {
    let ports = |protocol: &str| {
        let mut ports: Vec<u16> = services
            .iter()
            .filter(|s| s.ip == host.ip && s.protocol == protocol)
            .map(|s| s.port)
            .collect();
        ports.sort_unstable();
        ports
    };
    let (open_ports, open_udp_ports) = (ports("tcp"), ports("udp"));
    let mac = if options.redact_mac {
        host.mac.as_deref().map(redact_mac)
    } else {
        host.mac
    };
    ReportHost {
        name: host.display_name,
        names: host.names.into_iter().map(|n| n.name).collect(),
        mac,
        vendor: host.vendor,
        random_mac: host.random_mac,
        sources: host.sources,
        latency_ms: host.latency_ms,
        open_ports,
        open_udp_ports,
        risk: None,
        first_seen_ms: host.first_seen_ms,
        last_seen_ms: host.last_seen_ms,
        ip: host.ip,
    }
}

fn report_finding(mut finding: Finding, options: &ReportOptions) -> ReportFinding {
    let lang = options.language;
    if !options.include_banners {
        finding.evidence.retain(|e| e.key != EvidenceKey::Banner);
    }
    let rule = SECURITY_RULES.get(&finding.rule_id);
    let note_texts = finding
        .notes
        .iter()
        .map(|n| pick(n, lang).to_owned())
        .collect();
    ReportFinding {
        title: rule.map_or_else(
            || finding.rule_id.clone(),
            |r| pick(&r.title, lang).to_owned(),
        ),
        description: rule.map_or_else(String::new, |r| pick(&r.description, lang).to_owned()),
        remediation: rule.map_or_else(String::new, |r| pick(&r.remediation, lang).to_owned()),
        references: rule.map_or_else(Vec::new, |r| r.references.clone()),
        note_texts,
        finding,
    }
}

/// Keep the vendor part (first three bytes) of a MAC address.
pub fn redact_mac(mac: &str) -> String {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() == 6 {
        format!("{}:{}:{}:xx:xx:xx", parts[0], parts[1], parts[2])
    } else {
        "xx:xx:xx:xx:xx:xx".to_owned()
    }
}

fn redact_diff(diff: &mut ScanDiff) {
    let redact = |mac: &mut Option<String>| {
        if let Some(m) = mac.as_mut() {
            *m = redact_mac(m);
        }
    };
    for h in diff
        .added_hosts
        .iter_mut()
        .chain(diff.missing_hosts.iter_mut())
    {
        redact(&mut h.mac);
    }
    for m in &mut diff.moved_hosts {
        redact(&mut m.mac);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::discovery::DiscoverySource;
    use crate::portscan::Confidence;
    use crate::report::model::ReportLanguage;
    use crate::security::{Evidence, FindingStatus, Severity};

    pub(crate) fn finding(ip: &str, port: u16, rule: &str, severity: Severity) -> Finding {
        Finding {
            id: None,
            rule_id: rule.into(),
            severity,
            confidence: Confidence::High,
            host_ip: ip.into(),
            port: Some(port),
            protocol: Some("tcp".into()),
            evidence: vec![
                Evidence::new(EvidenceKey::Port, port.to_string()),
                Evidence::new(EvidenceKey::Banner, "secret-host ready"),
            ],
            notes: Vec::new(),
            cve_ids: Vec::new(),
            kev: false,
            status: FindingStatus::New,
            first_seen_ms: None,
            last_seen_ms: None,
        }
    }

    /// A discovery scan (router with MAC and name) and a port scan of it
    /// with Telnet and SSH open and two findings, one of them ignored.
    pub(crate) async fn sample_store() -> (Store, u32, u32) {
        let store = Store::in_memory().await.unwrap();
        let discovery = store
            .begin_scan("discovery", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        let mut router = Host::new(Ipv4Addr::new(192, 168, 1, 1));
        router.set_mac("3c:bb:cc:11:22:33");
        router.vendor = Some("Example Corp".into());
        router.add_name("router.lan", DiscoverySource::Dns);
        router.add_source(DiscoverySource::Arp);
        router.latency_ms = Some(1.5);
        store.save_host(discovery, &router).await.unwrap();
        store
            .finish_scan(discovery, ScanStatus::Completed)
            .await
            .unwrap();

        let ports = store
            .begin_scan("ports", "192.168.1.1", "standard", r#"{"identify":true}"#)
            .await
            .unwrap();
        let mut telnet = PortService::open("192.168.1.1", 23, 2.0);
        telnet.banner = Some("secret-host login:".into());
        let mut ssh = PortService::open("192.168.1.1", 22, 2.0);
        ssh.service.product = Some("OpenSSH".into());
        ssh.service.version = Some("9.6".into());
        store.save_service(ports, &telnet).await.unwrap();
        store.save_service(ports, &ssh).await.unwrap();
        let saved = store
            .save_findings(
                ports,
                &[
                    finding("192.168.1.1", 23, "telnet-open", Severity::High),
                    finding("192.168.1.1", 22, "ssh-weak-algorithms", Severity::Medium),
                ],
                None,
            )
            .await
            .unwrap();
        let ignored = saved
            .iter()
            .find(|f| f.rule_id == "ssh-weak-algorithms")
            .and_then(|f| f.id)
            .unwrap();
        store
            .set_finding_status(ignored, FindingStatus::Ignored)
            .await
            .unwrap();
        store
            .finish_scan(ports, ScanStatus::Completed)
            .await
            .unwrap();
        (store, discovery, ports)
    }

    #[tokio::test]
    async fn builds_a_port_scan_report() {
        let (store, _, ports) = sample_store().await;
        let report = build(&store, &ReportOptions::new(ReportLanguage::En))
            .await
            .unwrap();
        assert_eq!(report.format, REPORT_FORMAT);
        assert_eq!(report.scan.record.id, ports, "latest completed port scan");
        assert_eq!(report.scan.privilege_mode, "standard");

        assert_eq!(report.hosts.len(), 1);
        let host = &report.hosts[0];
        assert_eq!(host.name.as_deref(), Some("router.lan"));
        assert_eq!(host.mac.as_deref(), Some("3c:bb:cc:11:22:33"));
        assert_eq!(host.open_ports, vec![22, 23]);
        assert!(host.risk.is_some());

        assert_eq!(
            report.services.iter().map(|s| s.port).collect::<Vec<_>>(),
            vec![22, 23]
        );
        // Only the open finding; the ignored one is counted in the summary.
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].finding.rule_id, "telnet-open");
        assert!(!report.findings[0].title.is_empty());
        assert!(!report.findings[0].remediation.is_empty());
        let summary = report.summary.as_ref().unwrap();
        assert_eq!(summary.counts.high, 1);
        assert_eq!(summary.ignored, 1);
        assert!(report.diff.as_ref().unwrap().base.is_none());
    }

    #[tokio::test]
    async fn options_filter_and_redact() {
        let (store, _, ports) = sample_store().await;
        let options = ReportOptions {
            scan_id: Some(ports),
            language: ReportLanguage::Cs,
            include_diff: false,
            include_inactive_findings: true,
            include_banners: false,
            redact_mac: true,
        };
        let report = build(&store, &options).await.unwrap();
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.hosts[0].mac.as_deref(), Some("3c:bb:cc:xx:xx:xx"));
        assert!(report.services.iter().all(|s| s.banner.is_none()));
        assert!(report.findings.iter().all(|f| {
            f.finding
                .evidence
                .iter()
                .all(|e| e.key != EvidenceKey::Banner)
        }));
        assert!(report.diff.is_none());
        let telnet = SECURITY_RULES.get("telnet-open").unwrap();
        let reported = report
            .findings
            .iter()
            .find(|f| f.finding.rule_id == "telnet-open")
            .unwrap();
        assert_eq!(reported.title, telnet.title.cs);
    }

    #[tokio::test]
    async fn redacting_macs_covers_the_snmp_engine_id() {
        let (store, _, ports) = sample_store().await;
        let mut snmp = PortService::open("192.168.1.1", 161, 2.0);
        snmp.protocol = "udp".into();
        let mut info = crate::portscan::udp::UdpInfo::default();
        info.fact("snmp.engineId", "80001f88033cbbcc112233");
        info.fact("snmp.vendor", "net-snmp");
        snmp.udp = Some(info);
        store.save_service(ports, &snmp).await.unwrap();

        let mut options = ReportOptions::new(ReportLanguage::En);
        options.scan_id = Some(ports);
        for redact_mac in [false, true] {
            options.redact_mac = redact_mac;
            let json = serde_json::to_string(&build(&store, &options).await.unwrap()).unwrap();
            assert_eq!(json.contains("3cbbcc112233"), !redact_mac);
            assert!(json.contains("net-snmp"));
        }
    }

    #[tokio::test]
    async fn builds_a_discovery_report() {
        let (store, discovery, _) = sample_store().await;
        let mut options = ReportOptions::new(ReportLanguage::En);
        options.scan_id = Some(discovery);
        let report = build(&store, &options).await.unwrap();
        assert_eq!(report.scan.record.kind, "discovery");
        assert_eq!(report.hosts.len(), 1);
        assert_eq!(report.hosts[0].latency_ms, Some(1.5));
        assert!(report.hosts[0].open_ports.is_empty());
        assert!(report.summary.is_none());
        assert!(report.services.is_empty());
        assert!(report.findings.is_empty());
    }

    #[tokio::test]
    async fn rejects_unknown_running_and_missing_scans() {
        let store = Store::in_memory().await.unwrap();
        let err = build(&store, &ReportOptions::new(ReportLanguage::En))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "report.no_scan");

        let mut options = ReportOptions::new(ReportLanguage::En);
        options.scan_id = Some(42);
        let err = build(&store, &options).await.unwrap_err();
        assert_eq!(err.code(), "report.not_found");

        let running = store
            .begin_scan("ports", "192.168.1.1", "standard", "{}")
            .await
            .unwrap();
        options.scan_id = Some(running);
        let err = build(&store, &options).await.unwrap_err();
        assert_eq!(err.code(), "report.scan_running");
    }

    #[test]
    fn redacts_mac_addresses() {
        assert_eq!(redact_mac("aa:bb:cc:dd:ee:ff"), "aa:bb:cc:xx:xx:xx");
        assert_eq!(redact_mac("garbage"), "xx:xx:xx:xx:xx:xx");
    }
}
