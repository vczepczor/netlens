//! Compare two scans of the same kind: which devices appeared or went
//! missing, which ports opened or closed, which services changed and which
//! findings are new or gone.
//!
//! Pure logic without database access, so it is easy to test. Removals
//! ("missing", "closed", "resolved") are reported only when the newer scan
//! verifiably covered the place where the old result was – a cancelled
//! scan or a different port profile must not look like closed ports.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use specta::Type;

use crate::discovery::Host;
use crate::scope::ScanTarget;
use crate::security::model::Finding;
use crate::store::{ScanRecord, ScanStatus};

/// What a finished port scan fully covered. Stored with the scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanCoverageRecord {
    /// Probed IPv4 addresses.
    pub hosts: Vec<String>,
    /// Probed TCP ports in range form (`1-1024,8080`).
    pub ports: String,
    /// Probed UDP ports in the same form (empty: no UDP scan).
    #[serde(default)]
    pub udp_ports: String,
    /// Security findings were evaluated (service identification was on).
    pub findings: bool,
    /// Rules whose findings may stay unseen without being resolved (e.g.
    /// CVE lookup offline).
    #[serde(default)]
    pub keep_rules: Vec<String>,
}

/// A service as one scan saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSnapshot {
    /// Device identity in the database (stable across IP changes).
    pub host_id: i64,
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub label: ServiceLabel,
    /// `false` for scans saved before snapshots existed: `label` is then the
    /// latest known state, so it must not be used to detect changes.
    pub snapshot: bool,
}

/// Everything about one scan the comparison needs.
#[derive(Debug, Clone, Default)]
pub struct ScanSnapshot {
    pub record: Option<ScanRecord>,
    /// Devices (discovery scans).
    pub hosts: Vec<Host>,
    /// Open ports (port scans).
    pub services: Vec<ServiceSnapshot>,
    /// Findings observed (port scans).
    pub findings: Vec<Finding>,
    /// Service identification (and therefore findings) was on.
    pub findings_evaluated: bool,
    /// Port scans: what a completed scan covered.
    pub coverage: Option<ScanCoverageRecord>,
}

/// Name, product and version of a service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ServiceLabel {
    pub name: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HostChange {
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub name: Option<String>,
}

/// The same device (by MAC) with a different address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HostMove {
    pub from_ip: String,
    pub to_ip: String,
    pub mac: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PortChange {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub service: ServiceLabel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ServiceChange {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub before: ServiceLabel,
    pub after: ServiceLabel,
}

/// Differences from `base` (older) to `scan` (newer).
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanDiff {
    pub scan: ScanRecord,
    /// The scan compared against; `None` when there is no earlier scan.
    pub base: Option<ScanRecord>,
    /// Missing devices, closed ports and resolved findings can be reported
    /// (the newer scan finished and its coverage is known).
    pub removals_known: bool,
    /// Findings of both scans were evaluated, so they can be compared.
    pub findings_compared: bool,
    pub added_hosts: Vec<HostChange>,
    pub missing_hosts: Vec<HostChange>,
    pub moved_hosts: Vec<HostMove>,
    pub opened_ports: Vec<PortChange>,
    pub closed_ports: Vec<PortChange>,
    pub changed_services: Vec<ServiceChange>,
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
}

impl ScanDiff {
    /// A diff without a base scan: nothing to compare.
    pub fn without_base(scan: ScanRecord) -> Self {
        Self {
            scan,
            base: None,
            removals_known: false,
            findings_compared: false,
            added_hosts: Vec::new(),
            missing_hosts: Vec::new(),
            moved_hosts: Vec::new(),
            opened_ports: Vec::new(),
            closed_ports: Vec::new(),
            changed_services: Vec::new(),
            new_findings: Vec::new(),
            resolved_findings: Vec::new(),
        }
    }

    /// Nothing changed (or nothing could be compared).
    pub fn is_empty(&self) -> bool {
        self.added_hosts.is_empty()
            && self.missing_hosts.is_empty()
            && self.moved_hosts.is_empty()
            && self.opened_ports.is_empty()
            && self.closed_ports.is_empty()
            && self.changed_services.is_empty()
            && self.new_findings.is_empty()
            && self.resolved_findings.is_empty()
    }
}

fn host_change(host: &Host) -> HostChange {
    HostChange {
        ip: host.ip.clone(),
        mac: host.mac.clone(),
        vendor: host.vendor.clone(),
        name: host.display_name.clone(),
    }
}

fn port_change(s: &ServiceSnapshot) -> PortChange {
    PortChange {
        ip: s.ip.clone(),
        port: s.port,
        protocol: s.protocol.clone(),
        service: s.label.clone(),
    }
}

fn ip_in(target: Option<&ScanTarget>, ip: &str) -> bool {
    match (target, ip.parse::<IpAddr>()) {
        (Some(t), Ok(addr)) => t.contains(addr),
        _ => false,
    }
}

/// Compare scan `current` against the older scan `base`.
pub fn diff_scans(current: &ScanSnapshot, base: &ScanSnapshot, scan: ScanRecord) -> ScanDiff {
    let mut diff = ScanDiff::without_base(scan.clone());
    diff.base = base.record.clone();
    if scan.kind == crate::discovery::run::SCAN_KIND {
        diff_hosts(current, base, &scan, &mut diff);
    } else {
        diff_ports(current, base, &mut diff);
        diff_findings(current, base, &mut diff);
    }
    diff
}

fn diff_hosts(current: &ScanSnapshot, base: &ScanSnapshot, scan: &ScanRecord, diff: &mut ScanDiff) {
    // A discovery covers its whole target – but only if it finished.
    let target = ScanTarget::parse(&scan.target).ok();
    diff.removals_known = scan.status == ScanStatus::Completed && target.is_some();

    let before: HashMap<String, &Host> = base.hosts.iter().map(|h| (h.identity(), h)).collect();
    let after: HashMap<String, &Host> = current.hosts.iter().map(|h| (h.identity(), h)).collect();

    for host in &current.hosts {
        match before.get(&host.identity()) {
            None => diff.added_hosts.push(host_change(host)),
            Some(old) if old.ip != host.ip => diff.moved_hosts.push(HostMove {
                from_ip: old.ip.clone(),
                to_ip: host.ip.clone(),
                mac: host.mac.clone(),
                name: host
                    .display_name
                    .clone()
                    .or_else(|| old.display_name.clone()),
            }),
            Some(_) => {}
        }
    }
    if diff.removals_known {
        diff.missing_hosts = base
            .hosts
            .iter()
            .filter(|h| !after.contains_key(&h.identity()) && ip_in(target.as_ref(), &h.ip))
            .map(host_change)
            .collect();
    }
}

type PortKey = (i64, u16, String);

fn port_key(s: &ServiceSnapshot) -> PortKey {
    (s.host_id, s.port, s.protocol.clone())
}

/// Probed hosts and ports of a covered scan.
struct Covered {
    hosts: HashSet<String>,
    ports: HashSet<u16>,
    udp_ports: HashSet<u16>,
}

impl Covered {
    fn from(record: &ScanCoverageRecord) -> Option<Self> {
        let parse = |ranges: &str| -> Option<HashSet<u16>> {
            if ranges.is_empty() {
                return Some(HashSet::new());
            }
            Some(
                crate::portscan::parse_ports(ranges)
                    .ok()?
                    .into_iter()
                    .collect(),
            )
        };
        Some(Self {
            hosts: record.hosts.iter().cloned().collect(),
            ports: parse(&record.ports)?,
            udp_ports: parse(&record.udp_ports)?,
        })
    }

    /// `port = None` means a host-level result.
    fn covers(&self, ip: &str, port: Option<u16>, protocol: Option<&str>) -> bool {
        let ports = if protocol.is_some_and(|p| p.eq_ignore_ascii_case("udp")) {
            &self.udp_ports
        } else {
            &self.ports
        };
        self.hosts.contains(ip) && port.is_none_or(|p| ports.contains(&p))
    }
}

fn diff_ports(current: &ScanSnapshot, base: &ScanSnapshot, diff: &mut ScanDiff) {
    let covered = current.coverage.as_ref().and_then(Covered::from);
    diff.removals_known = covered.is_some();

    let before: HashMap<PortKey, &ServiceSnapshot> =
        base.services.iter().map(|s| (port_key(s), s)).collect();
    let after: HashSet<PortKey> = current.services.iter().map(port_key).collect();

    for service in &current.services {
        match before.get(&port_key(service)) {
            None => diff.opened_ports.push(port_change(service)),
            Some(old) if old.snapshot && service.snapshot && old.label != service.label => {
                diff.changed_services.push(ServiceChange {
                    ip: service.ip.clone(),
                    port: service.port,
                    protocol: service.protocol.clone(),
                    before: old.label.clone(),
                    after: service.label.clone(),
                });
            }
            Some(_) => {}
        }
    }
    if let Some(covered) = &covered {
        diff.closed_ports = base
            .services
            .iter()
            .filter(|s| {
                !after.contains(&port_key(s))
                    && covered.covers(&s.ip, Some(s.port), Some(&s.protocol))
            })
            .map(port_change)
            .collect();
    }
}

fn diff_findings(current: &ScanSnapshot, base: &ScanSnapshot, diff: &mut ScanDiff) {
    diff.findings_compared = current.findings_evaluated && base.findings_evaluated;
    if !diff.findings_compared {
        return;
    }
    let before: HashSet<Option<u32>> = base.findings.iter().map(|f| f.id).collect();
    let after: HashSet<Option<u32>> = current.findings.iter().map(|f| f.id).collect();

    diff.new_findings = current
        .findings
        .iter()
        .filter(|f| f.id.is_none() || !before.contains(&f.id))
        .cloned()
        .collect();

    let Some(record) = current.coverage.as_ref().filter(|c| c.findings) else {
        return;
    };
    let Some(covered) = Covered::from(record) else {
        return;
    };
    diff.resolved_findings = base
        .findings
        .iter()
        .filter(|f| {
            f.id.is_some()
                && !after.contains(&f.id)
                && !record.keep_rules.contains(&f.rule_id)
                && covered.covers(&f.host_ip, f.port, f.protocol.as_deref())
        })
        .cloned()
        .collect();
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::portscan::rules::Confidence;
    use crate::security::model::{FindingStatus, Severity};

    fn record(id: u32, kind: &str, status: ScanStatus) -> ScanRecord {
        ScanRecord {
            id,
            kind: kind.into(),
            target: "192.168.1.0/24".into(),
            status,
            started_ms: f64::from(id),
            finished_ms: Some(f64::from(id) + 1.0),
        }
    }

    fn host(last: u8, mac: Option<&str>) -> Host {
        let mut h = Host::new(Ipv4Addr::new(192, 168, 1, last));
        if let Some(mac) = mac {
            h.set_mac(mac);
        }
        h
    }

    fn hosts_snapshot(id: u32, hosts: Vec<Host>) -> ScanSnapshot {
        ScanSnapshot {
            record: Some(record(id, "discovery", ScanStatus::Completed)),
            hosts,
            ..Default::default()
        }
    }

    #[test]
    fn discovery_reports_new_missing_and_moved_devices() {
        let base = hosts_snapshot(
            1,
            vec![
                host(1, Some("aa:00:00:00:00:01")),
                host(2, Some("aa:00:00:00:00:02")),
                host(3, Some("aa:00:00:00:00:03")),
            ],
        );
        let current = hosts_snapshot(
            2,
            vec![
                host(1, Some("aa:00:00:00:00:01")),
                host(30, Some("aa:00:00:00:00:03")),
                host(4, None),
            ],
        );
        let diff = diff_scans(
            &current,
            &base,
            record(2, "discovery", ScanStatus::Completed),
        );
        assert_eq!(diff.base.as_ref().map(|b| b.id), Some(1));
        assert!(diff.removals_known);
        assert_eq!(diff.added_hosts.len(), 1);
        assert_eq!(diff.added_hosts[0].ip, "192.168.1.4");
        assert_eq!(diff.missing_hosts.len(), 1);
        assert_eq!(diff.missing_hosts[0].ip, "192.168.1.2");
        assert_eq!(diff.moved_hosts.len(), 1);
        assert_eq!(
            (
                diff.moved_hosts[0].from_ip.as_str(),
                diff.moved_hosts[0].to_ip.as_str()
            ),
            ("192.168.1.3", "192.168.1.30")
        );
        assert!(!diff.is_empty());
    }

    #[test]
    fn cancelled_discovery_reports_no_missing_devices() {
        let base = hosts_snapshot(1, vec![host(1, None), host(2, None)]);
        let current = hosts_snapshot(2, vec![host(1, None)]);
        let diff = diff_scans(
            &current,
            &base,
            record(2, "discovery", ScanStatus::Cancelled),
        );
        assert!(!diff.removals_known);
        assert!(diff.missing_hosts.is_empty());
        assert!(diff.is_empty());
    }

    #[test]
    fn devices_outside_the_new_target_are_not_missing() {
        let mut outside = host(1, None);
        outside.ip = "10.0.0.1".into();
        let base = hosts_snapshot(1, vec![outside]);
        let current = hosts_snapshot(2, vec![]);
        let diff = diff_scans(
            &current,
            &base,
            record(2, "discovery", ScanStatus::Completed),
        );
        assert!(diff.missing_hosts.is_empty());
    }

    fn service(host_id: i64, ip: &str, port: u16, product: Option<&str>) -> ServiceSnapshot {
        ServiceSnapshot {
            host_id,
            ip: ip.into(),
            port,
            protocol: "tcp".into(),
            label: ServiceLabel {
                name: Some("ssh".into()),
                product: product.map(Into::into),
                version: Some("9.6".into()),
            },
            snapshot: true,
        }
    }

    fn coverage(hosts: &[&str], ports: &str) -> ScanCoverageRecord {
        ScanCoverageRecord {
            udp_ports: String::new(),
            hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
            ports: ports.into(),
            findings: true,
            keep_rules: vec!["outdated-software-cve".into()],
        }
    }

    fn ports_snapshot(
        id: u32,
        services: Vec<ServiceSnapshot>,
        coverage: Option<ScanCoverageRecord>,
    ) -> ScanSnapshot {
        ScanSnapshot {
            record: Some(record(id, "ports", ScanStatus::Completed)),
            services,
            findings_evaluated: true,
            coverage,
            ..Default::default()
        }
    }

    #[test]
    fn ports_opened_closed_and_changed() {
        let base = ports_snapshot(
            1,
            vec![
                service(1, "192.168.1.1", 22, Some("OpenSSH")),
                service(1, "192.168.1.1", 23, None),
                service(2, "192.168.1.2", 80, None),
            ],
            None,
        );
        let mut changed = service(1, "192.168.1.1", 22, Some("OpenSSH"));
        changed.label.version = Some("9.7".into());
        let current = ports_snapshot(
            2,
            vec![changed, service(2, "192.168.1.2", 443, None)],
            Some(coverage(&["192.168.1.1", "192.168.1.2"], "1-1024")),
        );
        let diff = diff_scans(&current, &base, record(2, "ports", ScanStatus::Completed));
        assert!(diff.removals_known);
        assert_eq!(diff.opened_ports.len(), 1);
        assert_eq!(diff.opened_ports[0].port, 443);
        let closed: Vec<u16> = diff.closed_ports.iter().map(|p| p.port).collect();
        assert_eq!(closed, vec![23, 80]);
        assert_eq!(diff.changed_services.len(), 1);
        assert_eq!(
            diff.changed_services[0].before.version.as_deref(),
            Some("9.6")
        );
        assert_eq!(
            diff.changed_services[0].after.version.as_deref(),
            Some("9.7")
        );
    }

    #[test]
    fn ports_not_probed_again_are_not_closed() {
        // The old scan found 8080 and a host the new scan did not probe.
        let base = ports_snapshot(
            1,
            vec![
                service(1, "192.168.1.1", 8080, None),
                service(9, "192.168.1.9", 22, None),
            ],
            None,
        );
        let current = ports_snapshot(2, vec![], Some(coverage(&["192.168.1.1"], "1-1024")));
        let diff = diff_scans(&current, &base, record(2, "ports", ScanStatus::Completed));
        assert!(diff.removals_known);
        assert!(diff.closed_ports.is_empty());
    }

    #[test]
    fn udp_services_are_closed_only_by_a_udp_scan() {
        let mut dns = service(1, "192.168.1.1", 53, None);
        dns.protocol = "udp".into();
        let base = ports_snapshot(1, vec![service(1, "192.168.1.1", 53, None), dns], None);
        // A TCP-only scan of 1-1024: TCP 53 is gone, UDP 53 was not asked.
        let current = ports_snapshot(2, vec![], Some(coverage(&["192.168.1.1"], "1-1024")));
        let diff = diff_scans(&current, &base, record(2, "ports", ScanStatus::Completed));
        let closed: Vec<_> = diff
            .closed_ports
            .iter()
            .map(|p| (p.port, p.protocol.as_str()))
            .collect();
        assert_eq!(closed, [(53, "tcp")]);

        // A scan that asked UDP 53 and got no answer closes it too.
        let mut udp_coverage = coverage(&["192.168.1.1"], "1-1024");
        udp_coverage.udp_ports = "53,123".into();
        let current = ports_snapshot(3, vec![], Some(udp_coverage));
        let diff = diff_scans(&current, &base, record(3, "ports", ScanStatus::Completed));
        assert_eq!(diff.closed_ports.len(), 2);
    }

    #[test]
    fn old_coverage_without_udp_ports_still_parses() {
        let json = r#"{"hosts":["192.168.1.1"],"ports":"22","findings":true}"#;
        let record: ScanCoverageRecord = serde_json::from_str(json).unwrap();
        assert!(record.udp_ports.is_empty());
    }

    #[test]
    fn without_coverage_only_additions_are_reported() {
        let base = ports_snapshot(1, vec![service(1, "192.168.1.1", 22, None)], None);
        let current = ports_snapshot(2, vec![service(1, "192.168.1.1", 80, None)], None);
        let diff = diff_scans(&current, &base, record(2, "ports", ScanStatus::Cancelled));
        assert!(!diff.removals_known);
        assert_eq!(diff.opened_ports.len(), 1);
        assert!(diff.closed_ports.is_empty());
    }

    #[test]
    fn rows_without_snapshot_never_count_as_changed() {
        let mut old = service(1, "192.168.1.1", 22, Some("OpenSSH"));
        old.snapshot = false;
        old.label.version = Some("1.0".into());
        let base = ports_snapshot(1, vec![old], None);
        let current = ports_snapshot(
            2,
            vec![service(1, "192.168.1.1", 22, Some("OpenSSH"))],
            None,
        );
        let diff = diff_scans(&current, &base, record(2, "ports", ScanStatus::Completed));
        assert!(diff.changed_services.is_empty());
    }

    fn finding(id: u32, rule: &str, port: Option<u16>) -> Finding {
        Finding {
            id: Some(id),
            rule_id: rule.into(),
            severity: Severity::High,
            confidence: Confidence::High,
            host_ip: "192.168.1.1".into(),
            port,
            protocol: port.map(|_| "tcp".into()),
            evidence: Vec::new(),
            notes: Vec::new(),
            cve_ids: Vec::new(),
            kev: false,
            status: FindingStatus::New,
            first_seen_ms: None,
            last_seen_ms: None,
        }
    }

    #[test]
    fn findings_new_and_resolved_within_coverage() {
        let mut base = ports_snapshot(1, vec![], None);
        base.findings = vec![
            finding(1, "telnet-open", Some(23)),
            finding(2, "outdated-software-cve", Some(22)),
            finding(3, "rdp-open", Some(3389)),
            finding(4, "smb-open", Some(445)),
        ];
        let mut current = ports_snapshot(2, vec![], Some(coverage(&["192.168.1.1"], "1-1024")));
        current.findings = vec![
            finding(4, "smb-open", Some(445)),
            finding(5, "ftp-open", Some(21)),
        ];

        let diff = diff_scans(&current, &base, record(2, "ports", ScanStatus::Completed));
        assert!(diff.findings_compared);
        let new: Vec<_> = diff.new_findings.iter().map(|f| f.id).collect();
        assert_eq!(new, vec![Some(5)]);
        // 22 (CVE, lookup incomplete) is kept, 3389 was not probed.
        let resolved: Vec<_> = diff.resolved_findings.iter().map(|f| f.id).collect();
        assert_eq!(resolved, vec![Some(1)]);
    }

    #[test]
    fn findings_are_not_compared_when_one_scan_did_not_evaluate_them() {
        let mut base = ports_snapshot(1, vec![], None);
        base.findings_evaluated = false;
        let mut current = ports_snapshot(2, vec![], None);
        current.findings = vec![finding(1, "telnet-open", Some(23))];
        let diff = diff_scans(&current, &base, record(2, "ports", ScanStatus::Completed));
        assert!(!diff.findings_compared);
        assert!(diff.new_findings.is_empty());
    }
}
