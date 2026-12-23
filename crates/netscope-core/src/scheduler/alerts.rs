//! What a finished scheduled run is worth telling the user about, as one
//! short notification in Czech and English (no spam: one per run, only
//! changes against the previous scan of the same target).
//!
//! Reported: new devices, newly open ports and changed services, new
//! serious findings (high/critical or actively exploited) and failed runs.
//! Devices that did not answer are not reported – phones and laptops come
//! and go all the time.

use serde::{Deserialize, Serialize};
use specta::Type;

use super::{ScheduleRun, ScheduleRunStatus};
use crate::history::ScanDiff;
use crate::security::model::Severity;
use crate::security::rules::LocalizedText;

/// Which alerts the user wants (all on by default). Stored by the frontend
/// in `settings.json` under `alerts`; missing fields fall back to defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase", default)]
pub struct AlertSettings {
    /// Master switch for OS notifications.
    pub enabled: bool,
    pub new_devices: bool,
    pub new_ports: bool,
    pub findings: bool,
    pub failures: bool,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            new_devices: true,
            new_ports: true,
            findings: true,
            failures: true,
        }
    }
}

/// One notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub title: LocalizedText,
    pub body: LocalizedText,
    /// Scan to open for details.
    pub scan_id: Option<u32>,
}

impl Alert {
    pub fn title(&self, language: &str) -> &str {
        pick(&self.title, language)
    }

    pub fn body(&self, language: &str) -> &str {
        pick(&self.body, language)
    }
}

fn pick<'a>(text: &'a LocalizedText, language: &str) -> &'a str {
    if language == "cs" { &text.cs } else { &text.en }
}

/// Czech has three plural forms: 1, 2–4, 0 and 5+.
fn cs_count(n: usize, one: &str, few: &str, many: &str) -> String {
    let word = match n {
        1 => one,
        2..=4 => few,
        _ => many,
    };
    format!("{n} {word}")
}

fn en_count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Changes only count against an earlier scan: a first scan "adds" all.
fn compared(diff: Option<&ScanDiff>) -> Option<&ScanDiff> {
    diff.filter(|d| d.base.is_some())
}

/// The notification for a finished run, or `None` if nothing is worth it.
pub fn alert_for_run(run: &ScheduleRun, settings: &AlertSettings) -> Option<Alert> {
    if !settings.enabled {
        return None;
    }
    let mut cs: Vec<String> = Vec::new();
    let mut en: Vec<String> = Vec::new();

    if let Some(diff) = compared(run.port_diff.as_ref()).filter(|_| settings.findings) {
        let serious: Vec<_> = diff
            .new_findings
            .iter()
            .filter(|f| f.severity >= Severity::High || f.kev)
            .collect();
        if !serious.is_empty() {
            let n = serious.len();
            let mut c = cs_count(
                n,
                "nový vážný nález",
                "nové vážné nálezy",
                "nových vážných nálezů",
            );
            let mut e = en_count(n, "new serious finding", "new serious findings");
            if serious.iter().any(|f| f.kev) {
                c.push_str(" (aktivně zneužívaná zranitelnost)");
                e.push_str(" (actively exploited vulnerability)");
            }
            cs.push(c);
            en.push(e);
        }
    }
    if let Some(diff) = compared(run.discovery_diff.as_ref()).filter(|_| settings.new_devices) {
        let n = diff.added_hosts.len();
        if n > 0 {
            cs.push(cs_count(
                n,
                "nové zařízení",
                "nová zařízení",
                "nových zařízení",
            ));
            en.push(en_count(n, "new device", "new devices"));
        }
    }
    if let Some(diff) = compared(run.port_diff.as_ref()).filter(|_| settings.new_ports) {
        let opened = diff.opened_ports.len();
        if opened > 0 {
            cs.push(cs_count(
                opened,
                "nově otevřený port",
                "nově otevřené porty",
                "nově otevřených portů",
            ));
            en.push(en_count(opened, "newly open port", "newly open ports"));
        }
        let changed = diff.changed_services.len();
        if changed > 0 {
            cs.push(cs_count(
                changed,
                "změněná služba",
                "změněné služby",
                "změněných služeb",
            ));
            en.push(en_count(changed, "changed service", "changed services"));
        }
    }
    if run.status == ScheduleRunStatus::Failed && settings.failures {
        cs.push("plánovaný sken se nepodařilo dokončit".into());
        en.push("the scheduled scan could not be completed".into());
    }
    if cs.is_empty() {
        return None;
    }

    let name = &run.schedule.settings.name;
    Some(Alert {
        title: LocalizedText {
            cs: format!("NetScope – {name}"),
            en: format!("NetScope – {name}"),
        },
        body: LocalizedText {
            cs: capitalize(&cs.join(" · ")),
            en: capitalize(&en.join(" · ")),
        },
        scan_id: run.port_scan_id.or(run.discovery_scan_id),
    })
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// A sample notification, to check that the OS shows NetScope's alerts.
pub fn test_alert() -> Alert {
    Alert {
        title: LocalizedText {
            cs: "NetScope – zkušební upozornění".into(),
            en: "NetScope – test notification".into(),
        },
        body: LocalizedText {
            cs: "Takhle tě NetScope upozorní na změny v síti.".into(),
            en: "This is how NetScope tells you about changes in your network.".into(),
        },
        scan_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::{HostChange, PortChange, ServiceLabel};
    use crate::portscan::PortProfile;
    use crate::portscan::rules::Confidence;
    use crate::scheduler::{Schedule, ScheduleKind, ScheduleRule, ScheduleSettings};
    use crate::security::model::{Finding, FindingStatus};
    use crate::store::{ScanRecord, ScanStatus};

    fn record(id: u32, kind: &str) -> ScanRecord {
        ScanRecord {
            id,
            kind: kind.into(),
            target: "192.168.1.0/24".into(),
            status: ScanStatus::Completed,
            started_ms: 0.0,
            finished_ms: Some(1.0),
        }
    }

    fn diff(kind: &str, with_base: bool) -> ScanDiff {
        let mut d = ScanDiff::without_base(record(2, kind));
        if with_base {
            d.base = Some(record(1, kind));
        }
        d
    }

    fn host(ip: &str) -> HostChange {
        HostChange {
            ip: ip.into(),
            mac: None,
            vendor: None,
            name: None,
        }
    }

    fn port(port: u16) -> PortChange {
        PortChange {
            ip: "192.168.1.1".into(),
            port,
            protocol: "tcp".into(),
            service: ServiceLabel::default(),
        }
    }

    fn finding(severity: Severity, kev: bool) -> Finding {
        Finding {
            id: Some(1),
            rule_id: "x".into(),
            severity,
            confidence: Confidence::High,
            host_ip: "192.168.1.1".into(),
            port: Some(22),
            protocol: Some("tcp".into()),
            evidence: Vec::new(),
            notes: Vec::new(),
            cve_ids: Vec::new(),
            kev,
            status: FindingStatus::New,
            first_seen_ms: None,
            last_seen_ms: None,
        }
    }

    fn run(
        status: ScheduleRunStatus,
        discovery: Option<ScanDiff>,
        ports: Option<ScanDiff>,
    ) -> ScheduleRun {
        ScheduleRun {
            schedule: Schedule {
                id: 1,
                settings: ScheduleSettings {
                    name: "Home".into(),
                    target: "192.168.1.0/24".into(),
                    kind: ScheduleKind::DiscoveryAndPorts,
                    port_profile: PortProfile::Common,
                    udp: false,
                    rule: ScheduleRule::Daily { hour: 2, minute: 0 },
                    enabled: true,
                },
                next_run_ms: None,
                last_run_ms: None,
                last_status: Some(status),
                last_scan_id: None,
                last_error: None,
            },
            status,
            discovery_scan_id: Some(10),
            port_scan_id: ports.as_ref().map(|_| 11),
            discovery_diff: discovery,
            port_diff: ports,
            error: None,
        }
    }

    #[test]
    fn summarizes_changes_in_one_notification() {
        let mut d = diff("discovery", true);
        d.added_hosts = vec![host("192.168.1.20"), host("192.168.1.21")];
        let mut p = diff("ports", true);
        p.opened_ports = (1..=5).map(port).collect();
        p.new_findings = vec![
            finding(Severity::Critical, true),
            finding(Severity::Low, false),
        ];
        let alert = alert_for_run(
            &run(ScheduleRunStatus::Completed, Some(d), Some(p)),
            &AlertSettings::default(),
        )
        .unwrap();
        assert_eq!(alert.title("cs"), "NetScope – Home");
        assert_eq!(
            alert.body("cs"),
            "1 nový vážný nález (aktivně zneužívaná zranitelnost) · 2 nová zařízení · 5 nově otevřených portů"
        );
        assert_eq!(
            alert.body("en"),
            "1 new serious finding (actively exploited vulnerability) · 2 new devices · 5 newly open ports"
        );
        assert_eq!(alert.scan_id, Some(11));
    }

    #[test]
    fn no_alert_without_changes_or_comparison() {
        let s = AlertSettings::default();
        assert!(
            alert_for_run(
                &run(
                    ScheduleRunStatus::Completed,
                    Some(diff("discovery", true)),
                    None
                ),
                &s
            )
            .is_none()
        );
        // First scan of a target: everything is "new" – no alert.
        let mut first = diff("discovery", false);
        first.added_hosts = vec![host("192.168.1.2")];
        assert!(alert_for_run(&run(ScheduleRunStatus::Completed, Some(first), None), &s).is_none());
        // Missing devices and low findings are not worth a notification.
        let mut d = diff("discovery", true);
        d.missing_hosts = vec![host("192.168.1.3")];
        let mut p = diff("ports", true);
        p.new_findings = vec![finding(Severity::Medium, false)];
        assert!(alert_for_run(&run(ScheduleRunStatus::Completed, Some(d), Some(p)), &s).is_none());
    }

    #[test]
    fn respects_the_settings() {
        let mut d = diff("discovery", true);
        d.added_hosts = vec![host("192.168.1.20")];
        let r = run(ScheduleRunStatus::Completed, Some(d), None);
        let off = AlertSettings {
            new_devices: false,
            ..AlertSettings::default()
        };
        assert!(alert_for_run(&r, &off).is_none());
        let all_off = AlertSettings {
            enabled: false,
            ..AlertSettings::default()
        };
        assert!(alert_for_run(&r, &all_off).is_none());
        let alert = alert_for_run(&r, &AlertSettings::default()).unwrap();
        assert_eq!(alert.body("cs"), "1 nové zařízení");
    }

    #[test]
    fn failed_runs_are_reported() {
        let alert = alert_for_run(
            &run(ScheduleRunStatus::Failed, None, None),
            &AlertSettings::default(),
        )
        .unwrap();
        assert_eq!(alert.body("cs"), "Plánovaný sken se nepodařilo dokončit");
        assert_eq!(
            alert.body("en"),
            "The scheduled scan could not be completed"
        );
        let quiet = AlertSettings {
            failures: false,
            ..AlertSettings::default()
        };
        assert!(alert_for_run(&run(ScheduleRunStatus::Failed, None, None), &quiet).is_none());
    }

    #[test]
    fn czech_plurals() {
        assert_eq!(cs_count(1, "a", "b", "c"), "1 a");
        assert_eq!(cs_count(4, "a", "b", "c"), "4 b");
        assert_eq!(cs_count(5, "a", "b", "c"), "5 c");
        assert_eq!(cs_count(0, "a", "b", "c"), "0 c");
        let mut p = diff("ports", true);
        p.changed_services = vec![
            crate::history::ServiceChange {
                ip: "192.168.1.1".into(),
                port: 22,
                protocol: "tcp".into(),
                before: ServiceLabel::default(),
                after: ServiceLabel::default(),
            };
            3
        ];
        let alert = alert_for_run(
            &run(ScheduleRunStatus::Completed, None, Some(p)),
            &AlertSettings::default(),
        )
        .unwrap();
        assert_eq!(alert.body("cs"), "3 změněné služby");
        assert_eq!(alert.body("en"), "3 changed services");
    }
}
