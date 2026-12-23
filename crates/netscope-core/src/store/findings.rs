//! Persistence of security findings (M4).
//!
//! A finding is identified by (rule, host, port, protocol). A later scan
//! updates the existing row, so the user's decision (confirmed / ignored)
//! survives re-scans. Findings that a *complete* scan no longer observes are
//! marked `resolved`; if they come back they are `new` again.

use std::collections::HashSet;

use sqlx::Row;

use super::services::{confidence_str, parse_confidence};
use super::{Store, StoreError, now_ms};
use crate::security::{Evidence, Finding, FindingStatus, LocalizedText, Severity, sort_findings};

/// Static SQL only: sqlx rejects runtime-built strings (injection safety).
macro_rules! select_findings {
    ($tail:literal) => {
        concat!(
            "SELECT f.id, f.rule_id, f.ip, f.port, f.protocol, f.severity, f.confidence,
                f.evidence_json, f.notes_json, f.cve_json, f.kev, f.status, f.first_seen_ms, f.last_seen_ms
             FROM findings f ",
            $tail
        )
    };
}

const ALL_SQL: &str = select_findings!("");
const OPEN_SQL: &str = select_findings!("WHERE f.status <> 'resolved'");
const HOST_SQL: &str = select_findings!("WHERE f.ip = ? AND f.status <> 'resolved'");
const SCAN_SQL: &str =
    select_findings!("JOIN scan_findings sf ON sf.finding_id = f.id WHERE sf.scan_id = ?");

const UPSERT_SQL: &str = "INSERT INTO findings (rule_id, host_id, ip, port, protocol, severity,
        confidence, evidence_json, notes_json, cve_json, kev, status, first_seen_ms, last_seen_ms,
        status_ms)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?)
     ON CONFLICT(rule_id, host_id, port, protocol) DO UPDATE SET
        ip = excluded.ip, severity = excluded.severity, confidence = excluded.confidence,
        evidence_json = excluded.evidence_json, notes_json = excluded.notes_json, cve_json = excluded.cve_json, kev = excluded.kev,
        last_seen_ms = excluded.last_seen_ms,
        status = CASE WHEN findings.status = 'resolved' THEN 'new' ELSE findings.status END,
        status_ms = CASE WHEN findings.status = 'resolved' THEN excluded.status_ms
                         ELSE findings.status_ms END
     RETURNING id";

/// What a scan fully covered: findings on these addresses and ports that
/// the scan did not observe again are marked resolved.
#[derive(Debug, Clone, Copy)]
pub struct ScanCoverage<'a> {
    /// `None` = every address.
    pub hosts: Option<&'a [String]>,
    /// TCP ports; `None` = every port.
    pub ports: Option<&'a [u16]>,
    /// UDP ports; `None` = every port.
    pub udp_ports: Option<&'a [u16]>,
    /// Rules whose findings stay open even if not seen (the check could not
    /// run completely, e.g. CVE lookup offline, or another kind of scan
    /// produces them).
    pub keep_rules: &'a [&'a str],
    /// Only findings of these rules are covered (`None` = all rules).
    pub only_rules: Option<&'a [&'a str]>,
}

fn row_to_finding(row: &sqlx::sqlite::SqliteRow) -> Finding {
    let port: i64 = row.get("port");
    let protocol: String = row.get("protocol");
    let evidence: Vec<Evidence> =
        serde_json::from_str(row.get::<&str, _>("evidence_json")).unwrap_or_default();
    let notes: Vec<LocalizedText> = row
        .get::<Option<&str>, _>("notes_json")
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();
    let cve_ids: Vec<String> =
        serde_json::from_str(row.get::<&str, _>("cve_json")).unwrap_or_default();
    Finding {
        id: u32::try_from(row.get::<i64, _>("id")).ok(),
        rule_id: row.get("rule_id"),
        severity: Severity::from_code(row.get::<&str, _>("severity")),
        confidence: parse_confidence(row.get::<&str, _>("confidence")),
        host_ip: row.get("ip"),
        port: u16::try_from(port).ok(),
        protocol: (!protocol.is_empty()).then_some(protocol),
        evidence,
        notes,
        cve_ids,
        kev: row.get::<i64, _>("kev") != 0,
        status: FindingStatus::from_code(row.get::<&str, _>("status")),
        first_seen_ms: Some(row.get::<i64, _>("first_seen_ms") as f64),
        last_seen_ms: Some(row.get::<i64, _>("last_seen_ms") as f64),
    }
}

impl Store {
    async fn query_findings(
        &self,
        sql: &'static str,
        bind: Option<&str>,
        scan_id: Option<u32>,
    ) -> Result<Vec<Finding>, StoreError> {
        let mut query = sqlx::query(sql);
        if let Some(text) = bind {
            query = query.bind(text.to_owned());
        }
        if let Some(id) = scan_id {
            query = query.bind(i64::from(id));
        }
        let rows = query.fetch_all(&self.pool).await?;
        let mut findings: Vec<Finding> = rows.iter().map(row_to_finding).collect();
        sort_findings(&mut findings);
        Ok(findings)
    }

    /// Save the findings of scan `scan_id` and return them as stored (with
    /// ids and status). With `coverage`, findings the scan no longer saw on
    /// covered hosts/ports are marked resolved – pass it only for scans that
    /// finished and identified services.
    pub async fn save_findings(
        &self,
        scan_id: u32,
        findings: &[Finding],
        coverage: Option<ScanCoverage<'_>>,
    ) -> Result<Vec<Finding>, StoreError> {
        // Resolve host ids first: `host_id_for_ip` uses the pool, which must
        // not be needed while the transaction below holds a connection.
        let mut host_ids = Vec::with_capacity(findings.len());
        for f in findings {
            host_ids.push(self.host_id_for_ip(&f.host_ip).await?);
        }

        let now = now_ms();
        let mut tx = self.pool.begin().await?;
        let mut seen = HashSet::new();
        for (finding, host_id) in findings.iter().zip(host_ids) {
            let evidence = serde_json::to_string(&finding.evidence).unwrap_or_else(|_| "[]".into());
            let notes = serde_json::to_string(&finding.notes).unwrap_or_else(|_| "[]".into());
            let cves = serde_json::to_string(&finding.cve_ids).unwrap_or_else(|_| "[]".into());
            let id: i64 = sqlx::query_scalar(UPSERT_SQL)
                .bind(&finding.rule_id)
                .bind(host_id)
                .bind(&finding.host_ip)
                .bind(finding.port.map_or(-1, i64::from))
                .bind(finding.protocol.as_deref().unwrap_or(""))
                .bind(finding.severity.code())
                .bind(confidence_str(finding.confidence))
                .bind(evidence)
                .bind(notes)
                .bind(cves)
                .bind(i64::from(finding.kev))
                .bind(now)
                .bind(now)
                .bind(now)
                .fetch_one(&mut *tx)
                .await?;
            sqlx::query("INSERT OR IGNORE INTO scan_findings (scan_id, finding_id) VALUES (?, ?)")
                .bind(i64::from(scan_id))
                .bind(id)
                .execute(&mut *tx)
                .await?;
            seen.insert(id);
        }

        if let Some(coverage) = coverage {
            let hosts: Option<HashSet<&str>> = coverage
                .hosts
                .map(|h| h.iter().map(String::as_str).collect());
            let set = |ports: Option<&[u16]>| -> Option<HashSet<i64>> {
                ports.map(|p| p.iter().map(|p| i64::from(*p)).collect())
            };
            let (tcp_ports, udp_ports) = (set(coverage.ports), set(coverage.udp_ports));
            let open = sqlx::query(
                "SELECT id, ip, port, protocol, rule_id FROM findings
                 WHERE status IN ('new', 'confirmed')",
            )
            .fetch_all(&mut *tx)
            .await?;
            for row in open {
                let id: i64 = row.get("id");
                let rule = row.get::<&str, _>("rule_id");
                let covered = hosts
                    .as_ref()
                    .is_none_or(|h| h.contains(row.get::<&str, _>("ip")))
                    && if row.get::<&str, _>("protocol").eq_ignore_ascii_case("udp") {
                        &udp_ports
                    } else {
                        &tcp_ports
                    }
                    .as_ref()
                    .is_none_or(|p| p.contains(&row.get::<i64, _>("port")))
                    && !coverage.keep_rules.contains(&rule)
                    && coverage.only_rules.is_none_or(|only| only.contains(&rule));
                if covered && !seen.contains(&id) {
                    sqlx::query(
                        "UPDATE findings SET status = 'resolved', status_ms = ? WHERE id = ?",
                    )
                    .bind(now)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                }
            }
        }
        tx.commit().await?;
        self.scan_findings(scan_id).await
    }

    /// Findings observed by one scan.
    pub async fn scan_findings(&self, scan_id: u32) -> Result<Vec<Finding>, StoreError> {
        self.query_findings(SCAN_SQL, None, Some(scan_id)).await
    }

    /// All findings; resolved ones only when `include_resolved`.
    pub async fn findings(&self, include_resolved: bool) -> Result<Vec<Finding>, StoreError> {
        let sql = if include_resolved { ALL_SQL } else { OPEN_SQL };
        self.query_findings(sql, None, None).await
    }

    /// Unresolved findings of the host at `ip`.
    pub async fn host_findings(&self, ip: &str) -> Result<Vec<Finding>, StoreError> {
        self.query_findings(HOST_SQL, Some(ip), None).await
    }

    /// Change the status of finding `id`; `false` if it does not exist.
    pub async fn set_finding_status(
        &self,
        id: u32,
        status: FindingStatus,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE findings SET status = ?, status_ms = ? WHERE id = ?")
            .bind(status.code())
            .bind(now_ms())
            .bind(i64::from(id))
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::Confidence;
    use crate::security::EvidenceKey;

    fn finding(rule: &str, ip: &str, port: u16) -> Finding {
        Finding {
            id: None,
            rule_id: rule.to_owned(),
            severity: Severity::High,
            confidence: Confidence::Medium,
            host_ip: ip.to_owned(),
            port: Some(port),
            protocol: Some("tcp".into()),
            evidence: vec![Evidence::new(EvidenceKey::Port, format!("{port}/tcp"))],
            notes: Vec::new(),
            cve_ids: vec!["CVE-2024-0001".into()],
            kev: true,
            status: FindingStatus::New,
            first_seen_ms: None,
            last_seen_ms: None,
        }
    }

    async fn scan(store: &Store) -> u32 {
        store
            .begin_scan("ports", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap()
    }

    fn covers<'a>(hosts: &'a [String], ports: &'a [u16]) -> Option<ScanCoverage<'a>> {
        Some(ScanCoverage {
            hosts: Some(hosts),
            ports: Some(ports),
            udp_ports: Some(&[]),
            keep_rules: &[],
            only_rules: None,
        })
    }

    #[tokio::test]
    async fn saves_and_round_trips_findings() {
        let store = Store::in_memory().await.unwrap();
        let s = scan(&store).await;
        let saved = store
            .save_findings(s, &[finding("telnet-open", "192.168.1.5", 23)], None)
            .await
            .unwrap();
        assert_eq!(saved.len(), 1);
        let f = &saved[0];
        assert!(f.id.is_some());
        assert_eq!(f.status, FindingStatus::New);
        assert_eq!(f.port, Some(23));
        assert_eq!(f.protocol.as_deref(), Some("tcp"));
        assert_eq!(f.evidence[0].value, "23/tcp");
        assert_eq!(f.cve_ids, ["CVE-2024-0001"]);
        assert!(f.kev);
        assert!(f.first_seen_ms.is_some());
        assert_eq!(store.host_findings("192.168.1.5").await.unwrap().len(), 1);
        assert!(store.host_findings("192.168.1.6").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rescans_keep_user_decisions() {
        let store = Store::in_memory().await.unwrap();
        let hosts = vec!["192.168.1.5".to_string()];
        let ports = [23, 80];
        let first = store
            .save_findings(
                scan(&store).await,
                &[
                    finding("telnet-open", "192.168.1.5", 23),
                    finding("http-login-cleartext", "192.168.1.5", 80),
                ],
                covers(&hosts, &ports),
            )
            .await
            .unwrap();
        let telnet = first.iter().find(|f| f.rule_id == "telnet-open").unwrap();
        assert!(
            store
                .set_finding_status(telnet.id.unwrap(), FindingStatus::Ignored)
                .await
                .unwrap()
        );
        assert!(
            !store
                .set_finding_status(9999, FindingStatus::Ignored)
                .await
                .unwrap()
        );

        // Same problems seen again: no duplicates, "ignored" is kept.
        let second = store
            .save_findings(
                scan(&store).await,
                &[
                    finding("telnet-open", "192.168.1.5", 23),
                    finding("http-login-cleartext", "192.168.1.5", 80),
                ],
                covers(&hosts, &ports),
            )
            .await
            .unwrap();
        assert_eq!(second.len(), 2);
        let all = store.findings(true).await.unwrap();
        assert_eq!(all.len(), 2);
        let status = |rule: &str| all.iter().find(|f| f.rule_id == rule).unwrap().status;
        assert_eq!(status("telnet-open"), FindingStatus::Ignored);
        assert_eq!(status("http-login-cleartext"), FindingStatus::New);
    }

    #[tokio::test]
    async fn complete_scans_resolve_and_reopen_findings() {
        let store = Store::in_memory().await.unwrap();
        let hosts = vec!["192.168.1.5".to_string(), "192.168.1.6".to_string()];
        let ports = [23];
        store
            .save_findings(
                scan(&store).await,
                &[
                    finding("telnet-open", "192.168.1.5", 23),
                    finding("telnet-open", "192.168.1.6", 23),
                    finding("redis-open", "192.168.1.5", 6379),
                ],
                None,
            )
            .await
            .unwrap();

        // A partial scan (no coverage) never resolves anything.
        store
            .save_findings(scan(&store).await, &[], None)
            .await
            .unwrap();
        assert_eq!(store.findings(false).await.unwrap().len(), 3);

        // Port 23 scanned on both hosts; only .6 still has Telnet.
        store
            .save_findings(
                scan(&store).await,
                &[finding("telnet-open", "192.168.1.6", 23)],
                covers(&hosts, &ports),
            )
            .await
            .unwrap();
        let open = store.findings(false).await.unwrap();
        let open_keys: Vec<_> = open.iter().map(|f| (f.host_ip.as_str(), f.port)).collect();
        assert_eq!(
            open_keys,
            [("192.168.1.5", Some(6379)), ("192.168.1.6", Some(23))],
            "6379 was not scanned, so it stays open"
        );

        // Telnet on .5 comes back → new again.
        store
            .save_findings(
                scan(&store).await,
                &[finding("telnet-open", "192.168.1.5", 23)],
                None,
            )
            .await
            .unwrap();
        let all = store.findings(true).await.unwrap();
        let back = all
            .iter()
            .find(|f| f.host_ip == "192.168.1.5" && f.port == Some(23))
            .unwrap();
        assert_eq!(back.status, FindingStatus::New);
        assert_eq!(all.len(), 3, "the row is reused, not duplicated");
    }

    #[tokio::test]
    async fn udp_findings_resolve_only_when_udp_was_covered() {
        let store = Store::in_memory().await.unwrap();
        let hosts = vec!["192.168.1.5".to_string()];
        let mut udp = finding("memcached-open", "192.168.1.5", 11211);
        udp.protocol = Some("udp".into());
        let tcp = finding("memcached-open", "192.168.1.5", 11211);
        let saved = store
            .save_findings(scan(&store).await, &[udp, tcp], None)
            .await
            .unwrap();
        assert_eq!(saved.len(), 2, "one row per protocol");

        // TCP 11211 scanned, UDP not asked: only the TCP finding resolves.
        let tcp_only = ScanCoverage {
            hosts: Some(&hosts),
            ports: Some(&[11211]),
            udp_ports: Some(&[]),
            keep_rules: &[],
            only_rules: None,
        };
        store
            .save_findings(scan(&store).await, &[], Some(tcp_only))
            .await
            .unwrap();
        let open = store.findings(false).await.unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].protocol.as_deref(), Some("udp"));

        let with_udp = ScanCoverage {
            hosts: Some(&hosts),
            ports: Some(&[]),
            udp_ports: Some(&[11211]),
            keep_rules: &[],
            only_rules: None,
        };
        store
            .save_findings(scan(&store).await, &[], Some(with_udp))
            .await
            .unwrap();
        assert!(store.findings(false).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn ignored_findings_are_not_auto_resolved() {
        let store = Store::in_memory().await.unwrap();
        let hosts = vec!["192.168.1.5".to_string()];
        let saved = store
            .save_findings(
                scan(&store).await,
                &[finding("telnet-open", "192.168.1.5", 23)],
                None,
            )
            .await
            .unwrap();
        store
            .set_finding_status(saved[0].id.unwrap(), FindingStatus::Ignored)
            .await
            .unwrap();
        store
            .save_findings(scan(&store).await, &[], covers(&hosts, &[23]))
            .await
            .unwrap();
        let all = store.findings(true).await.unwrap();
        assert_eq!(all[0].status, FindingStatus::Ignored);
    }
}
