//! Scan history (M5): list past scans with counts, load one scan with
//! everything it saw, delete scans.

use serde::Serialize;
use specta::Type;
use sqlx::Row;

use super::{ScanRecord, Store, StoreError, row_to_scan};
use crate::discovery::Host;
use crate::history::{ScanCoverageRecord, ServiceLabel, ServiceSnapshot};
use crate::portscan::model::PortService;
use crate::security::model::Finding;

/// Most scans returned by one [`Store::list_scans`] call.
pub const MAX_HISTORY_PAGE: u32 = 500;

/// One scan in the history list.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub scan: ScanRecord,
    /// Devices found (discovery) or devices with open ports (port scan).
    pub host_count: u32,
    /// Open ports found.
    pub service_count: u32,
    /// Security findings observed by the scan.
    pub finding_count: u32,
}

/// A scan with everything it saw.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanDetail {
    pub scan: ScanRecord,
    /// Devices found by a discovery scan (empty for port scans).
    pub hosts: Vec<Host>,
    /// Open ports found by a port scan.
    pub services: Vec<PortService>,
    /// Findings observed by a port scan, with their current status.
    pub findings: Vec<Finding>,
}

/// Static SQL only (sqlx rejects runtime-built strings). `?1` = kind filter
/// (NULL = all), `?2` = only ids below (NULL = from the newest), `?3` = limit.
const LIST_SQL: &str = "SELECT s.id, s.kind, s.target, s.status, s.started_ms, s.finished_ms,
        MAX((SELECT COUNT(*) FROM scan_hosts WHERE scan_id = s.id),
            (SELECT COUNT(DISTINCT ip) FROM scan_services WHERE scan_id = s.id)) AS host_count,
        (SELECT COUNT(*) FROM scan_services WHERE scan_id = s.id) AS service_count,
        (SELECT COUNT(*) FROM scan_findings WHERE scan_id = s.id) AS finding_count
     FROM scans s
     WHERE (?1 IS NULL OR s.kind = ?1) AND (?2 IS NULL OR s.id < ?2)
     ORDER BY s.id DESC
     LIMIT ?3";

fn count(row: &sqlx::sqlite::SqliteRow, column: &str) -> u32 {
    u32::try_from(row.get::<i64, _>(column)).unwrap_or(0)
}

impl Store {
    /// Past scans, newest first. `before_id` continues a previous page.
    pub async fn list_scans(
        &self,
        kind: Option<&str>,
        limit: u32,
        before_id: Option<u32>,
    ) -> Result<Vec<ScanSummary>, StoreError> {
        let limit = limit.clamp(1, MAX_HISTORY_PAGE);
        let rows = sqlx::query(LIST_SQL)
            .bind(kind)
            .bind(before_id.map(i64::from))
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|r| ScanSummary {
                scan: row_to_scan(r),
                host_count: count(r, "host_count"),
                service_count: count(r, "service_count"),
                finding_count: count(r, "finding_count"),
            })
            .collect())
    }

    /// One scan by id.
    pub async fn scan(&self, scan_id: u32) -> Result<Option<ScanRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, kind, target, status, started_ms, finished_ms FROM scans WHERE id = ?",
        )
        .bind(i64::from(scan_id))
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_scan))
    }

    /// A scan with its hosts, open ports and findings; `None` if unknown.
    pub async fn scan_detail(&self, scan_id: u32) -> Result<Option<ScanDetail>, StoreError> {
        let Some(scan) = self.scan(scan_id).await? else {
            return Ok(None);
        };
        Ok(Some(ScanDetail {
            hosts: self.scan_hosts(scan_id).await?,
            services: self.scan_services(scan_id).await?,
            findings: self.scan_findings(scan_id).await?,
            scan,
        }))
    }

    /// Delete a finished scan and what only it recorded (the links to
    /// hosts, services and findings). Devices, services and findings
    /// themselves stay – later scans may refer to them. Returns `false` if
    /// the scan does not exist or is still running.
    pub async fn delete_scan(&self, scan_id: u32) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM scans WHERE id = ? AND status <> 'running'")
            .bind(i64::from(scan_id))
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Stored options JSON and coverage JSON (if any) of a scan.
    pub async fn scan_meta(&self, scan_id: u32) -> Result<(String, Option<String>), StoreError> {
        let row = sqlx::query("SELECT options, coverage_json FROM scans WHERE id = ?")
            .bind(i64::from(scan_id))
            .fetch_optional(&self.pool)
            .await?;
        Ok(row
            .map(|r| (r.get("options"), r.get("coverage_json")))
            .unwrap_or_default())
    }

    /// Remember what a finished port scan covered (basis for scan diffs).
    pub async fn set_scan_coverage(
        &self,
        scan_id: u32,
        coverage: &ScanCoverageRecord,
    ) -> Result<(), StoreError> {
        let json = serde_json::to_string(coverage).unwrap_or_default();
        sqlx::query("UPDATE scans SET coverage_json = ? WHERE id = ?")
            .bind(json)
            .bind(i64::from(scan_id))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Open ports of a scan as that scan identified them. Rows saved before
    /// snapshots existed fall back to the latest known service.
    pub async fn service_snapshots(
        &self,
        scan_id: u32,
    ) -> Result<Vec<ServiceSnapshot>, StoreError> {
        let rows = sqlx::query(
            "SELECT s.host_id, ss.ip, s.port, s.protocol, ss.snapshot,
                    CASE WHEN ss.snapshot = 1 THEN ss.name ELSE s.name END AS name,
                    CASE WHEN ss.snapshot = 1 THEN ss.product ELSE s.product END AS product,
                    CASE WHEN ss.snapshot = 1 THEN ss.version ELSE s.version END AS version
             FROM scan_services ss JOIN services s ON s.id = ss.service_id
             WHERE ss.scan_id = ?",
        )
        .bind(i64::from(scan_id))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| ServiceSnapshot {
                host_id: r.get("host_id"),
                ip: r.get("ip"),
                port: u16::try_from(r.get::<i64, _>("port")).unwrap_or(0),
                protocol: r.get("protocol"),
                label: ServiceLabel {
                    name: r.get("name"),
                    product: r.get("product"),
                    version: r.get("version"),
                },
                snapshot: r.get::<i64, _>("snapshot") != 0,
            })
            .collect())
    }

    /// The latest completed scan of the same kind and target before `scan`.
    pub async fn previous_comparable_scan(
        &self,
        scan: &ScanRecord,
    ) -> Result<Option<ScanRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, kind, target, status, started_ms, finished_ms FROM scans
             WHERE kind = ? AND target = ? AND status = 'completed' AND id < ?
             ORDER BY id DESC LIMIT 1",
        )
        .bind(&scan.kind)
        .bind(&scan.target)
        .bind(i64::from(scan.id))
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_scan))
    }

    /// Mark scans left `running` by a previous run of the app (crash, power
    /// loss) as failed. Call once at startup, before any scan starts.
    pub async fn mark_interrupted_scans(&self) -> Result<u64, StoreError> {
        let result = sqlx::query("UPDATE scans SET status = 'failed' WHERE status = 'running'")
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::discovery::DiscoverySource;
    use crate::store::ScanStatus;

    async fn discovery_with_hosts(store: &Store, hosts: u8) -> u32 {
        let id = store
            .begin_scan("discovery", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        for i in 1..=hosts {
            let mut host = Host::new(Ipv4Addr::new(192, 168, 1, i));
            host.add_source(DiscoverySource::Icmp);
            store.save_host(id, &host).await.unwrap();
        }
        store.finish_scan(id, ScanStatus::Completed).await.unwrap();
        id
    }

    async fn port_scan(store: &Store, ports: &[(&str, u16)]) -> u32 {
        let id = store
            .begin_scan("ports", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        for (ip, port) in ports {
            store
                .save_service(id, &PortService::open(ip, *port, 1.0))
                .await
                .unwrap();
        }
        store.finish_scan(id, ScanStatus::Completed).await.unwrap();
        id
    }

    #[tokio::test]
    async fn lists_scans_newest_first_with_counts() {
        let store = Store::in_memory().await.unwrap();
        let d = discovery_with_hosts(&store, 3).await;
        let p = port_scan(
            &store,
            &[
                ("192.168.1.1", 22),
                ("192.168.1.1", 80),
                ("192.168.1.2", 443),
            ],
        )
        .await;

        let all = store.list_scans(None, 50, None).await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].scan.id, p);
        assert_eq!(all[0].host_count, 2);
        assert_eq!(all[0].service_count, 3);
        assert_eq!(all[1].scan.id, d);
        assert_eq!(all[1].host_count, 3);
        assert_eq!(all[1].service_count, 0);
        assert_eq!(all[1].finding_count, 0);
    }

    #[tokio::test]
    async fn filters_by_kind_and_pages() {
        let store = Store::in_memory().await.unwrap();
        let first = discovery_with_hosts(&store, 1).await;
        port_scan(&store, &[]).await;
        let third = discovery_with_hosts(&store, 1).await;

        let discoveries = store.list_scans(Some("discovery"), 50, None).await.unwrap();
        let ids: Vec<u32> = discoveries.iter().map(|s| s.scan.id).collect();
        assert_eq!(ids, vec![third, first]);

        let page1 = store.list_scans(None, 2, None).await.unwrap();
        assert_eq!(page1.len(), 2);
        let page2 = store
            .list_scans(None, 2, Some(page1[1].scan.id))
            .await
            .unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].scan.id, first);
    }

    #[tokio::test]
    async fn loads_scan_detail() {
        let store = Store::in_memory().await.unwrap();
        let d = discovery_with_hosts(&store, 2).await;
        let p = port_scan(&store, &[("192.168.1.1", 22)]).await;

        let detail = store.scan_detail(d).await.unwrap().unwrap();
        assert_eq!(detail.scan.kind, "discovery");
        assert_eq!(detail.hosts.len(), 2);
        assert!(detail.services.is_empty());

        let detail = store.scan_detail(p).await.unwrap().unwrap();
        assert_eq!(detail.services.len(), 1);
        assert!(detail.hosts.is_empty());

        assert!(store.scan_detail(9999).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn deletes_finished_scans_but_keeps_devices() {
        let store = Store::in_memory().await.unwrap();
        let old = discovery_with_hosts(&store, 2).await;
        let newer = discovery_with_hosts(&store, 2).await;

        assert!(store.delete_scan(old).await.unwrap());
        assert!(!store.delete_scan(old).await.unwrap());
        assert!(store.scan(old).await.unwrap().is_none());
        // The devices are still known and linked to the newer scan.
        assert_eq!(store.scan_hosts(newer).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn running_scans_cannot_be_deleted_and_are_marked_failed_on_start() {
        let store = Store::in_memory().await.unwrap();
        let running = store
            .begin_scan("discovery", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        assert!(!store.delete_scan(running).await.unwrap());

        assert_eq!(store.mark_interrupted_scans().await.unwrap(), 1);
        let scan = store.scan(running).await.unwrap().unwrap();
        assert_eq!(scan.status, ScanStatus::Failed);
        assert!(store.delete_scan(running).await.unwrap());
    }
}
