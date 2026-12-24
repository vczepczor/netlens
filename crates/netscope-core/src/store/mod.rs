//! Persistent storage in SQLite (scan history, hosts, audit log).
//!
//! Queries use the runtime `sqlx::query` API (no compile-time database
//! needed); the schema lives in `migrations/` and is applied on open.

use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use specta::Type;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use thiserror::Error;

use crate::discovery::{DiscoverySource, Host, HostService};

pub mod cve;
mod findings;
mod history;
mod invasive;
mod os;
mod schedules;
mod services;
mod upnp;

pub use findings::ScanCoverage;
pub use history::{ScanDetail, ScanSummary};
pub use invasive::InvasiveChecks;
pub use upnp::StoredUpnpCheck;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("database migration failed: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
}

impl StoreError {
    pub fn code(&self) -> &'static str {
        "store.database"
    }
}

/// Current time as Unix milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ScanStatus {
    Running,
    Completed,
    Cancelled,
    Failed,
}

impl ScanStatus {
    fn as_str(self) -> &'static str {
        match self {
            ScanStatus::Running => "running",
            ScanStatus::Completed => "completed",
            ScanStatus::Cancelled => "cancelled",
            ScanStatus::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "completed" => ScanStatus::Completed,
            "cancelled" => ScanStatus::Cancelled,
            "failed" => ScanStatus::Failed,
            _ => ScanStatus::Running,
        }
    }
}

/// A stored scan (without its hosts).
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanRecord {
    pub id: u32,
    pub kind: String,
    pub target: String,
    pub status: ScanStatus,
    pub started_ms: f64,
    pub finished_ms: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub at_ms: i64,
    pub action: String,
    pub target: String,
    pub details: Option<String>,
}

/// Map a row with the columns `id, kind, target, status, started_ms,
/// finished_ms` to a [`ScanRecord`].
pub(super) fn row_to_scan(r: &sqlx::sqlite::SqliteRow) -> ScanRecord {
    ScanRecord {
        id: u32::try_from(r.get::<i64, _>("id")).unwrap_or(u32::MAX),
        kind: r.get("kind"),
        target: r.get("target"),
        status: ScanStatus::parse(r.get::<&str, _>("status")),
        started_ms: r.get::<i64, _>("started_ms") as f64,
        finished_ms: r.get::<Option<i64>, _>("finished_ms").map(|v| v as f64),
    }
}

/// Handle to the NetScope database. Cheap to clone (connection pool).
#[derive(Debug, Clone)]
pub struct Store {
    pool: SqlitePool,
}

/// How long an address is assumed to belong to the same device when its MAC
/// address was not known yet (a usual DHCP lease).
const ADOPT_WITHIN_MS: i64 = 24 * 60 * 60 * 1000;

impl Store {
    /// Open (or create) the database file and apply migrations.
    pub async fn open(path: &Path) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            // Safe with WAL: a power failure can lose the last moments of a
            // scan but never damages the file. `Full` would wait for the
            // disk after every single service.
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        Self::migrate(pool).await
    }

    /// Private in-memory database (tests, CLI without `--db`).
    pub async fn in_memory() -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
        // One connection: every connection would get its own empty database.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        Self::migrate(pool).await
    }

    async fn migrate(pool: SqlitePool) -> Result<Self, StoreError> {
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    /// Record the start of a scan; returns its id.
    pub async fn begin_scan(
        &self,
        kind: &str,
        target: &str,
        privilege_mode: &str,
        options_json: &str,
    ) -> Result<u32, StoreError> {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO scans (kind, target, privilege_mode, options, started_ms, status)
             VALUES (?, ?, ?, ?, ?, 'running') RETURNING id",
        )
        .bind(kind)
        .bind(target)
        .bind(privilege_mode)
        .bind(options_json)
        .bind(now_ms())
        .fetch_one(&self.pool)
        .await?;
        Ok(u32::try_from(id).unwrap_or(u32::MAX))
    }

    pub async fn finish_scan(&self, scan_id: u32, status: ScanStatus) -> Result<(), StoreError> {
        sqlx::query("UPDATE scans SET status = ?, finished_ms = ? WHERE id = ?")
            .bind(status.as_str())
            .bind(now_ms())
            .bind(i64::from(scan_id))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Insert or update a host and link it to the scan.
    ///
    /// A port scan knows only the address, so it may have created the host as
    /// `ip:…`. When the MAC address becomes known, that record is taken over;
    /// a second one would show every port twice and bring back findings the
    /// user has ignored.
    pub async fn save_host(&self, scan_id: u32, host: &Host) -> Result<(), StoreError> {
        let now = now_ms();
        let mut tx = self.pool.begin().await?;

        if host.mac.is_some() {
            sqlx::query(
                "UPDATE hosts SET identity = ?1 WHERE identity = ?2 AND last_seen_ms > ?3
                 AND NOT EXISTS (SELECT 1 FROM hosts WHERE identity = ?1)",
            )
            .bind(host.identity())
            .bind(format!("ip:{}", host.ip))
            .bind(now - ADOPT_WITHIN_MS)
            .execute(&mut *tx)
            .await?;
        }

        let host_id: i64 = sqlx::query_scalar(
            "INSERT INTO hosts (identity, ip, mac, vendor, random_mac, first_seen_ms, last_seen_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(identity) DO UPDATE SET
                ip = excluded.ip,
                mac = COALESCE(excluded.mac, hosts.mac),
                vendor = COALESCE(excluded.vendor, hosts.vendor),
                random_mac = excluded.random_mac,
                last_seen_ms = excluded.last_seen_ms
             RETURNING id",
        )
        .bind(host.identity())
        .bind(&host.ip)
        .bind(&host.mac)
        .bind(&host.vendor)
        .bind(host.random_mac)
        .bind(now)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;

        for name in &host.names {
            sqlx::query(
                "INSERT OR IGNORE INTO host_names (host_id, name, source) VALUES (?, ?, ?)",
            )
            .bind(host_id)
            .bind(&name.name)
            .bind(name.source.as_str())
            .execute(&mut *tx)
            .await?;
        }
        for service in &host.services {
            sqlx::query(
                "INSERT INTO host_services (host_id, source, name, detail) VALUES (?, ?, ?, ?)
                 ON CONFLICT(host_id, source, name) DO UPDATE SET detail = excluded.detail",
            )
            .bind(host_id)
            .bind(service.source.as_str())
            .bind(&service.name)
            .bind(&service.detail)
            .execute(&mut *tx)
            .await?;
        }
        let sources: Vec<&str> = host.sources.iter().map(|s| s.as_str()).collect();
        sqlx::query(
            "INSERT OR REPLACE INTO scan_hosts (scan_id, host_id, ip, latency_ms, sources)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(i64::from(scan_id))
        .bind(host_id)
        .bind(&host.ip)
        .bind(host.latency_ms)
        .bind(sources.join(","))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Most recent scan of the given kind.
    pub async fn last_scan(&self, kind: &str) -> Result<Option<ScanRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, kind, target, status, started_ms, finished_ms FROM scans
             WHERE kind = ? ORDER BY started_ms DESC, id DESC LIMIT 1",
        )
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_scan))
    }

    /// Most recent completed scan of the given kind.
    pub async fn last_completed_scan(&self, kind: &str) -> Result<Option<ScanRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, kind, target, status, started_ms, finished_ms FROM scans
             WHERE kind = ? AND status = 'completed' ORDER BY started_ms DESC, id DESC LIMIT 1",
        )
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(row_to_scan))
    }

    /// Privilege mode a scan ran with (`standard` | `extended`).
    pub async fn scan_privilege_mode(&self, scan_id: u32) -> Result<Option<String>, StoreError> {
        Ok(
            sqlx::query_scalar("SELECT privilege_mode FROM scans WHERE id = ?")
                .bind(i64::from(scan_id))
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Hosts seen by a scan, sorted by IP, with names, services and history.
    pub async fn scan_hosts(&self, scan_id: u32) -> Result<Vec<Host>, StoreError> {
        let rows = sqlx::query(
            "SELECT h.id, sh.ip, h.mac, h.vendor, h.random_mac, h.first_seen_ms, h.last_seen_ms,
                    sh.latency_ms, sh.sources
             FROM scan_hosts sh JOIN hosts h ON h.id = sh.host_id
             WHERE sh.scan_id = ?",
        )
        .bind(i64::from(scan_id))
        .fetch_all(&self.pool)
        .await?;
        self.rows_to_hosts(rows).await
    }

    /// Devices with open ports in a port scan (as known from discovery:
    /// MAC, vendor, names), sorted by IP. Latency and sources stay empty –
    /// a port scan does not measure them.
    pub async fn port_scan_hosts(&self, scan_id: u32) -> Result<Vec<Host>, StoreError> {
        let rows = sqlx::query(
            "SELECT DISTINCT h.id, ss.ip, h.mac, h.vendor, h.random_mac, h.first_seen_ms,
                    h.last_seen_ms, NULL AS latency_ms, '' AS sources
             FROM scan_services ss
             JOIN services s ON s.id = ss.service_id
             JOIN hosts h ON h.id = s.host_id
             WHERE ss.scan_id = ?",
        )
        .bind(i64::from(scan_id))
        .fetch_all(&self.pool)
        .await?;
        self.rows_to_hosts(rows).await
    }

    /// Rows with the columns `id, ip, mac, vendor, random_mac, first_seen_ms,
    /// last_seen_ms, latency_ms, sources` to hosts with names and services.
    async fn rows_to_hosts(
        &self,
        rows: Vec<sqlx::sqlite::SqliteRow>,
    ) -> Result<Vec<Host>, StoreError> {
        let mut hosts = Vec::with_capacity(rows.len());
        for row in rows {
            let host_id: i64 = row.get("id");
            let ip: String = row.get("ip");
            let Ok(ipv4) = ip.parse() else { continue };
            let mut host = Host::new(ipv4);
            host.mac = row.get("mac");
            host.vendor = row.get("vendor");
            host.random_mac = row.get("random_mac");
            host.latency_ms = row.get("latency_ms");
            host.first_seen_ms = Some(row.get::<i64, _>("first_seen_ms") as f64);
            host.last_seen_ms = Some(row.get::<i64, _>("last_seen_ms") as f64);
            for source in row.get::<&str, _>("sources").split(',') {
                if let Some(s) = DiscoverySource::parse(source) {
                    host.add_source(s);
                }
            }

            let names = sqlx::query("SELECT name, source FROM host_names WHERE host_id = ?")
                .bind(host_id)
                .fetch_all(&self.pool)
                .await?;
            for n in names {
                if let Some(source) = DiscoverySource::parse(n.get::<&str, _>("source")) {
                    host.add_name(n.get::<&str, _>("name"), source);
                }
            }
            let services =
                sqlx::query("SELECT source, name, detail FROM host_services WHERE host_id = ?")
                    .bind(host_id)
                    .fetch_all(&self.pool)
                    .await?;
            for s in services {
                if let Some(source) = DiscoverySource::parse(s.get::<&str, _>("source")) {
                    host.add_service(HostService {
                        source,
                        name: s.get("name"),
                        detail: s.get("detail"),
                    });
                }
            }
            hosts.push(host);
        }
        hosts.sort_by_key(|h| {
            h.ip.parse::<std::net::Ipv4Addr>()
                .map(u32::from)
                .unwrap_or(u32::MAX)
        });
        Ok(hosts)
    }

    /// Append an entry to the audit log.
    pub async fn audit(
        &self,
        action: &str,
        target: &str,
        details: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO audit_log (at_ms, action, target, details) VALUES (?, ?, ?, ?)")
            .bind(now_ms())
            .bind(action)
            .bind(target)
            .bind(details)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Latest audit entries, newest first.
    pub async fn audit_entries(&self, limit: u32) -> Result<Vec<AuditEntry>, StoreError> {
        let rows = sqlx::query(
            "SELECT at_ms, action, target, details FROM audit_log ORDER BY id DESC LIMIT ?",
        )
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| AuditEntry {
                at_ms: r.get("at_ms"),
                action: r.get("action"),
                target: r.get("target"),
                details: r.get("details"),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn sample_host(last_octet: u8, mac: Option<&str>) -> Host {
        let mut host = Host::new(Ipv4Addr::new(192, 168, 1, last_octet));
        host.add_source(DiscoverySource::Icmp);
        if let Some(mac) = mac {
            host.set_mac(mac);
            host.add_source(DiscoverySource::Arp);
        }
        host.latency_ms = Some(1.5);
        host
    }

    /// Port scan first (address only), discovery with the MAC later.
    #[tokio::test]
    async fn learning_the_mac_keeps_services_and_ignored_findings() {
        use crate::portscan::PortService;
        use crate::security::FindingStatus;

        let store = Store::in_memory().await.unwrap();
        let ports = store
            .begin_scan("ports", "192.168.1.7", "standard", "{}")
            .await
            .unwrap();
        let mut telnet = PortService::open("192.168.1.7", 23, 1.0);
        telnet.service.name = Some("telnet".into());
        store.save_service(ports, &telnet).await.unwrap();
        let found =
            crate::security::evaluate(&[telnet.clone()], &crate::security::EvalContext::now());
        let id = store.save_findings(ports, &found, None).await.unwrap()[0]
            .id
            .unwrap();
        store
            .set_finding_status(id, FindingStatus::Ignored)
            .await
            .unwrap();

        let discovery = store
            .begin_scan("discovery", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        let host = sample_host(7, Some("AA-BB-CC-00-00-07"));
        store.save_host(discovery, &host).await.unwrap();
        store.save_service(ports, &telnet).await.unwrap();
        assert_eq!(store.host_services("192.168.1.7").await.unwrap().len(), 1);
        let again = store.save_findings(ports, &found, None).await.unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].status, FindingStatus::Ignored);
    }

    #[tokio::test]
    async fn an_old_address_is_not_taken_over() {
        let store = Store::in_memory().await.unwrap();
        let scan = store
            .begin_scan("discovery", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        store.save_host(scan, &sample_host(7, None)).await.unwrap();
        sqlx::query("UPDATE hosts SET last_seen_ms = last_seen_ms - ?")
            .bind(2 * ADOPT_WITHIN_MS)
            .execute(&store.pool)
            .await
            .unwrap();
        let host = sample_host(7, Some("AA-BB-CC-00-00-07"));
        store.save_host(scan, &host).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosts")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(count, 2, "probably another device by now");
    }

    #[tokio::test]
    async fn saves_and_loads_a_scan() {
        let store = Store::in_memory().await.unwrap();
        let scan = store
            .begin_scan("discovery", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();

        let mut router = sample_host(1, Some("AA-BB-CC-00-00-01"));
        router.vendor = Some("Example Corp".into());
        router.add_name("router.lan", DiscoverySource::Dns);
        router.add_service(HostService {
            source: DiscoverySource::Ssdp,
            name: "urn:schemas-upnp-org:device:InternetGatewayDevice:1".into(),
            detail: Some("Linux UPnP/1.0".into()),
        });
        store.save_host(scan, &router).await.unwrap();
        store.save_host(scan, &sample_host(20, None)).await.unwrap();
        store
            .finish_scan(scan, ScanStatus::Completed)
            .await
            .unwrap();

        let last = store.last_scan("discovery").await.unwrap().unwrap();
        assert_eq!(last.id, scan);
        assert_eq!(last.status, ScanStatus::Completed);
        assert!(last.finished_ms.is_some());

        let hosts = store.scan_hosts(scan).await.unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].ip, "192.168.1.1");
        assert_eq!(hosts[0].mac.as_deref(), Some("aa:bb:cc:00:00:01"));
        assert_eq!(hosts[0].vendor.as_deref(), Some("Example Corp"));
        assert_eq!(hosts[0].display_name.as_deref(), Some("router.lan"));
        assert_eq!(hosts[0].services.len(), 1);
        assert_eq!(
            hosts[0].sources,
            vec![DiscoverySource::Icmp, DiscoverySource::Arp]
        );
        assert!(hosts[0].first_seen_ms.is_some());
        assert_eq!(hosts[1].ip, "192.168.1.20");
    }

    #[tokio::test]
    async fn same_mac_is_the_same_host_across_scans() {
        let store = Store::in_memory().await.unwrap();
        let first = store
            .begin_scan("discovery", "net", "standard", "{}")
            .await
            .unwrap();
        store
            .save_host(first, &sample_host(10, Some("aa:bb:cc:00:00:10")))
            .await
            .unwrap();

        // The device got a new IP address in the second scan.
        let second = store
            .begin_scan("discovery", "net", "standard", "{}")
            .await
            .unwrap();
        store
            .save_host(second, &sample_host(99, Some("aa:bb:cc:00:00:10")))
            .await
            .unwrap();

        let hosts = store.scan_hosts(second).await.unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ip, "192.168.1.99");
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosts")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn audit_log_records_entries() {
        let store = Store::in_memory().await.unwrap();
        store
            .audit(
                "confirm_public_scan",
                "8.8.8.0/24",
                Some("user confirmed authorization"),
            )
            .await
            .unwrap();
        let entries = store.audit_entries(10).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "confirm_public_scan");
        assert_eq!(entries[0].target, "8.8.8.0/24");
    }

    #[tokio::test]
    async fn opens_a_database_file() {
        let dir = std::env::temp_dir().join(format!("netscope-test-{}", std::process::id()));
        // Windows reuses process ids: a database left by an earlier run
        // would already hold an audit entry.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.db");
        {
            let store = Store::open(&path).await.unwrap();
            store.audit("test", "x", None).await.unwrap();
        }
        let reopened = Store::open(&path).await.unwrap();
        assert_eq!(reopened.audit_entries(5).await.unwrap().len(), 1);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
