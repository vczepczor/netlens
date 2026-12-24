//! Persistence of open ports / services (M3).

use sqlx::Row;

use super::{Store, StoreError, now_ms};
use crate::portscan::model::PortService;
use crate::portscan::rules::{Confidence, ServiceInfo};

pub(super) fn confidence_str(c: Confidence) -> &'static str {
    match c {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
    }
}

pub(super) fn parse_confidence(s: &str) -> Confidence {
    match s {
        "high" => Confidence::High,
        "medium" => Confidence::Medium,
        _ => Confidence::Low,
    }
}

/// Static SQL only: sqlx rejects runtime-built strings (injection safety).
const SCAN_SERVICES_SQL: &str =
    "SELECT s.port, s.protocol, s.name, s.product, s.version, s.confidence, s.rule,
        s.banner, s.http_json, s.tls_json, s.smb_json, s.ssh_json, s.starttls_json, s.ftp_json, s.udp_json, s.first_seen_ms, s.last_seen_ms, ss.ip, ss.rtt_ms
     FROM scan_services ss JOIN services s ON s.id = ss.service_id WHERE ss.scan_id = ?";

const HOST_SERVICES_SQL: &str =
    "SELECT s.port, s.protocol, s.name, s.product, s.version, s.confidence, s.rule,
        s.banner, s.http_json, s.tls_json, s.smb_json, s.ssh_json, s.starttls_json, s.ftp_json, s.udp_json, s.first_seen_ms, s.last_seen_ms
     FROM services s WHERE s.host_id = (
        SELECT id FROM hosts WHERE ip = ? ORDER BY last_seen_ms DESC, id DESC LIMIT 1
     ) ORDER BY s.port, s.protocol";

fn row_to_service(row: &sqlx::sqlite::SqliteRow, ip: String, rtt_ms: Option<f64>) -> PortService {
    let parse_json = |col: &str| -> Option<String> { row.get::<Option<String>, _>(col) };
    PortService {
        ip,
        port: u16::try_from(row.get::<i64, _>("port")).unwrap_or(0),
        protocol: row.get("protocol"),
        rtt_ms,
        service: ServiceInfo {
            name: row.get("name"),
            product: row.get("product"),
            version: row.get("version"),
            confidence: parse_confidence(row.get::<&str, _>("confidence")),
            rule: row.get("rule"),
        },
        banner: row.get("banner"),
        http: parse_json("http_json").and_then(|j| serde_json::from_str(&j).ok()),
        tls: parse_json("tls_json").and_then(|j| serde_json::from_str(&j).ok()),
        smb: parse_json("smb_json").and_then(|j| serde_json::from_str(&j).ok()),
        ssh: parse_json("ssh_json").and_then(|j| serde_json::from_str(&j).ok()),
        starttls: parse_json("starttls_json").and_then(|j| serde_json::from_str(&j).ok()),
        ftp: parse_json("ftp_json").and_then(|j| serde_json::from_str(&j).ok()),
        udp: parse_json("udp_json").and_then(|j| serde_json::from_str(&j).ok()),
        first_seen_ms: Some(row.get::<i64, _>("first_seen_ms") as f64),
        last_seen_ms: Some(row.get::<i64, _>("last_seen_ms") as f64),
    }
}

impl Store {
    /// The host currently known under `ip`, creating a minimal host if needed.
    pub async fn host_id_for_ip(&self, ip: &str) -> Result<i64, StoreError> {
        if let Some(id) = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM hosts WHERE ip = ? ORDER BY last_seen_ms DESC, id DESC LIMIT 1",
        )
        .bind(ip)
        .fetch_optional(&self.pool)
        .await?
        {
            return Ok(id);
        }
        let now = now_ms();
        let id = sqlx::query_scalar(
            "INSERT INTO hosts (identity, ip, first_seen_ms, last_seen_ms) VALUES (?, ?, ?, ?)
             ON CONFLICT(identity) DO UPDATE SET last_seen_ms = excluded.last_seen_ms
             RETURNING id",
        )
        .bind(format!("ip:{ip}"))
        .bind(ip)
        .bind(now)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    /// Insert or update a service and link it to the scan.
    pub async fn save_service(
        &self,
        scan_id: u32,
        service: &PortService,
    ) -> Result<(), StoreError> {
        let host_id = self.host_id_for_ip(&service.ip).await?;
        let now = now_ms();
        let http_json = service
            .http
            .as_ref()
            .and_then(|h| serde_json::to_string(h).ok());
        let tls_json = service
            .tls
            .as_ref()
            .and_then(|t| serde_json::to_string(t).ok());
        let smb_json = service
            .smb
            .as_ref()
            .and_then(|s| serde_json::to_string(s).ok());
        let ssh_json = service
            .ssh
            .as_ref()
            .and_then(|s| serde_json::to_string(s).ok());
        let starttls_json = service
            .starttls
            .as_ref()
            .and_then(|s| serde_json::to_string(s).ok());
        let ftp_json = service
            .ftp
            .as_ref()
            .and_then(|f| serde_json::to_string(f).ok());
        let udp_json = service
            .udp
            .as_ref()
            .and_then(|u| serde_json::to_string(u).ok());
        let service_id: i64 = sqlx::query_scalar(
            "INSERT INTO services (host_id, port, protocol, name, product, version, confidence, rule,
                                   banner, http_json, tls_json, smb_json, ssh_json, starttls_json,
                                   ftp_json, udp_json,
                                   first_seen_ms, last_seen_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(host_id, port, protocol) DO UPDATE SET
                name = excluded.name, product = excluded.product, version = excluded.version,
                confidence = excluded.confidence, rule = excluded.rule, banner = excluded.banner,
                http_json = excluded.http_json, tls_json = excluded.tls_json,
                smb_json = excluded.smb_json, ssh_json = excluded.ssh_json,
                starttls_json = excluded.starttls_json, ftp_json = excluded.ftp_json,
                udp_json = excluded.udp_json, last_seen_ms = excluded.last_seen_ms
             RETURNING id",
        )
        .bind(host_id)
        .bind(i64::from(service.port))
        .bind(&service.protocol)
        .bind(&service.service.name)
        .bind(&service.service.product)
        .bind(&service.service.version)
        .bind(confidence_str(service.service.confidence))
        .bind(&service.service.rule)
        .bind(&service.banner)
        .bind(http_json)
        .bind(tls_json)
        .bind(smb_json)
        .bind(ssh_json)
        .bind(starttls_json)
        .bind(ftp_json)
        .bind(udp_json)
        .bind(now)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        sqlx::query(
            "INSERT OR REPLACE INTO scan_services
                (scan_id, service_id, ip, rtt_ms, name, product, version, snapshot)
             VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
        )
        .bind(i64::from(scan_id))
        .bind(service_id)
        .bind(&service.ip)
        .bind(service.rtt_ms)
        .bind(&service.service.name)
        .bind(&service.service.product)
        .bind(&service.service.version)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Services found open by a scan, sorted by IP and port.
    pub async fn scan_services(&self, scan_id: u32) -> Result<Vec<PortService>, StoreError> {
        let rows = sqlx::query(SCAN_SERVICES_SQL)
            .bind(i64::from(scan_id))
            .fetch_all(&self.pool)
            .await?;
        let mut services: Vec<PortService> = rows
            .iter()
            .map(|r| row_to_service(r, r.get("ip"), r.get("rtt_ms")))
            .collect();
        services.sort_by_key(|s| (ip_key(&s.ip), s.port));
        Ok(services)
    }

    /// All known services of the host currently at `ip`.
    pub async fn host_services(&self, ip: &str) -> Result<Vec<PortService>, StoreError> {
        let rows = sqlx::query(HOST_SERVICES_SQL)
            .bind(ip)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|r| row_to_service(r, ip.to_owned(), None))
            .collect())
    }

    /// IPv4 addresses seen by the most recent discovery scan.
    pub async fn last_discovery_ips(&self) -> Result<Vec<String>, StoreError> {
        let Some(scan) = self.last_scan(crate::discovery::run::SCAN_KIND).await? else {
            return Ok(Vec::new());
        };
        let ips = sqlx::query_scalar("SELECT ip FROM scan_hosts WHERE scan_id = ?")
            .bind(i64::from(scan.id))
            .fetch_all(&self.pool)
            .await?;
        Ok(ips)
    }
}

fn ip_key(ip: &str) -> u32 {
    ip.parse::<std::net::Ipv4Addr>()
        .map(u32::from)
        .unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::probe::HttpInfo;

    fn ssh(ip: &str) -> PortService {
        let mut s = PortService::open(ip, 22, 1.5);
        s.service = ServiceInfo {
            name: Some("ssh".into()),
            product: Some("OpenSSH".into()),
            version: Some("9.6p1".into()),
            confidence: Confidence::High,
            rule: Some("openssh".into()),
        };
        s.banner = Some("SSH-2.0-OpenSSH_9.6p1".into());
        s
    }

    #[tokio::test]
    async fn udp_and_tcp_services_on_one_port_stay_apart() {
        use crate::portscan::udp::UdpInfo;
        let store = Store::in_memory().await.unwrap();
        let scan = store
            .begin_scan("ports", "192.168.1.1", "standard", "{}")
            .await
            .unwrap();
        let tcp = PortService::open("192.168.1.1", 53, 1.0);
        let mut udp = PortService::open("192.168.1.1", 53, 1.0);
        udp.protocol = "udp".into();
        let mut info = UdpInfo {
            dns_recursion: Some(true),
            ..UdpInfo::default()
        };
        info.fact("dns.version", "dnsmasq-2.90");
        udp.udp = Some(info.clone());
        store.save_service(scan, &tcp).await.unwrap();
        store.save_service(scan, &udp).await.unwrap();

        let services = store.scan_services(scan).await.unwrap();
        assert_eq!(services.len(), 2);
        let loaded = services.iter().find(|s| s.protocol == "udp").unwrap();
        assert_eq!(loaded.udp.as_ref(), Some(&info));
        let tcp = services.iter().find(|s| s.protocol == "tcp").unwrap();
        assert!(tcp.udp.is_none());
    }

    #[tokio::test]
    async fn saves_and_loads_services() {
        let store = Store::in_memory().await.unwrap();
        let scan = store
            .begin_scan("ports", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        store
            .save_service(scan, &ssh("192.168.1.20"))
            .await
            .unwrap();
        let mut web = PortService::open("192.168.1.1", 80, 2.0);
        web.http = Some(HttpInfo {
            status: 200,
            server: Some("nginx".into()),
            title: None,
        });
        web.starttls = Some(crate::portscan::StartTlsInfo {
            protocol: crate::portscan::StartTlsProtocol::Smtp,
            offered: true,
            plain_login: None,
        });
        web.ftp = Some(crate::portscan::FtpInfo { anonymous: true });
        store.save_service(scan, &web).await.unwrap();

        let services = store.scan_services(scan).await.unwrap();
        assert_eq!(services.len(), 2);
        assert_eq!(
            (services[0].ip.as_str(), services[0].port),
            ("192.168.1.1", 80)
        );
        assert_eq!(
            services[0].http.as_ref().unwrap().server.as_deref(),
            Some("nginx")
        );
        assert_eq!(services[0].starttls, web.starttls);
        assert_eq!(services[0].ftp, web.ftp);
        assert_eq!(services[1].service.version.as_deref(), Some("9.6p1"));
        assert_eq!(services[1].service.confidence, Confidence::High);
        assert!(services[1].first_seen_ms.is_some());

        let host = store.host_services("192.168.1.20").await.unwrap();
        assert_eq!(host.len(), 1);
        assert_eq!(host[0].port, 22);
    }

    #[tokio::test]
    async fn rescanning_updates_instead_of_duplicating() {
        let store = Store::in_memory().await.unwrap();
        let a = store
            .begin_scan("ports", "x", "standard", "{}")
            .await
            .unwrap();
        store.save_service(a, &ssh("10.0.0.5")).await.unwrap();
        let b = store
            .begin_scan("ports", "x", "standard", "{}")
            .await
            .unwrap();
        let mut newer = ssh("10.0.0.5");
        newer.service.version = Some("9.7p1".into());
        store.save_service(b, &newer).await.unwrap();
        let all = store.host_services("10.0.0.5").await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].service.version.as_deref(), Some("9.7p1"));
    }

    #[tokio::test]
    async fn links_services_to_discovered_hosts() {
        let store = Store::in_memory().await.unwrap();
        let d = store
            .begin_scan("discovery", "net", "standard", "{}")
            .await
            .unwrap();
        let mut host = crate::discovery::Host::new("192.168.1.9".parse().unwrap());
        host.set_mac("aa:bb:cc:00:00:09");
        store.save_host(d, &host).await.unwrap();
        let known = store.host_id_for_ip("192.168.1.9").await.unwrap();
        let p = store
            .begin_scan("ports", "x", "standard", "{}")
            .await
            .unwrap();
        store.save_service(p, &ssh("192.168.1.9")).await.unwrap();
        assert_eq!(store.host_id_for_ip("192.168.1.9").await.unwrap(), known);
        assert_eq!(
            store.last_discovery_ips().await.unwrap(),
            vec!["192.168.1.9".to_string()]
        );
    }
}
