//! Offline cache of vulnerability data (M4): NVD answers per CPE, CVE
//! records and the CISA KEV catalog.

use sqlx::Row;

use super::{Store, StoreError, now_ms};
use crate::security::cve::classify;
use crate::security::cve::{CveRecord, KevEntry, VulnDataStatus};

/// Version of what a cached NVD answer contains. 2 = CVSS vectors stored.
/// Older answers are refreshed when online and still used offline.
pub const CVE_CACHE_FORMAT: i64 = 2;

pub const META_KEV_VERSION: &str = "kev_version";
pub const META_KEV_UPDATED: &str = "kev_updated_ms";
pub const META_NVD_UPDATED: &str = "nvd_updated_ms";
pub const META_LAST_ERROR: &str = "last_error";
pub const META_LAST_ERROR_MS: &str = "last_error_ms";

/// A cached NVD answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedQuery {
    pub cve_ids: Vec<String>,
    pub fetched_ms: i64,
    /// See [`CVE_CACHE_FORMAT`].
    pub format: i64,
}

impl Store {
    pub async fn meta(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(
            sqlx::query_scalar("SELECT value FROM security_meta WHERE key = ?")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn set_meta(&self, key: &str, value: Option<&str>) -> Result<(), StoreError> {
        match value {
            Some(v) => {
                sqlx::query("INSERT OR REPLACE INTO security_meta (key, value) VALUES (?, ?)")
                    .bind(key)
                    .bind(v)
                    .execute(&self.pool)
                    .await?;
            }
            None => {
                sqlx::query("DELETE FROM security_meta WHERE key = ?")
                    .bind(key)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }

    async fn meta_ms(&self, key: &str) -> Result<Option<i64>, StoreError> {
        Ok(self.meta(key).await?.and_then(|v| v.parse().ok()))
    }

    /// The cached NVD answer for `cpe`, if any (fresh or stale).
    pub async fn cve_query(&self, cpe: &str) -> Result<Option<CachedQuery>, StoreError> {
        let row =
            sqlx::query("SELECT cve_ids_json, fetched_ms, format FROM cve_queries WHERE cpe = ?")
                .bind(cpe)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|r| CachedQuery {
            cve_ids: serde_json::from_str(r.get::<&str, _>("cve_ids_json")).unwrap_or_default(),
            fetched_ms: r.get("fetched_ms"),
            format: r.get("format"),
        }))
    }

    /// Store NVD's answer for `cpe` (replaces the previous one).
    pub async fn save_cve_query(&self, cpe: &str, records: &[CveRecord]) -> Result<(), StoreError> {
        let now = now_ms();
        let mut tx = self.pool.begin().await?;
        for record in records {
            let json = serde_json::to_string(record).unwrap_or_default();
            sqlx::query(
                "INSERT OR REPLACE INTO cve_records (cve_id, score, record_json, nvd_kev, updated_ms)
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(&record.id)
            .bind(record.cvss_score)
            .bind(json)
            .bind(i64::from(record.kev))
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        let ids: Vec<&str> = records.iter().map(|r| r.id.as_str()).collect();
        sqlx::query(
            "INSERT OR REPLACE INTO cve_queries (cpe, cve_ids_json, fetched_ms, format) VALUES (?, ?, ?, ?)",
        )
        .bind(cpe)
        .bind(serde_json::to_string(&ids).unwrap_or_else(|_| "[]".into()))
        .bind(now)
        .bind(CVE_CACHE_FORMAT)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// CVE records by id, with KEV data merged in; highest score first.
    pub async fn cve_records(&self, ids: &[String]) -> Result<Vec<CveRecord>, StoreError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT r.record_json, r.nvd_kev, k.cve_id AS kev_id, k.ransomware
             FROM cve_records r LEFT JOIN kev_catalog k ON k.cve_id = r.cve_id
             WHERE r.cve_id IN (SELECT value FROM json_each(?))
             ORDER BY r.score DESC, r.cve_id DESC",
        )
        .bind(serde_json::to_string(ids).unwrap_or_else(|_| "[]".into()))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .filter_map(|row| {
                let mut record: CveRecord =
                    serde_json::from_str(row.get::<&str, _>("record_json")).ok()?;
                let in_kev = row.get::<Option<String>, _>("kev_id").is_some();
                record.kev = in_kev || row.get::<i64, _>("nvd_kev") != 0;
                record.ransomware = row.get::<Option<i64>, _>("ransomware").unwrap_or(0) != 0;
                // Older cache entries lack the derived fields.
                classify::annotate(&mut record);
                Some(record)
            })
            .collect())
    }

    /// Replace the KEV catalog.
    pub async fn replace_kev(&self, version: &str, entries: &[KevEntry]) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM kev_catalog")
            .execute(&mut *tx)
            .await?;
        for e in entries {
            let ransomware = e
                .known_ransomware_campaign_use
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("known"));
            sqlx::query(
                "INSERT OR REPLACE INTO kev_catalog (cve_id, vendor_project, product, name,
                    date_added, due_date, ransomware, required_action, short_description)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&e.cve_id)
            .bind(&e.vendor_project)
            .bind(&e.product)
            .bind(&e.vulnerability_name)
            .bind(&e.date_added)
            .bind(&e.due_date)
            .bind(i64::from(ransomware))
            .bind(&e.required_action)
            .bind(&e.short_description)
            .execute(&mut *tx)
            .await?;
        }
        for (key, value) in [
            (META_KEV_VERSION, version.to_owned()),
            (META_KEV_UPDATED, now_ms().to_string()),
        ] {
            sqlx::query("INSERT OR REPLACE INTO security_meta (key, value) VALUES (?, ?)")
                .bind(key)
                .bind(value)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Freshness of the offline data.
    pub async fn vuln_data_status(&self) -> Result<VulnDataStatus, StoreError> {
        let kev_entries: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM kev_catalog")
            .fetch_one(&self.pool)
            .await?;
        let cached: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cve_queries")
            .fetch_one(&self.pool)
            .await?;
        Ok(VulnDataStatus {
            kev_entries: u32::try_from(kev_entries).unwrap_or(0),
            kev_version: self.meta(META_KEV_VERSION).await?,
            kev_updated_ms: self.meta_ms(META_KEV_UPDATED).await?.map(|v| v as f64),
            nvd_updated_ms: self.meta_ms(META_NVD_UPDATED).await?.map(|v| v as f64),
            cached_products: u32::try_from(cached).unwrap_or(0),
            last_error: self.meta(META_LAST_ERROR).await?,
            last_error_ms: self.meta_ms(META_LAST_ERROR_MS).await?.map(|v| v as f64),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::Severity;

    fn record(id: &str, score: f64) -> CveRecord {
        CveRecord {
            id: id.into(),
            description: "desc".into(),
            cvss_score: Some(score),
            cvss_version: Some("3.1".into()),
            severity: Some(Severity::High),
            published: Some("2024-01-01".into()),
            references: vec![],
            kev: false,
            ransomware: false,
            cvss_vector: None,
            component: Default::default(),
            attack_vector: None,
            privileges_required: None,
            disputed: false,
            distribution_only: false,
            environment: Default::default(),
            conditional: false,
        }
    }

    fn kev(id: &str, ransomware: &str) -> KevEntry {
        KevEntry {
            cve_id: id.into(),
            vendor_project: "v".into(),
            product: "p".into(),
            vulnerability_name: "n".into(),
            date_added: "2024-02-01".into(),
            short_description: "s".into(),
            required_action: "patch".into(),
            due_date: None,
            known_ransomware_campaign_use: Some(ransomware.into()),
        }
    }

    #[tokio::test]
    async fn caches_queries_records_and_kev() {
        let store = Store::in_memory().await.unwrap();
        let cpe = "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*";
        assert!(store.cve_query(cpe).await.unwrap().is_none());

        store
            .save_cve_query(cpe, &[record("CVE-1", 5.0), record("CVE-2", 9.8)])
            .await
            .unwrap();
        let cached = store.cve_query(cpe).await.unwrap().unwrap();
        assert_eq!(cached.cve_ids, ["CVE-1", "CVE-2"]);

        store
            .replace_kev("2026.11.27", &[kev("CVE-2", "Known")])
            .await
            .unwrap();
        let records = store.cve_records(&cached.cve_ids).await.unwrap();
        let ids: Vec<_> = records.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["CVE-2", "CVE-1"], "highest score first");
        assert!(records[0].kev && records[0].ransomware);
        assert!(!records[1].kev);

        let status = store.vuln_data_status().await.unwrap();
        assert_eq!(status.kev_entries, 1);
        assert_eq!(status.kev_version.as_deref(), Some("2026.11.27"));
        assert!(status.kev_updated_ms.is_some());
        assert_eq!(status.cached_products, 1);

        // A refreshed catalog replaces the old one.
        store.replace_kev("2026.11.28", &[]).await.unwrap();
        assert!(!store.cve_records(&cached.cve_ids).await.unwrap()[0].kev);
    }

    #[tokio::test]
    async fn meta_values_can_be_set_and_cleared() {
        let store = Store::in_memory().await.unwrap();
        store
            .set_meta(META_LAST_ERROR, Some("network"))
            .await
            .unwrap();
        assert_eq!(
            store.meta(META_LAST_ERROR).await.unwrap().as_deref(),
            Some("network")
        );
        store.set_meta(META_LAST_ERROR, None).await.unwrap();
        assert!(store.meta(META_LAST_ERROR).await.unwrap().is_none());
    }
}
