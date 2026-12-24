//! Persistence of router UPnP checks.

use std::collections::HashSet;

use sqlx::Row;

use super::{Store, StoreError, now_ms};
use crate::upnp_igd::{PortMapping, RouterUpnp};

/// Earlier checks searched for the last complete one.
const MAX_BASELINE_CHECKS: i64 = 50;

type MappingKey = (String, u16, String, u16);

/// What identifies a mapping between two checks.
fn mapping_key(m: &PortMapping) -> MappingKey {
    (
        m.protocol.clone(),
        m.external_port,
        m.internal_client.clone(),
        m.internal_port,
    )
}

/// A stored router check.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredUpnpCheck {
    pub scan_id: u32,
    pub checked_ms: f64,
    pub router: RouterUpnp,
}

impl Store {
    /// Save the result of check `scan_id`. Mappings missing from the
    /// earlier checks (see [`Self::known_mappings`]) get `is_new`. Returns
    /// the result as stored.
    pub async fn save_upnp_check(
        &self,
        scan_id: u32,
        router: &RouterUpnp,
    ) -> Result<RouterUpnp, StoreError> {
        let mut router = router.clone();
        if let Some(known) = self.known_mappings(&router).await? {
            for m in &mut router.mappings {
                m.is_new = !known.contains(&mapping_key(m));
            }
        }
        let json = serde_json::to_string(&router).unwrap_or_default();
        sqlx::query(
            "INSERT OR REPLACE INTO upnp_checks (scan_id, result_json, checked_ms) VALUES (?, ?, ?)",
        )
        .bind(i64::from(scan_id))
        .bind(json)
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(router)
    }

    /// Mappings of `router` known before: those of its last complete check
    /// and of incomplete ones since then. `None` when it was never read
    /// completely – everything would look new.
    async fn known_mappings(
        &self,
        router: &RouterUpnp,
    ) -> Result<Option<HashSet<MappingKey>>, StoreError> {
        let rows = sqlx::query(
            "SELECT result_json FROM upnp_checks
             ORDER BY checked_ms DESC, scan_id DESC LIMIT ?",
        )
        .bind(MAX_BASELINE_CHECKS)
        .fetch_all(&self.pool)
        .await?;
        let mut known = HashSet::new();
        for row in rows {
            let Ok(earlier) = serde_json::from_str::<RouterUpnp>(row.get("result_json")) else {
                continue;
            };
            if !earlier.found || earlier.router_ip != router.router_ip {
                continue;
            }
            known.extend(earlier.mappings.iter().map(mapping_key));
            if earlier.complete {
                return Ok(Some(known));
            }
        }
        Ok(None)
    }

    /// The most recent saved check.
    pub async fn last_upnp_check(&self) -> Result<Option<StoredUpnpCheck>, StoreError> {
        let row = sqlx::query(
            "SELECT scan_id, result_json, checked_ms FROM upnp_checks
             ORDER BY checked_ms DESC, scan_id DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.and_then(|r| {
            let router = serde_json::from_str(r.get::<&str, _>("result_json")).ok()?;
            Some(StoredUpnpCheck {
                scan_id: u32::try_from(r.get::<i64, _>("scan_id")).unwrap_or(u32::MAX),
                checked_ms: r.get::<i64, _>("checked_ms") as f64,
                router,
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upnp_igd::NatKind;

    fn mapping(port: u16) -> PortMapping {
        PortMapping {
            external_port: port,
            protocol: "TCP".into(),
            internal_client: "192.168.1.20".into(),
            internal_port: port,
            description: String::new(),
            enabled: true,
            lease_seconds: 0,
            remote_host: String::new(),
            is_new: false,
        }
    }

    fn router(ports: &[u16]) -> RouterUpnp {
        RouterUpnp {
            found: true,
            router_ip: Some("192.168.1.1".into()),
            name: None,
            model: None,
            external_ip: None,
            nat: NatKind::Unknown,
            mappings: ports.iter().copied().map(mapping).collect(),
            complete: true,
        }
    }

    async fn check(store: &Store, ports: &[u16]) -> RouterUpnp {
        let id = store
            .begin_scan("upnp", "192.168.1.1", "standard", "{}")
            .await
            .unwrap();
        store.save_upnp_check(id, &router(ports)).await.unwrap()
    }

    #[tokio::test]
    async fn marks_mappings_missing_from_the_previous_check_as_new() {
        let store = Store::in_memory().await.unwrap();
        assert!(store.last_upnp_check().await.unwrap().is_none());

        let first = check(&store, &[80]).await;
        assert!(!first.mappings[0].is_new, "first check has no baseline");

        let second = check(&store, &[80, 3389]).await;
        assert!(!second.mappings[0].is_new);
        assert!(second.mappings[1].is_new);

        let last = store.last_upnp_check().await.unwrap().unwrap();
        assert_eq!(last.router, second);
    }

    #[tokio::test]
    async fn an_incomplete_check_is_no_baseline() {
        let store = Store::in_memory().await.unwrap();
        check(&store, &[80, 443]).await;
        // The router stopped answering after one new entry.
        let id = store
            .begin_scan("upnp", "192.168.1.1", "standard", "{}")
            .await
            .unwrap();
        let mut broken = router(&[8080]);
        broken.complete = false;
        let broken = store.save_upnp_check(id, &broken).await.unwrap();
        assert!(broken.mappings[0].is_new);

        let third = check(&store, &[80, 443, 8080, 3389]).await;
        let new: Vec<u16> = third
            .mappings
            .iter()
            .filter(|m| m.is_new)
            .map(|m| m.external_port)
            .collect();
        assert_eq!(new, [3389]);
    }

    #[tokio::test]
    async fn deleting_the_scan_deletes_the_check() {
        let store = Store::in_memory().await.unwrap();
        check(&store, &[80]).await;
        let id = store.last_upnp_check().await.unwrap().unwrap().scan_id;
        store
            .finish_scan(id, crate::store::ScanStatus::Completed)
            .await
            .unwrap();
        assert!(store.delete_scan(id).await.unwrap());
        assert!(store.last_upnp_check().await.unwrap().is_none());
    }
}
