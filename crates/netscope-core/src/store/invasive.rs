//! Which invasive checks the user switched on (all off by default).

use serde::{Deserialize, Serialize};
use specta::Type;

use super::{Store, StoreError, now_ms};

const SNMP_PUBLIC: &str = "snmp_public";

/// Checks that go beyond what an ordinary client would ask. Every one is
/// off until the user switches it on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct InvasiveChecks {
    /// Try the default SNMP community `public` (one read-only request).
    pub snmp_public: bool,
}

impl Store {
    pub async fn invasive_checks(&self) -> Result<InvasiveChecks, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM invasive_checks WHERE name = ?")
            .bind(SNMP_PUBLIC)
            .fetch_one(&self.pool)
            .await?;
        Ok(InvasiveChecks {
            snmp_public: count > 0,
        })
    }

    /// Switch checks on or off. A change and its audit entry are written
    /// together or not at all.
    pub async fn set_invasive_checks(&self, checks: InvasiveChecks) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let changed = if checks.snmp_public {
            sqlx::query("INSERT OR IGNORE INTO invasive_checks (name, enabled_ms) VALUES (?, ?)")
                .bind(SNMP_PUBLIC)
                .bind(now_ms())
                .execute(&mut *tx)
                .await?
        } else {
            sqlx::query("DELETE FROM invasive_checks WHERE name = ?")
                .bind(SNMP_PUBLIC)
                .execute(&mut *tx)
                .await?
        }
        .rows_affected();
        if changed > 0 {
            let action = if checks.snmp_public {
                "invasive_check.enabled"
            } else {
                "invasive_check.disabled"
            };
            sqlx::query(
                "INSERT INTO audit_log (at_ms, action, target, details) VALUES (?, ?, ?, NULL)",
            )
            .bind(now_ms())
            .bind(action)
            .bind(SNMP_PUBLIC)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn checks_are_off_by_default_and_every_change_is_audited() {
        let store = Store::in_memory().await.unwrap();
        assert!(!store.invasive_checks().await.unwrap().snmp_public);
        // Off → off changes nothing and records nothing.
        store
            .set_invasive_checks(InvasiveChecks::default())
            .await
            .unwrap();
        assert!(store.audit_entries(10).await.unwrap().is_empty());

        let on = InvasiveChecks { snmp_public: true };
        store.set_invasive_checks(on).await.unwrap();
        store.set_invasive_checks(on).await.unwrap();
        assert_eq!(store.invasive_checks().await.unwrap(), on);
        store
            .set_invasive_checks(InvasiveChecks::default())
            .await
            .unwrap();
        assert!(!store.invasive_checks().await.unwrap().snmp_public);

        let actions: Vec<String> = store
            .audit_entries(10)
            .await
            .unwrap()
            .into_iter()
            .map(|e| format!("{} {}", e.action, e.target))
            .collect();
        assert_eq!(
            actions,
            [
                "invasive_check.disabled snmp_public",
                "invasive_check.enabled snmp_public"
            ]
        );
    }
}
