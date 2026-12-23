//! Which invasive checks the user switched on (all off by default).

use serde::{Deserialize, Serialize};
use specta::Type;

use super::{Store, StoreError, now_ms};

const SNMP_PUBLIC: &str = "snmp_public";
const FTP_ANONYMOUS: &str = "ftp_anonymous";

/// Checks that go beyond what an ordinary client would ask. Every one is
/// off until the user switches it on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct InvasiveChecks {
    /// Try the default SNMP community `public` (one read-only request).
    pub snmp_public: bool,
    /// Try to sign in to FTP servers as `anonymous` (one attempt).
    pub ftp_anonymous: bool,
}

impl InvasiveChecks {
    /// Every check with its name in the database and the audit log.
    fn entries(self) -> [(&'static str, bool); 2] {
        [
            (SNMP_PUBLIC, self.snmp_public),
            (FTP_ANONYMOUS, self.ftp_anonymous),
        ]
    }
}

impl Store {
    pub async fn invasive_checks(&self) -> Result<InvasiveChecks, StoreError> {
        let on: Vec<String> = sqlx::query_scalar("SELECT name FROM invasive_checks")
            .fetch_all(&self.pool)
            .await?;
        let is_on = |name: &str| on.iter().any(|n| n == name);
        Ok(InvasiveChecks {
            snmp_public: is_on(SNMP_PUBLIC),
            ftp_anonymous: is_on(FTP_ANONYMOUS),
        })
    }

    /// Switch checks on or off. The changes and their audit entries are
    /// written together or not at all.
    pub async fn set_invasive_checks(&self, checks: InvasiveChecks) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        for (name, enabled) in checks.entries() {
            let changed = if enabled {
                sqlx::query(
                    "INSERT OR IGNORE INTO invasive_checks (name, enabled_ms) VALUES (?, ?)",
                )
                .bind(name)
                .bind(now_ms())
                .execute(&mut *tx)
                .await?
            } else {
                sqlx::query("DELETE FROM invasive_checks WHERE name = ?")
                    .bind(name)
                    .execute(&mut *tx)
                    .await?
            }
            .rows_affected();
            if changed > 0 {
                let action = if enabled {
                    "invasive_check.enabled"
                } else {
                    "invasive_check.disabled"
                };
                sqlx::query(
                    "INSERT INTO audit_log (at_ms, action, target, details) VALUES (?, ?, ?, NULL)",
                )
                .bind(now_ms())
                .bind(action)
                .bind(name)
                .execute(&mut *tx)
                .await?;
            }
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

        let on = InvasiveChecks {
            snmp_public: true,
            ftp_anonymous: false,
        };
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

    #[tokio::test]
    async fn checks_are_independent() {
        let store = Store::in_memory().await.unwrap();
        let both = InvasiveChecks {
            snmp_public: true,
            ftp_anonymous: true,
        };
        store.set_invasive_checks(both).await.unwrap();
        let ftp_only = InvasiveChecks {
            snmp_public: false,
            ..both
        };
        store.set_invasive_checks(ftp_only).await.unwrap();
        assert_eq!(store.invasive_checks().await.unwrap(), ftp_only);
        // Two switched on, one off: the unchanged one is not logged again.
        let entries = store.audit_entries(10).await.unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].target, "snmp_public");
        assert_eq!(entries[0].action, "invasive_check.disabled");
    }
}
