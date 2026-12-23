//! Persistence of scheduled scans (M5).

use sqlx::Row;

use super::{Store, StoreError, now_ms};
use crate::ErrorPayload;
use crate::portscan::PortProfile;
use crate::scheduler::{Schedule, ScheduleKind, ScheduleRule, ScheduleRunStatus, ScheduleSettings};

/// Static SQL only (sqlx rejects runtime-built strings).
const LIST_SQL: &str = "SELECT id, name, target, kind, ports_json, udp, rule_json, enabled,
        next_run_ms, last_run_ms, last_status, last_scan_id, last_error_code, last_error_message
     FROM schedules ORDER BY id";
const ONE_SQL: &str = "SELECT id, name, target, kind, ports_json, udp, rule_json, enabled,
        next_run_ms, last_run_ms, last_status, last_scan_id, last_error_code, last_error_message
     FROM schedules WHERE id = ?";
const DUE_SQL: &str = "SELECT id, name, target, kind, ports_json, udp, rule_json, enabled,
        next_run_ms, last_run_ms, last_status, last_scan_id, last_error_code, last_error_message
     FROM schedules WHERE enabled = 1 AND next_run_ms IS NOT NULL AND next_run_ms <= ?
     ORDER BY next_run_ms, id";

/// A row that does not parse (e.g. edited by hand) is skipped.
fn row_to_schedule(r: &sqlx::sqlite::SqliteRow) -> Option<Schedule> {
    let port_profile: PortProfile = serde_json::from_str(r.get::<&str, _>("ports_json")).ok()?;
    let rule: ScheduleRule = serde_json::from_str(r.get::<&str, _>("rule_json")).ok()?;
    let last_error = r
        .get::<Option<String>, _>("last_error_code")
        .map(|code| ErrorPayload {
            code,
            message: r
                .get::<Option<String>, _>("last_error_message")
                .unwrap_or_default(),
        });
    Some(Schedule {
        id: u32::try_from(r.get::<i64, _>("id")).ok()?,
        settings: ScheduleSettings {
            name: r.get("name"),
            target: r.get("target"),
            kind: ScheduleKind::parse(r.get::<&str, _>("kind")),
            port_profile,
            udp: r.get::<i64, _>("udp") != 0,
            rule,
            enabled: r.get::<i64, _>("enabled") != 0,
        },
        next_run_ms: r.get::<Option<i64>, _>("next_run_ms").map(|v| v as f64),
        last_run_ms: r.get::<Option<i64>, _>("last_run_ms").map(|v| v as f64),
        last_status: r
            .get::<Option<&str>, _>("last_status")
            .and_then(ScheduleRunStatus::parse),
        last_scan_id: r
            .get::<Option<i64>, _>("last_scan_id")
            .and_then(|v| u32::try_from(v).ok()),
        last_error,
    })
}

fn to_json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

impl Store {
    pub async fn list_schedules(&self) -> Result<Vec<Schedule>, StoreError> {
        let rows = sqlx::query(LIST_SQL).fetch_all(&self.pool).await?;
        Ok(rows.iter().filter_map(row_to_schedule).collect())
    }

    pub async fn schedule(&self, id: u32) -> Result<Option<Schedule>, StoreError> {
        let row = sqlx::query(ONE_SQL)
            .bind(i64::from(id))
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().and_then(row_to_schedule))
    }

    /// Enabled schedules whose next run is at or before `now_ms`.
    pub async fn due_schedules(&self, now_ms: i64) -> Result<Vec<Schedule>, StoreError> {
        let rows = sqlx::query(DUE_SQL)
            .bind(now_ms)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().filter_map(row_to_schedule).collect())
    }

    pub async fn insert_schedule(
        &self,
        settings: &ScheduleSettings,
        next_run_ms: Option<i64>,
    ) -> Result<u32, StoreError> {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO schedules (name, target, kind, ports_json, udp, rule_json, enabled, created_ms,
                next_run_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(&settings.name)
        .bind(&settings.target)
        .bind(settings.kind.as_str())
        .bind(to_json(&settings.port_profile))
        .bind(settings.udp)
        .bind(to_json(&settings.rule))
        .bind(settings.enabled)
        .bind(now_ms())
        .bind(next_run_ms)
        .fetch_one(&self.pool)
        .await?;
        Ok(u32::try_from(id).unwrap_or(u32::MAX))
    }

    /// `false` if the schedule does not exist.
    pub async fn update_schedule(
        &self,
        id: u32,
        settings: &ScheduleSettings,
        next_run_ms: Option<i64>,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE schedules SET name = ?, target = ?, kind = ?, ports_json = ?, udp = ?,
                rule_json = ?, enabled = ?, next_run_ms = ? WHERE id = ?",
        )
        .bind(&settings.name)
        .bind(&settings.target)
        .bind(settings.kind.as_str())
        .bind(to_json(&settings.port_profile))
        .bind(settings.udp)
        .bind(to_json(&settings.rule))
        .bind(settings.enabled)
        .bind(next_run_ms)
        .bind(i64::from(id))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn delete_schedule(&self, id: u32) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM schedules WHERE id = ?")
            .bind(i64::from(id))
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Mark a run as started.
    pub async fn mark_schedule_running(&self, id: u32) -> Result<(), StoreError> {
        sqlx::query("UPDATE schedules SET last_status = 'running', last_run_ms = ? WHERE id = ?")
            .bind(now_ms())
            .bind(i64::from(id))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Record how a run ended and when the schedule runs next.
    pub async fn record_schedule_run(
        &self,
        id: u32,
        status: ScheduleRunStatus,
        last_scan_id: Option<u32>,
        error: Option<&ErrorPayload>,
        next_run_ms: Option<i64>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE schedules SET last_status = ?, last_scan_id = COALESCE(?, last_scan_id),
                last_error_code = ?, last_error_message = ?,
                next_run_ms = CASE WHEN enabled = 1 THEN ? ELSE NULL END
             WHERE id = ?",
        )
        .bind(status.as_str())
        .bind(last_scan_id.map(i64::from))
        .bind(error.map(|e| e.code.clone()))
        .bind(error.map(|e| e.message.clone()))
        .bind(next_run_ms)
        .bind(i64::from(id))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Runs left `running` by a crash are marked failed at startup.
    pub async fn mark_interrupted_schedules(&self) -> Result<u64, StoreError> {
        let result = sqlx::query(
            "UPDATE schedules SET last_status = 'failed', last_error_code = 'scheduler.interrupted',
                last_error_message = 'the app was closed during the run'
             WHERE last_status = 'running'",
        )
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> ScheduleSettings {
        ScheduleSettings {
            name: "Home".into(),
            target: "192.168.1.0/24".into(),
            kind: ScheduleKind::DiscoveryAndPorts,
            port_profile: PortProfile::Custom {
                ports: "22,80".into(),
            },
            udp: true,
            rule: ScheduleRule::Weekly {
                weekday: 0,
                hour: 3,
                minute: 15,
            },
            enabled: true,
        }
    }

    #[tokio::test]
    async fn round_trips_and_finds_due_schedules() {
        let store = Store::in_memory().await.unwrap();
        let due = store
            .insert_schedule(&settings(), Some(1_000))
            .await
            .unwrap();
        let later = store
            .insert_schedule(&settings(), Some(9_000))
            .await
            .unwrap();
        let mut off = settings();
        off.enabled = false;
        store.insert_schedule(&off, None).await.unwrap();

        let loaded = store.schedule(due).await.unwrap().unwrap();
        assert_eq!(loaded.settings, settings());
        assert_eq!(loaded.next_run_ms, Some(1_000.0));
        let mut tcp_only = settings();
        tcp_only.udp = false;
        assert!(
            store
                .update_schedule(due, &tcp_only, Some(1_000))
                .await
                .unwrap()
        );
        assert!(!store.schedule(due).await.unwrap().unwrap().settings.udp);
        assert_eq!(store.list_schedules().await.unwrap().len(), 3);

        let ids: Vec<u32> = store
            .due_schedules(5_000)
            .await
            .unwrap()
            .iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(ids, vec![due]);
        assert_eq!(store.due_schedules(10_000).await.unwrap().len(), 2);
        assert!(store.delete_schedule(later).await.unwrap());
        assert!(!store.delete_schedule(later).await.unwrap());
    }

    #[tokio::test]
    async fn records_runs_and_interrupted_runs() {
        let store = Store::in_memory().await.unwrap();
        let id = store
            .insert_schedule(&settings(), Some(1_000))
            .await
            .unwrap();
        store.mark_schedule_running(id).await.unwrap();
        let running = store.schedule(id).await.unwrap().unwrap();
        assert_eq!(running.last_status, Some(ScheduleRunStatus::Running));
        assert!(running.last_run_ms.is_some());

        assert_eq!(store.mark_interrupted_schedules().await.unwrap(), 1);
        let failed = store.schedule(id).await.unwrap().unwrap();
        assert_eq!(failed.last_status, Some(ScheduleRunStatus::Failed));
        assert_eq!(
            failed.last_error.map(|e| e.code).as_deref(),
            Some("scheduler.interrupted")
        );

        store
            .record_schedule_run(
                id,
                ScheduleRunStatus::Completed,
                Some(7),
                None,
                Some(50_000),
            )
            .await
            .unwrap();
        let done = store.schedule(id).await.unwrap().unwrap();
        assert_eq!(done.last_status, Some(ScheduleRunStatus::Completed));
        assert_eq!(done.last_scan_id, Some(7));
        assert!(done.last_error.is_none());
        assert_eq!(done.next_run_ms, Some(50_000.0));
    }
}
