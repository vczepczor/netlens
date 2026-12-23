//! Scan history (M5): comparing scans.

pub mod diff;

use thiserror::Error;

pub use diff::{
    HostChange, HostMove, PortChange, ScanCoverageRecord, ScanDiff, ScanSnapshot, ServiceChange,
    ServiceLabel, ServiceSnapshot, diff_scans,
};

use crate::CoreError;
use crate::store::{ScanRecord, ScanStatus, Store};

#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("scan {0} does not exist")]
    NotFound(u32),
    #[error("only scans of the same kind can be compared")]
    KindMismatch,
}

impl HistoryError {
    pub fn code(&self) -> &'static str {
        match self {
            HistoryError::NotFound(_) => "history.not_found",
            HistoryError::KindMismatch => "history.kind_mismatch",
        }
    }
}

/// `identify` flag from stored port scan options; unknown = not evaluated.
fn identify_from_options(options_json: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(options_json)
        .ok()
        .and_then(|v| v.get("identify").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

/// Load what the comparison needs about one scan.
pub async fn load_snapshot(store: &Store, record: ScanRecord) -> Result<ScanSnapshot, CoreError> {
    let mut snapshot = ScanSnapshot::default();
    if record.kind == crate::discovery::run::SCAN_KIND {
        snapshot.hosts = store.scan_hosts(record.id).await?;
    } else {
        let (options, coverage) = store.scan_meta(record.id).await?;
        snapshot.services = store.service_snapshots(record.id).await?;
        snapshot.findings = store.scan_findings(record.id).await?;
        // A failed scan may have stopped before evaluating findings.
        snapshot.findings_evaluated =
            record.status != ScanStatus::Failed && identify_from_options(&options);
        snapshot.coverage = coverage
            .filter(|_| record.status == ScanStatus::Completed)
            .and_then(|json| serde_json::from_str(&json).ok());
    }
    snapshot.record = Some(record);
    Ok(snapshot)
}

/// Compare scan `scan_id` with `base_id`, or – without it – with the
/// previous completed scan of the same kind and target.
pub async fn scan_diff(
    store: &Store,
    scan_id: u32,
    base_id: Option<u32>,
) -> Result<ScanDiff, CoreError> {
    let scan = store
        .scan(scan_id)
        .await?
        .ok_or(HistoryError::NotFound(scan_id))?;
    let base = match base_id {
        Some(id) => {
            let base = store.scan(id).await?.ok_or(HistoryError::NotFound(id))?;
            if base.kind != scan.kind {
                return Err(HistoryError::KindMismatch.into());
            }
            Some(base)
        }
        None => store.previous_comparable_scan(&scan).await?,
    };
    let Some(base) = base else {
        return Ok(ScanDiff::without_base(scan));
    };
    let current = load_snapshot(store, scan.clone()).await?;
    let base = load_snapshot(store, base).await?;
    Ok(diff_scans(&current, &base, scan))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::PortService;

    async fn port_scan(store: &Store, ports: &[(u16, &str)], complete: bool) -> u32 {
        let id = store
            .begin_scan("ports", "192.168.1.1", "standard", r#"{"identify":true}"#)
            .await
            .unwrap();
        for (port, version) in ports {
            let mut s = PortService::open("192.168.1.1", *port, 1.0);
            s.service.product = Some("OpenSSH".into());
            s.service.version = Some((*version).into());
            store.save_service(id, &s).await.unwrap();
        }
        let status = if complete {
            store
                .set_scan_coverage(
                    id,
                    &ScanCoverageRecord {
                        hosts: vec!["192.168.1.1".into()],
                        ports: "1-1024".into(),
                        udp_ports: String::new(),
                        findings: true,
                        keep_rules: Vec::new(),
                    },
                )
                .await
                .unwrap();
            ScanStatus::Completed
        } else {
            ScanStatus::Cancelled
        };
        store.finish_scan(id, status).await.unwrap();
        id
    }

    #[tokio::test]
    async fn compares_with_the_previous_completed_scan_of_the_same_target() {
        let store = Store::in_memory().await.unwrap();
        let first = port_scan(&store, &[(22, "9.6"), (23, "")], true).await;
        // A cancelled scan in between is never used as the base.
        port_scan(&store, &[], false).await;
        let third = port_scan(&store, &[(22, "9.7"), (80, "")], true).await;

        let diff = scan_diff(&store, third, None).await.unwrap();
        assert_eq!(diff.base.as_ref().map(|b| b.id), Some(first));
        assert!(diff.removals_known);
        assert!(diff.findings_compared);
        assert_eq!(
            diff.opened_ports.iter().map(|p| p.port).collect::<Vec<_>>(),
            vec![80]
        );
        assert_eq!(
            diff.closed_ports.iter().map(|p| p.port).collect::<Vec<_>>(),
            vec![23]
        );
        assert_eq!(diff.changed_services.len(), 1);
        assert_eq!(
            diff.changed_services[0].before.version.as_deref(),
            Some("9.6")
        );

        // The first scan has nothing before it.
        let diff = scan_diff(&store, first, None).await.unwrap();
        assert!(diff.base.is_none());
        assert!(diff.is_empty());
    }

    #[tokio::test]
    async fn rejects_unknown_scans_and_different_kinds() {
        let store = Store::in_memory().await.unwrap();
        let ports = port_scan(&store, &[], true).await;
        let discovery = store
            .begin_scan("discovery", "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        let err = scan_diff(&store, 999, None).await.unwrap_err();
        assert_eq!(err.code(), "history.not_found");
        let err = scan_diff(&store, ports, Some(discovery)).await.unwrap_err();
        assert_eq!(err.code(), "history.kind_mismatch");
    }

    #[test]
    fn identify_flag_is_read_from_options() {
        assert!(identify_from_options(
            r#"{"identify":true,"timeoutMs":1000}"#
        ));
        assert!(!identify_from_options(r#"{"identify":false}"#));
        assert!(!identify_from_options("{}"));
        assert!(!identify_from_options("not json"));
    }
}
