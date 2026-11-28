//! Security operations used by the Tauri commands and the CLI.

use serde::Serialize;
use specta::Type;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use super::cve::{self, CveConfig, CveRecord};
use super::model::{Finding, FindingStatus};
use super::score::{SecuritySummary, summarize};
use crate::portscan::run::PORT_SCAN_KIND;
use crate::store::Store;
use crate::{CoreError, ErrorPayload};

/// At most this many CVE records per `cve_details` call.
pub const MAX_CVE_DETAILS: usize = 500;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("finding {0} does not exist")]
    FindingNotFound(u32),
    #[error("status {0} cannot be set by the user")]
    InvalidStatus(&'static str),
    #[error("too many CVE ids requested ({0}, max {MAX_CVE_DETAILS})")]
    TooManyCves(usize),
}

impl SecurityError {
    pub fn code(&self) -> &'static str {
        match self {
            SecurityError::FindingNotFound(_) => "security.finding_not_found",
            SecurityError::InvalidStatus(_) => "security.invalid_status",
            SecurityError::TooManyCves(_) => "security.too_many_cves",
        }
    }
}

/// Overview for the Findings screen and the dashboard.
pub async fn summary(store: &Store) -> Result<SecuritySummary, CoreError> {
    Ok(summarize(&store.findings(true).await?))
}

/// The user reviews a finding: `new`, `confirmed` or `ignored`. `resolved`
/// is set only by scans.
pub async fn set_status(store: &Store, id: u32, status: FindingStatus) -> Result<(), CoreError> {
    if status == FindingStatus::Resolved {
        return Err(SecurityError::InvalidStatus(status.code()).into());
    }
    if !store.set_finding_status(id, status).await? {
        return Err(SecurityError::FindingNotFound(id).into());
    }
    Ok(())
}

/// Details of CVEs (with KEV data), highest score first.
pub async fn cve_details(store: &Store, ids: &[String]) -> Result<Vec<CveRecord>, CoreError> {
    if ids.len() > MAX_CVE_DETAILS {
        return Err(SecurityError::TooManyCves(ids.len()).into());
    }
    Ok(store.cve_records(ids).await?)
}

/// Progress of a manual vulnerability data update.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum VulnRefreshEvent {
    /// KEV catalog downloaded (or failed; see `Finished.error`).
    #[serde(rename_all = "camelCase")]
    Kev { ok: bool },
    #[serde(rename_all = "camelCase")]
    Progress { done: u32, total: u32 },
    #[serde(rename_all = "camelCase")]
    Finished {
        /// Products queried online.
        fetched: u32,
        /// CVE findings now stored for the last port scan.
        findings: u32,
        /// Error code of the last failure (`network`, `rateLimited`, …).
        error: Option<String>,
        cancelled: bool,
    },
    #[serde(rename_all = "camelCase")]
    Failed { error: ErrorPayload },
}

/// Download the KEV catalog and re-query NVD for every product of the last
/// port scan (ignoring cache age), then update that scan's CVE findings.
/// Network problems are reported in `Finished.error`, not as `Err`.
pub async fn refresh_vulnerability_data(
    store: &Store,
    config: &CveConfig,
    cancel: &CancellationToken,
    mut emit: impl FnMut(VulnRefreshEvent) + Send,
) -> Result<Vec<Finding>, CoreError> {
    let kev_error = cve::refresh_kev(store, config, true)
        .await?
        .err()
        .map(|e| e.code().to_owned());
    emit(VulnRefreshEvent::Kev {
        ok: kev_error.is_none(),
    });

    let mut saved = Vec::new();
    let mut fetched = 0;
    if let Some(scan) = store.last_scan(PORT_SCAN_KIND).await? {
        let services = store.scan_services(scan.id).await?;
        let outcome = cve::lookup(&services, store, config, true, cancel, |done, total| {
            emit(VulnRefreshEvent::Progress { done, total });
        })
        .await?;
        fetched = outcome.fetched;
        // Update (never resolve): the services themselves were not re-scanned.
        saved = store
            .save_findings(scan.id, &outcome.findings, None)
            .await?
            .into_iter()
            .filter(|f| f.rule_id == cve::CVE_RULE_ID)
            .collect();
    }
    let status = store.vuln_data_status().await?;
    emit(VulnRefreshEvent::Finished {
        fetched,
        findings: u32::try_from(saved.len()).unwrap_or(u32::MAX),
        error: status.last_error.or(kev_error),
        cancelled: cancel.is_cancelled(),
    });
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::Confidence;
    use crate::security::{Evidence, EvidenceKey, Severity};

    async fn store_with_finding() -> (Store, u32) {
        let store = Store::in_memory().await.unwrap();
        let scan = store
            .begin_scan(PORT_SCAN_KIND, "192.168.1.0/24", "standard", "{}")
            .await
            .unwrap();
        let finding = Finding {
            id: None,
            rule_id: "telnet-open".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            host_ip: "192.168.1.5".into(),
            port: Some(23),
            protocol: Some("tcp".into()),
            evidence: vec![Evidence::new(EvidenceKey::Port, "23/tcp")],
            notes: Vec::new(),
            cve_ids: vec![],
            kev: false,
            status: FindingStatus::New,
            first_seen_ms: None,
            last_seen_ms: None,
        };
        let saved = store.save_findings(scan, &[finding], None).await.unwrap();
        (store, saved[0].id.unwrap())
    }

    #[tokio::test]
    async fn user_can_review_but_not_resolve() {
        let (store, id) = store_with_finding().await;
        assert_eq!(summary(&store).await.unwrap().score, 50);

        set_status(&store, id, FindingStatus::Ignored)
            .await
            .unwrap();
        let s = summary(&store).await.unwrap();
        assert_eq!((s.score, s.ignored), (0, 1));

        let err = set_status(&store, id, FindingStatus::Resolved)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "security.invalid_status");
        let err = set_status(&store, 999, FindingStatus::Confirmed)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "security.finding_not_found");
    }

    #[tokio::test]
    async fn limits_cve_detail_requests() {
        let store = Store::in_memory().await.unwrap();
        let ids: Vec<String> = (0..=MAX_CVE_DETAILS).map(|i| format!("CVE-{i}")).collect();
        let err = cve_details(&store, &ids).await.unwrap_err();
        assert_eq!(err.code(), "security.too_many_cves");
        assert!(cve_details(&store, &ids[..3]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn refresh_without_network_reports_the_error() {
        let (store, _) = store_with_finding().await;
        let config = CveConfig {
            nvd_url: "http://127.0.0.1:9/nvd".into(),
            kev_url: "http://127.0.0.1:9/kev".into(),
            ..Default::default()
        };
        let mut events = Vec::new();
        refresh_vulnerability_data(&store, &config, &CancellationToken::new(), |e| {
            events.push(e)
        })
        .await
        .unwrap();
        assert_eq!(events.first(), Some(&VulnRefreshEvent::Kev { ok: false }));
        assert!(matches!(
            events.last(),
            Some(VulnRefreshEvent::Finished { error: Some(code), .. }) if code == "network"
        ));
    }
}
