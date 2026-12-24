//! Known vulnerabilities (CVE) for identified software versions.
//!
//! product + version (from the banner) → CPE name (`cpe`) → NVD CVE API
//! (`nvd`) → cached in SQLite. The CISA KEV catalog (`kev`) marks CVEs that
//! are actively exploited. Without internet access the last cached answers
//! are used; a scan never fails because of NVD.
//!
//! Version detection from banners is imprecise (Linux distributions backport
//! fixes without changing the version), so CVE findings are at most
//! `medium` confidence.

pub mod classify;
pub mod cpe;
pub mod kev;
pub mod model;
pub mod nvd;
pub mod platform;

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use thiserror::Error;
use tokio_util::sync::CancellationToken;

pub use model::{CveRecord, KevEntry, VulnDataStatus};

use super::model::{Evidence, EvidenceKey, Finding, FindingStatus, Severity};
use super::rules::{LocalizedText, SECURITY_RULES};
use super::ssh::{FingerprintMismatch, fingerprint_mismatch};
use crate::portscan::{Confidence, PortService};
use crate::store::{Store, StoreError, now_ms};
use cpe::CPE_MAP;
use nvd::NvdClient;
use platform::{CveEnvironment, ServerPlatform};

pub const NVD_CVE_API: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const KEV_FEED: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// Rule (texts, remediation) used for CVE findings.
pub const CVE_RULE_ID: &str = "outdated-software-cve";
/// NVD answers younger than this are used without asking again.
const CACHE_TTL_MS: i64 = 7 * 24 * 3600 * 1000;
const KEV_TTL_MS: i64 = 24 * 3600 * 1000;
/// CVE ids listed in a finding's evidence.
const EVIDENCE_IDS: usize = 3;

/// Why an online update failed (stored as an i18n code).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CveError {
    #[error("network error")]
    Network,
    #[error("rate limited by the server")]
    RateLimited,
    #[error("unexpected HTTP status {0}")]
    Http(u16),
    #[error("unexpected response format")]
    Parse,
    #[error("cancelled")]
    Cancelled,
}

impl CveError {
    pub fn code(self) -> &'static str {
        match self {
            CveError::Network => "network",
            CveError::RateLimited => "rateLimited",
            CveError::Http(_) => "http",
            CveError::Parse => "parse",
            CveError::Cancelled => "cancelled",
        }
    }
}

/// Settings of the CVE lookup.
#[derive(Clone)]
pub struct CveConfig {
    /// Ask NVD / download KEV (otherwise only the offline cache is used).
    pub online: bool,
    /// Optional NVD API key (higher rate limit). Never logged.
    pub api_key: Option<String>,
    pub nvd_url: String,
    pub kev_url: String,
    pub request_timeout: Duration,
}

impl Default for CveConfig {
    fn default() -> Self {
        Self {
            online: true,
            api_key: None,
            nvd_url: NVD_CVE_API.to_owned(),
            kev_url: KEV_FEED.to_owned(),
            request_timeout: Duration::from_secs(30),
        }
    }
}

impl fmt::Debug for CveConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CveConfig")
            .field("online", &self.online)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("nvd_url", &self.nvd_url)
            .field("kev_url", &self.kev_url)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

/// HTTPS client using rustls with the `ring` provider (no aws-lc-rs).
fn http_client(timeout: Duration) -> Result<reqwest::Client, CveError> {
    // reqwest's `rustls-no-provider` needs a process-wide default provider;
    // "already installed" is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(concat!("NetScope/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| CveError::Network)
}

/// Result of the CVE step of a scan.
#[derive(Debug, Clone, PartialEq)]
pub struct CveOutcome {
    /// One finding per service with known CVEs.
    pub findings: Vec<Finding>,
    /// Every product could be checked (online or from the cache). When
    /// `false`, existing CVE findings must not be marked resolved.
    pub complete: bool,
    /// CPE names queried online in this run.
    pub fetched: u32,
}

async fn note_error(store: &Store, err: CveError) -> Result<(), StoreError> {
    tracing::warn!(error = %err, "vulnerability data update failed");
    store
        .set_meta(crate::store::cve::META_LAST_ERROR, Some(err.code()))
        .await?;
    store
        .set_meta(
            crate::store::cve::META_LAST_ERROR_MS,
            Some(&now_ms().to_string()),
        )
        .await
}

/// Refresh the KEV catalog when it is older than a day. Returns whether
/// it succeeded (or was fresh).
pub async fn refresh_kev(
    store: &Store,
    config: &CveConfig,
    force: bool,
) -> Result<Result<(), CveError>, StoreError> {
    let updated = store
        .meta(crate::store::cve::META_KEV_UPDATED)
        .await?
        .and_then(|v| v.parse::<i64>().ok());
    if !force && updated.is_some_and(|u| now_ms() - u < KEV_TTL_MS) {
        return Ok(Ok(()));
    }
    match kev::download(config).await {
        Ok((version, entries)) => {
            store.replace_kev(&version, &entries).await?;
            Ok(Ok(()))
        }
        Err(err) => {
            note_error(store, err).await?;
            Ok(Err(err))
        }
    }
}

/// CPE names of the services, in a stable order.
fn service_cpes(svc: &PortService) -> Vec<String> {
    match (&svc.service.product, &svc.service.version) {
        (Some(product), Some(version)) => CPE_MAP.cpes(product, version),
        _ => Vec::new(),
    }
}

/// Look up known CVEs for every identified product version.
///
/// `progress(done, total)` is called per product. With `force`, cached
/// answers are refreshed regardless of their age.
pub async fn lookup(
    services: &[PortService],
    store: &Store,
    config: &CveConfig,
    force: bool,
    cancel: &CancellationToken,
    mut progress: impl FnMut(u32, u32),
) -> Result<CveOutcome, StoreError> {
    let per_service: Vec<Vec<String>> = services.iter().map(service_cpes).collect();
    let unique: BTreeSet<&String> = per_service.iter().flatten().collect();
    let total = u32::try_from(unique.len()).unwrap_or(u32::MAX);
    if unique.is_empty() {
        return Ok(CveOutcome {
            findings: Vec::new(),
            complete: true,
            fetched: 0,
        });
    }

    let mut online_failed = !config.online;
    let mut had_error = false;
    let mut client = None;
    if config.online {
        match NvdClient::new(config) {
            Ok(c) => client = Some(c),
            Err(err) => {
                note_error(store, err).await?;
                online_failed = true;
                had_error = true;
            }
        }
        // A forced (manual) refresh downloads KEV itself beforehand.
        if client.is_some() && refresh_kev(store, config, false).await?.is_err() {
            had_error = true;
        }
    }

    let mut complete = true;
    let mut fetched = 0;
    let mut known: std::collections::HashMap<String, Vec<String>> = Default::default();
    for (done, cpe) in unique.into_iter().enumerate() {
        progress(u32::try_from(done).unwrap_or(u32::MAX), total);
        let cached = store.cve_query(cpe).await?;
        let fresh = cached.as_ref().is_some_and(|c| {
            now_ms() - c.fetched_ms < CACHE_TTL_MS
                && c.format >= crate::store::cve::CVE_CACHE_FORMAT
        });
        let mut ids = cached.map(|c| c.cve_ids);
        if (force || !fresh)
            && !online_failed
            && !cancel.is_cancelled()
            && let Some(nvd) = client.as_mut()
        {
            match nvd.fetch(cpe, cancel).await {
                Ok(records) => {
                    store.save_cve_query(cpe, &records).await?;
                    store
                        .set_meta(
                            crate::store::cve::META_NVD_UPDATED,
                            Some(&now_ms().to_string()),
                        )
                        .await?;
                    ids = Some(records.into_iter().map(|r| r.id).collect());
                    fetched += 1;
                }
                Err(CveError::Cancelled) => {}
                Err(err) => {
                    // Offline or throttled: use the cache for the rest.
                    note_error(store, err).await?;
                    online_failed = true;
                    had_error = true;
                }
            }
        }
        match ids {
            Some(ids) => {
                known.insert(cpe.clone(), ids);
            }
            None => complete = false,
        }
    }
    progress(total, total);
    if config.online && !had_error && fetched > 0 {
        store
            .set_meta(crate::store::cve::META_LAST_ERROR, None)
            .await?;
        store
            .set_meta(crate::store::cve::META_LAST_ERROR_MS, None)
            .await?;
    }

    let mut findings = Vec::new();
    for (svc, cpes) in services.iter().zip(&per_service) {
        let mut ids: Vec<String> = cpes
            .iter()
            .filter_map(|c| known.get(c))
            .flatten()
            .cloned()
            .collect();
        ids.sort();
        ids.dedup();
        if ids.is_empty() {
            continue;
        }
        let records = store.cve_records(&ids).await?;
        let mismatch = fingerprint_mismatch(svc);
        if let Some(finding) = cve_finding(svc, cpes, &records, mismatch.as_ref()) {
            findings.push(finding);
        }
    }
    Ok(CveOutcome {
        findings,
        complete,
        fetched,
    })
}

/// Highest severity a CVE finding may have: a version guess cannot be
/// "critical", a distribution package may be patched already, and software
/// that only pretends to be the product probably has none of its flaws.
fn severity_cap(confidence: Confidence, mismatch: bool, backports: bool) -> Severity {
    if mismatch {
        return Severity::Info;
    }
    if backports {
        return Severity::Medium;
    }
    match confidence {
        Confidence::Low => Severity::Low,
        Confidence::Medium => Severity::High,
        Confidence::High => Severity::Critical,
    }
}

fn note(cs: String, en: String) -> LocalizedText {
    LocalizedText { cs, en }
}

/// `9.8 v3.1 (CVE-…)`
fn score_text(r: &CveRecord) -> Option<String> {
    let score = r.cvss_score?;
    Some(match r.cvss_version.as_deref() {
        Some(v) => format!("{score:.1} v{v} ({})", r.id),
        None => format!("{score:.1} ({})", r.id),
    })
}

/// One finding summarizing the CVEs of a server (records sorted by score).
///
/// Only CVEs relevant for a server count: not client-only, not disputed,
/// not limited to unofficial packages or to a system the banner rules out.
/// Remote unauthenticated ones decide the severity; those that need local
/// access, an account or an unusual configuration count one level lower.
/// The severity is capped by the confidence (see [`severity_cap`]).
fn cve_finding(
    svc: &PortService,
    cpes: &[String],
    records: &[CveRecord],
    mismatch: Option<&FingerprintMismatch>,
) -> Option<Finding> {
    if records.is_empty() {
        return None;
    }
    let platform = ServerPlatform::detect(svc);
    let backports = platform.backports();
    let counts = |r: &CveRecord| r.relevant_for_server() && !platform.excludes(r.environment);
    // Exploitable from the network on an ordinary server.
    let direct = |r: &CveRecord| {
        r.remote_unauthenticated() && !r.conditional && r.environment == CveEnvironment::Any
    };
    let relevant: Vec<&CveRecord> = records.iter().filter(|r| counts(r)).collect();
    let other_system = records
        .iter()
        .filter(|r| r.relevant_for_server() && platform.excludes(r.environment))
        .count();
    let client_only = records
        .iter()
        .filter(|r| r.component == classify::Component::Client)
        .count();
    let questionable = records
        .iter()
        .filter(|r| {
            r.component != classify::Component::Client && (r.disputed || r.distribution_only)
        })
        .count();
    let reduced = relevant
        .iter()
        .filter(|r| !r.remote_unauthenticated())
        .count();
    let conditional = relevant
        .iter()
        .filter(|r| r.remote_unauthenticated() && !direct(r))
        .count();

    let rule_confidence = SECURITY_RULES
        .get(CVE_RULE_ID)
        .map_or(Confidence::Medium, |r| r.confidence);
    let confidence = if mismatch.is_some() || backports.is_some() {
        Confidence::Low
    } else {
        rule_confidence.min(svc.service.confidence)
    };

    let remote_max = relevant
        .iter()
        .filter(|r| direct(r))
        .filter_map(|r| r.severity)
        .max();
    let other_max = relevant
        .iter()
        .filter(|r| !direct(r))
        .filter_map(|r| r.severity)
        .max()
        .map(Severity::lower);
    let kev: Vec<&str> = if mismatch.is_some() {
        Vec::new()
    } else {
        relevant
            .iter()
            .filter(|r| r.kev)
            .map(|r| r.id.as_str())
            .collect()
    };
    let mut severity = match (remote_max, other_max) {
        (None, None) if relevant.is_empty() => Severity::Info,
        (None, None) => Severity::Medium,
        (a, b) => a.max(b).unwrap_or(Severity::Medium),
    };
    if !kev.is_empty() {
        severity = severity.max(Severity::High);
    }
    let uncapped = severity;
    severity = severity.min(severity_cap(
        confidence,
        mismatch.is_some(),
        backports.is_some(),
    ));

    let product = [
        svc.service.product.as_deref(),
        svc.service.version.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ");
    let mut evidence = vec![
        Evidence::new(EvidenceKey::Product, product),
        Evidence::new(EvidenceKey::Cpe, cpes.join(", ")),
        Evidence::new(EvidenceKey::CveCount, relevant.len().to_string()),
        Evidence::new(EvidenceKey::CveTotal, records.len().to_string()),
    ];
    if let Some(text) = relevant.first().and_then(|r| score_text(r)) {
        evidence.push(Evidence::new(EvidenceKey::CvssMax, text));
    }
    if !kev.is_empty() {
        let shown: Vec<&str> = kev.iter().copied().take(EVIDENCE_IDS).collect();
        evidence.push(Evidence::new(EvidenceKey::Kev, shown.join(", ")));
    }

    let mut notes = Vec::new();
    if let Some(m) = mismatch {
        notes.push(m.explanation.clone());
    }
    if relevant.is_empty() {
        notes.push(note(
            "Žádné z nalezených CVE se tohoto serveru netýká (důvody jsou níže).".into(),
            "None of the CVEs found affects this server (see the reasons below).".into(),
        ));
    }
    if client_only > 0 {
        notes.push(note(
            format!("CVE, která se týkají jen klientských programů (ssh, scp, sftp, ssh-agent…), se do závažnosti nepočítají: {client_only}."),
            format!("CVEs that affect only client programs (ssh, scp, sftp, ssh-agent…) do not count towards the severity: {client_only}."),
        ));
    }
    if questionable > 0 {
        notes.push(note(
            format!("Sporná CVE (výrobce je neuznává) nebo CVE jen pro neoficiální balíčky se nepočítají: {questionable}."),
            format!("Disputed CVEs (not accepted by the vendor) or CVEs of unofficial packages only do not count: {questionable}."),
        ));
    }
    if other_system > 0 {
        notes.push(note(
            format!("CVE pro jiný operační systém, než jaký server hlásí, se nepočítají: {other_system}."),
            format!("CVEs of another operating system than the one the server reports do not count: {other_system}."),
        ));
    }
    if conditional > 0 {
        notes.push(note(
            format!("CVE, která platí jen při neobvyklém nastavení nebo na určitém systému, mají o stupeň nižší váhu: {conditional}."),
            format!("CVEs that need an unusual configuration or a certain system weigh one level less: {conditional}."),
        ));
    }
    if reduced > 0 {
        notes.push(note(
            format!("CVE, která vyžadují lokální přístup nebo přihlášení, mají o stupeň nižší váhu: {reduced}."),
            format!("CVEs that need local access or a signed-in user weigh one level less: {reduced}."),
        ));
    }
    if let Some(system) = backports {
        notes.push(note(
            format!("Balíček je ze systému {system}, který opravuje chyby beze změny čísla verze. Pokud pravidelně instalujete aktualizace, jsou tato CVE nejspíš opravená. Závažnost je proto nejvýš Střední."),
            format!("The package comes from {system}, which fixes vulnerabilities without changing the version number. If updates are installed regularly, these CVEs are probably fixed. The severity is therefore Medium at most."),
        ));
    } else if mismatch.is_some() {
        notes.push(note(
            "Nález je jen informativní: podle chování tu nejspíš běží jiný program, než jaký hlásí hlavička.".into(),
            "This finding is informational only: judging by its behaviour, the server probably runs other software than the banner claims.".into(),
        ));
    } else if severity < uncapped {
        notes.push(match confidence {
            Confidence::Low => note(
                "Závažnost je omezena na Nízkou, protože jistota identifikace verze je nízká.".into(),
                "The severity is capped at Low because the version identification has low confidence.".into(),
            ),
            _ => note(
                "Závažnost je omezena na Vysokou: verze z hlavičky nemusí odpovídat skutečnosti (např. opravy v distribuci).".into(),
                "The severity is capped at High: the banner version may not reflect reality (e.g. distribution backports).".into(),
            ),
        });
    }

    // Relevant CVEs first (by score), then the others.
    let mut cve_ids: Vec<String> = relevant.iter().map(|r| r.id.clone()).collect();
    cve_ids.extend(records.iter().filter(|r| !counts(r)).map(|r| r.id.clone()));

    Some(Finding {
        id: None,
        rule_id: CVE_RULE_ID.to_owned(),
        severity,
        confidence,
        host_ip: svc.ip.clone(),
        port: Some(svc.port),
        protocol: Some(svc.protocol.clone()),
        evidence,
        notes,
        cve_ids,
        kev: !kev.is_empty(),
        status: FindingStatus::New,
        first_seen_ms: None,
        last_seen_ms: None,
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::portscan::ServiceInfo;

    /// Minimal HTTP/1.1 server: `route(path)` → (status, body). Counts requests.
    async fn http_server(route: fn(&str) -> (u16, String)) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 2048];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let head = String::from_utf8_lossy(&buf);
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let (status, body) = route(&path);
                    let response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(response.as_bytes()).await;
                });
            }
        });
        (addr, hits)
    }

    fn route(path: &str) -> (u16, String) {
        if path.starts_with("/kev") {
            (200, kev::tests_sample().to_owned())
        } else if path.contains("openssh:8.2:p1") {
            (200, nvd::tests_sample().to_owned())
        } else {
            (404, String::new())
        }
    }

    fn config(addr: SocketAddr) -> CveConfig {
        CveConfig {
            online: true,
            // A key gives the short request interval in tests.
            api_key: Some("test-key".into()),
            nvd_url: format!("http://{addr}/nvd"),
            kev_url: format!("http://{addr}/kev"),
            request_timeout: Duration::from_secs(5),
        }
    }

    fn ssh(ip: &str, version: &str, confidence: Confidence) -> PortService {
        let mut s = PortService::open(ip, 22, 1.0);
        s.service = ServiceInfo {
            name: Some("ssh".into()),
            product: Some("OpenSSH".into()),
            version: Some(version.into()),
            confidence,
            rule: Some("openssh".into()),
        };
        s
    }

    #[test]
    fn config_debug_hides_the_api_key() {
        let cfg = CveConfig {
            api_key: Some("secret-123".into()),
            ..Default::default()
        };
        let text = format!("{cfg:?}");
        assert!(!text.contains("secret-123"));
        assert!(text.contains("redacted"));
    }

    #[tokio::test]
    async fn finds_cves_online_then_uses_the_cache() {
        let store = Store::in_memory().await.unwrap();
        let (addr, hits) = http_server(route).await;
        let cfg = config(addr);
        let services = [
            ssh("192.168.1.2", "8.2p1", Confidence::High),
            ssh("192.168.1.3", "8.2p1", Confidence::High),
            ssh("192.168.1.4", "9.9p1", Confidence::High),
        ];
        let cancel = CancellationToken::new();

        let mut steps = Vec::new();
        let outcome = lookup(&services, &store, &cfg, false, &cancel, |d, t| {
            steps.push((d, t))
        })
        .await
        .unwrap();
        assert!(outcome.complete);
        assert_eq!(outcome.fetched, 2, "one query per unique CPE");
        assert_eq!(steps.last(), Some(&(2, 2)));
        assert_eq!(outcome.findings.len(), 2, "both 8.2p1 hosts, not 9.9p1");

        let f = &outcome.findings[0];
        assert_eq!(f.rule_id, CVE_RULE_ID);
        // CVE-2023-38408 is an ssh-agent (client) flaw: listed last, not counted.
        assert_eq!(f.cve_ids, ["CVE-2007-2768", "CVE-2023-38408"]);
        // The other one needs OPIE one-time passwords: one level less.
        assert_eq!(f.severity, Severity::Low);
        assert!(!f.kev, "the KEV CVE affects only the client");
        assert_eq!(
            f.confidence,
            Confidence::Medium,
            "capped: banner versions can lie"
        );
        let value = |key| {
            f.evidence
                .iter()
                .find(|e| e.key == key)
                .map(|e| e.value.as_str())
        };
        assert_eq!(value(EvidenceKey::Product), Some("OpenSSH 8.2p1"));
        assert_eq!(value(EvidenceKey::CveCount), Some("1"));
        assert_eq!(value(EvidenceKey::CveTotal), Some("2"));
        assert_eq!(
            value(EvidenceKey::CvssMax),
            Some("4.3 v2.0 (CVE-2007-2768)")
        );
        assert_eq!(value(EvidenceKey::Kev), None);

        let status = store.vuln_data_status().await.unwrap();
        assert_eq!(status.kev_entries, 2);
        assert!(status.nvd_updated_ms.is_some());
        assert_eq!(status.last_error, None);

        // Second run: everything comes from the cache.
        let before = hits.load(Ordering::SeqCst);
        let again = lookup(&services, &store, &cfg, false, &cancel, |_, _| {})
            .await
            .unwrap();
        assert_eq!(again.fetched, 0);
        assert_eq!(hits.load(Ordering::SeqCst), before, "no network requests");
        assert_eq!(again.findings, outcome.findings);
    }

    /// KEV catalog with one client-only and one server CVE.
    const KEV_SSH: &str = r#"{"catalogVersion":"test","vulnerabilities":[
        {"cveID":"CVE-2023-38408","knownRansomwareCampaignUse":"Unknown"},
        {"cveID":"CVE-2026-123158","knownRansomwareCampaignUse":"Unknown"}]}"#;

    /// Real NVD records of 11 OpenSSH CVEs, served for any OpenSSH version.
    fn ssh_route(path: &str) -> (u16, String) {
        if path.starts_with("/kev") {
            (200, KEV_SSH.to_owned())
        } else if path.contains("openbsd:openssh") {
            (200, include_str!("fixtures/openssh_cves.json").to_owned())
        } else {
            (404, String::new())
        }
    }

    fn ssh_fixture(fixture: (&str, crate::portscan::KexInit)) -> PortService {
        let (banner, kex) = fixture;
        let ident = crate::portscan::ssh::parse_ident(banner).unwrap();
        let version = ident.software.split_once('_').unwrap().1.to_owned();
        let mut svc = ssh("192.168.33.1", &version, Confidence::High);
        svc.ssh = Some(crate::portscan::SshInfo {
            ident,
            kex_init: Some(kex),
        });
        svc
    }

    async fn cve_finding_for(svc: PortService) -> Finding {
        let store = Store::in_memory().await.unwrap();
        let (addr, _) = http_server(ssh_route).await;
        let cancel = CancellationToken::new();
        let outcome = lookup(&[svc], &store, &config(addr), false, &cancel, |_, _| {})
            .await
            .unwrap();
        assert_eq!(outcome.findings.len(), 1);
        outcome.findings.into_iter().next().unwrap()
    }

    fn evidence(f: &Finding, key: EvidenceKey) -> Option<&str> {
        f.evidence
            .iter()
            .find(|e| e.key == key)
            .map(|e| e.value.as_str())
    }

    #[tokio::test]
    async fn fixture_a_fake_banner_is_only_informational() {
        let f = cve_finding_for(ssh_fixture(crate::portscan::ssh::tests::fixture_a())).await;
        assert_eq!(
            f.confidence,
            Confidence::Low,
            "banner does not match behaviour"
        );
        assert_eq!(f.severity, Severity::Info);
        assert!(!f.kev, "no KEV in the header at low confidence");
        assert_eq!(evidence(&f, EvidenceKey::Kev), None);
        assert_eq!(evidence(&f, EvidenceKey::CveCount), Some("4"));
        assert_eq!(evidence(&f, EvidenceKey::CveTotal), Some("11"));
        assert!(
            f.notes[0].cs.contains("curve25519"),
            "mismatch explained first"
        );
        assert!(
            f.notes
                .iter()
                .any(|n| n.cs.contains("klientských programů"))
        );
        assert!(f.notes.iter().any(|n| n.cs.contains("jen informativní")));
        // Client-only CVEs are listed, but after the relevant ones.
        let pos = |id: &str| f.cve_ids.iter().position(|c| c == id).unwrap();
        assert!(pos("CVE-2015-5600") < pos("CVE-2023-38408"));
    }

    #[tokio::test]
    async fn fixture_b_distribution_package_is_capped_and_explained() {
        let f = cve_finding_for(ssh_fixture(crate::portscan::ssh::tests::fixture_b())).await;
        assert_eq!(f.confidence, Confidence::Low, "Ubuntu backports fixes");
        assert_eq!(f.severity, Severity::Medium);
        assert!(!f.kev, "the KEV flaw needs musl libc, Ubuntu uses glibc");
        assert_eq!(evidence(&f, EvidenceKey::Kev), None);
        assert!(f.notes.iter().any(|n| n.en.contains("comes from Ubuntu")));
        assert!(
            evidence(&f, EvidenceKey::CvssMax).is_some_and(|v| v.contains(" v3.")),
            "score always with its CVSS version"
        );
        assert!(!f.notes.iter().any(|n| n.cs.contains("curve25519")));
    }

    fn openssh(banner: &str, version: &str) -> PortService {
        let mut svc = ssh("192.168.33.1", version, Confidence::High);
        svc.banner = Some(banner.to_owned());
        svc
    }

    #[tokio::test]
    async fn linux_only_kev_does_not_count_on_windows() {
        let f = cve_finding_for(openssh(
            "SSH-2.0-OpenSSH_for_Windows_9.5",
            "for_Windows_9.5",
        ))
        .await;
        assert!(!f.kev);
        assert_eq!(evidence(&f, EvidenceKey::Kev), None);
        assert!(f.notes.iter().any(|n| n.en.contains("another operating")));
        assert!(
            f.cve_ids.contains(&"CVE-2026-123158".to_owned()),
            "still listed, only not counted"
        );
        assert_eq!(f.confidence, Confidence::Medium);
    }

    #[tokio::test]
    async fn kev_stays_when_the_system_is_unknown() {
        // Alpine (musl) does not name itself in the banner: never hide this.
        let f = cve_finding_for(openssh("SSH-2.0-OpenSSH_9.6", "9.6")).await;
        assert!(f.kev);
        assert_eq!(evidence(&f, EvidenceKey::Kev), Some("CVE-2026-123158"));
        assert_eq!(f.severity, Severity::High);
        assert!(
            f.notes
                .iter()
                .any(|n| n.en.contains("unusual configuration"))
        );
    }

    #[tokio::test]
    async fn offline_uses_stale_cache_and_reports_incomplete() {
        let store = Store::in_memory().await.unwrap();
        let (addr, _) = http_server(route).await;
        let cancel = CancellationToken::new();
        let services = [ssh("192.168.1.2", "8.2p1", Confidence::High)];
        lookup(&services, &store, &config(addr), false, &cancel, |_, _| {})
            .await
            .unwrap();

        // Unreachable server (nothing listens on port 9 of 127.0.0.1).
        let offline = CveConfig {
            nvd_url: "http://127.0.0.1:9/nvd".into(),
            kev_url: "http://127.0.0.1:9/kev".into(),
            ..config(addr)
        };
        let more = [
            ssh("192.168.1.2", "8.2p1", Confidence::High),
            ssh("192.168.1.5", "7.4p1", Confidence::High),
        ];
        let outcome = lookup(&more, &store, &offline, true, &cancel, |_, _| {})
            .await
            .unwrap();
        assert_eq!(outcome.findings.len(), 1, "8.2p1 from the cache");
        assert!(!outcome.complete, "7.4p1 was never checked");
        let status = store.vuln_data_status().await.unwrap();
        assert_eq!(status.last_error.as_deref(), Some("network"));
    }

    #[tokio::test]
    async fn disabled_online_lookup_never_touches_the_network() {
        let store = Store::in_memory().await.unwrap();
        let (addr, hits) = http_server(route).await;
        let cfg = CveConfig {
            online: false,
            ..config(addr)
        };
        let outcome = lookup(
            &[ssh("192.168.1.2", "8.2p1", Confidence::High)],
            &store,
            &cfg,
            false,
            &CancellationToken::new(),
            |_, _| {},
        )
        .await
        .unwrap();
        assert!(outcome.findings.is_empty());
        assert!(!outcome.complete);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn services_without_versions_need_no_lookup() {
        let store = Store::in_memory().await.unwrap();
        let mut svc = ssh("192.168.1.2", "x", Confidence::Medium);
        svc.service.version = None;
        let outcome = lookup(
            &[svc],
            &store,
            &CveConfig::default(),
            false,
            &CancellationToken::new(),
            |_, _| {},
        )
        .await
        .unwrap();
        assert!(outcome.complete && outcome.findings.is_empty());
    }
}
