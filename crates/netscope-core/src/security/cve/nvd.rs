//! Client for the NVD CVE API 2.0.
//!
//! Only a CPE name (vendor, product, version) is sent – never anything about
//! the scanned network. Requests are spaced according to NVD's public rate
//! limits (5 requests / 30 s without an API key, 50 / 30 s with one).
//!
//! "This product uses the NVD API but is not endorsed or certified by the NVD."

use std::time::Duration;

use serde::Deserialize;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::classify::{self, Component};
use super::model::CveRecord;
use super::{CveConfig, CveError};
use crate::security::Severity;

/// NVD maximum page size.
const PAGE_SIZE: u32 = 2000;
/// Never fetch more than this many pages for one product.
const MAX_PAGES: u32 = 5;
/// Reference links kept per CVE.
const MAX_REFERENCES: usize = 5;
const INTERVAL_WITHOUT_KEY: Duration = Duration::from_millis(6_500);
const INTERVAL_WITH_KEY: Duration = Duration::from_millis(700);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    #[serde(default)]
    total_results: u32,
    #[serde(default)]
    vulnerabilities: Vec<Item>,
}

#[derive(Debug, Deserialize)]
struct Item {
    cve: Cve,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    published: Option<String>,
    #[serde(default)]
    descriptions: Vec<LangString>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    references: Vec<Reference>,
    cisa_exploit_add: Option<String>,
    #[serde(default)]
    cve_tags: Vec<CveTag>,
}

#[derive(Debug, Deserialize)]
struct CveTag {
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct LangString {
    lang: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct Reference {
    url: String,
}

#[derive(Debug, Default, Deserialize)]
struct Metrics {
    #[serde(rename = "cvssMetricV40", default)]
    v40: Vec<Metric>,
    #[serde(rename = "cvssMetricV31", default)]
    v31: Vec<Metric>,
    #[serde(rename = "cvssMetricV30", default)]
    v30: Vec<Metric>,
    #[serde(rename = "cvssMetricV2", default)]
    v2: Vec<Metric>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    /// "Primary" (NVD) or "Secondary" (vendor/CNA).
    #[serde(rename = "type")]
    kind: Option<String>,
    cvss_data: CvssData,
    /// CVSS v2 keeps the severity here …
    base_severity: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    version: Option<String>,
    base_score: Option<f64>,
    vector_string: Option<String>,
    /// … v3/v4 inside `cvssData`.
    base_severity: Option<String>,
}

fn severity(text: &str) -> Option<Severity> {
    match text.to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        "NONE" => Some(Severity::Info),
        _ => None,
    }
}

/// Severity for a CVSS v2 score (NVD's v2 ranges), if the text is missing.
fn severity_from_score(score: f64) -> Severity {
    match score {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        s if s > 0.0 => Severity::Low,
        _ => Severity::Info,
    }
}

impl Cve {
    fn into_record(self) -> CveRecord {
        let description = self
            .descriptions
            .iter()
            .find(|d| d.lang == "en")
            .or_else(|| self.descriptions.first())
            .map(|d| d.value.clone())
            .unwrap_or_default();
        // CVSS v3.x is what most advisories quote; v4.0 next, v2 last.
        // NVD's own ("Primary") score preferred.
        let metric = [
            &self.metrics.v31,
            &self.metrics.v30,
            &self.metrics.v40,
            &self.metrics.v2,
        ]
        .into_iter()
        .find(|list| !list.is_empty())
        .and_then(|list| {
            list.iter()
                .find(|m| m.kind.as_deref() == Some("Primary"))
                .or_else(|| list.first())
        });
        let score = metric.and_then(|m| m.cvss_data.base_score);
        let severity = metric.and_then(|m| {
            m.cvss_data
                .base_severity
                .as_deref()
                .or(m.base_severity.as_deref())
                .and_then(severity)
                .or_else(|| m.cvss_data.base_score.map(severity_from_score))
        });
        let disputed = self
            .cve_tags
            .iter()
            .flat_map(|t| &t.tags)
            .any(|t| t.eq_ignore_ascii_case("disputed"));
        let mut record = CveRecord {
            id: self.id,
            description,
            cvss_score: score,
            cvss_version: metric.and_then(|m| m.cvss_data.version.clone()),
            cvss_vector: metric.and_then(|m| m.cvss_data.vector_string.clone()),
            severity,
            published: self.published.and_then(|p| p.get(..10).map(str::to_owned)),
            references: self
                .references
                .into_iter()
                .map(|r| r.url)
                .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
                .take(MAX_REFERENCES)
                .collect(),
            kev: self.cisa_exploit_add.is_some(),
            ransomware: false,
            component: Component::Unknown,
            attack_vector: None,
            privileges_required: None,
            disputed,
            distribution_only: false,
            environment: Default::default(),
            conditional: false,
        };
        classify::annotate(&mut record);
        record
    }
}

/// Parse one page of the NVD answer: (records, total results).
pub fn parse_page(json: &str) -> Result<(Vec<CveRecord>, u32), CveError> {
    let response: Response = serde_json::from_str(json).map_err(|_| CveError::Parse)?;
    let records = response
        .vulnerabilities
        .into_iter()
        .map(|item| item.cve.into_record())
        .collect();
    Ok((records, response.total_results))
}

/// Percent-encode everything except unreserved URL characters and the CPE
/// separators.
fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':' | b'*') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Spacing between requests (pure, so it can be tested without a clock).
#[derive(Debug, Clone)]
pub struct RateLimiter {
    interval: Duration,
    next: Option<Instant>,
}

impl RateLimiter {
    pub fn new(with_key: bool) -> Self {
        Self {
            interval: if with_key {
                INTERVAL_WITH_KEY
            } else {
                INTERVAL_WITHOUT_KEY
            },
            next: None,
        }
    }

    /// How long to wait at `now` before the next request may go out; also
    /// books that request.
    pub fn reserve(&mut self, now: Instant) -> Duration {
        let start = match self.next {
            Some(next) if next > now => next,
            _ => now,
        };
        self.next = Some(start + self.interval);
        start - now
    }
}

/// NVD client with its own rate limiter.
pub struct NvdClient {
    http: reqwest::Client,
    base_url: String,
    api_key: Option<String>,
    limiter: RateLimiter,
}

impl NvdClient {
    pub fn new(config: &CveConfig) -> Result<Self, CveError> {
        Ok(Self {
            http: super::http_client(config.request_timeout)?,
            base_url: config.nvd_url.clone(),
            api_key: config.api_key.clone().filter(|k| !k.trim().is_empty()),
            limiter: RateLimiter::new(config.api_key.is_some()),
        })
    }

    /// All CVEs whose vulnerable configurations match `cpe`.
    pub async fn fetch(
        &mut self,
        cpe: &str,
        cancel: &CancellationToken,
    ) -> Result<Vec<CveRecord>, CveError> {
        let mut records = Vec::new();
        for page in 0..MAX_PAGES {
            let start = page * PAGE_SIZE;
            let wait = self.limiter.reserve(Instant::now());
            tokio::select! {
                () = cancel.cancelled() => return Err(CveError::Cancelled),
                () = tokio::time::sleep(wait) => {}
            }
            let url = format!(
                "{}?cpeName={}&isVulnerable&noRejected&resultsPerPage={PAGE_SIZE}&startIndex={start}",
                self.base_url,
                encode(cpe)
            );
            let mut request = self.http.get(&url);
            if let Some(key) = &self.api_key {
                request = request.header("apiKey", key);
            }
            let response = tokio::select! {
                () = cancel.cancelled() => return Err(CveError::Cancelled),
                r = request.send() => r.map_err(|_| CveError::Network)?,
            };
            let status = response.status().as_u16();
            match status {
                200 => {}
                // Unknown CPE name: no CVEs.
                404 => return Ok(records),
                403 | 429 | 503 => return Err(CveError::RateLimited),
                other => return Err(CveError::Http(other)),
            }
            let body = response.text().await.map_err(|_| CveError::Network)?;
            let (mut page_records, total) = parse_page(&body)?;
            let got = page_records.len();
            records.append(&mut page_records);
            if got == 0 || records.len() >= total as usize {
                break;
            }
        }
        Ok(records)
    }
}

/// Sample answer shared with the lookup tests.
#[cfg(test)]
pub(crate) fn tests_sample() -> &'static str {
    tests::SAMPLE
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shape of a real NVD answer (trimmed).
    pub(crate) const SAMPLE: &str = r#"{
      "resultsPerPage": 2, "startIndex": 0, "totalResults": 2, "format": "NVD_CVE", "version": "2.0",
      "vulnerabilities": [
        { "cve": {
            "id": "CVE-2023-38408", "published": "2023-07-20T03:15:10.170",
            "cisaExploitAdd": "2024-01-01",
            "descriptions": [
              { "lang": "es", "value": "La característica ..." },
              { "lang": "en", "value": "The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 ..." }
            ],
            "metrics": {
              "cvssMetricV31": [
                { "source": "cna@example", "type": "Secondary",
                  "cvssData": { "version": "3.1", "baseScore": 7.0, "baseSeverity": "HIGH" } },
                { "source": "nvd@nist.gov", "type": "Primary",
                  "cvssData": { "version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL" } }
              ],
              "cvssMetricV2": [
                { "type": "Primary", "cvssData": { "version": "2.0", "baseScore": 5.0 }, "baseSeverity": "MEDIUM" }
              ]
            },
            "references": [ { "url": "https://www.openssh.com/txt/release-9.3p2" }, { "url": "ftp://x" } ]
        } },
        { "cve": {
            "id": "CVE-2007-2768", "published": "2007-05-21T20:30:00.000",
            "descriptions": [ { "lang": "en", "value": "OpenSSH, when using OPIE ..." } ],
            "metrics": { "cvssMetricV2": [ { "type": "Primary",
                "cvssData": { "version": "2.0", "baseScore": 4.3 }, "baseSeverity": "MEDIUM" } ] }
        } }
      ]
    }"#;

    #[test]
    fn parses_nvd_records() {
        let (records, total) = parse_page(SAMPLE).unwrap();
        assert_eq!(total, 2);
        let new = &records[0];
        assert_eq!(new.id, "CVE-2023-38408");
        assert!(new.description.starts_with("The PKCS#11"));
        assert_eq!(new.cvss_score, Some(9.8), "NVD's primary v3.1 score wins");
        assert_eq!(new.cvss_version.as_deref(), Some("3.1"));
        assert_eq!(new.severity, Some(Severity::Critical));
        assert_eq!(new.published.as_deref(), Some("2023-07-20"));
        assert_eq!(
            new.references,
            ["https://www.openssh.com/txt/release-9.3p2"]
        );
        assert!(new.kev, "cisaExploitAdd marks KEV");

        let old = &records[1];
        assert_eq!(old.cvss_score, Some(4.3));
        assert_eq!(
            old.severity,
            Some(Severity::Medium),
            "v2 keeps severity outside cvssData"
        );
        assert!(!old.kev);
    }

    #[test]
    fn rejects_garbage_and_accepts_empty_answers() {
        assert!(matches!(parse_page("<html>"), Err(CveError::Parse)));
        let (records, total) = parse_page(r#"{"totalResults":0,"vulnerabilities":[]}"#).unwrap();
        assert!(records.is_empty() && total == 0);
    }

    #[test]
    fn severity_fallbacks() {
        assert_eq!(severity("critical"), Some(Severity::Critical));
        assert_eq!(severity("?"), None);
        assert_eq!(severity_from_score(9.3), Severity::Critical);
        assert_eq!(severity_from_score(7.5), Severity::High);
        assert_eq!(severity_from_score(0.0), Severity::Info);
    }

    #[test]
    fn encodes_cpe_names() {
        assert_eq!(
            encode("cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"),
            "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"
        );
        assert_eq!(encode("a b&c"), "a%20b%26c");
    }

    #[test]
    fn rate_limiter_spaces_requests() {
        let t0 = Instant::now();
        let mut limiter = RateLimiter::new(false);
        assert_eq!(
            limiter.reserve(t0),
            Duration::ZERO,
            "first request is immediate"
        );
        assert_eq!(limiter.reserve(t0), INTERVAL_WITHOUT_KEY);
        assert_eq!(limiter.reserve(t0), INTERVAL_WITHOUT_KEY * 2);
        // After a long pause there is nothing to wait for.
        assert_eq!(
            limiter.reserve(t0 + Duration::from_secs(60)),
            Duration::ZERO
        );

        let mut keyed = RateLimiter::new(true);
        keyed.reserve(t0);
        assert_eq!(keyed.reserve(t0), INTERVAL_WITH_KEY);
    }
}
