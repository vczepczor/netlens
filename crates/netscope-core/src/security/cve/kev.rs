//! CISA Known Exploited Vulnerabilities catalog (public domain, CC0 1.0).

use serde::Deserialize;

use super::model::KevEntry;
use super::{CveConfig, CveError};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Feed {
    #[serde(default)]
    catalog_version: String,
    vulnerabilities: Vec<KevEntry>,
}

/// Parse the catalog JSON: (catalog version, entries).
pub fn parse(json: &str) -> Result<(String, Vec<KevEntry>), CveError> {
    let feed: Feed = serde_json::from_str(json).map_err(|_| CveError::Parse)?;
    Ok((feed.catalog_version, feed.vulnerabilities))
}

/// Download the catalog (about 2 MB).
pub async fn download(config: &CveConfig) -> Result<(String, Vec<KevEntry>), CveError> {
    let http = super::http_client(config.request_timeout * 2)?;
    let response = http
        .get(&config.kev_url)
        .send()
        .await
        .map_err(|_| CveError::Network)?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(CveError::Http(status));
    }
    let body = response.text().await.map_err(|_| CveError::Network)?;
    parse(&body)
}

/// Sample answer shared with the lookup tests.
#[cfg(test)]
pub(crate) fn tests_sample() -> &'static str {
    tests::SAMPLE
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const SAMPLE: &str = r#"{
      "title": "CISA Catalog of Known Exploited Vulnerabilities",
      "catalogVersion": "2026.11.27", "dateReleased": "2026-11-27T15:00:00.000Z", "count": 2,
      "vulnerabilities": [
        { "cveID": "CVE-2023-38408", "vendorProject": "OpenBSD", "product": "OpenSSH",
          "vulnerabilityName": "OpenSSH Remote Code Execution", "dateAdded": "2024-01-01",
          "shortDescription": "…", "requiredAction": "Apply updates.", "dueDate": "2024-01-22",
          "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": ["CWE-428"] },
        { "cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
          "vulnerabilityName": "Log4Shell", "dateAdded": "2021-12-10",
          "shortDescription": "…", "requiredAction": "Apply updates.", "dueDate": "2021-12-24",
          "knownRansomwareCampaignUse": "Known", "forensicTriage": "Yes" }
      ]
    }"#;

    #[test]
    fn parses_the_catalog() {
        let (version, entries) = parse(SAMPLE).unwrap();
        assert_eq!(version, "2026.11.27");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].cve_id, "CVE-2023-38408");
        assert_eq!(
            entries[0].known_ransomware_campaign_use.as_deref(),
            Some("Known")
        );
        assert!(matches!(parse("{}"), Err(CveError::Parse)));
    }
}
