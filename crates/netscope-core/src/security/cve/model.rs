//! Vulnerability data model (from NVD and the CISA KEV catalog).

use serde::{Deserialize, Serialize};
use specta::Type;

use crate::security::Severity;

/// One CVE, reduced to what NetScope shows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CveRecord {
    pub id: String,
    /// English description from NVD.
    pub description: String,
    /// Highest CVSS base score (v4.0, else v3.1/v3.0, else v2).
    pub cvss_score: Option<f64>,
    /// e.g. "3.1".
    pub cvss_version: Option<String>,
    pub severity: Option<Severity>,
    /// `YYYY-MM-DD`.
    pub published: Option<String>,
    /// A few reference links (advisories, patches).
    pub references: Vec<String>,
    /// Actively exploited according to CISA KEV (catalog or NVD's own flag).
    #[serde(default)]
    pub kev: bool,
    /// KEV says it is known to be used in ransomware campaigns.
    #[serde(default)]
    pub ransomware: bool,
}

/// One entry of the CISA Known Exploited Vulnerabilities catalog.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KevEntry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    #[serde(default)]
    pub vendor_project: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub vulnerability_name: String,
    #[serde(default)]
    pub date_added: String,
    #[serde(default)]
    pub short_description: String,
    #[serde(default)]
    pub required_action: String,
    pub due_date: Option<String>,
    /// "Known" or "Unknown".
    pub known_ransomware_campaign_use: Option<String>,
}

/// How fresh the offline vulnerability data is (for the UI).
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct VulnDataStatus {
    pub kev_entries: u32,
    pub kev_version: Option<String>,
    pub kev_updated_ms: Option<f64>,
    /// Last successful NVD query.
    pub nvd_updated_ms: Option<f64>,
    /// Products (CPE names) with cached NVD answers.
    pub cached_products: u32,
    /// Error code of the last failed online update (`network`,
    /// `rateLimited`, `http`, `parse`), cleared by the next success.
    pub last_error: Option<String>,
    pub last_error_ms: Option<f64>,
}
