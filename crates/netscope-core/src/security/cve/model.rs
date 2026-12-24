//! Vulnerability data model (from NVD and the CISA KEV catalog).

use serde::{Deserialize, Serialize};
use specta::Type;

use super::classify::{AttackVector, Component, Privileges};
use super::platform::CveEnvironment;
use crate::security::Severity;

/// One CVE, reduced to what NetScope shows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CveRecord {
    pub id: String,
    /// English description from NVD.
    pub description: String,
    /// CVSS base score: v3.1, else v3.0, else v4.0, else v2.
    pub cvss_score: Option<f64>,
    /// e.g. "3.1" – always shown next to the score.
    pub cvss_version: Option<String>,
    /// e.g. "CVSS:3.1/AV:N/AC:L/PR:N/…".
    #[serde(default)]
    pub cvss_vector: Option<String>,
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
    /// Derived by `classify::annotate`.
    #[serde(default)]
    pub component: Component,
    #[serde(default)]
    pub attack_vector: Option<AttackVector>,
    #[serde(default)]
    pub privileges_required: Option<Privileges>,
    /// The vendor disputes it (NVD tag or note in the description).
    #[serde(default)]
    pub disputed: bool,
    /// Affects only some (unofficial) distribution packages.
    #[serde(default)]
    pub distribution_only: bool,
    /// Exploitable only on this system.
    #[serde(default)]
    pub environment: CveEnvironment,
    /// Needs an unusual configuration or feature of the server.
    #[serde(default)]
    pub conditional: bool,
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
