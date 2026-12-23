//! The report data model: one structure, rendered as JSON, CSV or HTML.

use serde::{Deserialize, Serialize};
use specta::Type;

use crate::discovery::DiscoverySource;
use crate::history::ScanDiff;
use crate::portscan::PortService;
use crate::security::{Finding, HostRisk, SecuritySummary};
use crate::store::ScanRecord;

/// Value of [`Report::format`], so a JSON file identifies itself.
pub const REPORT_FORMAT: &str = "netscope-report";
/// Bumped when the JSON structure changes incompatibly.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Language of the texts in a report (labels, rule titles, remediation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ReportLanguage {
    Cs,
    En,
}

impl ReportLanguage {
    /// `cs` → Czech, anything else → English (like the notifications).
    pub fn from_code(code: &str) -> Self {
        if code == "cs" {
            ReportLanguage::Cs
        } else {
            ReportLanguage::En
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            ReportLanguage::Cs => "cs",
            ReportLanguage::En => "en",
        }
    }
}

/// What goes into a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ReportOptions {
    /// Scan from the history; `None` = the latest completed port scan.
    pub scan_id: Option<u32>,
    pub language: ReportLanguage,
    /// Add the changes since the previous comparable scan.
    pub include_diff: bool,
    /// Also list ignored and resolved findings (default: only open ones).
    pub include_inactive_findings: bool,
    /// Include raw service greetings (banners). They may contain internal
    /// host names or software details the reader should not see.
    pub include_banners: bool,
    /// Keep only the vendor part of MAC addresses (`aa:bb:cc:xx:xx:xx`).
    pub redact_mac: bool,
}

impl ReportOptions {
    /// Defaults used by the CLI: latest port scan, everything except
    /// inactive findings.
    pub fn new(language: ReportLanguage) -> Self {
        Self {
            scan_id: None,
            language,
            include_diff: true,
            include_inactive_findings: false,
            include_banners: true,
            redact_mac: false,
        }
    }
}

/// Which table a CSV export contains (CSV holds a single table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum CsvDataset {
    Devices,
    Services,
    Findings,
}

/// The scan a report is about.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportScan {
    #[serde(flatten)]
    pub record: ScanRecord,
    /// `standard` | `extended`.
    pub privilege_mode: String,
}

/// A device in the report.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportHost {
    pub ip: String,
    pub name: Option<String>,
    /// All known names (DNS, mDNS, NetBIOS, UPnP).
    pub names: Vec<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub random_mac: bool,
    pub sources: Vec<DiscoverySource>,
    pub latency_ms: Option<f64>,
    /// Open TCP ports found by the scan (port scans only).
    pub open_ports: Vec<u16>,
    /// UDP services that answered (port scans with UDP only).
    #[serde(default)]
    pub open_udp_ports: Vec<u16>,
    /// Risk from the open findings (port scans with findings only).
    pub risk: Option<HostRisk>,
    pub first_seen_ms: Option<f64>,
    pub last_seen_ms: Option<f64>,
}

/// A finding with its rule texts in the report language.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportFinding {
    #[serde(flatten)]
    pub finding: Finding,
    pub title: String,
    pub description: String,
    pub remediation: String,
    pub references: Vec<String>,
    /// `finding.notes` in the report language.
    pub note_texts: Vec<String>,
}

/// Everything a report shows.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// Always [`REPORT_FORMAT`].
    pub format: &'static str,
    pub schema_version: u32,
    /// `NetScope <version>`.
    pub generator: String,
    pub generated_ms: f64,
    pub options: ReportOptions,
    pub scan: ReportScan,
    /// Risk overview over the scan's findings (port scans only).
    pub summary: Option<SecuritySummary>,
    pub hosts: Vec<ReportHost>,
    /// Open ports (port scans only), identification as this scan saw it.
    pub services: Vec<PortService>,
    pub findings: Vec<ReportFinding>,
    /// Changes since the previous comparable scan (if requested).
    pub diff: Option<ScanDiff>,
}
