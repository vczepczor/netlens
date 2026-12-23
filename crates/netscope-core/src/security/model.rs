//! Result model of the security checks.

use serde::{Deserialize, Serialize};
use specta::Type;

use super::rules::LocalizedText;
use crate::portscan::Confidence;

/// How serious a finding is. Ordered from least to most severe.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Type,
)]
#[serde(rename_all = "camelCase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn code(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// One level less severe (`Info` stays `Info`).
    pub fn lower(self) -> Self {
        match self {
            Severity::Critical => Severity::High,
            Severity::High => Severity::Medium,
            Severity::Medium => Severity::Low,
            Severity::Low | Severity::Info => Severity::Info,
        }
    }

    /// Inverse of [`Severity::code`]; unknown text → `Info`.
    pub fn from_code(code: &str) -> Self {
        match code {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }
}

/// What the user decided about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum FindingStatus {
    /// Found and not reviewed yet.
    New,
    /// The user confirmed it is a real problem.
    Confirmed,
    /// The user accepted the risk / considers it a false positive.
    Ignored,
    /// No longer seen by a later scan of the same host and port.
    Resolved,
}

impl FindingStatus {
    pub fn code(self) -> &'static str {
        match self {
            FindingStatus::New => "new",
            FindingStatus::Confirmed => "confirmed",
            FindingStatus::Ignored => "ignored",
            FindingStatus::Resolved => "resolved",
        }
    }

    /// Inverse of [`FindingStatus::code`]; unknown text → `New`.
    pub fn from_code(code: &str) -> Self {
        match code {
            "confirmed" => FindingStatus::Confirmed,
            "ignored" => FindingStatus::Ignored,
            "resolved" => FindingStatus::Resolved,
            _ => FindingStatus::New,
        }
    }

    /// Counts towards the risk score and is shown as open.
    pub fn is_open(self) -> bool {
        matches!(self, FindingStatus::New | FindingStatus::Confirmed)
    }
}

/// What kind of fact an [`Evidence`] item records; the frontend translates
/// it via `evidence.<key>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum EvidenceKey {
    Port,
    Service,
    Product,
    Banner,
    HttpStatus,
    HttpTitle,
    Tls,
    TlsVersion,
    CipherSuite,
    CertSubject,
    CertIssuer,
    CertNotAfter,
    CertDaysLeft,
    CertPublicKey,
    CertSignature,
    TrustProblem,
    Smb,
    /// CPE name(s) used for the CVE lookup.
    Cpe,
    CveCount,
    /// Highest CVSS score and its CVE.
    CvssMax,
    /// CVEs listed in the CISA KEV catalog.
    Kev,
    /// Relevant CVEs / all CVEs found for the version.
    CveTotal,
    SshKex,
    SshHostKey,
    SshCipher,
    SshMac,
    SshCompression,
    /// UPnP port mapping: protocol, external port → internal client:port.
    UpnpMapping,
    /// Text the program gave when it opened the port.
    UpnpDescription,
    /// The only internet address allowed to use the mapping.
    UpnpRemoteHost,
    /// A DNS server resolved an outside name for NetScope.
    DnsRecursion,
    /// Default SNMP community the device accepted.
    SnmpCommunity,
    /// The service can switch to TLS on request (STARTTLS / AUTH TLS).
    StartTls,
    /// Sign-in with a readable password is offered before encryption.
    PlainLogin,
    /// Name an FTP server accepted without an account.
    FtpLogin,
}

/// One observed fact that made a rule match (shown to the user as proof).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub key: EvidenceKey,
    pub value: String,
}

impl Evidence {
    pub fn new(key: EvidenceKey, value: impl Into<String>) -> Self {
        Self {
            key,
            value: value.into(),
        }
    }
}

/// One security finding on a host (and usually a port).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// Database id; `None` until saved.
    pub id: Option<u32>,
    /// Rule from `data/security_rules.json` (texts and remediation live there).
    pub rule_id: String,
    pub severity: Severity,
    /// How sure we are; never higher than what the evidence supports.
    pub confidence: Confidence,
    pub host_ip: String,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub evidence: Vec<Evidence>,
    /// Explanations in both languages (e.g. why the confidence is low, why an
    /// algorithm is weak).
    #[serde(default)]
    pub notes: Vec<LocalizedText>,
    /// Related CVE identifiers (filled by the CVE matcher).
    pub cve_ids: Vec<String>,
    /// At least one related CVE is in the CISA KEV catalog.
    pub kev: bool,
    pub status: FindingStatus,
    /// Unix time in ms; filled in when loaded from the database.
    pub first_seen_ms: Option<f64>,
    pub last_seen_ms: Option<f64>,
}
