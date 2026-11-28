//! Security checks: data-driven rules over scan results, CVE matching via
//! NVD + CISA KEV (with an offline cache), and risk scoring.
//!
//! Every check is passive or non-invasive: it only looks at what the port
//! scan already observed (banners, HTTP headers, TLS handshake data).

pub mod cve;
pub mod model;
pub mod rules;

pub use model::{Evidence, EvidenceKey, Finding, FindingStatus, Severity};
pub use rules::{
    EvalContext, LocalizedText, RuleSet, SECURITY_RULES, SecurityRule, evaluate, sort_findings,
};
