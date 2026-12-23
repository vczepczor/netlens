//! Report labels in Czech and English (`data/report_texts.json`).

use std::collections::HashMap;
use std::sync::LazyLock;

use super::model::ReportLanguage;
use crate::security::LocalizedText;

static TEXTS_JSON: &str = include_str!("../../data/report_texts.json");

/// The embedded labels. A test guarantees the file is valid; if it were
/// not, reports show the keys instead of crashing.
static TEXTS: LazyLock<HashMap<String, LocalizedText>> = LazyLock::new(|| {
    serde_json::from_str(TEXTS_JSON).unwrap_or_else(|err| {
        tracing::error!(%err, "report_texts.json is invalid; report labels disabled");
        HashMap::new()
    })
});

/// Pick the text for `language`.
pub fn pick(text: &LocalizedText, language: ReportLanguage) -> &str {
    match language {
        ReportLanguage::Cs => &text.cs,
        ReportLanguage::En => &text.en,
    }
}

/// Label `key` in `language`; the key itself if it is missing.
pub fn text(language: ReportLanguage, key: &str) -> String {
    TEXTS
        .get(key)
        .map_or_else(|| key.to_owned(), |t| pick(t, language).to_owned())
}

/// All labels in `language` (for the HTML template).
pub fn all(language: ReportLanguage) -> HashMap<&'static str, &'static str> {
    TEXTS
        .iter()
        .map(|(k, v)| (k.as_str(), pick(v, language)))
        .collect()
}

/// Serde name of an enum value (`Severity::High` → `high`), used to build
/// label keys from the same names the JSON report uses.
pub fn serde_name<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

/// Label for an enum value under `prefix` (`severity` + `High` →
/// `severity.high`).
pub fn label<T: serde::Serialize>(language: ReportLanguage, prefix: &str, value: &T) -> String {
    text(language, &format!("{prefix}.{}", serde_name(value)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::{Confidence, TrustProblem};
    use crate::security::{EvidenceKey, FindingStatus, RiskLevel, Severity};

    #[test]
    fn shipped_texts_are_valid_and_complete() {
        let parsed: HashMap<String, LocalizedText> = serde_json::from_str(TEXTS_JSON).unwrap();
        for (key, t) in &parsed {
            assert!(
                !t.cs.trim().is_empty() && !t.en.trim().is_empty(),
                "{key} needs cs and en"
            );
        }
    }

    #[test]
    fn every_enum_value_has_a_label() {
        let mut keys = Vec::new();
        for s in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            keys.push(format!("severity.{}", serde_name(&s)));
        }
        for c in [Confidence::Low, Confidence::Medium, Confidence::High] {
            keys.push(format!("confidence.{}", serde_name(&c)));
        }
        for s in [
            FindingStatus::New,
            FindingStatus::Confirmed,
            FindingStatus::Ignored,
            FindingStatus::Resolved,
        ] {
            keys.push(format!("status.{}", serde_name(&s)));
        }
        for r in [
            RiskLevel::None,
            RiskLevel::Low,
            RiskLevel::Medium,
            RiskLevel::High,
            RiskLevel::Critical,
        ] {
            keys.push(format!("riskLevel.{}", serde_name(&r)));
        }
        for t in [
            TrustProblem::UnknownIssuer,
            TrustProblem::Expired,
            TrustProblem::NotYetValid,
            TrustProblem::NameMismatch,
            TrustProblem::Revoked,
            TrustProblem::Other,
        ] {
            keys.push(format!("trust.{}", serde_name(&t)));
        }
        // Evidence keys are listed in the order of the enum; a new variant
        // without a label fails here once it is added to this list.
        for e in [
            EvidenceKey::Port,
            EvidenceKey::Service,
            EvidenceKey::Product,
            EvidenceKey::Banner,
            EvidenceKey::HttpStatus,
            EvidenceKey::HttpTitle,
            EvidenceKey::Tls,
            EvidenceKey::TlsVersion,
            EvidenceKey::CipherSuite,
            EvidenceKey::CertSubject,
            EvidenceKey::CertIssuer,
            EvidenceKey::CertNotAfter,
            EvidenceKey::CertDaysLeft,
            EvidenceKey::CertPublicKey,
            EvidenceKey::CertSignature,
            EvidenceKey::TrustProblem,
            EvidenceKey::Smb,
            EvidenceKey::Cpe,
            EvidenceKey::CveCount,
            EvidenceKey::CvssMax,
            EvidenceKey::Kev,
            EvidenceKey::CveTotal,
            EvidenceKey::SshKex,
            EvidenceKey::SshHostKey,
            EvidenceKey::SshCipher,
            EvidenceKey::SshMac,
            EvidenceKey::SshCompression,
            EvidenceKey::UpnpMapping,
            EvidenceKey::UpnpDescription,
            EvidenceKey::UpnpRemoteHost,
            EvidenceKey::DnsRecursion,
            EvidenceKey::SnmpCommunity,
            EvidenceKey::StartTls,
            EvidenceKey::PlainLogin,
            EvidenceKey::FtpLogin,
        ] {
            keys.push(format!("evidence.{}", serde_name(&e)));
        }
        for key in crate::portscan::udp::FACT_KEYS {
            keys.push(format!("udpFact.{key}"));
        }
        for key in keys {
            assert!(TEXTS.contains_key(&key), "missing label {key}");
        }
    }

    #[test]
    fn picks_the_language_and_falls_back_to_the_key() {
        assert_eq!(
            label(ReportLanguage::Cs, "severity", &Severity::High),
            "Vysoká"
        );
        assert_eq!(
            label(ReportLanguage::En, "severity", &Severity::High),
            "High"
        );
        assert_eq!(text(ReportLanguage::En, "no.such.key"), "no.such.key");
    }
}
