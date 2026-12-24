//! SSH-specific checks on the observed algorithm offer (KEXINIT):
//!
//! * **fingerprint** – does the identification line match how the server
//!   behaves? (`data/ssh_fingerprints.json`)
//! * **weak algorithms** – directly observed, so high confidence
//!   (`data/ssh_algorithms.json`).

use std::sync::LazyLock;

use serde::Deserialize;

use super::model::{Evidence, EvidenceKey, Finding, FindingStatus, Severity};
use super::rules::LocalizedText;
use crate::portscan::{Confidence, KexInit, PortService, SshIdent};

static FINGERPRINTS_JSON: &str = include_str!("../../data/ssh_fingerprints.json");
static ALGORITHMS_JSON: &str = include_str!("../../data/ssh_algorithms.json");

/// Rule (texts, remediation) of the weak-algorithm finding.
pub const WEAK_ALGORITHMS_RULE_ID: &str = "ssh-weak-algorithms";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FingerprintRule {
    pub id: String,
    /// Product from the identification line (case-insensitive).
    pub product: String,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub max_version: Option<String>,
    /// The genuine implementation offers at least one of these.
    #[serde(default)]
    pub require_any_kex: Vec<String>,
    #[serde(default)]
    pub require_any_host_key: Vec<String>,
    /// `{banner}`, `{kex}` and `{hostKey}` are filled in.
    pub explanation: LocalizedText,
}

#[derive(Debug, Deserialize)]
struct Fingerprints {
    rules: Vec<FingerprintRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AlgorithmCategory {
    Kex,
    HostKey,
    Cipher,
    Mac,
    Compression,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlgorithmRule {
    pub category: AlgorithmCategory,
    /// `*` matches any characters.
    pub pattern: String,
    pub severity: Severity,
    pub reason: LocalizedText,
}

#[derive(Debug, Deserialize)]
struct Algorithms {
    rules: Vec<AlgorithmRule>,
}

/// Compiled tables; a test guarantees the shipped files are valid.
pub struct SshTables {
    pub fingerprints: Vec<FingerprintRule>,
    pub algorithms: Vec<AlgorithmRule>,
}

pub static SSH_TABLES: LazyLock<SshTables> = LazyLock::new(|| {
    let fingerprints = serde_json::from_str::<Fingerprints>(FINGERPRINTS_JSON)
        .map(|f| f.rules)
        .unwrap_or_else(|err| {
            tracing::error!(%err, "ssh_fingerprints.json is invalid");
            Vec::new()
        });
    let algorithms = serde_json::from_str::<Algorithms>(ALGORITHMS_JSON)
        .map(|a| a.rules)
        .unwrap_or_else(|err| {
            tracing::error!(%err, "ssh_algorithms.json is invalid");
            Vec::new()
        });
    SshTables {
        fingerprints,
        algorithms,
    }
});

/// `*` wildcard match (no other special characters).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(pos) => rest = &rest[pos + part.len()..],
                None => return false,
            }
        }
    }
    true
}

/// `6.6.0` vs `6.5`: numeric, component-wise.
fn version_at_least(version: &str, min: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> { v.split('.').filter_map(|p| p.parse().ok()).collect() };
    let (a, b) = (parse(version), parse(min));
    let len = a.len().max(b.len());
    for i in 0..len {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    true
}

/// The banner does not match the observed behaviour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintMismatch {
    pub rule_id: String,
    pub explanation: LocalizedText,
}

impl SshTables {
    pub fn check_fingerprint(
        &self,
        ident: &SshIdent,
        kex: &KexInit,
    ) -> Option<FingerprintMismatch> {
        let product = ident.product.as_deref()?;
        self.fingerprints.iter().find_map(|rule| {
            if !rule.product.eq_ignore_ascii_case(product) {
                return None;
            }
            let version = ident.version.as_deref()?;
            if rule
                .min_version
                .as_deref()
                .is_some_and(|min| !version_at_least(version, min))
            {
                return None;
            }
            if rule
                .max_version
                .as_deref()
                .is_some_and(|max| version != max && version_at_least(version, max))
            {
                return None;
            }
            let offers = |required: &[String], offered: &[String]| {
                required.is_empty() || required.iter().any(|r| offered.contains(r))
            };
            if offers(&rule.require_any_kex, &kex.kex)
                && offers(&rule.require_any_host_key, &kex.host_key)
            {
                return None;
            }
            let fill = |text: &str| {
                text.replace("{banner}", &ident.raw)
                    .replace("{kex}", &kex.kex.join(", "))
                    .replace("{hostKey}", &kex.host_key.join(", "))
            };
            Some(FingerprintMismatch {
                rule_id: rule.id.clone(),
                explanation: LocalizedText {
                    cs: fill(&rule.explanation.cs),
                    en: fill(&rule.explanation.en),
                },
            })
        })
    }

    /// First matching rule for one algorithm.
    fn weakness(&self, category: AlgorithmCategory, algorithm: &str) -> Option<&AlgorithmRule> {
        self.algorithms
            .iter()
            .find(|r| r.category == category && glob_match(&r.pattern, algorithm))
    }

    /// Weak algorithms offered by the server, grouped by category.
    pub fn weak_algorithms(
        &self,
        kex: &KexInit,
    ) -> Vec<(AlgorithmCategory, String, &AlgorithmRule)> {
        let mut out = Vec::new();
        let mut add = |category: AlgorithmCategory, lists: &[&Vec<String>]| {
            let mut seen: Vec<&str> = Vec::new();
            for alg in lists.iter().flat_map(|l| l.iter()) {
                if seen.contains(&alg.as_str()) {
                    continue;
                }
                seen.push(alg);
                if let Some(rule) = self.weakness(category, alg) {
                    out.push((category, alg.clone(), rule));
                }
            }
        };
        add(AlgorithmCategory::Kex, &[&kex.kex]);
        add(AlgorithmCategory::HostKey, &[&kex.host_key]);
        add(
            AlgorithmCategory::Cipher,
            &[&kex.cipher_c2s, &kex.cipher_s2c],
        );
        add(AlgorithmCategory::Mac, &[&kex.mac_c2s, &kex.mac_s2c]);
        add(
            AlgorithmCategory::Compression,
            &[&kex.compression_c2s, &kex.compression_s2c],
        );
        out
    }
}

/// Fingerprint mismatch of a scanned service, if any.
pub fn fingerprint_mismatch(svc: &PortService) -> Option<FingerprintMismatch> {
    let ssh = svc.ssh.as_ref()?;
    SSH_TABLES.check_fingerprint(&ssh.ident, ssh.kex_init.as_ref()?)
}

fn evidence_key(category: AlgorithmCategory) -> EvidenceKey {
    match category {
        AlgorithmCategory::Kex => EvidenceKey::SshKex,
        AlgorithmCategory::HostKey => EvidenceKey::SshHostKey,
        AlgorithmCategory::Cipher => EvidenceKey::SshCipher,
        AlgorithmCategory::Mac => EvidenceKey::SshMac,
        AlgorithmCategory::Compression => EvidenceKey::SshCompression,
    }
}

/// Entries of a KEXINIT list that are protocol signals, not algorithms.
fn is_signal(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-")
}

impl SshTables {
    /// The server also offers an acceptable algorithm of this category in
    /// every direction, so an up-to-date client never uses a weak one (the
    /// negotiation itself is signed and cannot be downgraded).
    fn has_strong_alternative(&self, kex: &KexInit, category: AlgorithmCategory) -> bool {
        let lists: &[&Vec<String>] = match category {
            AlgorithmCategory::Kex => &[&kex.kex],
            AlgorithmCategory::HostKey => &[&kex.host_key],
            AlgorithmCategory::Cipher => &[&kex.cipher_c2s, &kex.cipher_s2c],
            AlgorithmCategory::Mac => &[&kex.mac_c2s, &kex.mac_s2c],
            AlgorithmCategory::Compression => &[&kex.compression_c2s, &kex.compression_s2c],
        };
        lists.iter().all(|list| {
            list.iter()
                .any(|alg| !is_signal(alg) && self.weakness(category, alg).is_none())
        })
    }
}

/// One `ssh-weak-algorithms` finding per SSH server that offers weak
/// algorithms. Severity = the worst algorithm, one level less when it is
/// only a fallback next to strong ones; confidence high (observed).
pub fn weak_algorithm_findings(services: &[PortService]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for svc in services {
        let Some(kex) = svc.ssh.as_ref().and_then(|s| s.kex_init.as_ref()) else {
            continue;
        };
        let weak = SSH_TABLES.weak_algorithms(kex);
        let mut only_fallback = true;
        let Some(severity) = weak
            .iter()
            .map(|(category, alg, r)| {
                // "none" means no protection at all, whoever picks it.
                if alg != "none" && SSH_TABLES.has_strong_alternative(kex, *category) {
                    r.severity.lower()
                } else {
                    only_fallback = false;
                    r.severity
                }
            })
            .max()
        else {
            continue;
        };
        let mut evidence: Vec<Evidence> = Vec::new();
        for (category, alg, _) in &weak {
            let key = evidence_key(*category);
            match evidence.iter_mut().find(|e| e.key == key) {
                Some(e) => {
                    e.value.push_str(", ");
                    e.value.push_str(alg);
                }
                None => evidence.push(Evidence::new(key, alg.clone())),
            }
        }
        let mut notes: Vec<LocalizedText> = weak
            .iter()
            .map(|(_, alg, rule)| LocalizedText {
                cs: format!("{alg} – {}", rule.reason.cs),
                en: format!("{alg} – {}", rule.reason.en),
            })
            .collect();
        if only_fallback {
            notes.push(LocalizedText {
                cs: "Server nabízí i silné algoritmy, které moderní klienti použijí přednostně. Slabé se uplatní jen u zastaralých klientů, proto je závažnost o stupeň nižší.".into(),
                en: "The server also offers strong algorithms, which modern clients prefer. The weak ones matter only for outdated clients, so the severity is one level lower.".into(),
            });
        }
        findings.push(Finding {
            id: None,
            rule_id: WEAK_ALGORITHMS_RULE_ID.to_owned(),
            severity,
            confidence: Confidence::High,
            host_ip: svc.ip.clone(),
            port: Some(svc.port),
            protocol: Some(svc.protocol.clone()),
            evidence,
            notes,
            cve_ids: Vec::new(),
            kev: false,
            status: FindingStatus::New,
            first_seen_ms: None,
            last_seen_ms: None,
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::ssh::tests::{fixture_a, fixture_b};
    use crate::portscan::ssh::{SshInfo, parse_ident};

    fn ssh_service(fixture: (&str, KexInit)) -> PortService {
        let (banner, kex) = fixture;
        let mut svc = PortService::open("192.168.33.1", 22, 1.0);
        svc.ssh = Some(SshInfo {
            ident: parse_ident(banner).unwrap(),
            kex_init: Some(kex),
        });
        svc
    }

    #[test]
    fn shipped_tables_are_valid() {
        let fp: Fingerprints = serde_json::from_str(FINGERPRINTS_JSON).unwrap();
        let alg: Algorithms = serde_json::from_str(ALGORITHMS_JSON).unwrap();
        assert!(!fp.rules.is_empty() && alg.rules.len() >= 14);
        for r in &alg.rules {
            assert!(
                !r.reason.cs.is_empty() && !r.reason.en.is_empty(),
                "{}",
                r.pattern
            );
        }
        for r in &fp.rules {
            assert!(r.explanation.cs.contains("{kex}"), "{}", r.id);
        }
    }

    #[test]
    fn glob_and_versions() {
        assert!(glob_match("hmac-md5*", "hmac-md5-96"));
        assert!(glob_match("*-cbc", "aes128-cbc"));
        assert!(glob_match(
            "gss-*-sha1-*",
            "gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g=="
        ));
        assert!(!glob_match("*-cbc", "aes128-ctr"));
        assert!(!glob_match("des*", "3des-cbc"));
        assert!(glob_match("ssh-rsa", "ssh-rsa"));
        assert!(!glob_match("ssh-rsa", "ssh-rsa-cert-v01@openssh.com"));
        assert!(version_at_least("6.6.0", "6.5"));
        assert!(version_at_least("6.5", "6.5"));
        assert!(!version_at_least("6.4", "6.5"));
        assert!(version_at_least("10.0", "6.5"));
    }

    #[test]
    fn fixture_a_banner_does_not_match_behaviour() {
        let svc = ssh_service(fixture_a());
        let mismatch = fingerprint_mismatch(&svc).expect("mismatch");
        assert_eq!(mismatch.rule_id, "openssh-curve25519");
        assert!(mismatch.explanation.cs.contains("SSH-2.0-OpenSSH_6.6.0"));
        assert!(
            mismatch
                .explanation
                .cs
                .contains("diffie-hellman-group1-sha1, diffie-hellman-group14-sha1")
        );
    }

    #[test]
    fn fixture_b_is_genuine_openssh() {
        let svc = ssh_service(fixture_b());
        assert_eq!(fingerprint_mismatch(&svc), None);
        let ident = &svc.ssh.as_ref().unwrap().ident;
        assert_eq!(ident.comment.as_deref(), Some("Ubuntu-3ubuntu13.5"));
        assert!(weak_algorithm_findings(&[svc]).is_empty());
    }

    #[test]
    fn old_openssh_without_curve25519_is_not_a_mismatch() {
        let mut svc = ssh_service(fixture_a());
        if let Some(ssh) = svc.ssh.as_mut() {
            ssh.ident = parse_ident("SSH-2.0-OpenSSH_5.3").unwrap();
        }
        assert_eq!(fingerprint_mismatch(&svc), None);
    }

    #[test]
    fn fixture_a_offers_weak_algorithms() {
        let findings = weak_algorithm_findings(&[ssh_service(fixture_a())]);
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.rule_id, WEAK_ALGORITHMS_RULE_ID);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.confidence, Confidence::High);
        let value = |key| {
            f.evidence
                .iter()
                .find(|e| e.key == key)
                .map(|e| e.value.as_str())
        };
        assert_eq!(
            value(EvidenceKey::SshKex),
            Some("diffie-hellman-group1-sha1, diffie-hellman-group14-sha1")
        );
        assert_eq!(value(EvidenceKey::SshHostKey), Some("ssh-dss"));
        assert_eq!(
            value(EvidenceKey::SshCipher),
            Some("aes128-cbc, aes192-cbc, aes256-cbc")
        );
        assert_eq!(
            value(EvidenceKey::SshMac),
            Some("hmac-sha1, hmac-sha1-96, hmac-md5, hmac-md5-96")
        );
        assert_eq!(value(EvidenceKey::SshCompression), None);
        assert!(f.notes.iter().any(|n| n.cs.starts_with("ssh-dss – ")));
    }

    #[test]
    fn weak_fallback_next_to_strong_algorithms_weighs_less() {
        let list = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let mut kex = KexInit {
            kex: list(&["curve25519-sha256", "diffie-hellman-group14-sha1"]),
            host_key: list(&["ssh-ed25519", "ssh-rsa"]),
            cipher_c2s: list(&["aes256-gcm@openssh.com"]),
            cipher_s2c: list(&["aes256-gcm@openssh.com"]),
            mac_c2s: list(&["hmac-sha2-256"]),
            mac_s2c: list(&["hmac-sha2-256"]),
            ..Default::default()
        };
        let severity = |kex: &KexInit| {
            let svc = ssh_service(("SSH-2.0-OpenSSH_10.2", kex.clone()));
            let f = weak_algorithm_findings(&[svc]).remove(0);
            (
                f.severity,
                f.notes.iter().any(|n| n.en.contains("strong algorithms")),
            )
        };
        assert_eq!(severity(&kex), (Severity::Low, true));
        // The strict-KEX marker is no key exchange: still only weak ones.
        kex.kex = list(&[
            "diffie-hellman-group14-sha1",
            "kex-strict-s-v00@openssh.com",
        ]);
        assert_eq!(severity(&kex), (Severity::Medium, false));
        // "none" is no protection, whatever else is offered.
        kex.cipher_s2c.push("none".into());
        assert_eq!(severity(&kex), (Severity::High, false));
    }

    #[test]
    fn severity_is_the_worst_algorithm() {
        let kex = KexInit {
            kex: vec!["curve25519-sha256".into()],
            cipher_c2s: vec!["aes128-ctr".into()],
            mac_c2s: vec!["hmac-sha1".into()],
            compression_c2s: vec!["zlib".into()],
            ..Default::default()
        };
        let weak = SSH_TABLES.weak_algorithms(&kex);
        let severities: Vec<_> = weak
            .iter()
            .map(|(_, a, r)| (a.as_str(), r.severity))
            .collect();
        assert_eq!(
            severities,
            [("hmac-sha1", Severity::Low), ("zlib", Severity::Info)]
        );
    }
}
