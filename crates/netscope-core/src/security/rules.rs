//! Data-driven security rules (`data/security_rules.json`).
//!
//! A rule is a fixed, typed condition tree (no scripting) plus texts in Czech
//! and English. Evaluation is a pure function over the services found by a
//! port scan, so it works offline and is easy to test.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use specta::Type;

use super::model::{Evidence, EvidenceKey, Finding, FindingStatus, Severity};
use crate::portscan::tls_legacy::weak_class;
use crate::portscan::{CertificateInfo, Confidence, PortService, RULES, TrustProblem};
use crate::scope::range::{is_local_address, is_shared_address};

static RULES_JSON: &str = include_str!("../../data/security_rules.json");

const DAY_MS: f64 = 86_400_000.0;
/// Rules without a `when` condition: their findings are produced by code
/// (texts and remediation still come from the JSON file).
pub const ENGINE_RULES: &[&str] = &[
    super::cve::CVE_RULE_ID,
    super::ssh::WEAK_ALGORITHMS_RULE_ID,
    crate::upnp_igd::assess::PORT_MAPPING_RULE_ID,
    crate::upnp_igd::assess::RISKY_PORT_MAPPING_RULE_ID,
];
/// Longest banner excerpt kept as evidence.
const MAX_EVIDENCE_LEN: usize = 200;

/// A text in both UI languages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct LocalizedText {
    pub cs: String,
    pub en: String,
}

/// Rule metadata shown to the user (the condition stays in the backend).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SecurityRule {
    pub id: String,
    pub severity: Severity,
    /// Highest confidence a finding of this rule can have.
    pub confidence: Confidence,
    pub title: LocalizedText,
    pub description: LocalizedText,
    pub remediation: LocalizedText,
    pub references: Vec<String>,
}

/// Condition as written in JSON, e.g. `{ "port": [23] }` or
/// `{ "allOf": [ { "service": ["ftp"] }, { "tls": false } ] }`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum RawCondition {
    /// TCP port number is one of these and nothing else was identified there
    /// (UDP services never match: use `service` or `protocol` for them).
    Port(Vec<u16>),
    /// Transport protocol: `tcp` or `udp`.
    Protocol(String),
    /// A DNS server resolved an outside name (`true`) / did not.
    DnsRecursion(bool),
    /// The default SNMP community `public` was accepted (`true`) / tried and
    /// refused. Never matches unless the opt-in check ran.
    SnmpPublic(bool),
    /// The service offers (`true`) / does not offer STARTTLS. Never matches
    /// services that were not asked.
    StartTls(bool),
    /// Sign-in with a readable password is offered before encryption. Never
    /// matches when the protocol does not tell.
    PlainLogin(bool),
    /// FTP let `anonymous` in (`true`) / refused. Never matches unless the
    /// opt-in check ran.
    FtpAnonymous(bool),
    /// The host address is public (`true`) / private or link-local.
    PublicAddress(bool),
    /// Service name is one of these (case-insensitive).
    Service(Vec<String>),
    /// Product is one of these (case-insensitive).
    Product(Vec<String>),
    /// Banner matches this regex.
    Banner(String),
    /// The port answered HTTP (`true`) / did not (`false`).
    Http(bool),
    HttpStatus(Vec<u16>),
    /// HTTP `<title>` matches this regex.
    HttpTitle(String),
    /// A TLS handshake succeeded (`true`) / did not (`false`).
    Tls(bool),
    CertExpired(bool),
    CertSelfSigned(bool),
    /// Valid now, but expires within this many days. Certificates issued for
    /// a short time count only in the last sixth of their life: automatic
    /// renewal (e.g. Let's Encrypt) normally happens before that.
    CertExpiresWithinDays(i32),
    /// The OS rejected the certificate for one of these reasons.
    TrustProblem(Vec<TrustProblem>),
    /// RSA key shorter than this many bits.
    CertRsaBitsBelow(u32),
    /// Signature algorithm name contains one of these (case-insensitive).
    CertSignature(Vec<String>),
    /// The server also accepts SSL 3.0 / TLS 1.0 / TLS 1.1.
    LegacyTls(bool),
    /// The server accepts a cipher suite of one of these classes:
    /// `NULL`, `EXPORT`, `RC4`, `DES`, `3DES`.
    WeakCipher(Vec<String>),
    /// SMB1 is enabled.
    SmbV1(bool),
    AllOf(Vec<RawCondition>),
    AnyOf(Vec<RawCondition>),
    Not(Box<RawCondition>),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRule {
    id: String,
    severity: Severity,
    /// Severity on private addresses, where e.g. a self-signed certificate
    /// of a router is normal.
    #[serde(default)]
    local_severity: Option<Severity>,
    confidence: Confidence,
    #[serde(default)]
    when: Option<RawCondition>,
    title: LocalizedText,
    description: LocalizedText,
    remediation: LocalizedText,
    #[serde(default)]
    references: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawRules {
    rules: Vec<RawRule>,
}

/// Compiled condition.
#[derive(Debug)]
enum Condition {
    Port(Vec<u16>),
    Protocol(String),
    DnsRecursion(bool),
    SnmpPublic(bool),
    StartTls(bool),
    PlainLogin(bool),
    FtpAnonymous(bool),
    PublicAddress(bool),
    Service(Vec<String>),
    Product(Vec<String>),
    Banner(Regex),
    Http(bool),
    HttpStatus(Vec<u16>),
    HttpTitle(Regex),
    Tls(bool),
    CertExpired(bool),
    CertSelfSigned(bool),
    CertExpiresWithinDays(i32),
    TrustProblem(Vec<TrustProblem>),
    CertRsaBitsBelow(u32),
    CertSignature(Vec<String>),
    LegacyTls(bool),
    WeakCipher(Vec<String>),
    SmbV1(bool),
    AllOf(Vec<Condition>),
    AnyOf(Vec<Condition>),
    Not(Box<Condition>),
}

fn lower(list: Vec<String>) -> Vec<String> {
    list.into_iter().map(|s| s.to_lowercase()).collect()
}

impl Condition {
    fn compile(raw: RawCondition) -> Result<Self, String> {
        let regex = |pattern: &str| Regex::new(pattern).map_err(|e| e.to_string());
        let list = |items: Vec<RawCondition>| -> Result<Vec<Condition>, String> {
            if items.is_empty() {
                return Err("allOf/anyOf must not be empty".to_owned());
            }
            items.into_iter().map(Condition::compile).collect()
        };
        Ok(match raw {
            RawCondition::Port(p) => Condition::Port(p),
            RawCondition::Protocol(p) => {
                let p = p.to_lowercase();
                if p != "tcp" && p != "udp" {
                    return Err(format!("unknown protocol {p}"));
                }
                Condition::Protocol(p)
            }
            RawCondition::DnsRecursion(b) => Condition::DnsRecursion(b),
            RawCondition::SnmpPublic(b) => Condition::SnmpPublic(b),
            RawCondition::StartTls(b) => Condition::StartTls(b),
            RawCondition::PlainLogin(b) => Condition::PlainLogin(b),
            RawCondition::FtpAnonymous(b) => Condition::FtpAnonymous(b),
            RawCondition::PublicAddress(b) => Condition::PublicAddress(b),
            RawCondition::Service(s) => Condition::Service(lower(s)),
            RawCondition::Product(p) => Condition::Product(lower(p)),
            RawCondition::Banner(p) => Condition::Banner(regex(&p)?),
            RawCondition::Http(b) => Condition::Http(b),
            RawCondition::HttpStatus(s) => Condition::HttpStatus(s),
            RawCondition::HttpTitle(p) => Condition::HttpTitle(regex(&p)?),
            RawCondition::Tls(b) => Condition::Tls(b),
            RawCondition::CertExpired(b) => Condition::CertExpired(b),
            RawCondition::CertSelfSigned(b) => Condition::CertSelfSigned(b),
            RawCondition::CertExpiresWithinDays(d) => Condition::CertExpiresWithinDays(d),
            RawCondition::TrustProblem(t) => Condition::TrustProblem(t),
            RawCondition::CertRsaBitsBelow(b) => Condition::CertRsaBitsBelow(b),
            RawCondition::CertSignature(s) => Condition::CertSignature(lower(s)),
            RawCondition::LegacyTls(b) => Condition::LegacyTls(b),
            RawCondition::WeakCipher(classes) => {
                const KNOWN: [&str; 5] = ["NULL", "EXPORT", "RC4", "DES", "3DES"];
                if let Some(bad) = classes.iter().find(|c| !KNOWN.contains(&c.as_str())) {
                    return Err(format!("unknown weak cipher class {bad}"));
                }
                Condition::WeakCipher(classes)
            }
            RawCondition::SmbV1(b) => Condition::SmbV1(b),
            RawCondition::AllOf(items) => Condition::AllOf(list(items)?),
            RawCondition::AnyOf(items) => Condition::AnyOf(list(items)?),
            RawCondition::Not(inner) => Condition::Not(Box::new(Condition::compile(*inner)?)),
        })
    }

    /// `Some` when the condition holds for `svc`, with the facts that made
    /// it hold.
    fn eval(&self, svc: &PortService, ctx: &EvalContext) -> Option<Match> {
        let cert = || svc.tls.as_ref().and_then(|t| t.certificate.as_ref());
        let yes = |evidence: Vec<Evidence>| Some(Match::facts(evidence));
        match self {
            Condition::Port(ports) => {
                (svc.protocol == "tcp" && ports.contains(&svc.port) && !runs_something_else(svc))
                    .then(|| Match {
                        evidence: vec![Evidence::new(
                            EvidenceKey::Port,
                            format!("{}/{}", svc.port, svc.protocol),
                        )],
                        identity: true,
                    })
            }
            Condition::Protocol(protocol) => (svc.protocol == *protocol).then(|| {
                Match::facts(vec![Evidence::new(
                    EvidenceKey::Port,
                    format!("{}/{}", svc.port, svc.protocol),
                )])
            }),
            Condition::DnsRecursion(want) => {
                let recursion = svc.udp.as_ref()?.dns_recursion?;
                (recursion == *want).then(|| yes_no(EvidenceKey::DnsRecursion, recursion))
            }
            Condition::SnmpPublic(want) => {
                let accepted = svc.udp.as_ref()?.snmp_public?;
                (accepted == *want).then(|| {
                    Match::facts(vec![Evidence::new(EvidenceKey::SnmpCommunity, "public")])
                })
            }
            Condition::StartTls(want) => {
                let offered = svc.starttls.as_ref()?.offered;
                (offered == *want).then(|| yes_no(EvidenceKey::StartTls, offered))
            }
            Condition::PlainLogin(want) => {
                let plain = svc.starttls.as_ref()?.plain_login?;
                (plain == *want).then(|| yes_no(EvidenceKey::PlainLogin, plain))
            }
            Condition::FtpAnonymous(want) => {
                let anonymous = svc.ftp.as_ref()?.anonymous;
                (anonymous == *want)
                    .then(|| Match::facts(vec![Evidence::new(EvidenceKey::FtpLogin, "anonymous")]))
            }
            Condition::PublicAddress(want) => {
                let public = is_public(&svc.ip)?;
                (public == *want).then(|| Match::facts(Vec::new()))
            }
            Condition::Service(names) => {
                let name = svc.service.name.as_deref()?;
                names.contains(&name.to_lowercase()).then(|| Match {
                    evidence: vec![Evidence::new(EvidenceKey::Service, name)],
                    identity: true,
                })
            }
            Condition::Product(products) => {
                let product = svc.service.product.as_deref()?;
                products.contains(&product.to_lowercase()).then(|| Match {
                    evidence: vec![Evidence::new(
                        EvidenceKey::Product,
                        match svc.service.version.as_deref() {
                            Some(v) => format!("{product} {v}"),
                            None => product.to_owned(),
                        },
                    )],
                    identity: true,
                })
            }
            Condition::Banner(re) => {
                let banner = svc.banner.as_deref()?;
                re.is_match(banner).then(|| Match {
                    evidence: vec![Evidence::new(EvidenceKey::Banner, truncate(banner))],
                    identity: true,
                })
            }
            Condition::Http(want) => match (&svc.http, want) {
                (Some(http), true) => yes(vec![Evidence::new(
                    EvidenceKey::HttpStatus,
                    http.status.to_string(),
                )]),
                (None, false) => yes(Vec::new()),
                _ => None,
            },
            Condition::HttpStatus(codes) => {
                let status = svc.http.as_ref()?.status;
                codes.contains(&status).then(|| {
                    Match::facts(vec![Evidence::new(
                        EvidenceKey::HttpStatus,
                        status.to_string(),
                    )])
                })
            }
            Condition::HttpTitle(re) => {
                let title = svc.http.as_ref()?.title.as_deref()?;
                re.is_match(title).then(|| {
                    Match::facts(vec![Evidence::new(EvidenceKey::HttpTitle, truncate(title))])
                })
            }
            Condition::Tls(want) => match (&svc.tls, want) {
                (Some(tls), true) => yes(vec![Evidence::new(EvidenceKey::Tls, &tls.version)]),
                (None, false) => yes(vec![Evidence::new(EvidenceKey::Tls, "none")]),
                _ => None,
            },
            Condition::CertExpired(want) => {
                let cert = cert()?;
                let expired = cert.not_after_ms < ctx.now_ms;
                (expired == *want).then(|| Match::facts(vec![not_after(cert)]))
            }
            Condition::CertSelfSigned(want) => {
                let cert = cert()?;
                (cert.self_signed == *want).then(|| {
                    Match::facts(vec![
                        Evidence::new(EvidenceKey::CertSubject, &cert.subject),
                        Evidence::new(EvidenceKey::CertIssuer, &cert.issuer),
                    ])
                })
            }
            Condition::CertExpiresWithinDays(days) => {
                let cert = cert()?;
                let left = ((cert.not_after_ms - ctx.now_ms) / DAY_MS).floor();
                let lifetime = (cert.not_after_ms - cert.not_before_ms) / DAY_MS;
                let limit = f64::from(*days).min((lifetime / 6.0).floor()).max(1.0);
                (cert.not_after_ms >= ctx.now_ms && left <= limit).then(|| {
                    Match::facts(vec![
                        not_after(cert),
                        Evidence::new(EvidenceKey::CertDaysLeft, format!("{left}")),
                    ])
                })
            }
            Condition::TrustProblem(problems) => {
                let problem = svc.tls.as_ref()?.trust_problem?;
                problems.contains(&problem).then(|| {
                    Match::facts(vec![Evidence::new(
                        EvidenceKey::TrustProblem,
                        trust_problem_code(problem),
                    )])
                })
            }
            Condition::CertRsaBitsBelow(min) => {
                let cert = cert()?;
                let bits: u32 = cert.public_key.strip_prefix("RSA ")?.trim().parse().ok()?;
                (bits < *min).then(|| {
                    Match::facts(vec![Evidence::new(
                        EvidenceKey::CertPublicKey,
                        &cert.public_key,
                    )])
                })
            }
            Condition::CertSignature(needles) => {
                let cert = cert()?;
                let alg = cert.signature_algorithm.to_lowercase();
                needles.iter().any(|n| alg.contains(n)).then(|| {
                    Match::facts(vec![Evidence::new(
                        EvidenceKey::CertSignature,
                        &cert.signature_algorithm,
                    )])
                })
            }
            Condition::LegacyTls(want) => {
                let tls = svc.tls.as_ref()?;
                let legacy = !tls.legacy_versions.is_empty();
                (legacy == *want).then(|| {
                    Match::facts(vec![Evidence::new(
                        EvidenceKey::TlsVersion,
                        tls.legacy_versions.join(", "),
                    )])
                })
            }
            Condition::WeakCipher(classes) => {
                let tls = svc.tls.as_ref()?;
                let matching: Vec<&str> = tls
                    .weak_ciphers
                    .iter()
                    .filter(|name| {
                        weak_class(name).is_some_and(|c| classes.iter().any(|k| k == c.code()))
                    })
                    .map(String::as_str)
                    .collect();
                (!matching.is_empty()).then(|| {
                    Match::facts(vec![Evidence::new(
                        EvidenceKey::CipherSuite,
                        matching.join(", "),
                    )])
                })
            }
            Condition::SmbV1(want) => {
                let smb = svc.smb.as_ref()?;
                (smb.smb1 == *want).then(|| {
                    Match::facts(vec![Evidence::new(EvidenceKey::Smb, "NT LM 0.12 (SMB1)")])
                })
            }
            Condition::AllOf(items) => {
                let mut all = Match::facts(Vec::new());
                for item in items {
                    let m = item.eval(svc, ctx)?;
                    all.evidence.extend(m.evidence);
                    all.identity |= m.identity;
                }
                Some(all)
            }
            Condition::AnyOf(items) => items.iter().find_map(|item| item.eval(svc, ctx)),
            Condition::Not(inner) => match inner.eval(svc, ctx) {
                Some(_) => None,
                None => yes(Vec::new()),
            },
        }
    }
}

/// Result of a matching condition.
#[derive(Debug)]
struct Match {
    evidence: Vec<Evidence>,
    /// The match relied on the identified service (name/product/banner), so
    /// the finding can be no more certain than that identification.
    identity: bool,
}

impl Match {
    fn facts(evidence: Vec<Evidence>) -> Self {
        Self {
            evidence,
            identity: false,
        }
    }
}

/// The service introduced itself as something other than what usually runs
/// on this port.
fn runs_something_else(svc: &PortService) -> bool {
    svc.service.confidence > Confidence::Low
        && svc.service.name.is_some()
        && svc.service.name.as_deref() != RULES.hint(svc.port)
}

/// Reachable from the internet. `None` when the address cannot be parsed.
fn is_public(ip: &str) -> Option<bool> {
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    Some(!is_local_address(ip) && !is_shared_address(ip))
}

fn yes_no(key: EvidenceKey, value: bool) -> Match {
    Match::facts(vec![Evidence::new(key, if value { "yes" } else { "no" })])
}

fn truncate(text: &str) -> String {
    match text.char_indices().nth(MAX_EVIDENCE_LEN) {
        Some((idx, _)) => format!("{}…", &text[..idx]),
        None => text.to_owned(),
    }
}

fn not_after(cert: &CertificateInfo) -> Evidence {
    Evidence::new(
        EvidenceKey::CertNotAfter,
        format_date_utc(cert.not_after_ms),
    )
}

fn trust_problem_code(problem: TrustProblem) -> &'static str {
    match problem {
        TrustProblem::UnknownIssuer => "unknownIssuer",
        TrustProblem::Expired => "expired",
        TrustProblem::NotYetValid => "notYetValid",
        TrustProblem::NameMismatch => "nameMismatch",
        TrustProblem::Revoked => "revoked",
        TrustProblem::Other => "other",
    }
}

/// `YYYY-MM-DD` (UTC) for a Unix time in ms.
fn format_date_utc(ms: f64) -> String {
    // Civil-from-days algorithm (Howard Hinnant, public domain).
    let days = (ms / DAY_MS).floor() as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Inputs that are not part of the scanned data.
#[derive(Debug, Clone, Copy)]
pub struct EvalContext {
    /// Current Unix time in ms (certificate expiry is judged against it).
    pub now_ms: f64,
}

impl EvalContext {
    pub fn now() -> Self {
        Self {
            now_ms: crate::store::now_ms() as f64,
        }
    }
}

#[derive(Debug)]
struct CompiledRule {
    meta: SecurityRule,
    local_severity: Option<Severity>,
    /// `None` for engine rules.
    when: Option<Condition>,
}

/// The compiled rule set.
#[derive(Debug)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
}

/// The embedded rules, compiled on first use. A test guarantees the shipped
/// file is valid; if it were not, checks are disabled instead of crashing.
pub static SECURITY_RULES: LazyLock<RuleSet> = LazyLock::new(|| {
    RuleSet::from_json(RULES_JSON).unwrap_or_else(|err| {
        tracing::error!(%err, "security_rules.json is invalid; security checks disabled");
        RuleSet { rules: Vec::new() }
    })
});

fn check_text(id: &str, field: &str, text: &LocalizedText) -> Result<(), String> {
    if text.cs.trim().is_empty() || text.en.trim().is_empty() {
        return Err(format!("rule {id}: {field} needs both cs and en text"));
    }
    Ok(())
}

impl RuleSet {
    /// Parse, validate and compile.
    pub fn from_json(json: &str) -> Result<Self, String> {
        let raw: RawRules = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut seen = HashSet::new();
        let mut rules = Vec::with_capacity(raw.rules.len());
        for r in raw.rules {
            let valid_id = !r.id.is_empty()
                && r.id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            if !valid_id {
                return Err(format!("invalid rule id {:?}", r.id));
            }
            if !seen.insert(r.id.clone()) {
                return Err(format!("duplicate rule id {}", r.id));
            }
            check_text(&r.id, "title", &r.title)?;
            check_text(&r.id, "description", &r.description)?;
            check_text(&r.id, "remediation", &r.remediation)?;
            if let Some(bad) = r.references.iter().find(|u| !u.starts_with("https://")) {
                return Err(format!("rule {}: reference must be https: {bad}", r.id));
            }
            let when = match r.when {
                Some(raw) => {
                    Some(Condition::compile(raw).map_err(|e| format!("rule {}: {e}", r.id))?)
                }
                None if ENGINE_RULES.contains(&r.id.as_str()) => None,
                None => return Err(format!("rule {} needs a when condition", r.id)),
            };
            rules.push(CompiledRule {
                meta: SecurityRule {
                    id: r.id,
                    severity: r.severity,
                    confidence: r.confidence,
                    title: r.title,
                    description: r.description,
                    remediation: r.remediation,
                    references: r.references,
                },
                local_severity: r.local_severity,
                when,
            });
        }
        Ok(Self { rules })
    }

    /// Metadata of every rule (for the UI and reports).
    pub fn catalog(&self) -> Vec<SecurityRule> {
        self.rules.iter().map(|r| r.meta.clone()).collect()
    }

    pub fn get(&self, id: &str) -> Option<&SecurityRule> {
        self.rules.iter().find(|r| r.meta.id == id).map(|r| &r.meta)
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Apply every rule to every service. Findings are sorted most severe
    /// first, then by address and port.
    pub fn evaluate(&self, services: &[PortService], ctx: &EvalContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for svc in services {
            for rule in &self.rules {
                let Some(m) = rule.when.as_ref().and_then(|w| w.eval(svc, ctx)) else {
                    continue;
                };
                let confidence = if m.identity {
                    rule.meta.confidence.min(svc.service.confidence)
                } else {
                    rule.meta.confidence
                };
                let mut severity = match rule.local_severity {
                    Some(local) if is_public(&svc.ip) == Some(false) => local,
                    _ => rule.meta.severity,
                };
                let mut notes = Vec::new();
                // Nothing answered: the port number alone is a guess.
                if m.identity && confidence == Confidence::Low {
                    severity = severity.min(Severity::Low);
                    notes.push(guess_note());
                }
                let mut evidence: Vec<Evidence> = Vec::with_capacity(m.evidence.len());
                for e in m.evidence {
                    if !evidence.contains(&e) {
                        evidence.push(e);
                    }
                }
                findings.push(Finding {
                    id: None,
                    rule_id: rule.meta.id.clone(),
                    severity,
                    confidence,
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
        }
        sort_findings(&mut findings);
        findings
    }
}

fn guess_note() -> LocalizedText {
    LocalizedText {
        cs: "Služba na dotaz neodpověděla, jde jen o odhad podle čísla portu. Závažnost je proto nejvýš Nízká.".into(),
        en: "The service did not answer; this is only a guess from the port number. The severity is therefore Low at most.".into(),
    }
}

/// Most severe first, then by address, port and rule.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| sort_ip(&a.host_ip).cmp(&sort_ip(&b.host_ip)))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

/// Numeric order for IPv4 addresses, text order otherwise.
fn sort_ip(ip: &str) -> (u32, &str) {
    match ip.parse::<std::net::Ipv4Addr>() {
        Ok(v4) => (u32::from(v4), ""),
        Err(_) => (u32::MAX, ip),
    }
}

/// Evaluate the embedded rules.
pub fn evaluate(services: &[PortService], ctx: &EvalContext) -> Vec<Finding> {
    let mut findings = SECURITY_RULES.evaluate(services, ctx);
    findings.extend(super::ssh::weak_algorithm_findings(services));
    sort_findings(&mut findings);
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::{HttpInfo, ServiceInfo, StartTlsInfo, StartTlsProtocol, TlsInfo};

    const NOW: f64 = 1_800_000_000_000.0; // 2027-01-15

    fn ctx() -> EvalContext {
        EvalContext { now_ms: NOW }
    }

    fn svc(port: u16, name: &str, confidence: Confidence) -> PortService {
        let mut s = PortService::open("192.168.1.10", port, 1.0);
        s.service = ServiceInfo {
            name: Some(name.to_owned()),
            product: None,
            version: None,
            confidence,
            rule: None,
        };
        s
    }

    fn cert(days_left: f64) -> CertificateInfo {
        CertificateInfo {
            subject: "CN=router.local".into(),
            common_name: Some("router.local".into()),
            issuer: "CN=router.local".into(),
            subject_alt_names: vec![],
            not_before_ms: NOW - 400.0 * DAY_MS,
            not_after_ms: NOW + days_left * DAY_MS,
            days_left: days_left as i32,
            expired: days_left < 0.0,
            self_signed: true,
            signature_algorithm: "sha256WithRSAEncryption".into(),
            public_key: "RSA 2048".into(),
            serial: "01".into(),
            sha256_fingerprint: "AA".into(),
        }
    }

    fn tls_svc(cert: CertificateInfo, trust: Option<TrustProblem>) -> PortService {
        let mut s = svc(443, "https", Confidence::Medium);
        s.tls = Some(TlsInfo {
            version: "TLS 1.2".into(),
            cipher_suite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
            chain_length: 1,
            certificate: Some(cert),
            trust_problem: trust,
            legacy_versions: vec![],
            weak_ciphers: vec![],
        });
        s
    }

    fn rules(json: &str) -> RuleSet {
        RuleSet::from_json(json).unwrap()
    }

    fn rule_obj(id: &str, when: &str) -> String {
        format!(
            r#"{{"id":"{id}","severity":"high","confidence":"high","when":{when},
            "title":{{"cs":"T","en":"T"}},"description":{{"cs":"D","en":"D"}},
            "remediation":{{"cs":"R","en":"R"}}}}"#
        )
    }

    fn rule_json(id: &str, when: &str) -> String {
        format!(r#"{{"rules":[{}]}}"#, rule_obj(id, when))
    }

    fn udp(ip: &str, port: u16, name: &str) -> PortService {
        let mut s = svc(port, name, Confidence::Medium);
        s.ip = ip.to_owned();
        s.protocol = "udp".to_owned();
        s.udp = Some(crate::portscan::udp::UdpInfo::default());
        s
    }

    fn shipped(services: &[PortService]) -> Vec<String> {
        evaluate(services, &ctx())
            .iter()
            .map(|f| f.rule_id.clone())
            .collect()
    }

    #[test]
    fn port_conditions_only_match_tcp() {
        // A UDP answer on 445 or 23 is no SMB / Telnet server.
        let mut odd = udp("192.168.1.10", 445, "other");
        assert!(shipped(&[odd.clone()]).is_empty());
        odd.port = 23;
        assert!(shipped(&[odd]).is_empty());
        let tcp = svc(445, "unknown", Confidence::Low);
        assert_eq!(shipped(&[tcp]), ["smb-open"]);
        // The protocol condition rejects unknown values.
        assert!(RuleSet::from_json(&rule_json("x", r#"{"protocol":"sctp"}"#)).is_err());
    }

    #[test]
    fn dns_recursion_depends_on_the_address() {
        let mut local = udp("192.168.1.1", 53, "dns");
        local.udp.as_mut().unwrap().dns_recursion = Some(true);
        let findings = evaluate(&[local.clone()], &ctx());
        assert_eq!(ids(&findings), ["dns-resolver-local"]);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(
            findings[0]
                .evidence
                .contains(&Evidence::new(EvidenceKey::DnsRecursion, "yes"))
        );
        assert!(
            findings[0]
                .evidence
                .contains(&Evidence::new(EvidenceKey::Port, "53/udp"))
        );

        let mut public = local.clone();
        public.ip = "203.0.113.5".into();
        let findings = evaluate(&[public], &ctx());
        assert_eq!(ids(&findings), ["dns-open-resolver"]);
        assert_eq!(findings[0].severity, Severity::High);

        let mut refusing = local;
        refusing.udp.as_mut().unwrap().dns_recursion = Some(false);
        assert!(shipped(&[refusing]).is_empty());
    }

    #[test]
    fn default_snmp_community_is_a_finding_only_when_accepted() {
        let mut snmp = udp("192.168.1.2", 161, "snmp");
        assert_eq!(shipped(&[snmp.clone()]), ["snmp-reachable"], "not tried");
        snmp.udp.as_mut().unwrap().snmp_public = Some(false);
        assert_eq!(shipped(&[snmp.clone()]), ["snmp-reachable"], "refused");
        snmp.udp.as_mut().unwrap().snmp_public = Some(true);
        let findings = evaluate(&[snmp], &ctx());
        assert_eq!(ids(&findings), ["snmp-default-community", "snmp-reachable"]);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].confidence, Confidence::High);
    }

    fn starttls(
        port: u16,
        name: &str,
        protocol: StartTlsProtocol,
        offered: bool,
        plain_login: Option<bool>,
    ) -> PortService {
        let mut s = svc(port, name, Confidence::High);
        s.starttls = Some(StartTlsInfo {
            protocol,
            offered,
            plain_login,
        });
        s
    }

    #[test]
    fn mail_rules_follow_the_starttls_offer() {
        use StartTlsProtocol::{Imap, Pop3, Smtp};
        let good = starttls(25, "smtp", Smtp, true, Some(false));
        assert!(shipped(&[good]).is_empty());
        let mut ids = shipped(&[starttls(587, "smtp-submission", Smtp, false, Some(true))]);
        ids.sort();
        assert_eq!(ids, ["mail-login-cleartext", "smtp-no-starttls"]);

        let imap = starttls(143, "imap", Imap, true, Some(true));
        let findings = evaluate(&[imap], &ctx());
        assert_eq!(super::tests::ids(&findings), ["mail-login-cleartext"]);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].confidence, Confidence::Medium);
        assert!(
            findings[0]
                .evidence
                .contains(&Evidence::new(EvidenceKey::PlainLogin, "yes"))
        );

        // Not told, or not asked at all: nothing to report.
        assert!(shipped(&[starttls(110, "pop3", Pop3, false, None)]).is_empty());
        assert!(shipped(&[svc(25, "smtp", Confidence::Low)]).is_empty());
    }

    #[test]
    fn ftp_with_auth_tls_is_not_called_unencrypted() {
        use StartTlsProtocol::Ftp;
        assert_eq!(
            shipped(&[starttls(21, "ftp", Ftp, false, None)]),
            ["ftp-cleartext"]
        );
        assert_eq!(
            shipped(&[svc(21, "ftp", Confidence::High)]),
            ["ftp-cleartext"],
            "no clear answer to AUTH TLS"
        );
        // Offered – with or without a handshake we could complete.
        let mut tls = starttls(21, "ftp", Ftp, true, None);
        assert_eq!(shipped(&[tls.clone()]), ["ftp-tls-optional"]);
        tls.tls = tls_svc(cert(-1.0), Some(TrustProblem::Expired)).tls;
        let mut ids = shipped(&[tls]);
        ids.sort();
        assert_eq!(
            ids,
            ["cert-expired", "cert-self-signed", "ftp-tls-optional"]
        );
    }

    #[test]
    fn anonymous_ftp_is_a_finding_only_when_accepted() {
        let mut ftp = starttls(21, "ftp", StartTlsProtocol::Ftp, true, None);
        assert_eq!(shipped(&[ftp.clone()]), ["ftp-tls-optional"], "not tried");
        ftp.ftp = Some(crate::portscan::FtpInfo { anonymous: false });
        assert_eq!(shipped(&[ftp.clone()]), ["ftp-tls-optional"], "refused");
        ftp.ftp = Some(crate::portscan::FtpInfo { anonymous: true });
        let findings = evaluate(&[ftp], &ctx());
        assert_eq!(
            super::tests::ids(&findings),
            ["ftp-anonymous", "ftp-tls-optional"]
        );
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].confidence, Confidence::High);
    }

    #[test]
    fn udp_services_have_their_rules() {
        let mut ntp = udp("192.168.1.2", 123, "ntp");
        assert!(shipped(&[ntp.clone()]).is_empty(), "plain time answer");
        ntp.service.product = Some("ntpd".into());
        ntp.service.version = Some("4.2.8p15".into());
        let cases = [
            (udp("192.168.1.2", 161, "snmp"), "snmp-reachable"),
            (udp("192.168.1.1", 5351, "nat-pmp"), "natpmp-exposed"),
            (udp("192.168.1.2", 137, "netbios-ns"), "netbios-ns-exposed"),
            (udp("192.168.1.1", 5060, "sip"), "sip-exposed"),
            (udp("192.168.1.1", 1900, "upnp"), "upnp-exposed"),
            (udp("192.168.1.9", 11211, "memcached"), "memcached-open"),
            (ntp, "ntp-version-exposed"),
        ];
        for (service, rule) in cases {
            assert_eq!(shipped(&[service]), [rule]);
        }
        // Discovery-only services raise nothing.
        for (port, name) in [
            (5353, "mdns"),
            (443, "quic"),
            (3478, "stun"),
            (5683, "coap"),
        ] {
            assert!(
                shipped(&[udp("192.168.1.3", port, name)]).is_empty(),
                "{name}"
            );
        }
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn shipped_rules_are_valid() {
        let set = RuleSet::from_json(RULES_JSON).expect("security_rules.json must be valid");
        assert!(set.len() >= 20, "expected the initial rule set");
        assert!(set.get("telnet-open").is_some());
        for engine in ENGINE_RULES {
            assert!(
                set.get(engine).is_some(),
                "engine rule {engine} needs texts"
            );
        }
        for rule in set.catalog() {
            assert!(!rule.references.is_empty(), "{} needs a reference", rule.id);
        }
    }

    #[test]
    fn rejects_invalid_rule_files() {
        let cases = [
            rule_json("Bad Id", r#"{"port":[1]}"#),
            rule_json("x", r#"{"unknownCondition":[1]}"#),
            rule_json("x", r#"{"banner":"("}"#),
            rule_json("x", r#"{"anyOf":[]}"#),
            rule_json("x", "null"),
            rule_json("x", r#"{"port":[1]}"#).replace(r#""cs":"T""#, r#""cs":"  ""#),
            rule_json("x", r#"{"port":[1]}"#).replace(r#""remediation""#, r#""remedy""#),
        ];
        for case in &cases {
            assert!(RuleSet::from_json(case).is_err(), "should reject: {case}");
        }
        let one = rule_obj("a", r#"{"port":[1]}"#);
        let dup = format!(r#"{{"rules":[{one},{one}]}}"#);
        assert!(RuleSet::from_json(&dup).unwrap_err().contains("duplicate"));
    }

    #[test]
    fn port_and_service_conditions() {
        let set = rules(&rule_json(
            "telnet",
            r#"{"anyOf":[{"service":["Telnet"]},{"port":[2323]}]}"#,
        ));
        let found = set.evaluate(&[svc(23, "telnet", Confidence::High)], &ctx());
        assert_eq!(ids(&found), ["telnet"]);
        assert_eq!(found[0].evidence[0].key, EvidenceKey::Service);
        assert_eq!(found[0].port, Some(23));

        let found = set.evaluate(&[svc(2323, "unknown", Confidence::Low)], &ctx());
        assert_eq!(found[0].evidence[0].value, "2323/tcp");
        assert!(
            set.evaluate(&[svc(22, "ssh", Confidence::High)], &ctx())
                .is_empty()
        );
    }

    #[test]
    fn confidence_follows_service_identification() {
        let set = rules(&rule_json("telnet", r#"{"service":["telnet"]}"#));
        // Name only guessed from the port number → low confidence.
        let guessed = set.evaluate(&[svc(23, "telnet", Confidence::Low)], &ctx());
        assert_eq!(guessed[0].confidence, Confidence::Low);
        let read = set.evaluate(&[svc(23, "telnet", Confidence::High)], &ctx());
        assert_eq!(read[0].confidence, Confidence::High);

        // The port number alone is a guess: low confidence, low severity.
        let set = rules(&rule_json("p", r#"{"port":[23]}"#));
        let found = set.evaluate(&[svc(23, "telnet", Confidence::Low)], &ctx());
        assert_eq!(found[0].confidence, Confidence::Low);
        assert_eq!(found[0].severity, Severity::Low);
        assert!(found[0].notes[0].en.contains("only a guess"));
        let found = set.evaluate(&[svc(23, "telnet", Confidence::Medium)], &ctx());
        assert_eq!(found[0].severity, Severity::High);
        assert!(found[0].notes.is_empty());
    }

    #[test]
    fn a_port_does_not_accuse_another_service() {
        // SSH on 23, a web app on 9200/5555, an iPhone on 49152.
        for (port, name) in [(23, "ssh"), (9200, "http"), (5555, "http"), (2375, "http")] {
            let found = shipped(&[svc(port, name, Confidence::Medium)]);
            assert!(found.is_empty(), "{name} on {port}: {found:?}");
        }
        assert!(shipped(&[PortService::open("192.168.1.5", 49152, 1.0)]).is_empty());
        assert!(shipped(&[PortService::open("192.168.1.5", 5000, 1.0)]).is_empty());
        // The service that belongs there is still reported.
        assert_eq!(
            shipped(&[svc(9200, "elasticsearch", Confidence::Medium)]),
            ["elasticsearch-open"]
        );
        assert_eq!(shipped(&[svc(5555, "adb", Confidence::Low)]), ["adb-open"]);
    }

    #[test]
    fn protected_redis_is_not_an_open_database() {
        let mut redis = svc(6379, "redis", Confidence::Medium);
        redis.banner = Some("+PONG".into());
        let found = evaluate(&[redis.clone()], &ctx());
        assert_eq!(ids(&found), ["redis-open"]);
        assert_eq!(found[0].severity, Severity::High);
        redis.banner = Some("-NOAUTH Authentication required.".into());
        let found = evaluate(&[redis], &ctx());
        assert_eq!(ids(&found), ["redis-protected"]);
        assert_eq!(found[0].severity, Severity::Low);
    }

    #[test]
    fn local_certificates_weigh_less_than_public_ones() {
        let mut router = tls_svc(cert(200.0), Some(TrustProblem::UnknownIssuer));
        let found = evaluate(&[router.clone()], &ctx());
        assert_eq!(ids(&found), ["cert-self-signed"]);
        assert_eq!(found[0].severity, Severity::Info);
        router.ip = "203.0.113.5".into();
        assert_eq!(evaluate(&[router], &ctx())[0].severity, Severity::Low);
    }

    #[test]
    fn automatic_renewal_is_not_reported_as_expiring() {
        let with = |lifetime: f64, left: f64| {
            let mut c = cert(left);
            c.self_signed = false;
            c.not_before_ms = c.not_after_ms - lifetime * DAY_MS;
            !shipped(&[tls_svc(c, None)]).is_empty()
        };
        assert!(with(365.0, 29.0), "yearly: 30 days ahead");
        assert!(!with(365.0, 40.0));
        assert!(!with(90.0, 29.0), "Let's Encrypt renews about now");
        assert!(with(90.0, 14.0));
        assert!(!with(6.0, 2.5));
        assert!(with(6.0, 0.5));
    }

    #[test]
    fn page_titles_must_really_mean_a_login() {
        let page = |title: &str| {
            let mut s = svc(80, "http", Confidence::Medium);
            s.http = Some(HttpInfo {
                status: 200,
                server: None,
                title: Some(title.into()),
            });
            !shipped(&[s]).is_empty()
        };
        for title in [
            "Router Login",
            "Sign in",
            "Přihlášení",
            "Log-in",
            "NAS Administration",
        ] {
            assert!(page(title), "{title}");
        }
        for title in [
            "Catalog Index",
            "Blog Info",
            "Badminton",
            "Design inspiration",
        ] {
            assert!(!page(title), "{title}");
        }
    }

    #[test]
    fn combinators() {
        let set = rules(&rule_json(
            "cleartext-login",
            r#"{"allOf":[{"http":true},{"tls":false},
                {"anyOf":[{"httpStatus":[401]},{"httpTitle":"(?i)login|admin"}]}]}"#,
        ));
        let mut login = svc(80, "http", Confidence::Medium);
        login.http = Some(HttpInfo {
            status: 200,
            server: None,
            title: Some("Router Admin".into()),
        });
        let found = set.evaluate(std::slice::from_ref(&login), &ctx());
        assert_eq!(ids(&found), ["cleartext-login"]);
        let keys: Vec<_> = found[0].evidence.iter().map(|e| e.key).collect();
        assert_eq!(
            keys,
            [
                EvidenceKey::HttpStatus,
                EvidenceKey::Tls,
                EvidenceKey::HttpTitle
            ]
        );

        let mut plain = login.clone();
        plain.http = Some(HttpInfo {
            status: 200,
            server: None,
            title: Some("Welcome".into()),
        });
        assert!(set.evaluate(&[plain], &ctx()).is_empty());

        let not = rules(&rule_json(
            "n",
            r#"{"allOf":[{"port":[80]},{"not":{"tls":true}}]}"#,
        ));
        assert_eq!(ids(&not.evaluate(&[login], &ctx())), ["n"]);
    }

    #[test]
    fn certificate_conditions() {
        let set = rules(
            r#"{"rules":[
            {"id":"expired","severity":"medium","confidence":"high","when":{"certExpired":true},
             "title":{"cs":"a","en":"a"},"description":{"cs":"a","en":"a"},"remediation":{"cs":"a","en":"a"}},
            {"id":"expiring","severity":"low","confidence":"high","when":{"certExpiresWithinDays":30},
             "title":{"cs":"a","en":"a"},"description":{"cs":"a","en":"a"},"remediation":{"cs":"a","en":"a"}},
            {"id":"self-signed","severity":"low","confidence":"high","when":{"certSelfSigned":true},
             "title":{"cs":"a","en":"a"},"description":{"cs":"a","en":"a"},"remediation":{"cs":"a","en":"a"}},
            {"id":"weak-key","severity":"medium","confidence":"high","when":{"certRsaBitsBelow":2048},
             "title":{"cs":"a","en":"a"},"description":{"cs":"a","en":"a"},"remediation":{"cs":"a","en":"a"}},
            {"id":"sha1","severity":"medium","confidence":"high","when":{"certSignature":["SHA1","md5"]},
             "title":{"cs":"a","en":"a"},"description":{"cs":"a","en":"a"},"remediation":{"cs":"a","en":"a"}},
            {"id":"mismatch","severity":"info","confidence":"high","when":{"trustProblem":["nameMismatch"]},
             "title":{"cs":"a","en":"a"},"description":{"cs":"a","en":"a"},"remediation":{"cs":"a","en":"a"}}
        ]}"#,
        );

        let ok = cert(200.0);
        let found = set.evaluate(&[tls_svc(ok.clone(), None)], &ctx());
        assert_eq!(ids(&found), ["self-signed"]);

        let mut expired = cert(-3.0);
        expired.self_signed = false;
        let found = set.evaluate(&[tls_svc(expired, None)], &ctx());
        assert_eq!(ids(&found), ["expired"]);
        assert_eq!(found[0].evidence[0].value, "2027-01-12");

        let mut soon = cert(10.5);
        soon.self_signed = false;
        let found = set.evaluate(&[tls_svc(soon, None)], &ctx());
        assert_eq!(ids(&found), ["expiring"]);
        assert_eq!(found[0].evidence[1].value, "10");

        let mut weak = cert(200.0);
        weak.self_signed = false;
        weak.public_key = "RSA 1024".into();
        weak.signature_algorithm = "sha1WithRSAEncryption".into();
        let found = set.evaluate(&[tls_svc(weak, Some(TrustProblem::NameMismatch))], &ctx());
        assert_eq!(ids(&found), ["sha1", "weak-key", "mismatch"]);

        // Ports without TLS never match certificate rules.
        assert!(
            set.evaluate(&[svc(80, "http", Confidence::Medium)], &ctx())
                .is_empty()
        );
    }

    #[test]
    fn findings_are_sorted_by_severity_then_address() {
        let set = rules(
            r#"{"rules":[
            {"id":"low","severity":"low","confidence":"high","when":{"port":[80]},
             "title":{"cs":"a","en":"a"},"description":{"cs":"a","en":"a"},"remediation":{"cs":"a","en":"a"}},
            {"id":"crit","severity":"critical","confidence":"high","when":{"port":[2375]},
             "title":{"cs":"a","en":"a"},"description":{"cs":"a","en":"a"},"remediation":{"cs":"a","en":"a"}}
        ]}"#,
        );
        let mut far = svc(80, "http", Confidence::Medium);
        far.ip = "192.168.1.100".into();
        let near = svc(80, "http", Confidence::Medium);
        let docker = svc(2375, "docker", Confidence::Medium);
        let found = set.evaluate(&[far, near, docker], &ctx());
        let order: Vec<_> = found
            .iter()
            .map(|f| (f.rule_id.as_str(), f.host_ip.as_str()))
            .collect();
        assert_eq!(
            order,
            [
                ("crit", "192.168.1.10"),
                ("low", "192.168.1.10"),
                ("low", "192.168.1.100")
            ]
        );
    }

    #[test]
    fn shipped_rules_flag_typical_risks() {
        let mut login = svc(80, "http", Confidence::Medium);
        login.http = Some(HttpInfo {
            status: 401,
            server: None,
            title: None,
        });
        let services = [
            svc(23, "telnet", Confidence::Low),
            svc(2375, "docker", Confidence::Medium),
            svc(6379, "redis", Confidence::Medium),
            svc(22, "ssh", Confidence::High),
            login,
        ];
        let found = evaluate(&services, &ctx());
        let found_ids = ids(&found);
        for expected in [
            "telnet-open",
            "docker-api-open",
            "redis-open",
            "http-login-cleartext",
        ] {
            assert!(
                found_ids.contains(&expected),
                "missing {expected}: {found_ids:?}"
            );
        }
        assert!(
            !found.iter().any(|f| f.port == Some(22)),
            "SSH alone is fine"
        );
        assert_eq!(found[0].severity, Severity::Critical);
    }

    #[test]
    fn shipped_rules_flag_legacy_tls_weak_ciphers_and_smb1() {
        let mut old = cert(200.0);
        old.self_signed = false;
        let mut tls = tls_svc(old, None);
        if let Some(info) = tls.tls.as_mut() {
            info.legacy_versions = vec!["TLS 1.0".into(), "TLS 1.1".into()];
            info.weak_ciphers = vec![
                "TLS_RSA_WITH_RC4_128_SHA".into(),
                "TLS_RSA_WITH_3DES_EDE_CBC_SHA".into(),
            ];
        }
        let mut smb = svc(445, "smb", Confidence::Low);
        smb.smb = Some(crate::portscan::SmbInfo { smb1: true });
        let mut smb2_only = svc(445, "smb", Confidence::Low);
        smb2_only.ip = "192.168.1.11".into();
        smb2_only.smb = Some(crate::portscan::SmbInfo { smb1: false });

        let found = evaluate(&[tls, smb, smb2_only], &ctx());
        let by_rule = |id: &str| found.iter().filter(|f| f.rule_id == id).collect::<Vec<_>>();

        let legacy = by_rule("tls-legacy-version");
        assert_eq!(legacy[0].evidence[0].value, "TLS 1.0, TLS 1.1");
        let weak = by_rule("tls-weak-cipher");
        assert_eq!(weak[0].evidence[0].value, "TLS_RSA_WITH_RC4_128_SHA");
        assert_eq!(weak[0].severity, Severity::High);
        let des3 = by_rule("tls-3des-cipher");
        assert_eq!(des3[0].evidence[0].value, "TLS_RSA_WITH_3DES_EDE_CBC_SHA");

        let smb1 = by_rule("smbv1-enabled");
        assert_eq!(smb1.len(), 1, "only the host that accepted SMB1");
        assert_eq!(smb1[0].host_ip, "192.168.1.10");
        assert_eq!(smb1[0].confidence, Confidence::High);
        assert_eq!(by_rule("smb-open").len(), 2);
    }

    #[test]
    fn rejects_unknown_weak_cipher_class() {
        assert!(RuleSet::from_json(&rule_json("x", r#"{"weakCipher":["AES"]}"#)).is_err());
    }

    #[test]
    fn truncates_long_evidence_and_formats_dates() {
        let long = "x".repeat(500);
        assert_eq!(truncate(&long).chars().count(), MAX_EVIDENCE_LEN + 1);
        assert_eq!(truncate("short"), "short");
        assert_eq!(format_date_utc(0.0), "1970-01-01");
        assert_eq!(format_date_utc(951_782_400_000.0), "2000-02-29");
    }
}
