//! Risk score 0–100 per host and for the whole network.
//!
//! Host score = sum of the weights of its open findings (new or confirmed;
//! ignored and resolved ones do not count), but at least the floor of its
//! most severe finding, capped at 100:
//!
//! | severity | weight | floor |
//! |----------|--------|-------|
//! | critical | 40     | 80    |
//! | high     | 20     | 50    |
//! | medium   | 8      | 20    |
//! | low      | 3      | 5     |
//! | info     | 0      | 0     |
//!
//! A KEV (actively exploited) finding weighs ×1.5, a low-confidence one ×0.5.
//! The network score is the score of the riskiest host.

use std::collections::BTreeMap;

use serde::Serialize;
use specta::Type;

use super::model::{Finding, FindingStatus, Severity};
use crate::portscan::Confidence;

/// Score band shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum RiskLevel {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn from_score(score: u32) -> Self {
        match score {
            0 => RiskLevel::None,
            1..=19 => RiskLevel::Low,
            20..=49 => RiskLevel::Medium,
            50..=79 => RiskLevel::High,
            _ => RiskLevel::Critical,
        }
    }
}

/// Open findings per severity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SeverityCounts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

impl SeverityCounts {
    fn add(&mut self, severity: Severity) {
        let slot = match severity {
            Severity::Critical => &mut self.critical,
            Severity::High => &mut self.high,
            Severity::Medium => &mut self.medium,
            Severity::Low => &mut self.low,
            Severity::Info => &mut self.info,
        };
        *slot += 1;
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HostRisk {
    pub ip: String,
    pub score: u32,
    pub level: RiskLevel,
    pub counts: SeverityCounts,
    pub highest: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SecuritySummary {
    /// Network score = riskiest host.
    pub score: u32,
    pub level: RiskLevel,
    /// Open (new + confirmed) findings.
    pub counts: SeverityCounts,
    pub open: u32,
    /// Open findings with an actively exploited (KEV) CVE.
    pub kev: u32,
    pub ignored: u32,
    pub resolved: u32,
    /// Hosts with open findings, riskiest first.
    pub hosts: Vec<HostRisk>,
}

fn weight(f: &Finding) -> f64 {
    let base = match f.severity {
        Severity::Critical => 40.0,
        Severity::High => 20.0,
        Severity::Medium => 8.0,
        Severity::Low => 3.0,
        Severity::Info => 0.0,
    };
    let kev = if f.kev { 1.5 } else { 1.0 };
    let confidence = if f.confidence == Confidence::Low {
        0.5
    } else {
        1.0
    };
    base * kev * confidence
}

fn floor(severity: Severity) -> f64 {
    match severity {
        Severity::Critical => 80.0,
        Severity::High => 50.0,
        Severity::Medium => 20.0,
        Severity::Low => 5.0,
        Severity::Info => 0.0,
    }
}

/// Score of one host from its open findings.
pub fn host_score(findings: &[&Finding]) -> u32 {
    let sum: f64 = findings.iter().map(|f| weight(f)).sum();
    let highest = findings.iter().map(|f| f.severity).max().map_or(0.0, floor);
    sum.max(highest).round().min(100.0) as u32
}

/// Summary over all findings (any status).
pub fn summarize(findings: &[Finding]) -> SecuritySummary {
    let mut counts = SeverityCounts::default();
    let (mut kev, mut ignored, mut resolved) = (0, 0, 0);
    let mut by_host: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        match f.status {
            FindingStatus::Ignored => ignored += 1,
            FindingStatus::Resolved => resolved += 1,
            FindingStatus::New | FindingStatus::Confirmed => {
                counts.add(f.severity);
                if f.kev {
                    kev += 1;
                }
                by_host.entry(f.host_ip.as_str()).or_default().push(f);
            }
        }
    }
    let mut hosts: Vec<HostRisk> = by_host
        .into_iter()
        .map(|(ip, list)| {
            let mut host_counts = SeverityCounts::default();
            for f in &list {
                host_counts.add(f.severity);
            }
            let score = host_score(&list);
            HostRisk {
                ip: ip.to_owned(),
                score,
                level: RiskLevel::from_score(score),
                counts: host_counts,
                highest: list.iter().map(|f| f.severity).max(),
            }
        })
        .collect();
    hosts.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.ip.cmp(&b.ip)));
    let score = hosts.first().map_or(0, |h| h.score);
    let open = counts.critical + counts.high + counts.medium + counts.low + counts.info;
    SecuritySummary {
        score,
        level: RiskLevel::from_score(score),
        counts,
        open,
        kev,
        ignored,
        resolved,
        hosts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(ip: &str, severity: Severity) -> Finding {
        Finding {
            id: None,
            rule_id: "r".into(),
            severity,
            confidence: Confidence::High,
            host_ip: ip.into(),
            port: Some(1),
            protocol: Some("tcp".into()),
            evidence: vec![],
            notes: Vec::new(),
            cve_ids: vec![],
            kev: false,
            status: FindingStatus::New,
            first_seen_ms: None,
            last_seen_ms: None,
        }
    }

    #[test]
    fn levels_follow_score_bands() {
        let cases = [
            (0, RiskLevel::None),
            (1, RiskLevel::Low),
            (19, RiskLevel::Low),
            (20, RiskLevel::Medium),
            (49, RiskLevel::Medium),
            (50, RiskLevel::High),
            (79, RiskLevel::High),
            (80, RiskLevel::Critical),
            (100, RiskLevel::Critical),
        ];
        for (score, level) in cases {
            assert_eq!(RiskLevel::from_score(score), level, "score {score}");
        }
    }

    #[test]
    fn host_score_uses_weights_floor_and_cap() {
        let one = |s| host_score(&[&f("a", s)]);
        assert_eq!(
            one(Severity::Critical),
            80,
            "a single critical finding is critical"
        );
        assert_eq!(one(Severity::High), 50);
        assert_eq!(one(Severity::Medium), 20);
        assert_eq!(one(Severity::Low), 5);
        assert_eq!(one(Severity::Info), 0);

        // Many medium findings add up beyond the floor: 8 × 8 = 64.
        let mediums: Vec<Finding> = (0..8).map(|_| f("a", Severity::Medium)).collect();
        let refs: Vec<&Finding> = mediums.iter().collect();
        assert_eq!(host_score(&refs), 64);

        // Capped at 100.
        let crits: Vec<Finding> = (0..5).map(|_| f("a", Severity::Critical)).collect();
        let refs: Vec<&Finding> = crits.iter().collect();
        assert_eq!(host_score(&refs), 100);
    }

    #[test]
    fn kev_and_confidence_change_the_weight() {
        let mut kev = f("a", Severity::High);
        kev.kev = true;
        let mut guess = f("a", Severity::High);
        guess.confidence = Confidence::Low;
        assert_eq!(weight(&kev), 30.0);
        assert_eq!(weight(&guess), 10.0);
        // Two KEV highs: 60 > floor 50.
        assert_eq!(host_score(&[&kev, &kev]), 60);
    }

    #[test]
    fn summary_counts_only_open_findings() {
        let mut ignored = f("192.168.1.5", Severity::Critical);
        ignored.status = FindingStatus::Ignored;
        let mut resolved = f("192.168.1.5", Severity::High);
        resolved.status = FindingStatus::Resolved;
        let mut kev = f("192.168.1.9", Severity::High);
        kev.kev = true;
        let all = [
            ignored,
            resolved,
            kev,
            f("192.168.1.5", Severity::Low),
            f("192.168.1.9", Severity::Medium),
        ];
        let s = summarize(&all);
        assert_eq!(s.open, 3);
        assert_eq!((s.ignored, s.resolved, s.kev), (1, 1, 1));
        assert_eq!(s.counts.high, 1);
        assert_eq!(s.counts.critical, 0, "ignored findings do not count");
        assert_eq!(s.hosts[0].ip, "192.168.1.9", "riskiest host first");
        assert_eq!(s.hosts[0].score, 50, "30 + 8 = 38 < floor 50");
        assert_eq!(s.hosts[1].score, 5);
        assert_eq!(s.score, 50);
        assert_eq!(s.level, RiskLevel::High);

        let empty = summarize(&[]);
        assert_eq!((empty.score, empty.level), (0, RiskLevel::None));
    }
}
