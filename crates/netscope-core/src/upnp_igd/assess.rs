//! Turn the router's port mappings into security findings.

use super::{NatKind, PortMapping, RouterUpnp};
use crate::portscan::Confidence;
use crate::security::{Evidence, EvidenceKey, Finding, FindingStatus, LocalizedText, Severity};

/// Any enabled mapping: a device is reachable from the internet.
pub const PORT_MAPPING_RULE_ID: &str = "upnp-port-mapping";
/// A mapping to remote administration, file sharing or a database.
pub const RISKY_PORT_MAPPING_RULE_ID: &str = "upnp-risky-port-mapping";

/// Every rule this module produces.
pub const RULE_IDS: [&str; 2] = [PORT_MAPPING_RULE_ID, RISKY_PORT_MAPPING_RULE_ID];

/// Internal ports that should never be open to the internet, with the
/// service name shown as evidence.
pub const RISKY_PORTS: &[(u16, &str)] = &[
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (139, "netbios-ssn"),
    (445, "smb"),
    (1433, "mssql"),
    (3306, "mysql"),
    (3389, "rdp"),
    (5432, "postgresql"),
    (5900, "vnc"),
    (6379, "redis"),
    (27017, "mongodb"),
];

fn risky_service(port: u16) -> Option<&'static str> {
    RISKY_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, name)| *name)
}

/// One finding per enabled mapping. Disabled mappings are only shown.
/// The router's external IP is deliberately not part of the evidence.
pub fn assess(check: &RouterUpnp) -> Vec<Finding> {
    let Some(router_ip) = check.router_ip.as_deref() else {
        return Vec::new();
    };
    let behind_nat = check.nat.behind_another_nat();
    let confidence = match check.nat {
        NatKind::Public => Confidence::High,
        NatKind::Unknown => Confidence::Medium,
        NatKind::Private | NatKind::Cgnat => Confidence::Low,
    };
    check
        .mappings
        .iter()
        .filter(|m| m.enabled)
        .map(|m| finding(router_ip, m, confidence, behind_nat))
        .collect()
}

fn finding(router_ip: &str, m: &PortMapping, confidence: Confidence, behind_nat: bool) -> Finding {
    let risky = risky_service(m.internal_port);
    let mut evidence = vec![Evidence::new(
        EvidenceKey::UpnpMapping,
        format!(
            "{} {} → {}:{}",
            m.protocol, m.external_port, m.internal_client, m.internal_port
        ),
    )];
    if let Some(service) = risky {
        evidence.push(Evidence::new(EvidenceKey::Service, service));
    }
    if !m.description.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKey::UpnpDescription,
            m.description.clone(),
        ));
    }
    if !m.remote_host.is_empty() {
        evidence.push(Evidence::new(
            EvidenceKey::UpnpRemoteHost,
            m.remote_host.clone(),
        ));
    }

    let mut notes = Vec::new();
    if behind_nat {
        notes.push(LocalizedText {
            cs: "Router nemá veřejnou IP adresu (je za dalším routerem nebo za NATem poskytovatele), \
                 takže přesměrování nejspíš z internetu nefunguje."
                .to_owned(),
            en: "The router has no public IP address (it is behind another router or the \
                 provider's NAT), so the mapping is probably not reachable from the internet."
                .to_owned(),
        });
    }
    if m.lease_seconds == 0 {
        notes.push(LocalizedText {
            cs: "Přesměrování je trvalé – samo nevyprší.".to_owned(),
            en: "The mapping is permanent – it does not expire by itself.".to_owned(),
        });
    }

    Finding {
        id: None,
        rule_id: if risky.is_some() {
            RISKY_PORT_MAPPING_RULE_ID
        } else {
            PORT_MAPPING_RULE_ID
        }
        .to_owned(),
        severity: if risky.is_some() {
            Severity::High
        } else {
            Severity::Medium
        },
        confidence,
        host_ip: router_ip.to_owned(),
        port: Some(m.external_port),
        protocol: Some(m.protocol.to_ascii_lowercase()),
        evidence,
        notes,
        cve_ids: Vec::new(),
        kev: false,
        status: FindingStatus::New,
        first_seen_ms: None,
        last_seen_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapping(port: u16, enabled: bool) -> PortMapping {
        PortMapping {
            external_port: port + 10_000,
            protocol: "TCP".into(),
            internal_client: "192.168.1.20".into(),
            internal_port: port,
            description: "test app".into(),
            enabled,
            lease_seconds: 0,
            remote_host: String::new(),
            is_new: false,
        }
    }

    fn router(nat: NatKind, mappings: Vec<PortMapping>) -> RouterUpnp {
        RouterUpnp {
            found: true,
            router_ip: Some("192.168.1.1".into()),
            name: None,
            model: None,
            external_ip: Some("203.0.113.7".into()),
            nat,
            mappings,
            complete: true,
        }
    }

    #[test]
    fn risky_ports_are_unique_and_sorted() {
        assert!(RISKY_PORTS.windows(2).all(|w| w[0].0 < w[1].0));
        assert_eq!(risky_service(3389), Some("rdp"));
        assert_eq!(risky_service(8080), None);
    }

    #[test]
    fn rates_mappings_by_the_internal_service() {
        let findings = assess(&router(
            NatKind::Public,
            vec![
                mapping(3389, true),
                mapping(8080, true),
                mapping(445, false),
            ],
        ));
        assert_eq!(findings.len(), 2, "disabled mapping gives no finding");

        let rdp = &findings[0];
        assert_eq!(rdp.rule_id, RISKY_PORT_MAPPING_RULE_ID);
        assert_eq!(rdp.severity, Severity::High);
        assert_eq!(rdp.confidence, Confidence::High);
        assert_eq!(rdp.host_ip, "192.168.1.1");
        assert_eq!(rdp.port, Some(13389));
        assert_eq!(rdp.protocol.as_deref(), Some("tcp"));
        assert!(
            rdp.evidence
                .iter()
                .any(|e| e.key == EvidenceKey::Service && e.value == "rdp")
        );
        assert!(
            rdp.evidence
                .iter()
                .any(|e| e.value == "TCP 13389 → 192.168.1.20:3389")
        );

        let web = &findings[1];
        assert_eq!(web.rule_id, PORT_MAPPING_RULE_ID);
        assert_eq!(web.severity, Severity::Medium);
    }

    #[test]
    fn double_nat_lowers_confidence_and_explains_why() {
        let findings = assess(&router(NatKind::Cgnat, vec![mapping(22, true)]));
        assert_eq!(findings[0].confidence, Confidence::Low);
        assert!(
            findings[0]
                .notes
                .iter()
                .any(|n| n.en.contains("not reachable"))
        );
    }

    #[test]
    fn never_puts_the_external_ip_into_evidence() {
        let findings = assess(&router(NatKind::Public, vec![mapping(22, true)]));
        for f in &findings {
            assert!(f.evidence.iter().all(|e| !e.value.contains("203.0.113.7")));
        }
    }

    #[test]
    fn nothing_without_a_router() {
        let mut none = router(NatKind::Unknown, vec![mapping(22, true)]);
        none.router_ip = None;
        assert!(assess(&none).is_empty());
    }
}
