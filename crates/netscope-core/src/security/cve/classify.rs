//! Classify a CVE for the context of a network scan:
//!
//! * which component it affects (server daemon vs. client tools),
//! * attack vector and required privileges (from the CVSS vector),
//! * whether it is disputed or limited to unofficial distribution packages.
//!
//! The component comes from heuristics on the NVD description; it is a
//! best effort, shown to the user, never a reason to hide data.

use serde::{Deserialize, Serialize};
use specta::Type;

use super::model::CveRecord;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum Component {
    /// The network service itself (e.g. sshd).
    Server,
    /// Client tools only (ssh, scp, sftp client, ssh-agent, ssh-keygen…).
    Client,
    Both,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum AttackVector {
    Network,
    Adjacent,
    Local,
    Physical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum Privileges {
    None,
    Low,
    High,
}

/// Phrases that put the flaw into client tools.
const CLIENT_MARKERS: &[&str] = &[
    "client side",
    "client-side",
    "the client in",
    "ssh-agent",
    "ssh-keygen",
    "ssh-add",
    "ssh-keyscan",
    "ssh-pkcs11-helper",
    "ssh(1)",
    "scp(1)",
    "sftp(1)",
    "scp client",
    "sftp client",
    "in ssh in openssh",
    "ssh-keysign",
    // scp is a client program in OpenSSH (the server side uses sftp-server).
    " scp ",
    " scp,",
    " scp.",
    "by scp",
];

/// Description starts with a client program name.
const CLIENT_PREFIXES: &[&str] = &["ssh in ", "scp in ", "sftp in ", "scp.c ", "the ssh client"];

/// Phrases that put the flaw into the server daemon.
const SERVER_MARKERS: &[&str] = &[
    "sshd",
    "ssh server",
    "sftp-server",
    "auth2",
    "auth-",
    "mm_answer",
    "monitor",
    "privilege separation",
    "authenticating user",
    "user enumeration",
    "username enumeration",
    "kbdint",
    "keyboard-interactive",
    "pre-authentication",
];

/// Text saying the vendor/supplier does not consider it a vulnerability.
const DISPUTED_MARKERS: &[&str] = &[
    "disputed",
    "does not recognize",
    "do not consider",
    "does not consider",
    "do not want to treat",
    "not a vulnerability",
];

/// Problems of specific (unofficial) packages, not of the software.
const DISTRIBUTION_MARKERS: &[&str] = &["unofficial distribution", "trojan horse"];

pub fn component(description: &str) -> Component {
    let text = description.to_lowercase();
    // An explicit "only on the client side" wins over server words that
    // describe the attacker (e.g. "when a server changes its host key").
    if text.contains("only on the client side") {
        return Component::Client;
    }
    let client = CLIENT_MARKERS.iter().any(|m| text.contains(m))
        || CLIENT_PREFIXES.iter().any(|p| text.starts_with(p));
    let server = SERVER_MARKERS.iter().any(|m| text.contains(m));
    match (client, server) {
        (true, true) => Component::Both,
        (true, false) => Component::Client,
        (false, true) => Component::Server,
        (false, false) => Component::Unknown,
    }
}

/// `AV` and `PR` from a CVSS v3/v4 vector, or `AV` and `Au` from v2.
pub fn vector_parts(vector: &str) -> (Option<AttackVector>, Option<Privileges>) {
    let mut av = None;
    let mut pr = None;
    for part in vector.split('/') {
        let Some((key, value)) = part.split_once(':') else {
            continue;
        };
        match (key, value) {
            ("AV", "N") => av = Some(AttackVector::Network),
            ("AV", "A") => av = Some(AttackVector::Adjacent),
            ("AV", "L") => av = Some(AttackVector::Local),
            ("AV", "P") => av = Some(AttackVector::Physical),
            ("PR", "N") | ("Au", "N") => pr = Some(Privileges::None),
            ("PR", "L") | ("Au", "S") => pr = Some(Privileges::Low),
            ("PR", "H") | ("Au", "M") => pr = Some(Privileges::High),
            _ => {}
        }
    }
    (av, pr)
}

/// Fill the derived fields of a record (idempotent).
pub fn annotate(record: &mut CveRecord) {
    let text = record.description.to_lowercase();
    record.component = component(&record.description);
    record.disputed = record.disputed || DISPUTED_MARKERS.iter().any(|m| text.contains(m));
    record.distribution_only = DISTRIBUTION_MARKERS.iter().any(|m| text.contains(m));
    if let Some(vector) = record.cvss_vector.as_deref() {
        let (av, pr) = vector_parts(vector);
        record.attack_vector = av;
        record.privileges_required = pr;
    }
}

impl CveRecord {
    /// Counts for a scan of a server: not client-only, not disputed, not
    /// limited to unofficial packages.
    pub fn relevant_for_server(&self) -> bool {
        self.component != Component::Client && !self.disputed && !self.distribution_only
    }

    /// Exploitable over the network without signing in. Without a CVSS
    /// vector we do not know – it is not treated as local.
    pub fn remote_unauthenticated(&self) -> bool {
        matches!(
            self.attack_vector,
            None | Some(AttackVector::Network | AttackVector::Adjacent)
        ) && matches!(self.privileges_required, Some(Privileges::None) | None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::cve::nvd::parse_page;

    const FIXTURE: &str = include_str!("fixtures/openssh_cves.json");

    fn records() -> Vec<CveRecord> {
        parse_page(FIXTURE).unwrap().0
    }

    fn get(id: &str) -> CveRecord {
        records().into_iter().find(|r| r.id == id).unwrap()
    }

    #[test]
    fn recognizes_scp_as_a_client_program() {
        let scp =
            "In OpenSSH before 10.3, a file downloaded by scp may be installed setuid or setgid.";
        assert_eq!(component(scp), Component::Client);
        assert_eq!(
            component("sftp-server in OpenSSH allows remote attackers to bypass restrictions."),
            Component::Server
        );
    }

    #[test]
    fn classifies_the_components_of_real_openssh_cves() {
        let cases = [
            ("CVE-2023-38408", Component::Client),
            ("CVE-2016-1908", Component::Client),
            ("CVE-2026-60002", Component::Client),
            ("CVE-2015-5600", Component::Server),
            ("CVE-2018-15473", Component::Server),
            ("CVE-2026-123158", Component::Server),
            ("CVE-2016-10012", Component::Server),
        ];
        for (id, expected) in cases {
            assert_eq!(get(id).component, expected, "{id}");
        }
    }

    #[test]
    fn flags_disputed_local_and_distribution_only() {
        for id in ["CVE-2023-51767", "CVE-2016-20012", "CVE-2018-15919"] {
            let r = get(id);
            assert!(r.disputed, "{id} is disputed");
            assert!(!r.relevant_for_server(), "{id}");
        }
        let local = get("CVE-2016-10012");
        assert_eq!(local.attack_vector, Some(AttackVector::Local));
        assert_eq!(local.privileges_required, Some(Privileges::Low));
        assert!(!local.remote_unauthenticated());
        assert!(local.relevant_for_server(), "local, but still the server");

        let rhel = get("CVE-2008-3844");
        assert!(rhel.distribution_only);
        assert!(!rhel.relevant_for_server());

        let remote = get("CVE-2015-5600");
        assert!(remote.remote_unauthenticated() && remote.relevant_for_server());
        assert!(!get("CVE-2023-38408").relevant_for_server(), "client only");
    }

    #[test]
    fn parses_vectors() {
        assert_eq!(
            vector_parts("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            (Some(AttackVector::Network), Some(Privileges::None))
        );
        assert_eq!(
            vector_parts("CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N"),
            (Some(AttackVector::Local), Some(Privileges::High))
        );
        assert_eq!(
            vector_parts("AV:N/AC:M/Au:S/C:P/I:P/A:P"),
            (Some(AttackVector::Network), Some(Privileges::Low))
        );
        assert_eq!(vector_parts("garbage"), (None, None));
    }

    #[test]
    fn prefers_cvss_v3_and_keeps_the_version() {
        let r = get("CVE-2008-3844");
        assert_eq!(r.cvss_version.as_deref(), Some("2.0"), "only v2 exists");
        let v3 = get("CVE-2015-5600");
        assert!(
            v3.cvss_version
                .as_deref()
                .is_some_and(|v| v.starts_with('3'))
        );
        assert!(
            v3.cvss_vector
                .as_deref()
                .is_some_and(|v| v.starts_with("CVSS:3"))
        );
    }
}
