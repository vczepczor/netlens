//! Classify a CVE for the context of a network scan:
//!
//! * which component it affects (server daemon vs. client tools),
//! * attack vector and required privileges (from the CVSS vector),
//! * whether it is disputed or limited to unofficial distribution packages,
//! * whether it needs a certain system or an unusual configuration.
//!
//! The component comes from heuristics on the NVD description; it is a
//! best effort, shown to the user, never a reason to hide data.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use specta::Type;

use super::model::CveRecord;
use super::platform::CveEnvironment;

static CONTEXT_JSON: &str = include_str!("../../../data/cve_context.json");

#[derive(Debug, Deserialize)]
struct CveContext {
    environment: CveEnvironment,
    /// Where the fact comes from (documentation, checked by a test).
    #[allow(dead_code)]
    source: String,
}

#[derive(Debug, Deserialize)]
struct CveContexts {
    cves: HashMap<String, CveContext>,
}

/// Facts that NVD descriptions leave out (`data/cve_context.json`).
static CONTEXT: LazyLock<HashMap<String, CveContext>> = LazyLock::new(|| {
    serde_json::from_str::<CveContexts>(CONTEXT_JSON)
        .map(|c| c.cves)
        .unwrap_or_else(|err| {
            tracing::error!(%err, "cve_context.json is invalid");
            HashMap::new()
        })
});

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

/// OpenSSH descriptions whose victim is the connecting side, unless they
/// name `sshd`.
const OPENSSH_CLIENT_MARKERS: &[&str] = &[
    "client side",
    "scp client",
    "sftp client",
    "client output",
    "malicious server",
    "attacker-controlled server",
    "impersonating a legit server",
    "in sftp in openssh",
    "in scp in openssh",
    "ssh_config",
    "username on the command line",
    "verifyhostkeydns",
    "proxy-mode multiplexing",
];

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

/// Server options and situations that are off or rare by default.
const CONDITIONAL_MARKERS: &[&str] = &[
    "non-default",
    "uncommon scenario",
    "gssapi",
    "when using opie",
    "uselogin",
    "privilege separation is not used",
    "authorized_keys",
    "disableforwarding",
    "permittunnel",
    "internal-sftp",
    "pubkeyacceptedalgorithms",
    "hostbasedacceptedalgorithms",
];

/// "when the X module is enabled", "in certain configurations"…
static CONDITIONAL_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"\b(when|if)\b[^.]{1,80}\b(is|are) (explicitly )?(enabled|configured)\b",
        r"\bwhen configured (to|with|as)\b",
        r"\b(certain|some|specific|particular)\b[^.]{0,40}\bconfigurations?\b",
    ]
    .into_iter()
    .filter_map(|p| Regex::new(p).ok())
    .collect()
});

/// The flaw needs a configuration most servers do not have.
fn is_conditional(text: &str) -> bool {
    if text.contains("default configuration") && !text.contains("non-default") {
        return false;
    }
    if text.contains("enabled by default") {
        return false;
    }
    CONDITIONAL_MARKERS.iter().any(|m| text.contains(m))
        || CONDITIONAL_PATTERNS.iter().any(|re| re.is_match(text))
}

/// System the description limits the flaw to.
fn environment(text: &str) -> CveEnvironment {
    let windows = text.contains("on windows") || text.contains("on microsoft windows");
    let linux = text.contains("on linux") || text.contains("glibc-based linux");
    match (linux, windows) {
        (true, false) if text.contains("musl") => CveEnvironment::Musl,
        (true, false) => CveEnvironment::Linux,
        (false, true) if !text.contains("unix") => CveEnvironment::Windows,
        _ => CveEnvironment::Any,
    }
}

pub fn component(description: &str) -> Component {
    let text = description.to_lowercase();
    // An explicit "only on the client side" wins over server words that
    // describe the attacker (e.g. "when a server changes its host key").
    if text.contains("only on the client side") {
        return Component::Client;
    }
    if text.contains("openssh")
        && !text.contains("sshd")
        && OPENSSH_CLIENT_MARKERS.iter().any(|m| text.contains(m))
    {
        return Component::Client;
    }
    if text.starts_with("vulnerability in the mysql client") {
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
    record.environment = match CONTEXT.get(&record.id) {
        Some(context) => context.environment,
        None => environment(&text),
    };
    record.conditional = is_conditional(&text);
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

    /// Texts of real NVD records (shortened).
    #[test]
    fn openssh_client_flaws_are_not_server_flaws() {
        for text in [
            "In OpenSSH 7.9, scp.c in the scp client allows remote SSH servers to bypass intended access restrictions via the filename of . or an empty filename.",
            "An issue was discovered in OpenSSH 7.9. Due to missing character encoding in the progress display, a malicious server (or Man-in-The-Middle attacker) can employ crafted object names to manipulate the client output.",
            "A vulnerability was found in OpenSSH when the VerifyHostKeyDNS option is enabled. A machine-in-the-middle attack can be performed by a malicious machine impersonating a legit server.",
            "In OpenSSH before 10.3, command execution can occur via shell metacharacters in a username within a command line. This requires a scenario where the username on the command line is untrusted, and also requires a non-default configurations of % in ssh_config.",
            "In sftp in OpenSSH before 10.6, a server can trigger directory traversal during a recursive copy operation.",
            "OpenSSH before 10.3 omits connection multiplexing confirmation for proxy-mode multiplexing sessions.",
        ] {
            assert_eq!(component(text), Component::Client, "{text}");
        }
        // Both sides, or the server: never dropped.
        for text in [
            "In sshd and ssh in OpenSSH before 10.6, there is no check for whether the maximum packet length is exceeded during decompression of highly compressed data.",
            "The SSH transport protocol with certain OpenSSH extensions, found in OpenSSH before 9.6 and other products, allows remote attackers to bypass integrity checks, and a client and server may consequently end up with a connection for which some security features have been downgraded.",
            "nginx resolver allows a malicious server to overwrite memory of a worker process.",
        ] {
            assert_ne!(component(text), Component::Client, "{text}");
        }
    }

    #[test]
    fn recognizes_the_affected_system() {
        let of = |text: &str| environment(&text.to_lowercase());
        assert_eq!(
            get("CVE-2026-123158").environment,
            CveEnvironment::Musl,
            "on Linux with musl libc"
        );
        assert_eq!(
            of("Apache HTTP Server on Windows allows to leak NTLM hashes"),
            CveEnvironment::Windows
        );
        assert_eq!(
            of("affects servers on Linux and on Windows"),
            CveEnvironment::Any
        );
        assert_eq!(of("sshd allows remote attackers to…"), CveEnvironment::Any);
        // Not in its NVD description – comes from cve_context.json.
        let contexts: CveContexts = serde_json::from_str(CONTEXT_JSON).unwrap();
        for (id, context) in &contexts.cves {
            assert!(
                context.source.starts_with("https://"),
                "{id} needs a source"
            );
        }
        let mut regresshion = get("CVE-2015-5600");
        regresshion.id = "CVE-2024-6387".into();
        annotate(&mut regresshion);
        assert_eq!(regresshion.environment, CveEnvironment::Linux);
    }

    #[test]
    fn recognizes_unusual_configurations() {
        for text in [
            "in sshd in openssh before 10.6, credentials can persist after failure of a gssapiauthentication attempt.",
            "some mod_proxy configurations on apache http server allow a request smuggling attack.",
            "when nginx is configured to use the http/3 quic module, undisclosed requests can cause a crash. if http3 is enabled …",
            "sshd, when certain non-default configurations are used, allows privilege escalation.",
        ] {
            assert!(is_conditional(text), "{text}");
        }
        for text in [
            "the auth_password function in sshd does not limit password lengths for password authentication.",
            "the feature is dangerous if compression is enabled, which is enabled by default.",
        ] {
            assert!(!is_conditional(text), "{text}");
        }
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
