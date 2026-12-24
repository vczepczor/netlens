//! Data-driven service identification (`data/service_probes.json`).

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use specta::Type;

static RULES_JSON: &str = include_str!("../../data/service_probes.json");

/// How sure we are about the identified service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum Confidence {
    /// Guessed from the port number only.
    Low,
    /// The protocol answered, but no product version was read.
    Medium,
    /// Product and version read from the service's own banner/header.
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ServiceInfo {
    /// Short service name, e.g. `ssh`, `http`, `smb`.
    pub name: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub confidence: Confidence,
    /// Rule that matched (for transparency), if any.
    pub rule: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleSource {
    Banner,
    HttpServer,
    /// The whole HTTP answer (start of the page).
    HttpBody,
}

#[derive(Debug, Deserialize)]
struct RawRule {
    id: String,
    source: RuleSource,
    pattern: String,
    service: String,
    product: Option<String>,
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRules {
    no_probe_ports: Vec<u16>,
    tls_ports: Vec<u16>,
    http_ports: Vec<u16>,
    silent_known_ports: Vec<u16>,
    port_hints: HashMap<String, String>,
    rules: Vec<RawRule>,
}

struct Rule {
    id: String,
    source: RuleSource,
    regex: Regex,
    service: String,
    product: Option<String>,
    version: Option<String>,
}

/// Compiled rule set.
pub struct Rules {
    no_probe: HashSet<u16>,
    tls: HashSet<u16>,
    http: HashSet<u16>,
    silent_known: HashSet<u16>,
    hints: HashMap<u16, String>,
    rules: Vec<Rule>,
}

/// The embedded rules, compiled on first use. Invalid entries are skipped
/// (a test guarantees the shipped file is fully valid).
pub static RULES: LazyLock<Rules> = LazyLock::new(|| {
    Rules::from_json(RULES_JSON).unwrap_or_else(|err| {
        tracing::error!(%err, "service_probes.json is invalid; service identification disabled");
        Rules::empty()
    })
});

/// Replace `$1`..`$9` with capture groups; empty result → `None`.
fn expand(template: &Option<String>, caps: &regex::Captures<'_>) -> Option<String> {
    let template = template.as_ref()?;
    let mut out = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$'
            && let Some(d) = chars.peek().and_then(|d| d.to_digit(10))
        {
            chars.next();
            if let Some(m) = caps.get(d as usize) {
                out.push_str(m.as_str());
            }
            continue;
        }
        out.push(c);
    }
    let out = out.trim().to_owned();
    (!out.is_empty()).then_some(out)
}

impl Rules {
    fn empty() -> Self {
        Self {
            no_probe: HashSet::new(),
            tls: HashSet::new(),
            http: HashSet::new(),
            silent_known: HashSet::new(),
            hints: HashMap::new(),
            rules: Vec::new(),
        }
    }

    /// Parse and compile; returns the first invalid pattern as an error.
    pub fn from_json(json: &str) -> Result<Self, String> {
        let raw: RawRules = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut rules = Vec::with_capacity(raw.rules.len());
        for r in raw.rules {
            let regex = Regex::new(&r.pattern).map_err(|e| format!("rule {}: {e}", r.id))?;
            rules.push(Rule {
                id: r.id,
                source: r.source,
                regex,
                service: r.service,
                product: r.product,
                version: r.version,
            });
        }
        Ok(Self {
            no_probe: raw.no_probe_ports.into_iter().collect(),
            tls: raw.tls_ports.into_iter().collect(),
            http: raw.http_ports.into_iter().collect(),
            silent_known: raw.silent_known_ports.into_iter().collect(),
            hints: raw
                .port_hints
                .into_iter()
                .filter_map(|(k, v)| Some((k.parse().ok()?, v)))
                .collect(),
            rules,
        })
    }

    /// Test helper: treat `port` as a raw-printing port.
    #[cfg(test)]
    pub(crate) fn mark_no_probe(&mut self, port: u16) {
        self.no_probe.insert(port);
    }

    /// Never send data to this port (raw printing etc.).
    pub fn is_no_probe(&self, port: u16) -> bool {
        self.no_probe.contains(&port)
    }

    pub fn is_tls_port(&self, port: u16) -> bool {
        self.tls.contains(&port)
    }

    pub fn is_http_port(&self, port: u16) -> bool {
        self.http.contains(&port)
    }

    /// Known protocol that does not speak first and is neither HTTP nor TLS
    /// (SMB, RDP, databases…): no HTTP/TLS guessing.
    pub fn is_silent_known(&self, port: u16) -> bool {
        self.silent_known.contains(&port)
    }

    pub fn hint(&self, port: u16) -> Option<&str> {
        self.hints.get(&port).map(String::as_str)
    }

    /// First rule of `source` that matches `text`.
    pub fn identify(&self, source: RuleSource, text: &str) -> Option<ServiceInfo> {
        self.rules
            .iter()
            .filter(|r| r.source == source)
            .find_map(|r| {
                let caps = r.regex.captures(text)?;
                let version = expand(&r.version, &caps);
                Some(ServiceInfo {
                    name: Some(r.service.clone()),
                    product: expand(&r.product, &caps),
                    confidence: if version.is_some() {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    },
                    version,
                    rule: Some(r.id.clone()),
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_rules_are_valid() {
        let rules = Rules::from_json(RULES_JSON).expect("service_probes.json must be valid");
        assert!(rules.rules.len() > 30);
        assert!(rules.is_no_probe(9100));
        assert!(rules.is_tls_port(443));
        assert!(rules.is_http_port(8080));
        assert_eq!(rules.hint(3389), Some("rdp"));
    }

    fn id(source: RuleSource, text: &str) -> Option<ServiceInfo> {
        RULES.identify(source, text)
    }

    #[test]
    fn identifies_ssh_banners() {
        let s = id(RuleSource::Banner, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13").unwrap();
        assert_eq!(s.name.as_deref(), Some("ssh"));
        assert_eq!(s.product.as_deref(), Some("OpenSSH"));
        assert_eq!(s.version.as_deref(), Some("9.6p1"));
        assert_eq!(s.confidence, Confidence::High);

        let s = id(RuleSource::Banner, "SSH-2.0-dropbear_2020.81").unwrap();
        assert_eq!(s.product.as_deref(), Some("Dropbear"));

        let s = id(RuleSource::Banner, "SSH-2.0-RomSShell_5.40").unwrap();
        assert_eq!(s.product.as_deref(), Some("RomSShell_5.40"));
        assert_eq!(s.confidence, Confidence::Medium);
    }

    #[test]
    fn identifies_ftp_smtp_mail() {
        assert_eq!(
            id(RuleSource::Banner, "220 (vsFTPd 3.0.3)")
                .unwrap()
                .version
                .as_deref(),
            Some("3.0.3")
        );
        assert_eq!(
            id(RuleSource::Banner, "220 ProFTPD 1.3.5e Server (Debian)")
                .unwrap()
                .version
                .as_deref(),
            Some("1.3.5e")
        );
        let exim = id(
            RuleSource::Banner,
            "220 mail.example.com ESMTP Exim 4.94.2 Mon, 1 Jan",
        )
        .unwrap();
        assert_eq!(
            (exim.product.as_deref(), exim.version.as_deref()),
            (Some("Exim"), Some("4.94.2"))
        );
        assert_eq!(
            id(RuleSource::Banner, "220 mx ESMTP Postfix (Debian)")
                .unwrap()
                .product
                .as_deref(),
            Some("Postfix")
        );
        assert_eq!(
            id(RuleSource::Banner, "+OK Dovecot ready.")
                .unwrap()
                .name
                .as_deref(),
            Some("pop3")
        );
        assert_eq!(
            id(RuleSource::Banner, "* OK [CAPABILITY IMAP4rev1] ready")
                .unwrap()
                .name
                .as_deref(),
            Some("imap")
        );
    }

    #[test]
    fn tells_ftp_and_smtp_greetings_apart() {
        for (banner, name) in [
            ("220 pyftpdlib 2.2.0 ready.", "ftp"),
            ("220 Welcome to the FTP server", "ftp"),
            ("220 ftp.example.com ESMTP ready", "smtp"),
            ("220 mail.example.com Python SMTP 1.4.6", "smtp"),
        ] {
            let found = id(RuleSource::Banner, banner).unwrap();
            assert_eq!(found.name.as_deref(), Some(name), "{banner}");
        }
    }

    #[test]
    fn identifies_mysql_mariadb_and_vnc() {
        let maria = id(
            RuleSource::Banner,
            "Y....10.6.12-MariaDB-0ubuntu0.22.04.1.....",
        )
        .unwrap();
        assert_eq!(
            (maria.product.as_deref(), maria.version.as_deref()),
            (Some("MariaDB"), Some("10.6.12"))
        );
        let mysql = id(RuleSource::Banner, "J....8.0.36.....").unwrap();
        assert_eq!(
            (mysql.product.as_deref(), mysql.version.as_deref()),
            (Some("MySQL"), Some("8.0.36"))
        );
        assert_eq!(
            id(RuleSource::Banner, "RFB 003.008")
                .unwrap()
                .version
                .as_deref(),
            Some("003.008")
        );
    }

    #[test]
    fn identifies_http_servers() {
        let nginx = id(RuleSource::HttpServer, "nginx/1.24.0 (Ubuntu)").unwrap();
        assert_eq!(
            (nginx.product.as_deref(), nginx.version.as_deref()),
            (Some("nginx"), Some("1.24.0"))
        );
        let bare = id(RuleSource::HttpServer, "nginx").unwrap();
        assert_eq!(bare.version, None);
        assert_eq!(bare.confidence, Confidence::Medium);
        assert_eq!(
            id(RuleSource::HttpServer, "Microsoft-IIS/10.0")
                .unwrap()
                .version
                .as_deref(),
            Some("10.0")
        );
        let airplay = id(RuleSource::HttpServer, "AirTunes/377.40.00").unwrap();
        assert_eq!(
            (airplay.name.as_deref(), airplay.version.as_deref()),
            (Some("airplay"), Some("377.40.00"))
        );
        let upnp = id(RuleSource::HttpServer, "Linux/5.4 UPnP/1.0 MiniUPnPd/2.2").unwrap();
        assert_eq!(upnp.product.as_deref(), Some("MiniUPnPd"));
    }

    #[test]
    fn unknown_text_matches_nothing() {
        assert!(id(RuleSource::Banner, "hello world").is_none());
        assert!(id(RuleSource::HttpServer, "my-custom-server").is_none());
    }

    #[test]
    fn templates_expand_groups() {
        let re = Regex::new("^(a)(b)?").unwrap();
        let caps = re.captures("a").unwrap();
        assert_eq!(expand(&Some("x-$1".into()), &caps).as_deref(), Some("x-a"));
        assert_eq!(expand(&Some("$2".into()), &caps), None);
        assert_eq!(expand(&None, &caps), None);
    }
}
