//! Result model of a port scan.

use serde::{Deserialize, Serialize};
use specta::Type;

use super::probe::{HttpInfo, ProbeResult};
use super::rules::{Confidence, RULES, ServiceInfo};
use super::smb::SmbInfo;
use super::ssh::SshInfo;
use super::tls::TlsInfo;

/// One open TCP port and what runs on it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PortService {
    pub ip: String,
    pub port: u16,
    /// Always `tcp` for now.
    pub protocol: String,
    /// Connect time when the port was found open.
    pub rtt_ms: Option<f64>,
    pub service: ServiceInfo,
    pub banner: Option<String>,
    pub http: Option<HttpInfo>,
    pub tls: Option<TlsInfo>,
    /// SMB dialect check (SMB port only).
    #[serde(default)]
    pub smb: Option<SmbInfo>,
    /// SSH identification and algorithm offer (SSH servers only).
    #[serde(default)]
    pub ssh: Option<SshInfo>,
    /// Unix time in ms; filled in when loaded from the database.
    pub first_seen_ms: Option<f64>,
    pub last_seen_ms: Option<f64>,
}

impl PortService {
    /// A freshly found open port, identified only by its number so far.
    pub fn open(ip: &str, port: u16, rtt_ms: f64) -> Self {
        Self {
            ip: ip.to_owned(),
            port,
            protocol: "tcp".to_owned(),
            rtt_ms: Some(rtt_ms),
            service: ServiceInfo {
                name: RULES.hint(port).map(str::to_owned),
                product: None,
                version: None,
                confidence: Confidence::Low,
                rule: None,
            },
            banner: None,
            http: None,
            tls: None,
            smb: None,
            ssh: None,
            first_seen_ms: None,
            last_seen_ms: None,
        }
    }

    /// Apply the result of [`super::probe::probe`].
    pub fn apply(&mut self, probe: ProbeResult) {
        self.service = probe.service;
        self.banner = probe.banner;
        self.http = probe.http;
        self.tls = probe.tls;
        self.smb = probe.smb;
        self.ssh = probe.ssh;
    }
}
