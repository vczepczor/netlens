//! Result model of a port scan.

use serde::{Deserialize, Serialize};
use specta::Type;

use super::ftp::FtpInfo;
use super::probe::{HttpInfo, ProbeResult};
use super::rules::{Confidence, RULES, ServiceInfo};
use super::smb::SmbInfo;
use super::ssh::SshInfo;
use super::starttls::StartTlsInfo;
use super::tls::TlsInfo;
use super::udp::{UdpInfo, UdpResult};

/// One open TCP or UDP port and what runs on it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PortService {
    pub ip: String,
    pub port: u16,
    /// `tcp` or `udp`.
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
    /// What a mail or FTP service offers before encryption.
    #[serde(default)]
    pub starttls: Option<StartTlsInfo>,
    /// Result of the opt-in anonymous sign-in check (FTP only).
    #[serde(default)]
    pub ftp: Option<FtpInfo>,
    /// What the service answered to NetScope's question (UDP only).
    #[serde(default)]
    pub udp: Option<UdpInfo>,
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
            starttls: None,
            ftp: None,
            udp: None,
            first_seen_ms: None,
            last_seen_ms: None,
        }
    }

    /// A UDP service that answered its probe; `None` for other results.
    pub fn from_udp(result: &UdpResult) -> Option<Self> {
        let reply = result.reply.as_ref()?;
        let mut service = Self::open(
            &result.addr.ip().to_string(),
            result.addr.port(),
            crate::diag::duration_ms(result.rtt),
        );
        service.protocol = "udp".to_owned();
        // The protocol answered: at least medium; high with a version.
        service.service = ServiceInfo {
            name: Some(result.probe.service.to_owned()),
            product: reply.product.clone(),
            version: reply.version.clone(),
            confidence: if reply.product.is_some() && reply.version.is_some() {
                Confidence::High
            } else {
                Confidence::Medium
            },
            rule: Some(format!("udp-{}", result.probe.service)),
        };
        service.banner = reply.banner.clone();
        service.udp = Some(reply.info.clone());
        Some(service)
    }

    /// Apply the result of [`super::probe::probe`].
    pub fn apply(&mut self, probe: ProbeResult) {
        self.service = probe.service;
        self.banner = probe.banner;
        self.http = probe.http;
        self.tls = probe.tls;
        self.smb = probe.smb;
        self.ssh = probe.ssh;
        self.starttls = probe.starttls;
    }
}
