//! UDP service scan. UDP has no handshake, so a port cannot simply be
//! "opened": NetScope sends each service a small query in its own protocol
//! (a DNS question, an NTP time request, …) and calls the port open only
//! when an answer of that protocol comes back.
//!
//! - An ICMP "port unreachable" (seen by a connected socket as a refused or
//!   reset connection) means closed.
//! - Silence cannot be told apart from a firewall, so such ports are never
//!   reported – no guessing, no false findings.
//!
//! Plain UDP sockets: no administrator rights needed. The queries are
//! written for NetScope from the protocol specifications.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use specta::Type;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use super::connect::paced_scan;
use super::probe::sanitize;
use crate::diag::DiagError;

mod dns;
mod misc;
mod ntp;
mod snmp;

/// Largest datagram read (bigger answers are cut, which parsers handle).
const MAX_DATAGRAM: usize = 4096;
/// Unrelated datagrams ignored while waiting for one answer.
const MAX_STRAY_DATAGRAMS: usize = 8;

/// One request/answer step of a probe. `build(id)` makes the request with a
/// random transaction id; `parse(answer, id, reply)` returns `true` when the
/// answer belongs to the request (and may fill in `reply`).
pub struct Exchange {
    pub build: fn(u16) -> Vec<u8>,
    pub parse: fn(&[u8], u16, &mut UdpReply) -> bool,
}

/// A service and how to ask it. The first exchange decides whether the
/// port is open; later ones only add details (a version, a setting).
pub struct UdpProbe {
    pub port: u16,
    /// Service name as used by the security rules (`dns`, `snmp`, …).
    pub service: &'static str,
    pub exchanges: &'static [Exchange],
}

impl std::fmt::Debug for UdpProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpProbe")
            .field("port", &self.port)
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

/// What a UDP service told about itself (stored with the service).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct UdpInfo {
    /// Details for the service view, e.g. `("ntp.stratum", "2")`; the key
    /// is translated in the UI.
    #[serde(default)]
    pub facts: Vec<UdpFact>,
    /// DNS: the server resolved a name for us (recursion available).
    #[serde(default)]
    pub dns_recursion: Option<bool>,
    /// SNMP: the default community `public` was accepted (`false`: tried,
    /// not accepted). `None` unless the user switched the check on.
    #[serde(default)]
    pub snmp_public: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct UdpFact {
    pub key: String,
    pub value: String,
}

/// Every [`UdpFact::key`] the probes produce (the UI and reports have a
/// label for each; a test checks the probe sources against this list).
pub const FACT_KEYS: &[&str] = &[
    "dns.recursion",
    "dns.version",
    "mdns.service",
    "ntp.stratum",
    "ntp.reference",
    "ntp.version",
    "ntp.system",
    "netbios.name",
    "netbios.workgroup",
    "snmp.vendor",
    "snmp.engineId",
    "snmp.engineText",
    "snmp.engineBoots",
    "snmp.engineTime",
    "snmp.sysDescr",
    "ssdp.server",
    "ssdp.location",
    "sip.status",
    "natpmp.result",
    "stun.software",
    "coap.code",
    "coap.resources",
    "quic.versions",
];

impl UdpInfo {
    pub fn fact(&mut self, key: &str, value: impl Into<String>) {
        self.facts.push(UdpFact {
            key: key.to_owned(),
            value: value.into(),
        });
    }
}

/// Everything the exchanges of one probe learned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UdpReply {
    pub product: Option<String>,
    pub version: Option<String>,
    /// Short printable text of the answer (a server header, a version).
    pub banner: Option<String>,
    pub info: UdpInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpState {
    /// The service answered in its own protocol.
    Open,
    /// ICMP port unreachable: nothing listens.
    Closed,
    /// No (valid) answer: closed, filtered or not this service.
    NoReply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpOptions {
    pub concurrency: u32,
    pub rate_per_second: u32,
    /// Wait for an answer per attempt.
    pub timeout: Duration,
    /// Extra attempts after a timeout (datagrams get lost).
    pub retries: u32,
}

#[derive(Debug, Clone)]
pub struct UdpResult {
    pub addr: SocketAddr,
    pub probe: &'static UdpProbe,
    pub state: UdpState,
    /// Time until the first answer.
    pub rtt: Duration,
    pub reply: Option<UdpReply>,
}

/// The services NetScope asks, by port. Only these ports are scanned over
/// UDP: without a protocol-specific question an open port cannot be told
/// from a filtered one.
pub static PROBES: &[UdpProbe] = &[
    UdpProbe {
        port: 53,
        service: "dns",
        exchanges: &[
            Exchange {
                build: dns::recursion_query,
                parse: dns::parse_recursion,
            },
            Exchange {
                build: dns::version_query,
                parse: dns::parse_version,
            },
        ],
    },
    UdpProbe {
        port: 123,
        service: "ntp",
        exchanges: &[
            Exchange {
                build: ntp::client_request,
                parse: ntp::parse_server,
            },
            Exchange {
                build: ntp::readvar_request,
                parse: ntp::parse_readvar,
            },
        ],
    },
    UdpProbe {
        port: 137,
        service: "netbios-ns",
        exchanges: &[Exchange {
            build: misc::netbios_request,
            parse: misc::parse_netbios,
        }],
    },
    UdpProbe {
        port: 161,
        service: "snmp",
        exchanges: &[Exchange {
            build: snmp::discovery_request,
            parse: snmp::parse_report,
        }],
    },
    UdpProbe {
        port: 443,
        service: "quic",
        exchanges: &[Exchange {
            build: misc::quic_request,
            parse: misc::parse_quic,
        }],
    },
    UdpProbe {
        port: 1900,
        service: "upnp",
        exchanges: &[Exchange {
            build: misc::ssdp_request,
            parse: misc::parse_ssdp,
        }],
    },
    UdpProbe {
        port: 3478,
        service: "stun",
        exchanges: &[Exchange {
            build: misc::stun_request,
            parse: misc::parse_stun,
        }],
    },
    UdpProbe {
        port: 5060,
        service: "sip",
        exchanges: &[Exchange {
            build: misc::sip_request,
            parse: misc::parse_sip,
        }],
    },
    UdpProbe {
        port: 5351,
        service: "nat-pmp",
        exchanges: &[Exchange {
            build: misc::natpmp_request,
            parse: misc::parse_natpmp,
        }],
    },
    UdpProbe {
        port: 5353,
        service: "mdns",
        exchanges: &[Exchange {
            build: dns::mdns_query,
            parse: dns::parse_mdns,
        }],
    },
    UdpProbe {
        port: 5683,
        service: "coap",
        exchanges: &[Exchange {
            build: misc::coap_request,
            parse: misc::parse_coap,
        }],
    },
    UdpProbe {
        port: 11211,
        service: "memcached",
        exchanges: &[Exchange {
            build: misc::memcached_request,
            parse: misc::parse_memcached,
        }],
    },
];

/// Products the UDP parsers report with a version (for the CVE map).
pub const VERSIONED_PRODUCTS: &[&str] = &[
    "dnsmasq",
    "Unbound",
    "BIND",
    "PowerDNS Recursor",
    "Knot Resolver",
    "ntpd",
    "NTPsec",
    "memcached",
];

/// Ports of [`PROBES`], ascending.
pub fn udp_ports() -> Vec<u16> {
    PROBES.iter().map(|p| p.port).collect()
}

/// The probe of `port`, if NetScope knows a question for it.
pub fn probe_for(port: u16) -> Option<&'static UdpProbe> {
    PROBES.iter().find(|p| p.port == port)
}

/// Printable single-line text of untrusted bytes.
pub(crate) fn one_line(bytes: &[u8], max_chars: usize) -> String {
    sanitize(bytes, max_chars)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn transaction_id() -> u16 {
    let mut bytes = [0u8; 2];
    // A failing system RNG only makes ids predictable, never wrong.
    let _ = SystemRandom::new().fill(&mut bytes);
    u16::from_be_bytes(bytes)
}

fn is_closed(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
    )
}

/// One exchange with retries; `reply` changes only on a valid answer.
async fn run_exchange(
    socket: &UdpSocket,
    exchange: &Exchange,
    reply: &mut UdpReply,
    options: &UdpOptions,
) -> UdpState {
    let id = transaction_id();
    let request = (exchange.build)(id);
    let mut buf = vec![0u8; MAX_DATAGRAM];
    for _attempt in 0..=options.retries {
        if let Err(err) = socket.send(&request).await {
            return if is_closed(&err) {
                UdpState::Closed
            } else {
                UdpState::NoReply
            };
        }
        let deadline = tokio::time::Instant::now() + options.timeout;
        for _ in 0..=MAX_STRAY_DATAGRAMS {
            match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Err(_) => break,
                Ok(Err(err)) if is_closed(&err) => return UdpState::Closed,
                Ok(Err(_)) => return UdpState::NoReply,
                Ok(Ok(len)) => {
                    let mut candidate = reply.clone();
                    if (exchange.parse)(&buf[..len], id, &mut candidate) {
                        *reply = candidate;
                        return UdpState::Open;
                    }
                }
            }
        }
    }
    UdpState::NoReply
}

/// Ask one address with every exchange of `probe`.
pub async fn probe_one(
    addr: SocketAddr,
    probe: &'static UdpProbe,
    options: UdpOptions,
) -> UdpResult {
    let start = Instant::now();
    let result = |state, reply| UdpResult {
        addr,
        probe,
        state,
        rtt: start.elapsed(),
        reply,
    };
    let local = if addr.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = match UdpSocket::bind(local).await {
        Ok(socket) => socket,
        Err(_) => return result(UdpState::NoReply, None),
    };
    // Connected: only this peer's datagrams arrive, and ICMP errors are
    // reported to this socket.
    if let Err(err) = socket.connect(addr).await {
        let state = if is_closed(&err) {
            UdpState::Closed
        } else {
            UdpState::NoReply
        };
        return result(state, None);
    }
    let Some((first, rest)) = probe.exchanges.split_first() else {
        return result(UdpState::NoReply, None);
    };
    let mut reply = UdpReply::default();
    let state = run_exchange(&socket, first, &mut reply, &options).await;
    if state != UdpState::Open {
        return result(state, None);
    }
    let rtt = start.elapsed();
    for exchange in rest {
        run_exchange(&socket, exchange, &mut reply, &options).await;
    }
    UdpResult {
        addr,
        probe,
        state,
        rtt,
        reply: Some(reply),
    }
}

/// The opt-in check for the default SNMP community: exactly one read-only
/// request, never repeated and with no other community. Returns what the
/// agent told when it accepted `public`.
///
/// Call this only after checking the user's setting (see
/// `run::snmp_public_check`).
pub(crate) async fn snmp_public(addr: SocketAddr, timeout: Duration) -> Option<UdpInfo> {
    const EXCHANGE: Exchange = Exchange {
        build: snmp::public_request,
        parse: snmp::parse_public,
    };
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    socket.connect(addr).await.ok()?;
    let mut reply = UdpReply::default();
    let options = UdpOptions {
        concurrency: 1,
        rate_per_second: 1,
        timeout,
        retries: 0,
    };
    let state = run_exchange(&socket, &EXCHANGE, &mut reply, &options).await;
    (state == UdpState::Open).then_some(reply.info)
}

/// Probe every (address, probe) pair with bounded concurrency and a rate
/// limit. Returns `true` when cancelled.
pub async fn udp_scan(
    targets: impl IntoIterator<Item = (SocketAddr, &'static UdpProbe)>,
    options: UdpOptions,
    cancel: &CancellationToken,
    on_result: impl FnMut(UdpResult, u64),
) -> Result<bool, DiagError> {
    paced_scan(
        targets,
        options.concurrency,
        options.rate_per_second,
        cancel,
        move |(addr, probe)| probe_one(addr, probe, options),
        on_result,
    )
    .await
}

#[cfg(test)]
pub(crate) mod probe_tests;
#[cfg(test)]
mod tests;
