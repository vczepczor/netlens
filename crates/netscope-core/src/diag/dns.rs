//! DNS: hostname resolution for ping/traceroute and the DNS lookup tool.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{Name, RecordType};
use hickory_resolver::{TokioResolver, system_conf};
use serde::{Deserialize, Serialize};
use specta::Type;

use super::{DiagError, Target, duration_ms};
use crate::scope::diagnostic as limits;

/// Per-query timeout and attempts: diagnostics should fail fast.
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const QUERY_ATTEMPTS: usize = 2;
/// Reverse lookups for traceroute hops must not slow the trace down.
const REVERSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Record types offered by the DNS lookup tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
pub enum DnsRecordType {
    A,
    #[serde(rename = "AAAA")]
    Aaaa,
    #[serde(rename = "CNAME")]
    Cname,
    #[serde(rename = "MX")]
    Mx,
    #[serde(rename = "TXT")]
    Txt,
    #[serde(rename = "NS")]
    Ns,
    #[serde(rename = "PTR")]
    Ptr,
}

impl DnsRecordType {
    fn to_hickory(self) -> RecordType {
        match self {
            DnsRecordType::A => RecordType::A,
            DnsRecordType::Aaaa => RecordType::AAAA,
            DnsRecordType::Cname => RecordType::CNAME,
            DnsRecordType::Mx => RecordType::MX,
            DnsRecordType::Txt => RecordType::TXT,
            DnsRecordType::Ns => RecordType::NS,
            DnsRecordType::Ptr => RecordType::PTR,
        }
    }
}

/// A DNS query from the UI/CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct DnsQuery {
    /// Hostname, or an IP address for a reverse (PTR) lookup.
    pub name: String,
    pub record_type: DnsRecordType,
    /// Specific DNS server to ask; `None` = system resolver.
    pub server: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum DnsStatus {
    /// Records were found.
    Ok,
    /// The name exists but has no records of this type.
    NoRecords,
    /// The name does not exist (NXDOMAIN).
    NxDomain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecord {
    pub name: String,
    pub record_type: String,
    pub ttl: u32,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct DnsAnswer {
    /// The name actually queried (for PTR the `in-addr.arpa` form).
    pub query_name: String,
    pub record_type: DnsRecordType,
    /// DNS server(s) that were asked.
    pub servers: Vec<String>,
    pub status: DnsStatus,
    pub records: Vec<DnsRecord>,
    pub duration_ms: f64,
}

/// A configured resolver (system settings or one explicit server).
pub struct Dns {
    resolver: TokioResolver,
    servers: Vec<String>,
}

impl Dns {
    /// Resolver using the operating system's DNS configuration.
    /// `use_hosts_file`: also consult the hosts file (for resolving ping
    /// targets); the DNS lookup tool sets this to `false` to see real DNS.
    pub fn system(use_hosts_file: bool) -> Result<Self, DiagError> {
        let (config, mut opts) =
            system_conf::read_system_conf().map_err(|e| DiagError::DnsFailed(e.to_string()))?;
        tune(&mut opts, use_hosts_file);
        Self::build(config, opts)
    }

    /// Resolver that asks one specific server (UDP with TCP fallback).
    pub fn with_server(ip: IpAddr, port: u16) -> Result<Self, DiagError> {
        let mut server = NameServerConfig::udp_and_tcp(ip);
        for connection in &mut server.connections {
            connection.port = port;
        }
        let mut opts = ResolverOpts::default();
        tune(&mut opts, false);
        Self::build(ResolverConfig::from_name_servers(vec![server]), opts)
    }

    fn build(config: ResolverConfig, opts: ResolverOpts) -> Result<Self, DiagError> {
        let servers = config
            .name_servers()
            .iter()
            .map(|ns| ns.ip.to_string())
            .collect();
        let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(opts)
            .build()
            .map_err(|e| DiagError::DnsFailed(e.to_string()))?;
        Ok(Self { resolver, servers })
    }

    /// Server addresses this resolver asks.
    pub fn servers(&self) -> &[String] {
        &self.servers
    }

    /// Resolve a target to one IP address, preferring IPv4 (more routers
    /// answer ICMPv4, and traceroute is IPv4-only for now).
    pub async fn resolve(&self, target: &Target) -> Result<IpAddr, DiagError> {
        let host = match target {
            Target::Ip(ip) => return Ok(*ip),
            Target::Host(host) => host,
        };
        let failed = |reason: String| DiagError::ResolveFailed {
            host: host.clone(),
            reason,
        };
        let lookup = self
            .resolver
            .lookup_ip(host.as_str())
            .await
            .map_err(|e| failed(e.to_string()))?;
        let addrs: Vec<IpAddr> = lookup.iter().collect();
        addrs
            .iter()
            .find(|ip| ip.is_ipv4())
            .or_else(|| addrs.first())
            .copied()
            .ok_or_else(|| failed("no addresses".into()))
    }

    /// Best-effort reverse lookup (PTR) with a short timeout.
    pub async fn reverse(&self, ip: IpAddr) -> Option<String> {
        let lookup = tokio::time::timeout(
            REVERSE_TIMEOUT,
            self.resolver.lookup(Name::from(ip), RecordType::PTR),
        )
        .await
        .ok()?
        .ok()?;
        lookup
            .answers()
            .iter()
            .find(|r| r.record_type() == RecordType::PTR)
            .map(|r| r.data.to_string().trim_end_matches('.').to_owned())
    }

    /// Run a query for the DNS lookup tool.
    pub async fn query(
        &self,
        name: &str,
        record_type: DnsRecordType,
    ) -> Result<DnsAnswer, DiagError> {
        // An IP address always means a reverse lookup.
        let (query_name, record_type) = match Target::parse(name)? {
            Target::Ip(ip) => (Name::from(ip), DnsRecordType::Ptr),
            Target::Host(_) if record_type == DnsRecordType::Ptr => {
                return Err(DiagError::InvalidTarget(name.trim().to_owned()));
            }
            Target::Host(host) => (
                Name::from_ascii(&host).map_err(|_| DiagError::InvalidTarget(host.clone()))?,
                record_type,
            ),
        };

        let start = Instant::now();
        let result = self
            .resolver
            .lookup(query_name.clone(), record_type.to_hickory())
            .await;
        let duration_ms = duration_ms(start.elapsed());

        let (status, records) = match result {
            Ok(lookup) => {
                let records: Vec<DnsRecord> = lookup
                    .answers()
                    .iter()
                    .map(|r| DnsRecord {
                        name: r.name.to_string(),
                        record_type: r.record_type().to_string(),
                        ttl: r.ttl,
                        value: r.data.to_string(),
                    })
                    .collect();
                let status = if records.is_empty() {
                    DnsStatus::NoRecords
                } else {
                    DnsStatus::Ok
                };
                (status, records)
            }
            Err(err) => (classify_error(&err)?, Vec::new()),
        };

        Ok(DnsAnswer {
            query_name: query_name.to_string(),
            record_type,
            servers: self.servers.clone(),
            status,
            records,
            duration_ms,
        })
    }
}

/// Build the resolver for a [`DnsQuery`]: the system resolver, or the
/// explicitly chosen server after a scope check.
pub fn resolver_for(query: &DnsQuery) -> Result<Dns, crate::CoreError> {
    match query
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => Ok(Dns::system(false)?),
        Some(server) => {
            let ip = match Target::parse(server)? {
                Target::Ip(ip) => ip,
                Target::Host(_) => return Err(DiagError::InvalidTarget(server.to_owned()).into()),
            };
            limits::check_host(&ip)?;
            Ok(Dns::with_server(ip, 53)?)
        }
    }
}

fn tune(opts: &mut ResolverOpts, use_hosts_file: bool) {
    opts.timeout = QUERY_TIMEOUT;
    opts.attempts = QUERY_ATTEMPTS;
    opts.use_hosts_file = if use_hosts_file {
        ResolveHosts::Auto
    } else {
        ResolveHosts::Never
    };
}

/// "No records" and NXDOMAIN are answers, not failures.
fn classify_error(err: &NetError) -> Result<DnsStatus, DiagError> {
    if err.is_nx_domain() {
        Ok(DnsStatus::NxDomain)
    } else if err.is_no_records_found() {
        Ok(DnsStatus::NoRecords)
    } else {
        Err(DiagError::DnsFailed(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use hickory_proto::op::{Message, MessageType, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use tokio::net::UdpSocket;

    use super::*;

    /// Minimal DNS server on 127.0.0.1: answers `A test.netscope.` with
    /// 192.0.2.10, NXDOMAIN for `missing.netscope.`, empty answer otherwise.
    async fn mock_dns_server() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let Ok(request) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.metadata.recursion_available = true;
                for query in &request.queries {
                    response.add_query(query.clone());
                    let name = query.name().to_ascii();
                    if name == "missing.netscope." {
                        response.metadata.response_code = ResponseCode::NXDomain;
                    } else if name == "test.netscope." && query.query_type() == RecordType::A {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            300,
                            RData::A(A(Ipv4Addr::new(192, 0, 2, 10))),
                        ));
                    }
                }
                assert_eq!(response.metadata.message_type, MessageType::Response);
                let bytes = response.to_vec().unwrap();
                let _ = socket.send_to(&bytes, peer).await;
            }
        });
        addr
    }

    async fn local_dns() -> Dns {
        let addr = mock_dns_server().await;
        Dns::with_server(addr.ip(), addr.port()).unwrap()
    }

    #[tokio::test]
    async fn query_returns_a_record() {
        let dns = local_dns().await;
        let answer = dns.query("test.netscope", DnsRecordType::A).await.unwrap();
        assert_eq!(answer.status, DnsStatus::Ok);
        assert_eq!(answer.records.len(), 1);
        assert_eq!(answer.records[0].value, "192.0.2.10");
        assert_eq!(answer.records[0].ttl, 300);
        assert_eq!(answer.servers, vec!["127.0.0.1".to_string()]);
    }

    #[tokio::test]
    async fn query_reports_nxdomain_and_no_records() {
        let dns = local_dns().await;
        let missing = dns
            .query("missing.netscope", DnsRecordType::A)
            .await
            .unwrap();
        assert_eq!(missing.status, DnsStatus::NxDomain);
        let empty = dns.query("test.netscope", DnsRecordType::Mx).await.unwrap();
        assert_eq!(empty.status, DnsStatus::NoRecords);
        assert!(empty.records.is_empty());
    }

    #[tokio::test]
    async fn resolve_uses_dns_for_hostnames_and_passes_ips_through() {
        let dns = local_dns().await;
        let ip = dns
            .resolve(&Target::Host("test.netscope".into()))
            .await
            .unwrap();
        assert_eq!(ip, "192.0.2.10".parse::<IpAddr>().unwrap());
        let direct = dns
            .resolve(&Target::Ip("10.1.2.3".parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(direct, "10.1.2.3".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn ip_input_becomes_reverse_lookup() {
        let dns = local_dns().await;
        let answer = dns.query("192.0.2.10", DnsRecordType::A).await.unwrap();
        assert_eq!(answer.record_type, DnsRecordType::Ptr);
        assert!(answer.query_name.ends_with("in-addr.arpa."));
    }

    #[test]
    fn resolver_for_rejects_bad_servers() {
        let query = |server: &str| DnsQuery {
            name: "example.com".into(),
            record_type: DnsRecordType::A,
            server: Some(server.into()),
        };
        assert!(resolver_for(&query("dns.example")).is_err());
        assert!(resolver_for(&query("224.0.0.1")).is_err());
        assert!(resolver_for(&query("10.0.0.0/8")).is_err());
    }
}
