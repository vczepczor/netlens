//! Router check: which ports programs on the network opened to the
//! internet through UPnP IGD (Internet Gateway Device).
//!
//! Read-only and local: the router must pass the scope guard as a local
//! address, every request stays on the IP that answered the SSDP search,
//! and only the queries in [`soap::SoapAction`] are ever sent – NetScope
//! never adds or deletes a mapping.

pub mod assess;
pub mod describe;
pub mod run;
pub mod soap;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use specta::Type;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::discovery::{ssdp, upnp};
use crate::scope::range::is_shared_address;
use crate::scope::{ScanTarget, ScopeDecision, ScopeGuard};
use soap::{SPECIFIED_ARRAY_INDEX_INVALID, SoapAction, SoapAnswer};

/// SSDP search targets of internet gateway devices.
pub const IGD_SEARCH_TARGETS: [&str; 2] = [
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
];
/// SOAP fault codes routers use for "no mapping at this index".
const END_OF_LIST_FAULTS: [u16; 3] = [SPECIFIED_ARRAY_INDEX_INVALID, 714, 501];
/// Routers tried at most (a LAN rarely has more than one or two).
const MAX_CANDIDATES: usize = 4;

/// Limits of one router check.
#[derive(Debug, Clone)]
pub struct CheckOptions {
    /// Where the SSDP search goes (multicast; a mock in tests).
    pub ssdp_dest: SocketAddr,
    /// How long to wait for SSDP answers.
    pub ssdp_window: Duration,
    /// Searches before believing that there is no UPnP router (a single
    /// UDP answer is easily lost, e.g. on Wi-Fi).
    pub ssdp_attempts: u32,
    /// Timeout of each HTTP request to the router.
    pub request_timeout: Duration,
    /// Port mappings read at most.
    pub max_entries: u16,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            ssdp_dest: ssdp::SSDP_MULTICAST,
            ssdp_window: Duration::from_secs(3),
            ssdp_attempts: 3,
            request_timeout: Duration::from_secs(3),
            max_entries: 256,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UpnpError {
    #[error("router check cancelled")]
    Cancelled,
}

impl UpnpError {
    pub fn code(&self) -> &'static str {
        match self {
            UpnpError::Cancelled => "upnp.cancelled",
        }
    }
}

/// Where the router's WAN (external) address lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum NatKind {
    /// Public address: mappings are reachable from the internet.
    Public,
    /// Private address: the router sits behind another router (double NAT).
    Private,
    /// Carrier-grade NAT (100.64.0.0/10): the provider's NAT is in front.
    Cgnat,
    /// The router did not tell.
    Unknown,
}

impl NatKind {
    pub fn classify(external_ip: Option<&str>) -> Self {
        let Some(ip) = external_ip.and_then(|s| s.trim().parse::<Ipv4Addr>().ok()) else {
            return NatKind::Unknown;
        };
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
            NatKind::Unknown
        } else if is_shared_address(ip) {
            NatKind::Cgnat
        } else if ip.is_private() || ip.is_link_local() || ip.is_loopback() {
            NatKind::Private
        } else {
            NatKind::Public
        }
    }

    /// Mappings are probably not reachable from the internet.
    pub fn behind_another_nat(self) -> bool {
        matches!(self, NatKind::Private | NatKind::Cgnat)
    }
}

/// One port forwarding rule the router reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PortMapping {
    pub external_port: u16,
    /// `TCP` or `UDP`.
    pub protocol: String,
    /// LAN address that receives the traffic.
    pub internal_client: String,
    pub internal_port: u16,
    /// Text the program gave when it opened the port.
    pub description: String,
    pub enabled: bool,
    /// Seconds until the mapping expires; 0 = permanent.
    pub lease_seconds: u32,
    /// Only this internet address may connect; empty = anyone.
    pub remote_host: String,
    /// Not present in the previous check (filled in when saved).
    #[serde(default)]
    pub is_new: bool,
}

impl PortMapping {
    /// Build from the output arguments of `GetGenericPortMappingEntry`.
    fn from_args(args: &std::collections::HashMap<String, String>) -> Option<Self> {
        let get = |k: &str| args.get(k).map(String::as_str).unwrap_or("");
        Some(Self {
            external_port: get("NewExternalPort").parse().ok()?,
            protocol: get("NewProtocol").to_ascii_uppercase(),
            internal_client: get("NewInternalClient").to_owned(),
            internal_port: get("NewInternalPort").parse().ok()?,
            description: get("NewPortMappingDescription").chars().take(200).collect(),
            enabled: matches!(get("NewEnabled"), "1" | "true" | "yes"),
            lease_seconds: get("NewLeaseDuration").parse().unwrap_or(0),
            remote_host: get("NewRemoteHost").to_owned(),
            is_new: false,
        })
    }

    /// The same forwarding rule, ignoring its description and lease.
    fn same_rule(&self, other: &Self) -> bool {
        self.external_port == other.external_port
            && self.protocol == other.protocol
            && self.internal_client == other.internal_client
            && self.internal_port == other.internal_port
            && self.remote_host == other.remote_host
    }
}

/// Result of a router check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RouterUpnp {
    /// A router answered as UPnP internet gateway.
    pub found: bool,
    pub router_ip: Option<String>,
    pub name: Option<String>,
    pub model: Option<String>,
    /// WAN address reported by the router (kept locally, never logged).
    pub external_ip: Option<String>,
    pub nat: NatKind,
    pub mappings: Vec<PortMapping>,
    /// All mappings were read (no time-out or error in between), or
    /// nothing answered the search at all. `false` with `found: false` =
    /// something answered, but it could not be read.
    pub complete: bool,
}

impl RouterUpnp {
    fn not_found(complete: bool) -> Self {
        Self {
            found: false,
            router_ip: None,
            name: None,
            model: None,
            external_ip: None,
            nat: NatKind::Unknown,
            mappings: Vec::new(),
            complete,
        }
    }
}

/// Find the router's UPnP gateway service and read its port mappings.
/// `gateway` (the default gateway) is tried first; `local_ipv4` are the
/// addresses to search from.
pub async fn check_router(
    gateway: Option<Ipv4Addr>,
    local_ipv4: &[Ipv4Addr],
    options: &CheckOptions,
    cancel: &CancellationToken,
) -> Result<RouterUpnp, UpnpError> {
    let guard = ScopeGuard::new();
    let mut candidates = Vec::new();
    for _ in 0..options.ssdp_attempts.max(1) {
        let search = ssdp::search_locations(
            options.ssdp_dest,
            local_ipv4,
            &IGD_SEARCH_TARGETS,
            options.ssdp_window,
        );
        candidates = tokio::select! {
            found = search => found,
            () = cancel.cancelled() => return Err(UpnpError::Cancelled),
        };
        // Only local addresses (scope guard).
        candidates.retain(|(ip, _)| {
            matches!(
                guard.check_scan(&ScanTarget::single(*ip), false),
                Ok(ScopeDecision::Local)
            )
        });
        if !candidates.is_empty() {
            break;
        }
    }
    let silent = candidates.is_empty();
    // The default gateway first.
    candidates.sort_by_key(|(ip, _)| Some(*ip) != gateway);

    for (ip, location) in candidates.into_iter().take(MAX_CANDIDATES) {
        if cancel.is_cancelled() {
            return Err(UpnpError::Cancelled);
        }
        let Some((addr, path)) = upnp::parse_location(&location, ip) else {
            continue;
        };
        let Some(xml) = upnp::fetch_text(addr, &path, options.request_timeout).await else {
            continue;
        };
        let Some(igd) = describe::parse_igd(&xml, addr) else {
            continue;
        };
        return read_router(ip, igd, options, cancel).await;
    }
    Ok(RouterUpnp::not_found(silent))
}

/// Read every WAN connection of the router and merge the answers.
async fn read_router(
    ip: Ipv4Addr,
    igd: describe::IgdDescription,
    options: &CheckOptions,
    cancel: &CancellationToken,
) -> Result<RouterUpnp, UpnpError> {
    let mut external_ip = None;
    let mut mappings: Vec<PortMapping> = Vec::new();
    let mut complete = true;
    for connection in &igd.connections {
        let read = read_connection(connection, options, cancel).await?;
        external_ip = external_ip.or(read.external_ip);
        complete &= read.complete;
        // Some routers list the same mappings under every service.
        for mapping in read.mappings {
            if !mappings.iter().any(|m| m.same_rule(&mapping)) {
                mappings.push(mapping);
            }
        }
    }
    Ok(RouterUpnp {
        found: true,
        router_ip: Some(ip.to_string()),
        name: igd.name,
        model: igd.model,
        nat: NatKind::classify(external_ip.as_deref()),
        external_ip,
        mappings,
        complete,
    })
}

/// What one WAN connection service answered.
struct ConnectionRead {
    external_ip: Option<String>,
    mappings: Vec<PortMapping>,
    complete: bool,
}

async fn read_connection(
    connection: &describe::WanConnection,
    options: &CheckOptions,
    cancel: &CancellationToken,
) -> Result<ConnectionRead, UpnpError> {
    let call = |action: SoapAction| {
        let (addr, path) = connection.control.clone();
        let service = connection.service_type;
        async move {
            let raw = soap::request(action, service, addr, &path);
            let Some((status, body)) =
                upnp::http_exchange(addr, &raw, options.request_timeout).await
            else {
                tracing::debug!(action = action.name(), "no HTTP answer from the router");
                return None;
            };
            let answer = soap::parse_answer(action, status, &body);
            // Never log the body: it may contain the public IP address.
            tracing::debug!(
                action = action.name(),
                status,
                answer = match &answer {
                    Some(SoapAnswer::Ok(_)) => "ok".to_owned(),
                    Some(SoapAnswer::Fault(code)) => format!("fault {code:?}"),
                    None => format!("unparsable ({} bytes)", body.len()),
                },
                "SOAP answer"
            );
            answer
        }
    };

    let external_ip = match call(SoapAction::GetExternalIpAddress).await {
        // 0.0.0.0 = the router does not know (WAN down, access point mode).
        Some(SoapAnswer::Ok(args)) => args
            .get("NewExternalIPAddress")
            .filter(|s| s.parse::<IpAddr>().is_ok_and(|ip| !ip.is_unspecified()))
            .cloned(),
        _ => None,
    };

    let mut mappings = Vec::new();
    let mut complete = true;
    for index in 0..options.max_entries {
        if cancel.is_cancelled() {
            return Err(UpnpError::Cancelled);
        }
        match call(SoapAction::GetGenericPortMappingEntry(index)).await {
            Some(SoapAnswer::Ok(args)) => match PortMapping::from_args(&args) {
                Some(mapping) => mappings.push(mapping),
                None => {
                    complete = false;
                    break;
                }
            },
            // The normal end of the list. Some routers answer 714
            // (NoSuchEntryInArray), 501 (TP-Link: "Invalid
            // NewPortMappingIndex") or a fault without code instead.
            Some(SoapAnswer::Fault(Some(code))) if END_OF_LIST_FAULTS.contains(&code) => break,
            // Without a code it is the end only after real entries: as the
            // first answer it may just as well be a refusal (HTTP 401, 500).
            Some(SoapAnswer::Fault(None)) if index > 0 => break,
            Some(SoapAnswer::Fault(_)) | None => {
                complete = false;
                break;
            }
        }
        if index + 1 == options.max_entries {
            complete = false;
        }
    }

    Ok(ConnectionRead {
        external_ip,
        mappings,
        complete,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;

    #[test]
    fn classifies_the_external_address() {
        assert_eq!(NatKind::classify(Some("203.0.113.7")), NatKind::Public);
        assert_eq!(NatKind::classify(Some("192.168.0.2")), NatKind::Private);
        assert_eq!(NatKind::classify(Some("100.72.1.9")), NatKind::Cgnat);
        assert_eq!(NatKind::classify(Some("0.0.0.0")), NatKind::Unknown);
        assert_eq!(NatKind::classify(Some("garbage")), NatKind::Unknown);
        assert_eq!(NatKind::classify(None), NatKind::Unknown);
        assert!(NatKind::Cgnat.behind_another_nat());
        assert!(!NatKind::Public.behind_another_nat());
    }

    pub(crate) fn mapping_xml(port: u16, client: &str, enabled: u8) -> String {
        format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
             <u:GetGenericPortMappingEntryResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
             <NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>tcp</NewProtocol>\
             <NewInternalPort>{port}</NewInternalPort><NewInternalClient>{client}</NewInternalClient>\
             <NewEnabled>{enabled}</NewEnabled><NewPortMappingDescription>test {port}</NewPortMappingDescription>\
             <NewLeaseDuration>3600</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"
        )
    }

    const FAULT_713: &str = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>\
        <detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>713</errorCode></UPnPError></detail>\
        </s:Fault></s:Body></s:Envelope>";

    const FAULT_501: &str = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>\
        <detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>501</errorCode>\
        <errorDescription>Invalid NewPortMappingIndex</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>";

    fn external_ip(ip: &str) -> String {
        format!(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
             <u:GetExternalIPAddressResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
             <NewExternalIPAddress>{ip}</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
        )
    }

    /// How the fake router behaves.
    #[derive(Clone, Copy)]
    pub(crate) struct FakeRouter {
        pub external_ip: &'static str,
        /// Fault body after the last mapping.
        pub end_fault: &'static str,
        /// The mappings exist only under WANPPPConnection.
        pub only_ppp: bool,
    }

    const STANDARD: FakeRouter = FakeRouter {
        external_ip: "203.0.113.7",
        end_fault: FAULT_713,
        only_ppp: false,
    };

    /// A standard fake router (see [`fake_igd_like`]).
    pub(crate) async fn fake_igd(mappings: Vec<String>) -> (SocketAddr, Arc<AtomicUsize>) {
        fake_igd_like(STANDARD, mappings).await
    }

    /// A fake router on 127.0.0.1: SSDP answers pointing to an HTTP server
    /// that serves the description and answers SOAP with `mappings`.
    /// Returns the SSDP address and a counter of write attempts.
    pub(crate) async fn fake_igd_like(
        router: FakeRouter,
        mappings: Vec<String>,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http.local_addr().unwrap();
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_seen = writes.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = http.accept().await {
                let mappings = mappings.clone();
                let writes = writes_seen.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut len = 0;
                    // Read headers and the announced body.
                    loop {
                        let Ok(n) = stream.read(&mut buf[len..]).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        len += n;
                        let text = String::from_utf8_lossy(&buf[..len]).to_string();
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let want = head
                                .lines()
                                .find_map(|l| l.strip_prefix("Content-Length: "))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            if body.len() >= want {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&buf[..len]).to_string();
                    if req.contains("AddPortMapping") || req.contains("DeletePortMapping") {
                        writes.fetch_add(1, Ordering::SeqCst);
                    }
                    let (status, body) = if req.starts_with("GET /desc.xml") {
                        ("200 OK", describe::tests::IGD_XML.to_owned())
                    } else if req.contains("#GetExternalIPAddress") {
                        ("200 OK", external_ip(router.external_ip))
                    } else if let Some(i) = req
                        .split("<NewPortMappingIndex>")
                        .nth(1)
                        .and_then(|r| r.split('<').next())
                        .and_then(|n| n.parse::<usize>().ok())
                    {
                        let listed = !router.only_ppp || req.contains("/ctl/PPPConn");
                        match mappings.get(i).filter(|_| listed) {
                            Some(xml) => ("200 OK", xml.clone()),
                            None => ("500 Internal Server Error", router.end_fault.to_owned()),
                        }
                    } else {
                        ("404 Not Found", String::new())
                    };
                    let response =
                        format!("HTTP/1.1 {status}\r\nContent-Type: text/xml\r\n\r\n{body}");
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });

        let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ssdp_addr = ssdp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((_, peer)) = ssdp.recv_from(&mut buf).await {
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nLOCATION: http://{http_addr}/desc.xml\r\n\
                     ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:x\r\n\r\n"
                );
                let _ = ssdp.send_to(answer.as_bytes(), peer).await;
            }
        });
        (ssdp_addr, writes)
    }

    fn options(ssdp_dest: SocketAddr) -> CheckOptions {
        CheckOptions {
            ssdp_dest,
            ssdp_window: Duration::from_millis(400),
            ssdp_attempts: 2,
            request_timeout: Duration::from_secs(2),
            max_entries: 256,
        }
    }

    #[tokio::test]
    async fn reads_all_mappings_from_a_fake_router() {
        let (ssdp, writes) = fake_igd(vec![
            mapping_xml(3389, "192.168.1.20", 1),
            mapping_xml(8080, "192.168.1.30", 0),
        ])
        .await;
        let result = check_router(
            Some(Ipv4Addr::LOCALHOST),
            &[Ipv4Addr::LOCALHOST],
            &options(ssdp),
            &CancellationToken::new(),
        )
        .await
        .unwrap();

        assert!(result.found);
        assert!(result.complete);
        assert_eq!(result.router_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(result.name.as_deref(), Some("Archer C80"));
        assert_eq!(result.external_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(result.nat, NatKind::Public);
        assert_eq!(result.mappings.len(), 2);
        let rdp = &result.mappings[0];
        assert_eq!(
            (
                rdp.external_port,
                rdp.protocol.as_str(),
                rdp.internal_client.as_str()
            ),
            (3389, "TCP", "192.168.1.20")
        );
        assert!(rdp.enabled);
        assert_eq!(rdp.lease_seconds, 3600);
        assert!(!result.mappings[1].enabled);
        assert_eq!(writes.load(Ordering::SeqCst), 0, "never changes the router");
    }

    #[tokio::test]
    async fn understands_tp_link_routers_in_access_point_mode() {
        // Seen on a TP-Link Archer C80: WAN address 0.0.0.0 and fault 501
        // instead of 713 for an empty list.
        let tp_link = FakeRouter {
            external_ip: "0.0.0.0",
            end_fault: FAULT_501,
            ..STANDARD
        };
        let (ssdp, _) = fake_igd_like(tp_link, Vec::new()).await;
        let result = check_router(
            None,
            &[Ipv4Addr::LOCALHOST],
            &options(ssdp),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(result.found);
        assert!(result.complete, "501 ends the list");
        assert!(result.mappings.is_empty());
        assert_eq!(result.external_ip, None);
        assert_eq!(result.nat, NatKind::Unknown);
    }

    async fn check(router: FakeRouter, mappings: Vec<String>) -> RouterUpnp {
        let (ssdp, _) = fake_igd_like(router, mappings).await;
        check_router(
            None,
            &[Ipv4Addr::LOCALHOST],
            &options(ssdp),
            &CancellationToken::new(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn finds_mappings_of_the_ppp_connection() {
        let dsl = FakeRouter {
            only_ppp: true,
            ..STANDARD
        };
        let result = check(dsl, vec![mapping_xml(3389, "192.168.1.20", 1)]).await;
        assert!(result.complete);
        assert_eq!(result.mappings.len(), 1);
    }

    #[tokio::test]
    async fn a_refusal_is_not_an_empty_list() {
        let refusing = FakeRouter {
            end_fault: "<html><body>Unauthorized</body></html>",
            ..STANDARD
        };
        let result = check(refusing, Vec::new()).await;
        assert!(result.found && !result.complete);
        // After real entries such an answer ends the list.
        let result = check(refusing, vec![mapping_xml(80, "192.168.1.20", 1)]).await;
        assert!(result.complete);
        assert_eq!(result.mappings.len(), 1);
    }

    /// An SSDP responder that ignores the first `ignored` searches.
    async fn late_ssdp(ignored: usize, location: &str) -> SocketAddr {
        let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = ssdp.local_addr().unwrap();
        let answer = format!(
            "HTTP/1.1 200 OK\r\nLOCATION: {location}\r\nST: {}\r\n\r\n",
            IGD_SEARCH_TARGETS[0]
        );
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let mut seen = 0;
            while let Ok((_, peer)) = ssdp.recv_from(&mut buf).await {
                seen += 1;
                // Each search sends one datagram per search target.
                if seen > ignored * IGD_SEARCH_TARGETS.len() {
                    let _ = ssdp.send_to(answer.as_bytes(), peer).await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn searches_again_and_does_not_trust_an_unreadable_router() {
        // Answers only the second search; nothing listens at LOCATION.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/desc.xml", closed.local_addr().unwrap());
        drop(closed);
        let ssdp = late_ssdp(1, &location).await;
        let result = check_router(
            None,
            &[Ipv4Addr::LOCALHOST],
            &options(ssdp),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(!result.found);
        assert!(!result.complete, "a router is there, just not readable");
    }

    #[tokio::test]
    async fn stops_at_the_entry_limit() {
        let (ssdp, _) = fake_igd(
            (0..5)
                .map(|i| mapping_xml(1000 + i, "192.168.1.5", 1))
                .collect(),
        )
        .await;
        let mut opts = options(ssdp);
        opts.max_entries = 3;
        let result = check_router(
            None,
            &[Ipv4Addr::LOCALHOST],
            &opts,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(result.mappings.len(), 3);
        assert!(!result.complete);
    }

    #[tokio::test]
    async fn no_answer_means_no_upnp_router() {
        // A UDP socket that never answers.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let result = check_router(
            None,
            &[Ipv4Addr::LOCALHOST],
            &options(silent.local_addr().unwrap()),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(!result.found);
        assert!(result.complete);
        assert!(result.mappings.is_empty());
    }

    #[tokio::test]
    async fn can_be_cancelled() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let result = check_router(
            None,
            &[Ipv4Addr::LOCALHOST],
            &options(silent.local_addr().unwrap()),
            &cancel,
        )
        .await;
        assert_eq!(result, Err(UpnpError::Cancelled));
    }
}
