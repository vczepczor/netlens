//! SSDP / UPnP discovery: send one `M-SEARCH` and collect answers.
//! Devices reply with their UPnP type (`ST`) and software (`SERVER`).
//! The device description XML (friendly name) is fetched from `LOCATION`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use super::sources::SourceRecord;
use super::upnp;
use super::{DiscoverySource, HostService};

pub const SSDP_MULTICAST: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900);

/// Search target that every UPnP device answers.
pub const ST_ALL: &str = "ssdp:all";

/// The search request for `search_target` (a constant, never device
/// text); `MX: 2` asks devices to answer within 2 seconds.
pub fn m_search(search_target: &str) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: 239.255.255.250:1900\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: 2\r\n\
         ST: {search_target}\r\n\
         USER-AGENT: {}\r\n\r\n",
        upnp::user_agent()
    )
}

/// Answers kept per socket at most (a flooding device must not fill the
/// memory).
const MAX_ANSWERS: usize = 1024;
/// Pause after a socket error, so a lasting one does not spin.
const ERROR_PAUSE: Duration = Duration::from_millis(10);
/// Timeout of one UPnP description download.
const DESCRIPTION_TIMEOUT: Duration = Duration::from_secs(2);
/// Upper bound of description downloads per scan.
const MAX_DESCRIPTIONS: usize = 64;

/// UDP socket bound to `ip` that also *sends multicast* out of that
/// interface. Without `IP_MULTICAST_IF` the OS picks the interface from the
/// routing table, which with a VPN as default route is the tunnel, not the LAN.
fn bind_for_multicast(ip: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    if !ip.is_unspecified() {
        socket.set_multicast_if_v4(&ip)?;
    }
    socket.set_multicast_ttl_v4(2)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(IpAddr::V4(ip), 0).into())?;
    UdpSocket::from_std(socket.into())
}

/// Interesting headers of an SSDP answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsdpResponse {
    pub search_target: String,
    pub server: Option<String>,
    pub usn: Option<String>,
    pub location: Option<String>,
}

/// Parse an `HTTP/1.1 200 OK` SSDP answer (headers are case-insensitive).
pub fn parse_response(text: &str) -> Option<SsdpResponse> {
    let mut lines = text.lines();
    let status = lines.next()?;
    if !status.starts_with("HTTP/1.1 200") && !status.starts_with("HTTP/1.0 200") {
        return None;
    }
    let mut st = None;
    let mut server = None;
    let mut usn = None;
    let mut location = None;
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim().to_ascii_uppercase().as_str() {
            "ST" => st = Some(value.to_owned()),
            "SERVER" => server = Some(value.to_owned()),
            "USN" => usn = Some(value.to_owned()),
            "LOCATION" => location = Some(value.to_owned()),
            _ => {}
        }
    }
    Some(SsdpResponse {
        search_target: st?,
        server,
        usn,
        location,
    })
}

/// Send an M-SEARCH for each of `search_targets` from each local address
/// (or 0.0.0.0) to `dest` and collect the answers for `window`.
async fn collect_answers(
    dest: SocketAddr,
    local_ipv4: &[Ipv4Addr],
    search_targets: &[&str],
    window: Duration,
) -> Vec<(Ipv4Addr, SsdpResponse)> {
    let binds: Vec<Ipv4Addr> = if local_ipv4.is_empty() {
        vec![Ipv4Addr::UNSPECIFIED]
    } else {
        local_ipv4.to_vec()
    };
    let mut sockets = Vec::new();
    for ip in binds {
        let Ok(socket) = bind_for_multicast(ip) else {
            continue;
        };
        let mut sent = false;
        for st in search_targets {
            sent |= socket.send_to(m_search(st).as_bytes(), dest).await.is_ok();
        }
        if sent {
            sockets.push(socket);
        }
    }

    let deadline = tokio::time::Instant::now() + window;
    let receivers = sockets.iter().map(|socket| async {
        let mut found = Vec::new();
        let mut buf = vec![0u8; 2048];
        while found.len() < MAX_ANSWERS {
            let received = match tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await
            {
                Err(_) => break,
                Ok(received) => received,
            };
            // Windows reports an ICMP "unreachable" for something sent
            // earlier as an error of this socket: keep listening.
            let Ok((len, from)) = received else {
                tokio::time::sleep(ERROR_PAUSE).await;
                continue;
            };
            if let (IpAddr::V4(ip), Some(resp)) = (
                from.ip(),
                parse_response(&String::from_utf8_lossy(&buf[..len])),
            ) {
                found.push((ip, resp));
            }
        }
        found
    });
    futures::future::join_all(receivers)
        .await
        .into_iter()
        .flatten()
        .collect()
}

/// Devices answering one of `search_targets`: their IP and `LOCATION` URL
/// (description document), deduplicated, in order of arrival.
pub async fn search_locations(
    dest: SocketAddr,
    local_ipv4: &[Ipv4Addr],
    search_targets: &[&str],
    window: Duration,
) -> Vec<(Ipv4Addr, String)> {
    let mut locations: Vec<(Ipv4Addr, String)> = Vec::new();
    for (ip, resp) in collect_answers(dest, local_ipv4, search_targets, window).await {
        if let Some(location) = resp.location
            && !locations.iter().any(|(i, l)| *i == ip && *l == location)
        {
            locations.push((ip, location));
        }
    }
    locations
}

/// Send an M-SEARCH from each local address (or 0.0.0.0) to `dest` and
/// collect answers for `window`.
pub async fn search(
    dest: SocketAddr,
    local_ipv4: &[Ipv4Addr],
    window: Duration,
) -> Vec<SourceRecord> {
    let mut seen = HashSet::new();
    let mut records = Vec::new();
    let mut locations: Vec<(Ipv4Addr, String)> = Vec::new();
    for (ip, resp) in collect_answers(dest, local_ipv4, &[ST_ALL], window).await {
        if let Some(location) = &resp.location
            && !locations.iter().any(|(i, l)| *i == ip && l == location)
        {
            locations.push((ip, location.clone()));
        }
        if !seen.insert((ip, resp.search_target.clone())) {
            continue;
        }
        // "upnp:rootdevice" and uuids say nothing about the device type.
        if resp.search_target == "upnp:rootdevice" || resp.search_target.starts_with("uuid:") {
            records.push(SourceRecord {
                ip: Some(ip),
                ..Default::default()
            });
            continue;
        }
        records.push(SourceRecord {
            ip: Some(ip),
            names: Vec::new(),
            services: vec![HostService {
                source: DiscoverySource::Ssdp,
                name: resp.search_target,
                detail: resp.server,
            }],
            mac: None,
        });
    }
    records.extend(describe_devices(locations).await);
    records
}

/// Fetch UPnP descriptions (friendly name, model) for the collected
/// `LOCATION` URLs. Only URLs pointing back to the answering IP are used.
async fn describe_devices(locations: Vec<(Ipv4Addr, String)>) -> Vec<SourceRecord> {
    let fetches = locations
        .into_iter()
        .filter_map(|(ip, location)| {
            let (addr, path) = upnp::parse_location(&location, ip)?;
            Some(async move { (ip, upnp::fetch(addr, &path, DESCRIPTION_TIMEOUT).await) })
        })
        .take(MAX_DESCRIPTIONS);
    futures::future::join_all(fetches)
        .await
        .into_iter()
        .filter_map(|(ip, device)| {
            let device = device?;
            Some(SourceRecord {
                ip: Some(ip),
                names: device.friendly_name.iter().cloned().collect(),
                services: device
                    .model_summary()
                    .map(|model| HostService {
                        source: DiscoverySource::Ssdp,
                        name: "upnp:device".to_owned(),
                        detail: Some(model),
                    })
                    .into_iter()
                    .collect(),
                mac: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSWER: &str = "HTTP/1.1 200 OK\r\n\
        CACHE-CONTROL: max-age=1800\r\n\
        Location: http://192.168.1.1:1900/igd.xml\r\n\
        server: Linux/5.4 UPnP/1.0 MiniUPnPd/2.2\r\n\
        ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
        USN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

    #[test]
    fn m_search_is_well_formed() {
        let req = m_search(ST_ALL);
        assert!(req.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(req.contains("MAN: \"ssdp:discover\"\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
    }

    #[test]
    fn parses_answer_headers_case_insensitively() {
        let r = parse_response(ANSWER).unwrap();
        assert_eq!(
            r.search_target,
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
        );
        assert_eq!(
            r.server.as_deref(),
            Some("Linux/5.4 UPnP/1.0 MiniUPnPd/2.2")
        );
        assert_eq!(
            r.location.as_deref(),
            Some("http://192.168.1.1:1900/igd.xml")
        );
    }

    #[test]
    fn ignores_non_answers() {
        assert!(parse_response("NOTIFY * HTTP/1.1\r\nNT: x\r\n\r\n").is_none());
        assert!(parse_response("HTTP/1.1 200 OK\r\nSERVER: x\r\n\r\n").is_none());
        assert!(parse_response("").is_none());
    }

    #[tokio::test]
    async fn searches_a_local_mock_device() {
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = device.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            if let Ok((len, peer)) = device.recv_from(&mut buf).await {
                assert!(String::from_utf8_lossy(&buf[..len]).starts_with("M-SEARCH"));
                let _ = device.send_to(ANSWER.as_bytes(), peer).await;
                let _ = device.send_to(ANSWER.as_bytes(), peer).await; // duplicate
            }
        });
        let records = search(addr, &[Ipv4Addr::LOCALHOST], Duration::from_millis(500)).await;
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].ip, Some(Ipv4Addr::LOCALHOST));
        assert_eq!(
            records[0].services[0].detail.as_deref(),
            Some("Linux/5.4 UPnP/1.0 MiniUPnPd/2.2")
        );
    }

    /// Windows reports the closed port as a socket error; that must not end
    /// the search (other devices may still answer).
    #[tokio::test]
    async fn keeps_listening_after_an_unreachable_answer() {
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let start = std::time::Instant::now();
        let window = Duration::from_millis(300);
        let found = collect_answers(addr, &[Ipv4Addr::LOCALHOST], &[ST_ALL], window).await;
        assert!(found.is_empty());
        assert!(start.elapsed() >= Duration::from_millis(250));
    }

    #[tokio::test]
    async fn returns_locations_of_matching_devices() {
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = device.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            // One answer per M-SEARCH (two search targets), same LOCATION.
            for _ in 0..2 {
                if let Ok((len, peer)) = device.recv_from(&mut buf).await {
                    let req = String::from_utf8_lossy(&buf[..len]).to_string();
                    assert!(req.contains("InternetGatewayDevice"), "{req}");
                    let _ = device.send_to(ANSWER.as_bytes(), peer).await;
                }
            }
        });
        let found = search_locations(
            addr,
            &[Ipv4Addr::LOCALHOST],
            &[
                "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
            ],
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(
            found,
            vec![(
                Ipv4Addr::LOCALHOST,
                "http://192.168.1.1:1900/igd.xml".to_owned()
            )]
        );
    }
}
