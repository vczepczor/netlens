//! UPnP device description: the friendly name and model of a device, read
//! from the XML at the SSDP `LOCATION` URL.
//!
//! Safety: only plain `http://` URLs whose host is the **same IPv4 address**
//! that sent the SSDP answer are fetched, so a device cannot make NetScope
//! connect anywhere else. One small GET with a short timeout and size limit.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Largest description document we read.
const MAX_BODY: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpnpDevice {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
}

impl UpnpDevice {
    /// "Sony KE-65XH9096" style summary.
    pub fn model_summary(&self) -> Option<String> {
        let parts: Vec<&str> = [
            self.manufacturer.as_deref(),
            self.model_name.as_deref(),
            self.model_number.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

/// Parse `http://<ip>:<port>/<path>` if `<ip>` equals `expected_ip`.
pub fn parse_location(location: &str, expected_ip: Ipv4Addr) -> Option<(SocketAddr, String)> {
    let rest = location.trim().strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (authority, 80),
    };
    let ip: Ipv4Addr = host.parse().ok()?;
    if ip != expected_ip || path.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    Some((SocketAddr::new(ip.into(), port), path.to_owned()))
}

/// Read device fields from a UPnP description document.
pub fn parse_description(xml: &str) -> Option<UpnpDevice> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    // The root device comes first; embedded devices follow it.
    let device = doc
        .descendants()
        .find(|n| n.tag_name().name() == "device")?;
    let field = |name: &str| {
        device
            .children()
            .find(|n| n.tag_name().name() == name)
            .and_then(|n| n.text())
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
    };
    let parsed = UpnpDevice {
        friendly_name: field("friendlyName"),
        manufacturer: field("manufacturer"),
        model_name: field("modelName"),
        model_number: field("modelNumber"),
    };
    (parsed != UpnpDevice::default()).then_some(parsed)
}

/// Fetch and parse the description document.
pub async fn fetch(addr: SocketAddr, path: &str, timeout: Duration) -> Option<UpnpDevice> {
    parse_description(&fetch_text(addr, path, timeout).await?)
}

/// GET `path` and return the body of a `2xx` answer.
pub async fn fetch_text(addr: SocketAddr, path: &str, timeout: Duration) -> Option<String> {
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {addr}\r\nUser-Agent: {}\r\nConnection: close\r\n\r\n",
        user_agent()
    );
    let (status, body) = http_exchange(addr, request.as_bytes(), timeout).await?;
    (200..300).contains(&status).then_some(body)
}

/// `User-Agent` of NetScope's UPnP requests.
pub fn user_agent() -> String {
    format!("NetScope/{} UPnP/1.1", env!("CARGO_PKG_VERSION"))
}

/// Send one complete HTTP/1.0 request (`Connection: close`) and return the
/// status code and body of the answer. Reads at most [`MAX_BODY`] bytes;
/// `None` on timeout, connection errors or a malformed answer.
pub async fn http_exchange(
    addr: SocketAddr,
    request: &[u8],
    timeout: Duration,
) -> Option<(u16, String)> {
    let raw = tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream.write_all(request).await.ok()?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while buf.len() < MAX_BODY {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        Some(buf)
    })
    .await
    .ok()??;
    parse_http_response(&String::from_utf8_lossy(&raw))
}

/// Split `HTTP/1.x <code> ...` headers from the body.
fn parse_http_response(text: &str) -> Option<(u16, String)> {
    let (head, body) = text.split_once("\r\n\r\n")?;
    let mut status_line = head.lines().next()?.split_whitespace();
    if !status_line.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let status = status_line.next()?.parse().ok()?;
    Some((status, body.to_owned()))
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    const XML: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Archer C80</friendlyName>
    <manufacturer>TP-Link</manufacturer>
    <modelName>Archer C80</modelName>
    <modelNumber>2.20</modelNumber>
    <deviceList><device><friendlyName>WANDevice</friendlyName></device></deviceList>
  </device>
</root>"#;

    fn ip() -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 1, 1)
    }

    #[test]
    fn parses_locations_only_for_the_answering_ip() {
        assert_eq!(
            parse_location("http://192.168.1.1:1900/igd.xml", ip()),
            Some(("192.168.1.1:1900".parse().unwrap(), "/igd.xml".into()))
        );
        assert_eq!(parse_location("http://192.168.1.1", ip()).unwrap().1, "/");
        // Another host, a name, HTTPS or garbage: refused.
        assert!(parse_location("http://192.168.1.2:80/x.xml", ip()).is_none());
        assert!(parse_location("http://evil.example/x.xml", ip()).is_none());
        assert!(parse_location("https://192.168.1.1/x.xml", ip()).is_none());
        assert!(parse_location("http://192.168.1.1/a b", ip()).is_none());
    }

    #[test]
    fn parses_the_root_device() {
        let d = parse_description(XML).unwrap();
        assert_eq!(d.friendly_name.as_deref(), Some("Archer C80"));
        assert_eq!(
            d.model_summary().as_deref(),
            Some("TP-Link Archer C80 2.20")
        );
        assert!(parse_description("<root/>").is_none());
        assert!(parse_description("not xml").is_none());
    }

    #[tokio::test]
    async fn fetches_from_a_local_http_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n{XML}");
                let _ = s.write_all(response.as_bytes()).await;
            }
        });
        let device = fetch(addr, "/desc.xml", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(device.friendly_name.as_deref(), Some("Archer C80"));
    }

    #[test]
    fn parses_status_and_body() {
        assert_eq!(
            parse_http_response("HTTP/1.1 500 Internal Server Error\r\nX: y\r\n\r\n<fault/>"),
            Some((500, "<fault/>".to_owned()))
        );
        assert!(parse_http_response("SSH-2.0-x\r\n\r\n").is_none());
        assert!(parse_http_response("HTTP/1.1 200 OK").is_none());
    }
}
