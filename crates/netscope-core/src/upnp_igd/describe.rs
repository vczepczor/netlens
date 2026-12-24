//! The router's UPnP description: which WAN connection services it offers
//! and where their control URLs are.
//!
//! Safety: like the description URL, the control URL must point to the
//! **same IPv4 address** that answered the SSDP search, so a device cannot
//! make NetScope send requests anywhere else.

use std::net::SocketAddr;

use crate::discovery::upnp;

/// WAN connection services that list port mappings, most capable first.
pub const WAN_SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

/// WAN connection services asked at most (one per internet connection).
const MAX_CONNECTIONS: usize = 4;

/// One WAN connection service of the router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanConnection {
    /// One of [`WAN_SERVICES`] (our constant, never text from the device).
    pub service_type: &'static str,
    /// Address and path of the service's control URL.
    pub control: (SocketAddr, String),
}

/// What NetScope needs from the router's description document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgdDescription {
    pub name: Option<String>,
    pub model: Option<String>,
    /// Every WAN connection, at least one. Routers often describe both an
    /// IP and a PPP connection but use only one of them, and the mappings
    /// are listed only under that one.
    pub connections: Vec<WanConnection>,
}

/// Find the WAN connection services in a description fetched from
/// `description_addr`. `None` when the device offers none (not a router)
/// or their control URLs point elsewhere.
pub fn parse_igd(xml: &str, description_addr: SocketAddr) -> Option<IgdDescription> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let child_text = |node: roxmltree::Node, name: &str| {
        node.children()
            .find(|n| n.tag_name().name() == name)
            .and_then(|n| n.text())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
    };

    let services: Vec<(String, String)> = doc
        .descendants()
        .filter(|n| n.tag_name().name() == "service")
        .filter_map(|n| Some((child_text(n, "serviceType")?, child_text(n, "controlURL")?)))
        .collect();
    let url_base = doc
        .root_element()
        .children()
        .find(|n| n.tag_name().name() == "URLBase")
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|t| !t.is_empty());
    let mut connections: Vec<WanConnection> = Vec::new();
    for wanted in WAN_SERVICES {
        for (_, url) in services.iter().filter(|(t, _)| t == wanted) {
            let Some(control) = resolve_control_url(url, url_base, description_addr) else {
                continue;
            };
            let connection = WanConnection {
                service_type: wanted,
                control,
            };
            if connections.len() < MAX_CONNECTIONS && !connections.contains(&connection) {
                connections.push(connection);
            }
        }
    }
    if connections.is_empty() {
        return None;
    }

    let device = upnp::parse_description(xml);
    Some(IgdDescription {
        name: device.as_ref().and_then(|d| d.friendly_name.clone()),
        model: device.as_ref().and_then(|d| d.model_summary()),
        connections,
    })
}

/// Resolve a control URL: absolute (`http://ip:port/path`), or relative to
/// `URLBase` or else to the description's host and port. Every form must
/// stay on the description's IP address.
pub fn resolve_control_url(
    control_url: &str,
    url_base: Option<&str>,
    description_addr: SocketAddr,
) -> Option<(SocketAddr, String)> {
    let std::net::IpAddr::V4(ip) = description_addr.ip() else {
        return None;
    };
    if control_url.starts_with("http://") || control_url.contains("://") {
        return upnp::parse_location(control_url, ip);
    }
    let base_addr = match url_base {
        Some(base) => upnp::parse_location(base, ip)?.0,
        None => description_addr,
    };
    let path = if control_url.starts_with('/') {
        control_url.to_owned()
    } else {
        format!("/{control_url}")
    };
    if path.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    Some((base_addr, path))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const IGD_XML: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Archer C80</friendlyName>
    <manufacturer>TP-Link</manufacturer>
    <modelName>Archer C80</modelName>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
                <controlURL>/ctl/PPPConn</controlURL>
              </service>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/ctl/IPConn</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>"#;

    fn addr() -> SocketAddr {
        "192.168.1.1:1900".parse().unwrap()
    }

    #[test]
    fn finds_all_wan_services_in_nested_devices() {
        let igd = parse_igd(IGD_XML, addr()).unwrap();
        let connection = |service_type, path: &str| WanConnection {
            service_type,
            control: (addr(), path.to_owned()),
        };
        assert_eq!(
            igd.connections,
            [
                connection(
                    "urn:schemas-upnp-org:service:WANIPConnection:1",
                    "/ctl/IPConn"
                ),
                connection(
                    "urn:schemas-upnp-org:service:WANPPPConnection:1",
                    "/ctl/PPPConn"
                ),
            ]
        );
        assert_eq!(igd.name.as_deref(), Some("Archer C80"));
        assert_eq!(igd.model.as_deref(), Some("TP-Link Archer C80"));
    }

    #[test]
    fn a_service_controlled_elsewhere_is_left_out() {
        let one = IGD_XML.replace("/ctl/IPConn", "http://192.168.1.99/ctl");
        let igd = parse_igd(&one, addr()).unwrap();
        assert_eq!(igd.connections.len(), 1);
        assert_eq!(igd.connections[0].control.1, "/ctl/PPPConn");
        let both = one.replace("/ctl/PPPConn", "http://192.168.1.99/ctl");
        assert!(parse_igd(&both, addr()).is_none());
    }

    #[test]
    fn a_device_without_wan_service_is_not_a_router() {
        let tv = r#"<root><device><friendlyName>TV</friendlyName>
            <serviceList><service><serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>
            <controlURL>/rc</controlURL></service></serviceList></device></root>"#;
        assert!(parse_igd(tv, addr()).is_none());
        assert!(parse_igd("not xml", addr()).is_none());
    }

    #[test]
    fn resolves_relative_absolute_and_base_urls() {
        assert_eq!(
            resolve_control_url("ctl/IPConn", None, addr()),
            Some((addr(), "/ctl/IPConn".into()))
        );
        assert_eq!(
            resolve_control_url("http://192.168.1.1:5000/ctl", None, addr()),
            Some(("192.168.1.1:5000".parse().unwrap(), "/ctl".into()))
        );
        assert_eq!(
            resolve_control_url("/ctl", Some("http://192.168.1.1:49152/"), addr()),
            Some(("192.168.1.1:49152".parse().unwrap(), "/ctl".into()))
        );
    }

    #[test]
    fn refuses_control_urls_on_other_hosts() {
        assert!(resolve_control_url("http://192.168.1.99/ctl", None, addr()).is_none());
        assert!(resolve_control_url("http://evil.example/ctl", None, addr()).is_none());
        assert!(resolve_control_url("https://192.168.1.1/ctl", None, addr()).is_none());
        assert!(resolve_control_url("/ctl", Some("http://10.0.0.1/"), addr()).is_none());
        assert!(resolve_control_url("/a b", None, addr()).is_none());
    }
}
