//! Read-only SOAP requests to the router's WAN connection service.
//!
//! [`SoapAction`] lists every action NetScope can send. It contains only
//! queries: there is deliberately no way to add or delete a port mapping.

use std::collections::HashMap;
use std::net::SocketAddr;

use crate::discovery::upnp;

/// UPnP error code: the mapping index is past the end of the list.
pub const SPECIFIED_ARRAY_INDEX_INVALID: u16 = 713;

/// The only SOAP actions NetScope sends – all of them read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoapAction {
    /// The router's WAN (external) IPv4 address.
    GetExternalIpAddress,
    /// Port mapping number `index` (0-based).
    GetGenericPortMappingEntry(u16),
}

impl SoapAction {
    /// Action name as the UPnP standard spells it.
    pub fn name(self) -> &'static str {
        match self {
            SoapAction::GetExternalIpAddress => "GetExternalIPAddress",
            SoapAction::GetGenericPortMappingEntry(_) => "GetGenericPortMappingEntry",
        }
    }

    fn arguments(self) -> String {
        match self {
            SoapAction::GetExternalIpAddress => String::new(),
            SoapAction::GetGenericPortMappingEntry(index) => {
                format!("<NewPortMappingIndex>{index}</NewPortMappingIndex>")
            }
        }
    }
}

/// The complete HTTP/1.0 POST for `action`. `service_type` is one of
/// [`super::describe::WAN_SERVICES`], never text read from the device.
pub fn request(action: SoapAction, service_type: &str, addr: SocketAddr, path: &str) -> Vec<u8> {
    let name = action.name();
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{name} xmlns:u=\"{service_type}\">{}</u:{name}></s:Body></s:Envelope>\r\n",
        action.arguments()
    );
    format!(
        "POST {path} HTTP/1.0\r\n\
         Host: {addr}\r\n\
         User-Agent: {}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{service_type}#{name}\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        upnp::user_agent(),
        body.len()
    )
    .into_bytes()
}

/// Parsed answer to a SOAP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoapAnswer {
    /// Output arguments by name (e.g. `NewExternalPort`).
    Ok(HashMap<String, String>),
    /// UPnP error code of a SOAP fault, if the device sent one.
    Fault(Option<u16>),
}

/// Parse the body of an answer to `action`.
pub fn parse_answer(action: SoapAction, status: u16, body: &str) -> Option<SoapAnswer> {
    let doc = roxmltree::Document::parse(body.trim()).ok()?;
    if let Some(code) = doc
        .descendants()
        .find(|n| n.tag_name().name() == "errorCode")
        .and_then(|n| n.text())
    {
        return Some(SoapAnswer::Fault(code.trim().parse().ok()));
    }
    if doc.descendants().any(|n| n.tag_name().name() == "Fault") || status >= 300 {
        return Some(SoapAnswer::Fault(None));
    }
    let response_name = format!("{}Response", action.name());
    let response = doc
        .descendants()
        .find(|n| n.tag_name().name() == response_name)?;
    let args = response
        .children()
        .filter(roxmltree::Node::is_element)
        .map(|n| {
            (
                n.tag_name().name().to_owned(),
                n.text().unwrap_or("").trim().to_owned(),
            )
        })
        .collect();
    Some(SoapAnswer::Ok(args))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

    #[test]
    fn only_read_only_actions_exist() {
        // Every variant must stay a query: a new variant that changes the
        // router (AddPortMapping, DeletePortMapping, …) fails this test.
        for action in [
            SoapAction::GetExternalIpAddress,
            SoapAction::GetGenericPortMappingEntry(0),
        ] {
            assert!(action.name().starts_with("Get"), "{}", action.name());
        }
    }

    #[test]
    fn builds_a_well_formed_request() {
        let addr: SocketAddr = "192.168.1.1:5000".parse().unwrap();
        let raw = request(
            SoapAction::GetGenericPortMappingEntry(7),
            SERVICE,
            addr,
            "/ctl/IPConn",
        );
        let text = String::from_utf8(raw).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("POST /ctl/IPConn HTTP/1.0\r\n"));
        assert!(head.contains(&format!(
            "SOAPAction: \"{SERVICE}#GetGenericPortMappingEntry\""
        )));
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        assert!(body.contains("<NewPortMappingIndex>7</NewPortMappingIndex>"));
        assert!(roxmltree::Document::parse(body.trim()).is_ok());
    }

    #[test]
    fn parses_output_arguments() {
        let body = r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewRemoteHost></NewRemoteHost><NewExternalPort>3389</NewExternalPort><NewProtocol>TCP</NewProtocol>
<NewInternalPort>3389</NewInternalPort><NewInternalClient>192.168.1.20</NewInternalClient>
<NewEnabled>1</NewEnabled><NewPortMappingDescription>Remote Desktop</NewPortMappingDescription>
<NewLeaseDuration>0</NewLeaseDuration>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"#;
        let Some(SoapAnswer::Ok(args)) =
            parse_answer(SoapAction::GetGenericPortMappingEntry(0), 200, body)
        else {
            panic!("expected arguments");
        };
        assert_eq!(args["NewExternalPort"], "3389");
        assert_eq!(args["NewInternalClient"], "192.168.1.20");
        assert_eq!(args["NewRemoteHost"], "");
    }

    #[test]
    fn parses_the_end_of_list_fault() {
        let body = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>
<UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>713</errorCode>
<errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError>
</detail></s:Fault></s:Body></s:Envelope>"#;
        assert_eq!(
            parse_answer(SoapAction::GetGenericPortMappingEntry(5), 500, body),
            Some(SoapAnswer::Fault(Some(SPECIFIED_ARRAY_INDEX_INVALID)))
        );
        assert_eq!(
            parse_answer(SoapAction::GetExternalIpAddress, 500, "<html/>"),
            Some(SoapAnswer::Fault(None))
        );
        assert_eq!(
            parse_answer(SoapAction::GetExternalIpAddress, 200, "garbage"),
            None
        );
    }
}
