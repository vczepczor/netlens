//! DNS (RFC 1035) and unicast mDNS (RFC 6762 §6.7 "legacy unicast")
//! queries, built and parsed with hickory-proto.

use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, RecordType};

use super::{UdpReply, one_line};

/// Name resolved to test recursion: reserved for documentation (RFC 2606),
/// answered by every public resolver.
const RECURSION_NAME: &str = "example.com.";
/// mDNS service enumeration (RFC 6763 §9).
const MDNS_SERVICES: &str = "_services._dns-sd._udp.local.";
/// Services listed at most for one host.
const MAX_MDNS_SERVICES: usize = 12;

fn query(id: u16, name: &str, kind: RecordType, class: DNSClass, recursion: bool) -> Vec<u8> {
    let Ok(name) = Name::from_ascii(name) else {
        return Vec::new();
    };
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = recursion;
    let mut question = Query::query(name, kind);
    question.set_query_class(class);
    message.add_query(question);
    message.to_vec().unwrap_or_default()
}

/// A DNS answer to request `id`.
fn response(answer: &[u8], id: u16) -> Option<Message> {
    let message = Message::from_vec(answer).ok()?;
    (message.metadata.id == id && message.metadata.message_type == MessageType::Response)
        .then_some(message)
}

/// `example.com A` with recursion desired.
pub fn recursion_query(id: u16) -> Vec<u8> {
    query(id, RECURSION_NAME, RecordType::A, DNSClass::IN, true)
}

/// Any DNS answer means a DNS server; it resolved the name for us when
/// it offers recursion and returned an address.
pub fn parse_recursion(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    let Some(message) = response(answer, id) else {
        return false;
    };
    let resolved = message.metadata.recursion_available
        && message.metadata.response_code == ResponseCode::NoError
        && message
            .answers
            .iter()
            .any(|r| matches!(r.data, RData::A(_) | RData::CNAME(_)));
    reply.info.dns_recursion = Some(resolved);
    reply
        .info
        .fact("dns.recursion", if resolved { "yes" } else { "no" });
    true
}

/// `version.bind CH TXT`: many servers name their software and version.
pub fn version_query(id: u16) -> Vec<u8> {
    query(id, "version.bind.", RecordType::TXT, DNSClass::CH, false)
}

pub fn parse_version(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    let Some(message) = response(answer, id) else {
        return false;
    };
    let text = message.answers.iter().find_map(|r| match &r.data {
        RData::TXT(txt) => txt.txt_data.first().map(|t| one_line(t, 80)),
        _ => None,
    });
    let Some(text) = text.filter(|t| !t.is_empty()) else {
        // Refused or hidden: still an answer, nothing to add.
        return true;
    };
    if let Some((product, version)) = identify_version(&text) {
        reply.product = Some(product.to_owned());
        reply.version = version;
    }
    reply.info.fact("dns.version", text.clone());
    reply.banner = Some(text);
    true
}

/// Product and version from a `version.bind` text.
fn identify_version(text: &str) -> Option<(&'static str, Option<String>)> {
    let lower = text.to_ascii_lowercase();
    let number = |rest: &str| {
        let version: String = rest
            .trim_start_matches([' ', '-', 'v'])
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.')
            .collect();
        (version.starts_with(|c: char| c.is_ascii_digit())).then_some(version)
    };
    if let Some(rest) = lower.strip_prefix("dnsmasq") {
        return Some(("dnsmasq", number(rest)));
    }
    if let Some(rest) = lower.strip_prefix("unbound") {
        return Some(("Unbound", number(rest)));
    }
    if let Some(rest) = lower.strip_prefix("powerdns recursor") {
        return Some(("PowerDNS Recursor", number(rest)));
    }
    if let Some(rest) = lower.strip_prefix("knot resolver") {
        return Some(("Knot Resolver", number(rest)));
    }
    // BIND answers with the bare version, e.g. `9.18.24-1-Debian`.
    let bare: String = text
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if bare.starts_with("9.") && bare.matches('.').count() == 2 {
        return Some(("BIND", Some(bare)));
    }
    None
}

/// Unicast mDNS question for the list of advertised services.
pub fn mdns_query(id: u16) -> Vec<u8> {
    query(id, MDNS_SERVICES, RecordType::PTR, DNSClass::IN, false)
}

pub fn parse_mdns(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    let Some(message) = response(answer, id) else {
        return false;
    };
    let services = message
        .answers
        .iter()
        .chain(&message.additionals)
        .filter_map(|r| match &r.data {
            RData::PTR(ptr) => Some(ptr.0.to_ascii()),
            _ => None,
        })
        .map(|name| one_line(name.trim_end_matches('.').as_bytes(), 80))
        .take(MAX_MDNS_SERVICES);
    for service in services {
        reply.info.fact("mdns.service", service);
    }
    true
}

#[cfg(test)]
pub(super) mod test_answers {
    use std::net::Ipv4Addr;

    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::{A, PTR, TXT};

    use super::*;

    /// A DNS answer to `request` (a query built above).
    pub fn answer(request: &[u8], recursion: bool, records: Vec<(RecordType, RData)>) -> Vec<u8> {
        let request = Message::from_vec(request).unwrap();
        let mut message = Message::response(request.metadata.id, OpCode::Query);
        message.metadata.recursion_available = recursion;
        message.queries = request.queries.clone();
        let name = request.queries[0].name().clone();
        for (_, data) in records {
            message
                .answers
                .push(Record::from_rdata(name.clone(), 60, data));
        }
        message.to_vec().unwrap()
    }

    pub fn a() -> (RecordType, RData) {
        (RecordType::A, RData::A(A(Ipv4Addr::new(93, 184, 215, 14))))
    }

    pub fn txt(text: &str) -> (RecordType, RData) {
        (
            RecordType::TXT,
            RData::TXT(TXT::try_from(text.to_owned()).unwrap()),
        )
    }

    pub fn ptr(name: &str) -> (RecordType, RData) {
        (
            RecordType::PTR,
            RData::PTR(PTR(Name::from_ascii(name).unwrap())),
        )
    }

    pub fn refused(request: &[u8]) -> Vec<u8> {
        let request = Message::from_vec(request).unwrap();
        Message::error_msg(request.metadata.id, OpCode::Query, ResponseCode::Refused)
            .to_vec()
            .unwrap()
    }
}
