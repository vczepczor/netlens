//! Smaller UDP protocols: NetBIOS-NS, SSDP, SIP, NAT-PMP, STUN, memcached,
//! CoAP and QUIC. Each request is a single, read-only question.

use super::{UdpReply, one_line};
use crate::discovery::{netbios, ssdp};
use crate::portscan::rules::{RULES, RuleSource};

/// Product and version from a `Server:`-style header (`MiniUPnPd/2.1`),
/// with the same rules as HTTP servers.
fn server_header(reply: &mut UdpReply, value: &str) {
    if let Some(info) = RULES.identify(RuleSource::HttpServer, value) {
        reply.product = info.product;
        reply.version = info.version;
    }
    reply.banner = Some(value.to_owned());
}

// ---- NetBIOS name service (RFC 1002): node status -------------------------

pub fn netbios_request(id: u16) -> Vec<u8> {
    netbios::build_request(id)
}

pub fn parse_netbios(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    let Some(status) = netbios::parse_response(answer, id) else {
        return false;
    };
    if let Some(name) = status.name {
        reply.banner = Some(name.clone());
        reply.info.fact("netbios.name", name);
    }
    if let Some(group) = status.workgroup {
        reply.info.fact("netbios.workgroup", group);
    }
    true
}

// ---- SSDP (UPnP discovery), sent to one device instead of multicast ------

const SSDP_ROOT: &str = "upnp:rootdevice";

pub fn ssdp_request(_id: u16) -> Vec<u8> {
    ssdp::m_search(SSDP_ROOT).into_bytes()
}

pub fn parse_ssdp(answer: &[u8], _id: u16, reply: &mut UdpReply) -> bool {
    let Ok(text) = std::str::from_utf8(answer) else {
        return false;
    };
    let Some(response) = ssdp::parse_response(text) else {
        return false;
    };
    if let Some(server) = &response.server {
        server_header(reply, &one_line(server.as_bytes(), 120));
        reply
            .info
            .fact("ssdp.server", one_line(server.as_bytes(), 120));
    }
    if let Some(location) = &response.location {
        reply
            .info
            .fact("ssdp.location", one_line(location.as_bytes(), 120));
    }
    true
}

// ---- SIP (RFC 3261): OPTIONS asks what the endpoint supports -------------

fn sip_call_id(id: u16) -> String {
    format!("{id:04x}-netscope")
}

pub fn sip_request(id: u16) -> Vec<u8> {
    let call = sip_call_id(id);
    format!(
        "OPTIONS sip:probe@netscope.invalid SIP/2.0\r\n\
         Via: SIP/2.0/UDP netscope.invalid;branch=z9hG4bK{call};rport\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:probe@netscope.invalid>;tag={id:04x}\r\n\
         To: <sip:probe@netscope.invalid>\r\n\
         Call-ID: {call}\r\n\
         CSeq: 1 OPTIONS\r\n\
         Accept: application/sdp\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

pub fn parse_sip(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    let text = String::from_utf8_lossy(answer);
    let mut lines = text.lines();
    let Some(status) = lines.next().filter(|l| l.starts_with("SIP/2.0 ")) else {
        return false;
    };
    let mut ours = false;
    let mut server = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "call-id" | "i" => ours = value == sip_call_id(id),
            "server" | "user-agent" if server.is_none() => {
                server = Some(one_line(value.as_bytes(), 120));
            }
            _ => {}
        }
    }
    if !ours {
        return false;
    }
    reply
        .info
        .fact("sip.status", one_line(status.as_bytes(), 60));
    match server {
        Some(server) => server_header(reply, &server),
        None => reply.banner = Some(one_line(status.as_bytes(), 60)),
    }
    true
}

// ---- NAT-PMP (RFC 6886): the public address request ----------------------

pub fn natpmp_request(_id: u16) -> Vec<u8> {
    vec![0, 0] // version 0, opcode 0
}

/// The answer is checked but the public address is not kept: it is
/// not needed to assess the risk.
pub fn parse_natpmp(answer: &[u8], _id: u16, reply: &mut UdpReply) -> bool {
    if answer.len() < 8 || answer[0] != 0 || answer[1] != 128 {
        return false;
    }
    let result = u16::from_be_bytes([answer[2], answer[3]]);
    let shown = match result {
        0 => "success".to_owned(),
        2 => "not authorized".to_owned(),
        3 => "network failure".to_owned(),
        other => format!("code {other}"),
    };
    reply.info.fact("natpmp.result", shown);
    reply.banner = Some("NAT-PMP".to_owned());
    true
}

// ---- STUN (RFC 8489): binding request ------------------------------------

const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const STUN_SOFTWARE: u16 = 0x8022;

fn stun_transaction(id: u16) -> [u8; 12] {
    let mut transaction = *b"..NetScope..";
    transaction[..2].copy_from_slice(&id.to_be_bytes());
    transaction
}

pub fn stun_request(id: u16) -> Vec<u8> {
    let mut packet = vec![0x00, 0x01, 0x00, 0x00];
    packet.extend_from_slice(&STUN_COOKIE);
    packet.extend_from_slice(&stun_transaction(id));
    packet
}

pub fn parse_stun(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    if answer.len() < 20
        || !matches!(answer[..2], [0x01, 0x01] | [0x01, 0x11])
        || answer[4..8] != STUN_COOKIE
        || answer[8..20] != stun_transaction(id)
    {
        return false;
    }
    let length = usize::from(u16::from_be_bytes([answer[2], answer[3]]));
    let mut attributes = &answer[20..answer.len().min(20 + length)];
    while attributes.len() >= 4 {
        let kind = u16::from_be_bytes([attributes[0], attributes[1]]);
        let len = usize::from(u16::from_be_bytes([attributes[2], attributes[3]]));
        let Some(value) = attributes.get(4..4 + len) else {
            break;
        };
        if kind == STUN_SOFTWARE {
            let software = one_line(value, 120);
            reply.info.fact("stun.software", software.clone());
            server_header(reply, &software);
        }
        // Attributes are padded to 4 bytes.
        let next = (4 + len).next_multiple_of(4);
        attributes = attributes.get(next..).unwrap_or_default();
    }
    if reply.banner.is_none() {
        reply.banner = Some("STUN".to_owned());
    }
    true
}

// ---- memcached over UDP: the `version` command ---------------------------

pub fn memcached_request(id: u16) -> Vec<u8> {
    // Frame header: request id, sequence 0, 1 datagram, reserved.
    let mut packet = id.to_be_bytes().to_vec();
    packet.extend_from_slice(&[0, 0, 0, 1, 0, 0]);
    packet.extend_from_slice(b"version\r\n");
    packet
}

pub fn parse_memcached(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    if answer.len() < 8 || answer[..2] != id.to_be_bytes() {
        return false;
    }
    let Some(version) = answer[8..].strip_prefix(b"VERSION ") else {
        return false;
    };
    let version = one_line(version, 40);
    reply.product = Some("memcached".to_owned());
    reply.version = Some(version.clone()).filter(|v| !v.is_empty());
    reply.banner = Some(format!("VERSION {version}"));
    true
}

// ---- CoAP (RFC 7252): GET /.well-known/core (RFC 6690) -------------------

pub fn coap_request(id: u16) -> Vec<u8> {
    let mut packet = vec![0x40, 0x01]; // version 1, confirmable, no token; GET
    packet.extend_from_slice(&id.to_be_bytes());
    packet.push(0xbb); // option 11 (Uri-Path), length 11
    packet.extend_from_slice(b".well-known");
    packet.push(0x04); // same option again, length 4
    packet.extend_from_slice(b"core");
    packet
}

pub fn parse_coap(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    // Version 1 and an acknowledgement or reset of our message id.
    if answer.len() < 4 || answer[0] >> 6 != 1 || answer[2..4] != id.to_be_bytes() {
        return false;
    }
    let kind = (answer[0] >> 4) & 0x03;
    if kind != 2 && kind != 3 {
        return false;
    }
    let code = answer[1];
    reply
        .info
        .fact("coap.code", format!("{}.{:02}", code >> 5, code & 0x1f));
    if let Some(marker) = answer.iter().position(|b| *b == 0xff) {
        let resources = one_line(&answer[marker + 1..], 200);
        if !resources.is_empty() {
            reply.info.fact("coap.resources", resources);
        }
    }
    reply.banner = Some("CoAP".to_owned());
    true
}

// ---- QUIC (RFC 9000): an unknown version asks for version negotiation ---

/// A reserved version (RFC 9000 §15) that servers never support.
const QUIC_PROBE_VERSION: [u8; 4] = [0x1a, 0x2a, 0x3a, 0x4a];
/// Servers ignore smaller first datagrams (RFC 9000 §14.1).
const QUIC_MIN_DATAGRAM: usize = 1200;

fn quic_ids(id: u16) -> ([u8; 8], [u8; 8]) {
    let mut destination = *b"NScopeDC";
    let mut source = *b"NScopeSC";
    destination[..2].copy_from_slice(&id.to_be_bytes());
    source[..2].copy_from_slice(&id.to_be_bytes());
    (destination, source)
}

pub fn quic_request(id: u16) -> Vec<u8> {
    let (destination, source) = quic_ids(id);
    let mut packet = vec![0xc0]; // long header
    packet.extend_from_slice(&QUIC_PROBE_VERSION);
    packet.push(8);
    packet.extend_from_slice(&destination);
    packet.push(8);
    packet.extend_from_slice(&source);
    packet.resize(QUIC_MIN_DATAGRAM, 0);
    packet
}

pub fn parse_quic(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    // Version negotiation: long header, version 0, connection ids swapped.
    let (destination, source) = quic_ids(id);
    if answer.len() < 7 || answer[0] & 0x80 == 0 || answer[1..5] != [0; 4] {
        return false;
    }
    let mut at = 5;
    let mut ids = [&[][..], &[][..]];
    for slot in &mut ids {
        let Some(&len) = answer.get(at) else {
            return false;
        };
        let Some(value) = answer.get(at + 1..at + 1 + usize::from(len)) else {
            return false;
        };
        *slot = value;
        at += 1 + usize::from(len);
    }
    if ids[0] != source || ids[1] != destination {
        return false;
    }
    let versions: Vec<String> = answer[at..]
        .as_chunks::<4>()
        .0
        .iter()
        .take(8)
        .map(|v| match v {
            [0, 0, 0, 1] => "1".to_owned(),
            [0x6b, 0x33, 0x43, 0xcf] => "2".to_owned(),
            [0xff, 0, 0, draft] => format!("draft-{draft}"),
            _ => format!(
                "0x{}",
                v.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
        })
        .collect();
    if !versions.is_empty() {
        reply.info.fact("quic.versions", versions.join(", "));
    }
    reply.banner = Some("QUIC".to_owned());
    true
}
