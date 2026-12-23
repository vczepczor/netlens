//! NTP (RFC 5905): a client time request, then a control-mode "read
//! variables" request (the same as `ntpq -c rv`) for the server version.
//! Never `monlist` or other mode 7 requests.

use super::{UdpReply, one_line};

const NTP_PACKET: usize = 48;
/// Control message header (RFC 1305 appendix B / RFC 9327).
const CONTROL_HEADER: usize = 12;

/// Mode 3 client request; the transmit timestamp carries the id so the
/// server's "origin timestamp" proves the answer is ours.
pub fn client_request(id: u16) -> Vec<u8> {
    let mut packet = vec![0u8; NTP_PACKET];
    packet[0] = 0x23; // LI 0, version 4, mode 3 (client)
    packet[40..42].copy_from_slice(&id.to_be_bytes());
    packet[42..48].copy_from_slice(b"NScope");
    packet
}

pub fn parse_server(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    if answer.len() < NTP_PACKET || answer[0] & 0x07 != 4 {
        return false;
    }
    // The origin timestamp echoes our transmit timestamp.
    if answer[24..26] != id.to_be_bytes() || &answer[26..32] != b"NScope" {
        return false;
    }
    let stratum = answer[1];
    let shown = match stratum {
        0 => "0 (kiss-o'-death)".to_owned(),
        16.. => format!("{stratum} (unsynchronized)"),
        _ => stratum.to_string(),
    };
    reply.info.fact("ntp.stratum", shown);
    // A primary server (stratum 1) names its clock source in ASCII.
    if stratum == 1 {
        let raw: Vec<u8> = answer[12..16].iter().copied().filter(|b| *b != 0).collect();
        let source = one_line(&raw, 4);
        if !source.is_empty() {
            reply.info.fact("ntp.reference", source);
        }
    }
    true
}

/// Mode 6 READVAR of the system variables (association 0).
pub fn readvar_request(id: u16) -> Vec<u8> {
    let mut packet = vec![0u8; CONTROL_HEADER];
    packet[0] = 0x16; // LI 0, version 2, mode 6 (control)
    packet[1] = 2; // opcode: read variables
    packet[2..4].copy_from_slice(&id.to_be_bytes());
    packet
}

pub fn parse_readvar(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    if answer.len() < CONTROL_HEADER
        || answer[0] & 0x07 != 6
        || answer[1] & 0x80 == 0
        || answer[1] & 0x1f != 2
        || answer[2..4] != id.to_be_bytes()
    {
        return false;
    }
    if answer[1] & 0x40 != 0 {
        return true; // error response: nothing to read
    }
    let count = usize::from(u16::from_be_bytes([answer[10], answer[11]]));
    let data = &answer[CONTROL_HEADER..];
    let text = String::from_utf8_lossy(&data[..count.min(data.len())]).into_owned();
    if let Some(version) = variable(&text, "version") {
        if let Some((product, number)) = ntpd_version(&version) {
            reply.product = Some(product);
            reply.version = number;
        }
        reply.banner = Some(version.clone());
        reply.info.fact("ntp.version", version);
    }
    if let Some(system) = variable(&text, "system") {
        reply.info.fact("ntp.system", system);
    }
    true
}

/// `name="value"` or `name=value` from a comma-separated variable list.
fn variable(text: &str, name: &str) -> Option<String> {
    text.split(',').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        (key.trim() == name).then(|| one_line(value.trim().trim_matches('"').as_bytes(), 80))
    })
}

/// `ntpd 4.2.8p15@1.3728-o …` → (`ntpd`, `4.2.8p15`); NTPsec likewise.
fn ntpd_version(text: &str) -> Option<(String, Option<String>)> {
    let (product, rest) = if let Some(rest) = text.strip_prefix("ntpsec-") {
        ("NTPsec", rest)
    } else {
        ("ntpd", text.strip_prefix("ntpd ")?)
    };
    let version: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.')
        .collect();
    let version = version
        .starts_with(|c: char| c.is_ascii_digit())
        .then_some(version);
    Some((product.to_owned(), version))
}
