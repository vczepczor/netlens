//! SNMPv3 engine discovery (RFC 3414 §4): a request without user name or
//! password that every SNMPv3 agent answers with a Report carrying its
//! engine ID. No community string, no credentials, nothing read.
//!
//! The only exception is [`public_request`], the opt-in check for the default
//! community `public`: it is not part of the probe table and is sent only by
//! the scan step that reads the user's setting.
//!
//! Minimal BER (ASN.1) encoding and decoding written for NetScope.

use super::{UdpReply, one_line};

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT_ID: u8 = 0x06;
const GET_REQUEST: u8 = 0xa0;
const GET_RESPONSE: u8 = 0xa2;
/// `version` field of SNMPv2c messages.
const VERSION_2C: i64 = 1;
const PUBLIC: &[u8] = b"public";
/// sysDescr.0 (1.3.6.1.2.1.1.1.0), a text describing the device.
const SYS_DESCR: &[u8] = &[0x2b, 6, 1, 2, 1, 1, 1, 0];
/// Largest message we accept in answers (RFC 3417 recommends 484+).
const MAX_SIZE: i64 = 65_507;
/// Engine ID bytes shown at most.
const MAX_ENGINE_ID: usize = 32;
/// Characters of sysDescr shown at most.
const MAX_SYS_DESCR: usize = 160;

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = (len as u32).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn integer(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    // Shortest two's complement form.
    let mut start = 0;
    while start < 7
        && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    tlv(INTEGER, &bytes[start..])
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

/// The discovery request: `msgID` and `request-id` are `id`.
pub fn discovery_request(id: u16) -> Vec<u8> {
    let id = i64::from(id);
    let global = sequence(&[
        integer(id),
        integer(MAX_SIZE),
        tlv(OCTET_STRING, &[0x04]), // flags: reportable, no auth, no priv
        integer(3),                 // security model: USM
    ]);
    let usm = sequence(&[
        tlv(OCTET_STRING, &[]), // authoritative engine ID: unknown
        integer(0),
        integer(0),
        tlv(OCTET_STRING, &[]), // user name: none
        tlv(OCTET_STRING, &[]),
        tlv(OCTET_STRING, &[]),
    ]);
    let pdu = tlv(
        GET_REQUEST,
        &[integer(id), integer(0), integer(0), sequence(&[])].concat(),
    );
    let scoped = sequence(&[tlv(OCTET_STRING, &[]), tlv(OCTET_STRING, &[]), pdu]);
    sequence(&[integer(3), global, tlv(OCTET_STRING, &usm), scoped])
}

/// SNMPv2c GET of sysDescr.0 with the community `public`. Read-only.
pub fn public_request(id: u16) -> Vec<u8> {
    let varbind = sequence(&[tlv(OBJECT_ID, SYS_DESCR), tlv(NULL, &[])]);
    let pdu = tlv(
        GET_REQUEST,
        &[
            integer(i64::from(id)),
            integer(0),
            integer(0),
            sequence(&[varbind]),
        ]
        .concat(),
    );
    sequence(&[integer(VERSION_2C), tlv(OCTET_STRING, PUBLIC), pdu])
}

/// `true` only when the agent served the request without an error.
pub fn parse_public(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    parse_get_response(answer, id, reply).is_some()
}

fn parse_get_response(answer: &[u8], id: u16, reply: &mut UdpReply) -> Option<()> {
    let mut message = Ber::new(Ber::new(answer).expect(SEQUENCE)?);
    if message.integer()? != VERSION_2C || message.expect(OCTET_STRING)? != PUBLIC {
        return None;
    }
    let mut pdu = Ber::new(message.expect(GET_RESPONSE)?);
    if pdu.integer()? != i64::from(id) || pdu.integer()? != 0 {
        return None;
    }
    pdu.integer()?; // error-index
    let mut varbind = Ber::new(Ber::new(pdu.expect(SEQUENCE)?).expect(SEQUENCE)?);
    if varbind.expect(OBJECT_ID)? != SYS_DESCR {
        return None;
    }
    // Another type (noSuchObject) still means the community was accepted.
    let (tag, value) = varbind.next()?;
    if tag == OCTET_STRING {
        let text = one_line(value, MAX_SYS_DESCR);
        if !text.is_empty() {
            reply.info.fact("snmp.sysDescr", text);
        }
    }
    reply.info.snmp_public = Some(true);
    Some(())
}

/// Reads BER elements one after another.
pub(super) struct Ber<'a> {
    data: &'a [u8],
}

impl<'a> Ber<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Next element as (tag, content).
    pub(super) fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, rest) = self.data.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return None;
            }
            let len = rest[..count]
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            (len, &rest[count..])
        };
        if rest.len() < len {
            return None;
        }
        self.data = &rest[len..];
        Some((tag, &rest[..len]))
    }

    pub(super) fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (found, content) = self.next()?;
        (found == tag).then_some(content)
    }

    pub(super) fn integer(&mut self) -> Option<i64> {
        let content = self.expect(INTEGER)?;
        if content.is_empty() || content.len() > 8 {
            return None;
        }
        let negative = content[0] & 0x80 != 0;
        let start = if negative { -1i64 } else { 0 };
        Some(
            content
                .iter()
                .fold(start, |acc, b| (acc << 8) | i64::from(*b)),
        )
    }
}

pub fn parse_report(answer: &[u8], id: u16, reply: &mut UdpReply) -> bool {
    parse(answer, id, reply).is_some()
}

fn parse(answer: &[u8], id: u16, reply: &mut UdpReply) -> Option<()> {
    let mut message = Ber::new(Ber::new(answer).expect(SEQUENCE)?);
    if message.integer()? != 3 {
        return None;
    }
    let mut global = Ber::new(message.expect(SEQUENCE)?);
    if global.integer()? != i64::from(id) {
        return None;
    }
    let mut usm = Ber::new(Ber::new(message.expect(OCTET_STRING)?).expect(SEQUENCE)?);
    let engine = usm.expect(OCTET_STRING)?;
    let boots = usm.integer();
    let time = usm.integer();

    if !engine.is_empty() {
        let shown = &engine[..engine.len().min(MAX_ENGINE_ID)];
        let hex: String = shown.iter().map(|b| format!("{b:02x}")).collect();
        reply.info.fact("snmp.engineId", hex);
        if let Some(vendor) = engine_vendor(engine) {
            reply.info.fact("snmp.vendor", vendor);
        }
        if let Some(text) = engine_text(engine) {
            reply.info.fact("snmp.engineText", text);
        }
    }
    if let Some(boots) = boots.filter(|b| *b > 0) {
        reply.info.fact("snmp.engineBoots", boots.to_string());
    }
    if let Some(time) = time.filter(|t| *t > 0) {
        reply.info.fact("snmp.engineTime", time.to_string());
    }
    reply.banner = Some("SNMPv3".to_owned());
    Some(())
}

/// The enterprise number of an RFC 3411 engine ID (first bit set).
pub(super) fn enterprise(engine: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = engine.get(..4)?.try_into().ok()?;
    let value = u32::from_be_bytes(bytes);
    (value & 0x8000_0000 != 0).then_some(value & 0x7fff_ffff)
}

/// Vendors by IANA private enterprise number (only well-known ones).
fn engine_vendor(engine: &[u8]) -> Option<String> {
    let number = enterprise(engine)?;
    let name = match number {
        9 => "Cisco",
        11 => "HP",
        311 => "Microsoft",
        171 => "D-Link",
        674 => "Dell",
        2011 => "Huawei",
        2021 | 8072 => "Net-SNMP",
        2636 => "Juniper",
        4526 => "Netgear",
        6574 => "Synology",
        12356 => "Fortinet",
        14988 => "MikroTik",
        24681 => "QNAP",
        41112 => "Ubiquiti",
        _ => return Some(format!("enterprise {number}")),
    };
    Some(format!("{name} ({number})"))
}

/// Engine IDs in "text" format (5th byte 4) carry readable text.
fn engine_text(engine: &[u8]) -> Option<String> {
    enterprise(engine)?;
    if engine.get(4) != Some(&4) {
        return None;
    }
    let text = one_line(engine.get(5..)?, 27);
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
pub(super) mod test_answers {
    use super::*;

    /// A Report as an agent with `engine` sends it to `request`.
    pub fn report(request: &[u8], engine: &[u8], boots: i64, time: i64) -> Vec<u8> {
        let mut message = Ber::new(Ber::new(request).expect(SEQUENCE).unwrap());
        message.integer().unwrap();
        let mut global = Ber::new(message.expect(SEQUENCE).unwrap());
        let id = global.integer().unwrap();
        let global = sequence(&[
            integer(id),
            integer(MAX_SIZE),
            tlv(OCTET_STRING, &[0x00]),
            integer(3),
        ]);
        let usm = sequence(&[
            tlv(OCTET_STRING, engine),
            integer(boots),
            integer(time),
            tlv(OCTET_STRING, &[]),
            tlv(OCTET_STRING, &[]),
            tlv(OCTET_STRING, &[]),
        ]);
        // usmStatsUnknownEngineIDs.0 = 1
        let oid = tlv(0x06, &[0x2b, 6, 1, 6, 3, 15, 1, 1, 4, 0]);
        let varbind = sequence(&[oid, tlv(0x41, &[1])]);
        let pdu = tlv(
            0xa8,
            &[integer(id), integer(0), integer(0), sequence(&[varbind])].concat(),
        );
        let scoped = sequence(&[tlv(OCTET_STRING, engine), tlv(OCTET_STRING, &[]), pdu]);
        sequence(&[integer(3), global, tlv(OCTET_STRING, &usm), scoped])
    }

    /// The answer of an agent that accepts `request`'s community.
    pub fn get_response(request: &[u8], error: i64, value: Vec<u8>) -> Vec<u8> {
        let mut message = Ber::new(Ber::new(request).expect(SEQUENCE).unwrap());
        let version = message.integer().unwrap();
        let community = message.expect(OCTET_STRING).unwrap();
        let id = Ber::new(message.expect(GET_REQUEST).unwrap())
            .integer()
            .unwrap();
        let varbind = sequence(&[tlv(OBJECT_ID, SYS_DESCR), value]);
        let pdu = tlv(
            GET_RESPONSE,
            &[
                integer(id),
                integer(error),
                integer(0),
                sequence(&[varbind]),
            ]
            .concat(),
        );
        sequence(&[integer(version), tlv(OCTET_STRING, community), pdu])
    }

    pub fn encode_integer(value: i64) -> Vec<u8> {
        integer(value)
    }

    pub fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        tlv(tag, content)
    }
}
