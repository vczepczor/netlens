//! Every probe against answers assembled from the protocol specifications.

use super::dns::test_answers as dns_answers;
use super::snmp::test_answers as snmp_answers;
use super::*;

const ID: u16 = 0x4e53;

fn probe(port: u16) -> &'static UdpProbe {
    probe_for(port).unwrap_or_else(|| panic!("no probe for {port}"))
}

/// Parse `answer` with exchange `step` of the probe on `port`.
fn parse(port: u16, step: usize, answer: &[u8]) -> Option<UdpReply> {
    let mut reply = UdpReply::default();
    ((probe(port).exchanges[step].parse)(answer, ID, &mut reply)).then_some(reply)
}

fn request(port: u16, step: usize) -> Vec<u8> {
    (probe(port).exchanges[step].build)(ID)
}

fn fact<'a>(reply: &'a UdpReply, key: &str) -> Option<&'a str> {
    reply
        .info
        .facts
        .iter()
        .find(|f| f.key == key)
        .map(|f| f.value.as_str())
}

/// The answer must be rejected for another transaction id.
fn rejects_other_id(port: u16, step: usize, answer: &[u8]) {
    let mut reply = UdpReply::default();
    assert!(
        !(probe(port).exchanges[step].parse)(answer, ID ^ 0x0101, &mut reply),
        "port {port} accepted an answer to another request"
    );
}

#[test]
fn table_is_sorted_and_unique() {
    let ports = udp_ports();
    let mut sorted = ports.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(ports, sorted);
    assert!(PROBES.iter().all(|p| !p.exchanges.is_empty()));
    // Requests stay small (no amplification bait), QUIC is padded by spec.
    for p in PROBES {
        for e in p.exchanges {
            let size = (e.build)(ID).len();
            assert!(
                size > 0 && size <= 1200,
                "{} request has {size} bytes",
                p.service
            );
        }
    }
}

#[test]
fn dns_recursion_and_version() {
    let query = request(53, 0);
    let open = dns_answers::answer(&query, true, vec![dns_answers::a()]);
    let reply = parse(53, 0, &open).unwrap();
    assert_eq!(reply.info.dns_recursion, Some(true));
    assert_eq!(fact(&reply, "dns.recursion"), Some("yes"));
    rejects_other_id(53, 0, &open);

    // A server that refuses recursion is still a DNS server.
    let reply = parse(53, 0, &dns_answers::refused(&query)).unwrap();
    assert_eq!(reply.info.dns_recursion, Some(false));
    let no_ra = dns_answers::answer(&query, false, vec![dns_answers::a()]);
    assert_eq!(
        parse(53, 0, &no_ra).unwrap().info.dns_recursion,
        Some(false)
    );

    let version = request(53, 1);
    let cases = [
        ("dnsmasq-2.89", "dnsmasq", Some("2.89")),
        ("unbound 1.17.1", "Unbound", Some("1.17.1")),
        ("9.18.24-1-Debian", "BIND", Some("9.18.24")),
        (
            "PowerDNS Recursor 4.9.2",
            "PowerDNS Recursor",
            Some("4.9.2"),
        ),
    ];
    for (text, product, number) in cases {
        let answer = dns_answers::answer(&version, false, vec![dns_answers::txt(text)]);
        let reply = parse(53, 1, &answer).unwrap();
        assert_eq!(reply.product.as_deref(), Some(product), "{text}");
        assert_eq!(reply.version.as_deref(), number, "{text}");
        assert_eq!(fact(&reply, "dns.version"), Some(text));
    }
    let hidden = dns_answers::answer(
        &version,
        false,
        vec![dns_answers::txt("none of your business")],
    );
    let reply = parse(53, 1, &hidden).unwrap();
    assert_eq!(reply.product, None);
    assert!(
        parse(53, 1, &dns_answers::refused(&version))
            .unwrap()
            .banner
            .is_none()
    );
}

#[test]
fn mdns_lists_services() {
    let query = request(5353, 0);
    let answer = dns_answers::answer(
        &query,
        false,
        vec![
            dns_answers::ptr("_airplay._tcp.local."),
            dns_answers::ptr("_ipp._tcp.local."),
        ],
    );
    let reply = parse(5353, 0, &answer).unwrap();
    let services: Vec<_> = reply
        .info
        .facts
        .iter()
        .filter(|f| f.key == "mdns.service")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(services, ["_airplay._tcp.local", "_ipp._tcp.local"]);
}

fn ntp_answer(request: &[u8], stratum: u8, reference: &[u8; 4]) -> Vec<u8> {
    let mut answer = vec![0u8; 48];
    answer[0] = 0x24; // version 4, mode 4 (server)
    answer[1] = stratum;
    answer[12..16].copy_from_slice(reference);
    answer[24..32].copy_from_slice(&request[40..48]);
    answer
}

fn readvar_answer(request: &[u8], text: &str) -> Vec<u8> {
    let mut answer = vec![0x16, 0x82];
    answer.extend_from_slice(&request[2..4]);
    answer.extend_from_slice(&[0x06, 0x15, 0, 0, 0, 0]);
    answer.extend_from_slice(&(text.len() as u16).to_be_bytes());
    answer.extend_from_slice(text.as_bytes());
    answer
}

#[test]
fn ntp_stratum_and_version() {
    let query = request(123, 0);
    assert_eq!(query[0], 0x23);
    let answer = ntp_answer(&query, 1, b"GPS\0");
    let reply = parse(123, 0, &answer).unwrap();
    assert_eq!(fact(&reply, "ntp.stratum"), Some("1"));
    assert_eq!(fact(&reply, "ntp.reference"), Some("GPS"));
    rejects_other_id(123, 0, &answer);
    // Our own request echoed back is not an answer (mode 3).
    assert!(parse(123, 0, &query).is_none());

    let rv = request(123, 1);
    assert_eq!(rv.len(), 12);
    let answer = readvar_answer(
        &rv,
        "version=\"ntpd 4.2.8p15@1.3728-o Wed Sep 23 11:46:38 UTC 2020 (1)\",\r\nprocessor=\"x86_64\", system=\"Linux/5.10.0\", leap=00",
    );
    let reply = parse(123, 1, &answer).unwrap();
    assert_eq!(reply.product.as_deref(), Some("ntpd"));
    assert_eq!(reply.version.as_deref(), Some("4.2.8p15"));
    assert_eq!(fact(&reply, "ntp.system"), Some("Linux/5.10.0"));
    rejects_other_id(123, 1, &answer);

    let ntpsec = readvar_answer(&rv, "version=\"ntpsec-1.2.2 2023-01-01\"");
    let reply = parse(123, 1, &ntpsec).unwrap();
    assert_eq!(reply.product.as_deref(), Some("NTPsec"));
    assert_eq!(reply.version.as_deref(), Some("1.2.2"));

    // Error bit: a control answer without data.
    let mut error = readvar_answer(&rv, "");
    error[1] |= 0x40;
    assert_eq!(parse(123, 1, &error).unwrap().product, None);
}

#[test]
fn snmp_engine_discovery() {
    let query = request(161, 0);
    // MikroTik (14988), engine ID in MAC format.
    let mut engine = (0x8000_0000u32 | 14988).to_be_bytes().to_vec();
    engine.extend_from_slice(&[3, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let answer = snmp_answers::report(&query, &engine, 7, 86_400);
    let reply = parse(161, 0, &answer).unwrap();
    assert_eq!(fact(&reply, "snmp.vendor"), Some("MikroTik (14988)"));
    assert_eq!(
        fact(&reply, "snmp.engineId"),
        Some("80003a8c03021122334455")
    );
    assert_eq!(fact(&reply, "snmp.engineBoots"), Some("7"));
    assert_eq!(fact(&reply, "snmp.engineTime"), Some("86400"));
    rejects_other_id(161, 0, &answer);

    let mut text = (0x8000_0000u32 | 8072).to_be_bytes().to_vec();
    text.push(4);
    text.extend_from_slice(b"nas-01");
    let reply = parse(161, 0, &snmp_answers::report(&query, &text, 1, 1)).unwrap();
    assert_eq!(fact(&reply, "snmp.vendor"), Some("Net-SNMP (8072)"));
    assert_eq!(fact(&reply, "snmp.engineText"), Some("nas-01"));

    let unknown = (0x8000_0000u32 | 99_999).to_be_bytes();
    let reply = parse(161, 0, &snmp_answers::report(&query, &unknown, 0, 0)).unwrap();
    assert_eq!(fact(&reply, "snmp.vendor"), Some("enterprise 99999"));
    assert_eq!(fact(&reply, "snmp.engineBoots"), None);
}

#[test]
fn ber_integers_and_lengths() {
    use super::snmp::Ber;
    for value in [
        0i64,
        1,
        127,
        128,
        255,
        256,
        65_507,
        -1,
        -128,
        -129,
        i64::from(u16::MAX),
    ] {
        let encoded = snmp_answers::encode_integer(value);
        assert_eq!(Ber::new(&encoded).integer(), Some(value), "{value}");
    }
    let long = snmp_answers::encode_tlv(0x04, &[7; 300]);
    assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
    assert_eq!(Ber::new(&long).expect(0x04).map(<[u8]>::len), Some(300));
    // Length past the end, length of length 0 or > 4.
    assert!(Ber::new(&[0x04, 0x05, 1, 2]).next().is_none());
    assert!(Ber::new(&[0x04, 0x80]).next().is_none());
    assert!(Ber::new(&[0x04, 0x85, 0, 0, 0, 0, 1, 1]).next().is_none());
}

fn netbios_answer(id: u16) -> Vec<u8> {
    let mut answer = id.to_be_bytes().to_vec();
    answer.extend_from_slice(&[0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
    answer.push(32);
    answer.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    answer.push(0);
    answer.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x41, 2]);
    for (name, flags) in [("HOMEPC", 0x04u8), ("WORKGROUP", 0x84)] {
        let mut entry = format!("{name:<15}").into_bytes();
        entry.extend_from_slice(&[0x00, flags, 0x00]);
        answer.extend_from_slice(&entry);
    }
    answer.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    answer
}

#[test]
fn netbios_names() {
    assert_eq!(request(137, 0)[..2], ID.to_be_bytes());
    let answer = netbios_answer(ID);
    let reply = parse(137, 0, &answer).unwrap();
    assert_eq!(fact(&reply, "netbios.name"), Some("HOMEPC"));
    assert_eq!(fact(&reply, "netbios.workgroup"), Some("WORKGROUP"));
    rejects_other_id(137, 0, &answer);
}

#[test]
fn ssdp_server_header() {
    assert!(request(1900, 0).starts_with(b"M-SEARCH * HTTP/1.1\r\n"));
    let answer = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: upnp:rootdevice\r\n\
        USN: uuid:1::upnp:rootdevice\r\nSERVER: Linux/4.4 UPnP/1.0 MiniUPnPd/2.1\r\n\
        LOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
    let reply = parse(1900, 0, answer).unwrap();
    assert_eq!(reply.product.as_deref(), Some("MiniUPnPd"));
    assert_eq!(reply.version.as_deref(), Some("2.1"));
    assert_eq!(
        fact(&reply, "ssdp.location"),
        Some("http://192.168.1.1:5000/rootDesc.xml")
    );
    assert!(parse(1900, 0, b"HTTP/1.1 404 Not Found\r\n\r\n").is_none());
}

#[test]
fn sip_options() {
    let query = String::from_utf8(request(5060, 0)).unwrap();
    assert!(query.starts_with("OPTIONS sip:"));
    let call = query
        .lines()
        .find_map(|l| l.strip_prefix("Call-ID: "))
        .unwrap()
        .to_owned();
    let answer = format!(
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP x\r\nCall-ID: {call}\r\nCSeq: 1 OPTIONS\r\n\
         User-Agent: FRITZ!OS\r\nContent-Length: 0\r\n\r\n"
    );
    let reply = parse(5060, 0, answer.as_bytes()).unwrap();
    assert_eq!(reply.banner.as_deref(), Some("FRITZ!OS"));
    assert_eq!(fact(&reply, "sip.status"), Some("SIP/2.0 200 OK"));
    rejects_other_id(5060, 0, answer.as_bytes());
}

#[test]
fn natpmp_answer() {
    assert_eq!(request(5351, 0), [0, 0]);
    let answer = [0, 128, 0, 0, 0, 0, 0x12, 0x34, 203, 0, 113, 7];
    let reply = parse(5351, 0, &answer).unwrap();
    assert_eq!(fact(&reply, "natpmp.result"), Some("success"));
    // The public address is not kept anywhere.
    assert!(!format!("{reply:?}").contains("203.0.113.7"));
    assert!(parse(5351, 0, &[0, 0, 0, 0, 0, 0, 0, 0]).is_none());
}

#[test]
fn stun_software() {
    let query = request(3478, 0);
    let mut answer = vec![0x01, 0x01];
    let software = b"Coturn-4.6.2 'Gorst'";
    let padded = software.len().next_multiple_of(4);
    answer.extend_from_slice(&((4 + padded) as u16).to_be_bytes());
    answer.extend_from_slice(&query[4..20]);
    answer.extend_from_slice(&[0x80, 0x22]);
    answer.extend_from_slice(&(software.len() as u16).to_be_bytes());
    answer.extend_from_slice(software);
    answer.resize(20 + 4 + padded, 0);
    let reply = parse(3478, 0, &answer).unwrap();
    assert_eq!(fact(&reply, "stun.software"), Some("Coturn-4.6.2 'Gorst'"));
    rejects_other_id(3478, 0, &answer);
}

#[test]
fn memcached_version() {
    let query = request(11211, 0);
    assert!(query.ends_with(b"version\r\n"));
    let mut answer = query[..8].to_vec();
    answer.extend_from_slice(b"VERSION 1.6.21\r\n");
    let reply = parse(11211, 0, &answer).unwrap();
    assert_eq!(reply.product.as_deref(), Some("memcached"));
    assert_eq!(reply.version.as_deref(), Some("1.6.21"));
    rejects_other_id(11211, 0, &answer);
}

#[test]
fn coap_well_known_core() {
    let query = request(5683, 0);
    assert_eq!(&query[..2], &[0x40, 0x01]);
    let mut answer = vec![0x60, 0x45];
    answer.extend_from_slice(&query[2..4]);
    answer.extend_from_slice(&[0xc1, 0x28, 0xff]);
    answer.extend_from_slice(b"</sensors/temp>;rt=\"temperature\"");
    let reply = parse(5683, 0, &answer).unwrap();
    assert_eq!(fact(&reply, "coap.code"), Some("2.05"));
    assert_eq!(
        fact(&reply, "coap.resources"),
        Some("</sensors/temp>;rt=\"temperature\"")
    );
    rejects_other_id(5683, 0, &answer);
    // Our own confirmable request is not an answer.
    assert!(parse(5683, 0, &query).is_none());
}

#[test]
fn quic_version_negotiation() {
    let query = request(443, 0);
    assert_eq!(query.len(), 1200);
    let (destination, source) = (&query[6..14], &query[15..23]);
    let mut answer = vec![0x80, 0, 0, 0, 0, 8];
    answer.extend_from_slice(source);
    answer.push(8);
    answer.extend_from_slice(destination);
    answer.extend_from_slice(&[0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf, 0xff, 0, 0, 29]);
    let reply = parse(443, 0, &answer).unwrap();
    assert_eq!(fact(&reply, "quic.versions"), Some("1, 2, draft-29"));
    rejects_other_id(443, 0, &answer);
}

/// Valid answers of every probe, for the robustness test.
fn valid_answers() -> Vec<(u16, usize, Vec<u8>)> {
    let dns = request(53, 0);
    let version = request(53, 1);
    let mut engine = (0x8000_0000u32 | 9).to_be_bytes().to_vec();
    engine.extend_from_slice(&[4, b'r', b'1']);
    vec![
        (
            53,
            0,
            dns_answers::answer(&dns, true, vec![dns_answers::a()]),
        ),
        (
            53,
            1,
            dns_answers::answer(&version, false, vec![dns_answers::txt("dnsmasq-2.90")]),
        ),
        (123, 0, ntp_answer(&request(123, 0), 2, &[10, 0, 0, 1])),
        (
            123,
            1,
            readvar_answer(&request(123, 1), "version=\"ntpd 4.2.8p17\""),
        ),
        (137, 0, netbios_answer(ID)),
        (
            161,
            0,
            snmp_answers::report(&request(161, 0), &engine, 3, 9),
        ),
    ]
}

#[test]
fn truncated_and_random_answers_never_panic() {
    for (port, step, answer) in valid_answers() {
        for len in 0..answer.len() {
            let _ = parse(port, step, &answer[..len]);
        }
        // Every single-byte change.
        for i in 0..answer.len() {
            let mut changed = answer.clone();
            changed[i] ^= 0xa5;
            let _ = parse(port, step, &changed);
        }
    }
    // Pseudo-random datagrams for every exchange.
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..3_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = (state % 160) as usize;
        let bytes: Vec<u8> = (0..len).map(|i| (state >> (i % 56)) as u8).collect();
        for probe in PROBES {
            for exchange in probe.exchanges {
                let mut reply = UdpReply::default();
                let _ = (exchange.parse)(&bytes, ID, &mut reply);
            }
        }
    }
}

#[test]
fn one_line_text() {
    assert_eq!(one_line(b"  a\r\n b\t\x01c ", 20), "a b .c");
    assert_eq!(one_line(b"abcdef", 3), "abc");
}

#[test]
fn every_fact_key_is_listed() {
    let sources = [
        include_str!("dns.rs"),
        include_str!("ntp.rs"),
        include_str!("snmp.rs"),
        include_str!("misc.rs"),
    ];
    let mut found = Vec::new();
    for source in sources {
        for part in source.split(".fact(\"").skip(1) {
            let key = part.split('"').next().unwrap();
            assert!(
                super::FACT_KEYS.contains(&key),
                "{key} missing in FACT_KEYS"
            );
            found.push(key);
        }
    }
    for key in super::FACT_KEYS {
        assert!(found.contains(key), "{key} is listed but never produced");
    }
}

#[test]
fn no_regular_probe_sends_a_community() {
    for probe in super::PROBES {
        for exchange in probe.exchanges {
            let request = (exchange.build)(7);
            assert!(
                !request.windows(6).any(|w| w == b"public"),
                "{} must not try a password",
                probe.service
            );
        }
    }
}

#[test]
fn snmp_public_accepts_only_a_served_request() {
    use super::snmp::{parse_public, public_request};

    let request = public_request(0x1234);
    let descr = snmp_answers::encode_tlv(0x04, b"Linux nas 5.10\r\n armv7l");
    let parse = |answer: &[u8], id| {
        let mut reply = super::UdpReply::default();
        parse_public(answer, id, &mut reply).then_some(reply)
    };

    let ok = snmp_answers::get_response(&request, 0, descr.clone());
    let reply = parse(&ok, 0x1234).unwrap();
    assert_eq!(reply.info.snmp_public, Some(true));
    assert_eq!(fact(&reply, "snmp.sysDescr"), Some("Linux nas 5.10 armv7l"));
    assert!(parse(&ok, 0x1235).is_none(), "another request's answer");

    // noSuchObject: nothing to show, but the community was accepted.
    let empty = snmp_answers::get_response(&request, 0, vec![0x80, 0]);
    let reply = parse(&empty, 0x1234).unwrap();
    assert_eq!(reply.info.snmp_public, Some(true));
    assert!(reply.info.facts.is_empty());

    // authorizationError (16) is a refusal; the echoed request no answer.
    let refused = snmp_answers::get_response(&request, 16, descr);
    assert!(parse(&refused, 0x1234).is_none());
    assert!(parse(&request, 0x1234).is_none());
    for cut in 0..ok.len() {
        assert!(parse(&ok[..cut], 0x1234).is_none(), "cut at {cut}");
    }
}

/// An agent that accepts `public`, for the scan tests.
pub(crate) fn public_answer(request: &[u8]) -> Vec<u8> {
    snmp_answers::get_response(request, 0, snmp_answers::encode_tlv(0x04, b"Test switch"))
}
