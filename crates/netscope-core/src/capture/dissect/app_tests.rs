//! Application protocols on hand-built packets.

use super::build::*;
use super::*;

fn udp_frame(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    eth(
        MAC_B,
        MAC_A,
        0x0800,
        &ipv4(17, IP_A, IP_B, &udp(sport, dport, payload)),
    )
}

fn tcp_frame(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    eth(
        MAC_B,
        MAC_A,
        0x0800,
        &ipv4(6, IP_A, IP_B, &tcp(sport, dport, 1, 1, 0x18, &[], payload)),
    )
}

fn run(frame: &[u8]) -> Dissection {
    let d = dissect(LinkType::ETHERNET, frame, frame.len() as u32);
    assert_inside(&d, frame.len());
    d
}

fn all_fields(d: &Dissection) -> Vec<&Field> {
    fn walk<'a>(fields: &'a [Field], out: &mut Vec<&'a Field>) {
        for f in fields {
            out.push(f);
            walk(&f.children, out);
        }
    }
    let mut out = Vec::new();
    for layer in &d.layers {
        walk(&layer.fields, &mut out);
    }
    out
}

fn find<'a>(d: &'a Dissection, key: &str) -> &'a Field {
    all_fields(d)
        .into_iter()
        .find(|f| f.key == key)
        .unwrap_or_else(|| panic!("no field {key}"))
}

fn assert_inside(d: &Dissection, len: usize) {
    let len = len as u32;
    for layer in &d.layers {
        assert!(layer.offset + layer.length <= len);
    }
    for f in all_fields(d) {
        assert!(f.offset + f.length <= len, "{} outside", f.key);
    }
}

fn last_protocol(d: &Dissection) -> &'static str {
    d.layers.last().map(|l| l.protocol).unwrap_or_default()
}

/// `www.example.com` A query and its response with a CNAME and an A
/// record, both using compressed names.
fn dns_query() -> Vec<u8> {
    let mut msg = vec![0x1a, 0x2b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    msg.extend_from_slice(b"\x03www\x07example\x03com\x00");
    msg.extend_from_slice(&[0, 1, 0, 1]);
    msg
}

fn dns_response() -> Vec<u8> {
    let mut msg = dns_query();
    msg[2..4].copy_from_slice(&[0x81, 0x80]);
    msg[6..8].copy_from_slice(&[0, 2]);
    // CNAME www.example.com -> example.com (pointer to offset 16).
    msg.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 2, 0xc0, 0x10]);
    // A example.com -> 93.184.216.34
    msg.extend_from_slice(&[
        0xc0, 0x10, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 93, 184, 216, 34,
    ]);
    msg
}

#[test]
fn dns_query_and_response() {
    let d = run(&udp_frame(51000, 53, &dns_query()));
    assert_eq!(last_protocol(&d), "dns");
    assert_eq!(d.summary.protocol, "DNS");
    assert_eq!(d.summary.info, "Standard query 0x1a2b A www.example.com");
    assert_eq!(
        find(&d, "dns.qry.name").value,
        Value::Text("www.example.com".into())
    );

    let d = run(&udp_frame(53, 51000, &dns_response()));
    assert_eq!(
        d.summary.info,
        "Standard query response 0x1a2b A www.example.com CNAME example.com A 93.184.216.34"
    );
    assert_eq!(
        find(&d, "dns.a").value,
        Value::Ip("93.184.216.34".parse().unwrap())
    );
    assert_eq!(
        find(&d, "dns.cname").value,
        Value::Text("example.com".into())
    );
    assert_eq!(find(&d, "dns.flags.response").value, Value::Bool(true));
    assert!(!d.layers.last().unwrap().malformed);
}

#[test]
fn dns_errors_and_tcp() {
    let mut nx = dns_query();
    nx[2..4].copy_from_slice(&[0x81, 0x83]);
    let d = run(&udp_frame(53, 51000, &nx));
    assert_eq!(
        d.summary.info,
        "Standard query response 0x1a2b No such name A www.example.com"
    );

    let query = dns_query();
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    let d = run(&tcp_frame(51000, 53, &framed));
    assert_eq!(d.summary.protocol, "DNS");
    assert_eq!(
        find(&d, "dns.length").value,
        Value::UInt(query.len() as u64)
    );
}

#[test]
fn dns_compression_loops_are_malformed_not_endless() {
    let mut msg = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    msg.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]); // points at itself
    let d = run(&udp_frame(51000, 53, &msg));
    assert_eq!(d.summary.protocol, "DNS");
    assert!(d.layers.last().unwrap().malformed);
}

#[test]
fn mdns_question_with_unicast_bit() {
    let mut msg = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    msg.extend_from_slice(b"\x0b_googlecast\x04_tcp\x05local\x00");
    msg.extend_from_slice(&[0, 12, 0x80, 1]);
    let d = run(&udp_frame(5353, 5353, &msg));
    assert_eq!(d.summary.protocol, "MDNS");
    assert_eq!(
        d.summary.info,
        "Standard query 0x0000 PTR _googlecast._tcp.local"
    );
    assert_eq!(find(&d, "mdns.qu").value, Value::Bool(true));
    assert_eq!(find(&d, "dns.qry.class").value, Value::UInt(1));
}

#[test]
fn netbios_name_query() {
    let mut raw = *b"WORKGROUP      \x1d";
    raw[15] = 0x1d;
    let mut encoded = Vec::new();
    for b in raw {
        encoded.push(b'A' + (b >> 4));
        encoded.push(b'A' + (b & 0x0f));
    }
    let mut msg = vec![0x80, 0x01, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 0];
    msg.push(32);
    msg.extend_from_slice(&encoded);
    msg.extend_from_slice(&[0, 0, 32, 0, 1]);
    let d = run(&udp_frame(137, 137, &msg));
    assert_eq!(d.summary.protocol, "NBNS");
    assert_eq!(d.summary.info, "Name query NB WORKGROUP<1d>");
    assert_eq!(find(&d, "nbns.flags.broadcast").value, Value::Bool(true));
}

fn dhcp_discover() -> Vec<u8> {
    let mut msg = vec![1, 1, 6, 0, 0x39, 0x03, 0xf3, 0x26, 0, 0, 0x80, 0];
    msg.extend_from_slice(&[0; 16]); // ciaddr, yiaddr, siaddr, giaddr
    msg.extend_from_slice(&MAC_A);
    msg.extend_from_slice(&[0; 10 + 64 + 128]);
    msg.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    msg.extend_from_slice(&[53, 1, 1, 12, 4, b'h', b'o', b's', b't', 55, 3, 1, 3, 6, 255]);
    msg
}

#[test]
fn dhcp_discover_with_options() {
    let d = run(&udp_frame(68, 67, &dhcp_discover()));
    assert_eq!(d.summary.protocol, "DHCP");
    assert_eq!(d.summary.info, "DHCP Discover - Transaction ID 0x3903f326");
    assert_eq!(
        find(&d, "dhcp.option.hostname").value,
        Value::Text("host".into())
    );
    assert_eq!(find(&d, "dhcp.hw.mac_addr").value, Value::Mac(MAC_A));
    assert_eq!(find(&d, "dhcp.flags.bc").value, Value::Bool(true));
    let items: Vec<_> = all_fields(&d)
        .into_iter()
        .filter(|f| f.key == "dhcp.option.request_list_item")
        .collect();
    assert_eq!(items.len(), 3);
}

#[test]
fn udp_67_without_the_cookie_is_data() {
    let d = run(&udp_frame(68, 67, &[0; 40]));
    assert_eq!(last_protocol(&d), "data");
    assert_eq!(d.summary.protocol, "UDP");
}

#[test]
fn http_request_hides_credentials() {
    let request = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic dXNlcjpwYXNz\r\nCookie: session=abc\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\nX-Api-Key: secret-key\r\nX-Test: yes\r\n\r\n";
    let d = run(&tcp_frame(50000, 8080, request));
    assert_eq!(d.summary.protocol, "HTTP");
    assert_eq!(d.summary.info, "GET /index.html HTTP/1.1");
    assert_eq!(
        find(&d, "http.host").value,
        Value::Text("example.com".into())
    );
    assert_eq!(
        find(&d, "http.request.method").value,
        Value::Text("GET".into())
    );
    // The label already names a known header; others carry their name.
    assert_eq!(find(&d, "http.host").display, "example.com");
    for key in [
        "http.authorization",
        "http.proxy_authorization",
        "http.cookie",
    ] {
        assert_eq!(find(&d, key).display, "(hidden)");
    }
    let others: Vec<_> = all_fields(&d)
        .into_iter()
        .filter(|f| f.key == "http.header")
        .map(|f| f.display.clone())
        .collect();
    assert_eq!(others, ["X-Api-Key: (hidden)", "X-Test: yes"]);
    for field in all_fields(&d) {
        assert!(!field.display.contains("dXNlcjpwYXNz"));
        assert!(!field.display.contains("session=abc"));
        assert!(!field.display.contains("secret-key"));
        assert_ne!(field.value, Value::Text("secret-key".into()));
        assert_ne!(field.value, Value::Text("session=abc".into()));
    }
}

#[test]
fn http_response_with_body() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nServer: test\r\n\r\nhello";
    let d = run(&tcp_frame(80, 50000, response));
    assert_eq!(d.summary.info, "HTTP/1.1 200 OK");
    assert_eq!(find(&d, "http.response.code").value, Value::UInt(200));
    assert_eq!(find(&d, "http.content_length").value, Value::UInt(5));
    assert_eq!(find(&d, "http.file_data").length, 5);
}

#[test]
fn ssdp_search() {
    let search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n";
    let d = run(&udp_frame(50000, 1900, search));
    assert_eq!(d.summary.protocol, "SSDP");
    assert_eq!(d.summary.info, "M-SEARCH * HTTP/1.1");
    assert_eq!(find(&d, "ssdp.st").value, Value::Text("ssdp:all".into()));
}

fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = kind.to_be_bytes().to_vec();
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len() as u32;
    let mut out = vec![kind, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    out.extend_from_slice(body);
    out
}

fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 3, 3];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn client_hello() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.push(0); // session id
    body.extend_from_slice(&[0, 6, 0x0a, 0x0a, 0x13, 0x01, 0xc0, 0x2f]);
    body.extend_from_slice(&[1, 0]); // compression: null
    let mut sni = vec![0, 14, 0, 0, 11];
    sni.extend_from_slice(b"example.com");
    let mut alpn = vec![0, 12, 2];
    alpn.extend_from_slice(b"h2");
    alpn.push(8);
    alpn.extend_from_slice(b"http/1.1");
    let mut extensions = ext(0, &sni);
    extensions.extend(ext(16, &alpn));
    extensions.extend(ext(43, &[4, 3, 4, 3, 3]));
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    record(22, &handshake(1, &body))
}

#[test]
fn tls_client_hello_shows_sni_and_alpn() {
    let d = run(&tcp_frame(50000, 443, &client_hello()));
    assert_eq!(last_protocol(&d), "tls");
    assert_eq!(d.summary.protocol, "TLS");
    assert_eq!(
        d.summary.info,
        "Client Hello (SNI=example.com) [ALPN h2, http/1.1]"
    );
    assert_eq!(
        find(&d, "tls.handshake.extensions_server_name").value,
        Value::Text("example.com".into())
    );
    let suites: Vec<String> = all_fields(&d)
        .into_iter()
        .filter(|f| f.key == "tls.handshake.ciphersuite")
        .map(|f| f.display.clone())
        .collect();
    assert_eq!(suites[0], "Reserved (GREASE) (0x0a0a)");
    assert_eq!(suites[1], "TLS_AES_128_GCM_SHA256 (0x1301)");
    assert!(!d.layers.last().unwrap().malformed);
}

#[test]
fn tls_server_flight_and_tls13() {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0x13, 0x01, 0]);
    let extensions = ext(43, &[3, 4]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut segment = record(22, &handshake(2, &body));
    segment.extend(record(20, &[1]));
    segment.extend(record(23, &[9; 5]));
    let d = run(&tcp_frame(443, 50000, &segment));
    assert_eq!(d.summary.protocol, "TLSv1.3");
    assert_eq!(
        d.summary.info,
        "Server Hello, Change Cipher Spec, Application Data"
    );
}

#[test]
fn tls_records_split_across_segments_and_alerts() {
    let mut partial = vec![23, 3, 3, 0, 100];
    partial.extend_from_slice(&[7; 20]);
    let d = run(&tcp_frame(443, 50000, &partial));
    assert_eq!(d.summary.info, "Application Data");
    find(&d, "tls.record.continued");

    let d = run(&tcp_frame(443, 50000, &record(21, &[2, 40])));
    assert_eq!(d.summary.info, "Alert (Fatal, Handshake Failure)");

    let d = run(&tcp_frame(22, 50000, b"SSH-2.0-OpenSSH_9.6\r\n"));
    assert_eq!(last_protocol(&d), "data");
}

#[test]
fn quic_initial_header() {
    let mut packet = vec![0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8];
    packet.extend_from_slice(&[0; 30]);
    let d = run(&udp_frame(50000, 443, &packet));
    assert_eq!(d.summary.protocol, "QUIC");
    assert_eq!(d.summary.info, "Initial, DCID=0102030405060708");
}

#[test]
fn mutated_application_packets_never_panic() {
    let fixtures = [
        udp_frame(53, 51000, &dns_response()),
        udp_frame(68, 67, &dhcp_discover()),
        tcp_frame(
            50000,
            80,
            b"GET / HTTP/1.1\r\nHost: a\r\nCookie: x\r\n\r\nbody",
        ),
        tcp_frame(50000, 443, &client_hello()),
    ];
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for frame in &fixtures {
        for len in 0..=frame.len() {
            run(&frame[..len]);
        }
        // Mutate only the application bytes (after Ethernet/IP/transport).
        for _ in 0..3000 {
            let mut data = frame.clone();
            for _ in 0..4 {
                let at = 42 + (next() as usize) % (data.len() - 42);
                data[at] = next() as u8;
            }
            run(&data);
        }
    }
}
