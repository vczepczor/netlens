use super::*;
use crate::capture::LinkType;
use crate::capture::dissect::build::*;
use crate::capture::dissect::dissect;

/// A few packets: TCP SYN to 1.1.1.1:443, ARP request, DNS query, HTTP GET.
fn packets() -> Vec<Vec<u8>> {
    let mut dns = vec![0x1a, 0x2b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    vec![
        tcp_syn_frame(),
        eth(
            [0xff; 6],
            MAC_A,
            0x0806,
            &arp(1, MAC_A, IP_A, [0; 6], [192, 168, 1, 1]),
        ),
        eth(
            MAC_B,
            MAC_A,
            0x0800,
            &ipv4(17, IP_A, [192, 168, 1, 1], &udp(51000, 53, &dns)),
        ),
        eth(
            MAC_B,
            MAC_A,
            0x0800,
            &ipv4(
                6,
                IP_A,
                [10, 0, 0, 5],
                &tcp(
                    50000,
                    80,
                    1,
                    1,
                    0x18,
                    &[],
                    b"GET /a HTTP/1.1\r\nHost: Example.org\r\n\r\n",
                ),
            ),
        ),
    ]
}

/// Numbers (1-based) of the packets the filter shows.
fn shown(filter: &str) -> Vec<u32> {
    let filter = DisplayFilter::parse(filter)
        .unwrap_or_else(|e| panic!("{filter}: {e}"))
        .expect("non-empty filter");
    packets()
        .iter()
        .enumerate()
        .filter_map(|(i, data)| {
            let dissection = dissect(LinkType::ETHERNET, data, data.len() as u32);
            let number = i as u32 + 1;
            let view = PacketView {
                dissection: &dissection,
                data,
                number,
            };
            filter.matches(&view).then_some(number)
        })
        .collect()
}

fn error_kind(filter: &str) -> FilterErrorKind {
    DisplayFilter::parse(filter).expect_err(filter).kind
}

#[test]
fn protocols_and_fields() {
    assert_eq!(shown("tcp"), [1, 4]);
    assert_eq!(shown("arp"), [2]);
    assert_eq!(shown("dns"), [3]);
    assert_eq!(shown("http"), [4]);
    assert_eq!(shown("tcp.options.mss_val"), [1]);
    assert_eq!(shown("frame"), [1, 2, 3, 4]);
    assert_eq!(shown("malformed"), Vec::<u32>::new());
}

#[test]
fn numbers_and_virtual_fields() {
    assert_eq!(shown("tcp.port == 443"), [1]);
    assert_eq!(shown("tcp.port eq 80 || udp.port == 53"), [3, 4]);
    assert_eq!(shown("tcp.dstport >= 80 and tcp.dstport < 443"), [4]);
    assert_eq!(shown("ip.ttl == 0x40"), [1, 3, 4]);
    assert_eq!(shown("frame.number > 2"), [3, 4]);
    assert_eq!(shown("frame.len > 70"), [3, 4]);
}

#[test]
fn addresses_networks_and_macs() {
    assert_eq!(shown("ip.addr == 1.1.1.1"), [1]);
    assert_eq!(shown("ip.dst == 192.168.1.0/24"), [3]);
    assert_eq!(shown("ip.src == 192.168.1.20"), [1, 3, 4]);
    assert_eq!(shown("ip.addr == 10.0.0.0/8"), [4]);
    assert_eq!(shown("eth.dst == ff:ff:ff:ff:ff:ff"), [2]);
    assert_eq!(shown("eth.src == 00-11-22-33-44-55"), [1, 2, 3, 4]);
    assert_eq!(shown("arp.dst.proto_ipv4 == 192.168.1.1"), [2]);
}

#[test]
fn not_equal_means_no_occurrence_equals() {
    // Packet 1 has 1.1.1.1 as destination: != excludes it although its
    // source differs.
    // Like `!(ip.addr == 1.1.1.1)`: packets without the field (ARP) pass.
    assert_eq!(shown("ip.addr != 1.1.1.1"), [2, 3, 4]);
    assert_eq!(shown("ip && !(ip.addr == 1.1.1.1)"), [3, 4]);
}

#[test]
fn booleans_and_logic() {
    assert_eq!(shown("tcp.flags.syn == 1"), [1]);
    assert_eq!(
        shown("tcp.flags.syn == true and not tcp.flags.ack == 1"),
        [1]
    );
    assert_eq!(shown("not (tcp or arp)"), [3]);
    assert_eq!(
        shown("tcp and (tcp.port == 80 or tcp.port == 443) and ip.ttl == 64"),
        [1, 4]
    );
}

#[test]
fn text_contains_and_matches() {
    assert_eq!(shown("dns.qry.name == \"example.com\""), [3]);
    assert_eq!(shown("dns.qry.name contains \"ample\""), [3]);
    assert_eq!(shown("http.host matches \"(?i)example\\\\.org\""), [4]);
    assert_eq!(shown("http.request.method == GET"), [4]);
    assert_eq!(shown("frame contains \"HTTP/1.1\""), [4]);
    assert_eq!(shown("frame matches \"Host: [A-Z]\""), [4]);
    // Display text of numbers can be searched too.
    assert_eq!(shown("eth.type contains \"ARP\""), [2]);
}

#[test]
fn empty_filter_shows_everything() {
    assert!(DisplayFilter::parse("").unwrap().is_none());
    assert!(DisplayFilter::parse("   ").unwrap().is_none());
}

#[test]
fn syntax_errors_point_at_the_problem() {
    assert_eq!(error_kind("tcp.port = 80"), FilterErrorKind::SingleEquals);
    assert_eq!(error_kind("tpc.port == 80"), FilterErrorKind::UnknownField);
    assert_eq!(error_kind("tcp.port =="), FilterErrorKind::ExpectedValue);
    assert_eq!(
        error_kind("(tcp or udp"),
        FilterErrorKind::UnclosedParenthesis
    );
    assert_eq!(error_kind("tcp)"), FilterErrorKind::UnexpectedToken);
    assert_eq!(error_kind("tcp port 80"), FilterErrorKind::ExpectedOperator);
    assert_eq!(
        error_kind("http.host contains \"abc"),
        FilterErrorKind::UnclosedString
    );
    assert_eq!(
        error_kind("http.host matches \"(\""),
        FilterErrorKind::InvalidRegex
    );
    assert_eq!(error_kind("tcp and"), FilterErrorKind::UnexpectedEnd);
    assert_eq!(error_kind("tcp & udp"), FilterErrorKind::UnexpectedToken);

    let err = DisplayFilter::parse("tcp and tpc.port == 1").unwrap_err();
    assert_eq!((err.position, err.token.as_str()), (8, "tpc.port"));
}

#[test]
fn deep_nesting_is_rejected_not_overflowing() {
    let deep = format!("{}tcp{}", "(".repeat(200), ")".repeat(200));
    assert_eq!(error_kind(&deep), FilterErrorKind::TooComplex);
    let nots = format!("{}tcp", "! ".repeat(200));
    assert_eq!(error_kind(&nots), FilterErrorKind::TooComplex);
    assert_eq!(
        error_kind(&"tcp or ".repeat(1000)),
        FilterErrorKind::TooComplex
    );
}

#[test]
fn random_input_never_panics() {
    let alphabet: Vec<char> = "tcp.port=!<>&|() \"0123456789abcdefx:/~andornotcontains"
        .chars()
        .collect();
    let mut state = 0x1234_5678_9abc_def0_u64;
    for _ in 0..5000 {
        let mut text = String::new();
        let len = {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % 40) as usize
        };
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            text.push(alphabet[(state as usize) % alphabet.len()]);
        }
        if let Ok(Some(filter)) = DisplayFilter::parse(&text) {
            let data = tcp_syn_frame();
            let dissection = dissect(LinkType::ETHERNET, &data, data.len() as u32);
            let _ = filter.matches(&PacketView {
                dissection: &dissection,
                data: &data,
                number: 1,
            });
        }
    }
}

/// Packets of the Wi-Fi tests over radiotap: a beacon of "home", then a
/// station's data frame to the access point.
fn shown_wifi(filter: &str) -> Vec<u32> {
    use crate::capture::dissect::wlan_tests::{beacon, data_to_ap, radiotap_header};
    let filter = DisplayFilter::parse(filter)
        .unwrap_or_else(|e| panic!("{filter}: {e}"))
        .expect("non-empty filter");
    [beacon(b"home"), data_to_ap()]
        .into_iter()
        .enumerate()
        .filter_map(|(i, frame)| {
            let mut data = radiotap_header(0);
            data.extend(frame);
            let dissection = dissect(LinkType::IEEE802_11_RADIOTAP, &data, data.len() as u32);
            let number = i as u32 + 1;
            let view = PacketView {
                dissection: &dissection,
                data: &data,
                number,
            };
            filter.matches(&view).then_some(number)
        })
        .collect()
}

#[test]
fn wifi_fields() {
    assert_eq!(shown_wifi("wlan"), [1, 2]);
    assert_eq!(shown_wifi("radiotap.channel == 6"), [1, 2]);
    assert_eq!(shown_wifi("wlan.ssid == \"home\""), [1]);
    assert_eq!(shown_wifi("wlan.fc.type_subtype == 8"), [1]);
    assert_eq!(shown_wifi("wlan.rsn.akms.type contains \"SAE\""), [1]);
    assert_eq!(shown_wifi("wlan.addr == 02:11:22:33:44:55"), [2]);
    assert_eq!(shown_wifi("wlan.bssid == 02:aa:bb:cc:dd:01"), [1, 2]);
    assert_eq!(shown_wifi("ip and wlan"), [2]);
    assert_eq!(shown_wifi("not wlan.mgt"), [2]);
}
