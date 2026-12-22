//! Wi-Fi frames assembled byte by byte from IEEE 802.11 and radiotap.org.

use super::build::*;
use super::*;

pub(crate) const BSSID: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
const STATION: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const ROUTER: [u8; 6] = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];

fn fields<'a>(d: &'a Dissection, key: &str) -> Vec<&'a Field> {
    d.fields().into_iter().filter(|f| f.key == key).collect()
}

fn find<'a>(d: &'a Dissection, key: &str) -> &'a Field {
    fields(d, key)
        .first()
        .copied()
        .unwrap_or_else(|| panic!("no field {key}"))
}

fn protocols(d: &Dissection) -> Vec<&'static str> {
    d.layers.iter().map(|l| l.protocol).collect()
}

fn wifi(data: &[u8]) -> Dissection {
    dissect(LinkType::IEEE802_11, data, data.len() as u32)
}

fn radio(data: &[u8]) -> Dissection {
    dissect(LinkType::IEEE802_11_RADIOTAP, data, data.len() as u32)
}

/// Radiotap header with TSFT, flags, rate (54 Mb/s), channel 6 (2437 MHz)
/// and a signal of -42 dBm. TSFT is 8-byte aligned, the channel 2-byte.
pub(crate) fn radiotap_header(flags: u8) -> Vec<u8> {
    let mut header = vec![0, 0, 23, 0];
    header.extend_from_slice(&0x0000_002fu32.to_le_bytes());
    header.extend_from_slice(&123_456_789u64.to_le_bytes());
    header.push(flags);
    header.push(108);
    header.extend_from_slice(&2437u16.to_le_bytes());
    header.extend_from_slice(&0x00a0u16.to_le_bytes());
    header.push(-42i8 as u8);
    assert_eq!(header.len(), 23);
    header
}

/// 802.11 header: frame control, duration, addresses, sequence number.
fn header(fc: [u8; 2], addresses: &[[u8; 6]], seq: Option<u16>) -> Vec<u8> {
    let mut frame = fc.to_vec();
    frame.extend_from_slice(&[0x3a, 0x01]);
    for (i, address) in addresses.iter().enumerate() {
        if i == 3
            && let Some(seq) = seq
        {
            frame.extend_from_slice(&(seq << 4).to_le_bytes());
        }
        frame.extend_from_slice(address);
    }
    if addresses.len() < 4
        && let Some(seq) = seq
    {
        frame.extend_from_slice(&(seq << 4).to_le_bytes());
    }
    frame
}

fn tag(id: u8, value: &[u8]) -> Vec<u8> {
    let mut tag = vec![id, value.len() as u8];
    tag.extend_from_slice(value);
    tag
}

/// RSN: CCMP group and pairwise ciphers, PSK + SAE, MFP capable+required.
const RSN: [u8; 24] = [
    1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f,
    0xac, 8, 0xc0, 0x00,
];

pub(crate) fn beacon(ssid: &[u8]) -> Vec<u8> {
    let mut frame = header([0x80, 0x00], &[[0xff; 6], BSSID, BSSID], Some(1234));
    frame.extend_from_slice(&987_654u64.to_le_bytes());
    frame.extend_from_slice(&100u16.to_le_bytes());
    frame.extend_from_slice(&0x0411u16.to_le_bytes());
    frame.extend(tag(0, ssid));
    frame.extend(tag(1, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]));
    frame.extend(tag(3, &[6]));
    frame.extend(tag(7, b"CZ "));
    frame.extend(tag(48, &RSN));
    frame.extend(tag(221, &[0x00, 0x50, 0xf2, 0x02, 0x01, 0x01]));
    frame
}

/// A data frame from a station to the access point (To DS) holding
/// SNAP + IPv4 + UDP.
pub(crate) fn data_to_ap() -> Vec<u8> {
    let mut frame = header([0x08, 0x01], &[BSSID, STATION, ROUTER], Some(7));
    frame.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
    frame.extend(ipv4(17, IP_A, IP_B, &udp(50000, 9999, b"hello")));
    frame
}

/// QoS data, To DS, protected: CCMP header then encrypted bytes.
pub(crate) fn protected_qos() -> Vec<u8> {
    let mut frame = header([0x88, 0x41], &[BSSID, STATION, ROUTER], Some(8));
    frame.extend_from_slice(&[0x05, 0x00]); // QoS control: TID 5
    frame.extend_from_slice(&[0x01, 0x00, 0x00, 0x60, 0, 0, 0, 0]); // key 1, ExtIV
    frame.extend_from_slice(&[0x5a; 20]);
    frame
}

#[test]
fn beacon_over_radiotap() {
    let mut packet = radiotap_header(0);
    packet.extend(beacon(b"home"));
    let d = radio(&packet);
    assert_eq!(protocols(&d), ["frame", "radiotap", "wlan", "wlan.mgt"]);
    assert_eq!(d.summary.protocol, "802.11");
    assert_eq!(d.summary.info, "Beacon frame, SN=1234, SSID=\"home\"");
    assert_eq!(d.summary.source, "02:aa:bb:cc:dd:01");
    assert_eq!(d.summary.destination, "ff:ff:ff:ff:ff:ff");

    // Radiotap fields at their aligned offsets.
    assert_eq!(find(&d, "radiotap.tsft").value, Value::UInt(123_456_789));
    assert_eq!(find(&d, "radiotap.tsft").offset, 8);
    assert_eq!(find(&d, "radiotap.datarate").display, "54 Mb/s");
    assert_eq!(
        find(&d, "radiotap.channel.freq").display,
        "2437 MHz (channel 6)"
    );
    assert_eq!(find(&d, "radiotap.channel").value, Value::UInt(6));
    assert_eq!(find(&d, "radiotap.channel").offset, 18);
    assert_eq!(find(&d, "radiotap.dbm_antsignal").display, "-42 dBm");
    assert_eq!(find(&d, "radiotap.dbm_antsignal").offset, 22);

    assert_eq!(find(&d, "wlan.fc.type_subtype").value, Value::UInt(8));
    assert_eq!(find(&d, "wlan.bssid").value, Value::Mac(BSSID));
    assert_eq!(find(&d, "wlan.seq").value, Value::UInt(1234));
    assert_eq!(find(&d, "wlan.fixed.beacon").display, "100 TU (102.4 ms)");
    assert_eq!(
        find(&d, "wlan.fixed.capabilities.privacy").value,
        Value::Bool(true)
    );
    assert_eq!(find(&d, "wlan.ssid").value, Value::Text("home".into()));
    assert_eq!(find(&d, "wlan.ds.current_channel").value, Value::UInt(6));
    assert_eq!(
        find(&d, "wlan.country_info.code").value,
        Value::Text("CZ".into())
    );

    let rates = fields(&d, "wlan.tag.number")
        .into_iter()
        .find(|f| f.value == Value::UInt(1))
        .unwrap();
    assert_eq!(
        rates.display,
        "1(B), 2(B), 5.5(B), 11(B), 6, 9, 12, 18 Mb/s"
    );
    let rsn = fields(&d, "wlan.tag.number")
        .into_iter()
        .find(|f| f.value == Value::UInt(48))
        .unwrap();
    assert_eq!(rsn.label, "RSN information");
    assert_eq!(
        rsn.display,
        "CCMP-128 (AES), PSK (Personal) + SAE (WPA3 Personal)"
    );
    let akms: Vec<_> = fields(&d, "wlan.rsn.akms.type")
        .iter()
        .map(|f| f.display.clone())
        .collect();
    assert_eq!(akms, ["PSK (Personal)", "SAE (WPA3 Personal)"]);
    assert_eq!(
        find(&d, "wlan.rsn.capabilities.mfpr").value,
        Value::Bool(true)
    );
    assert!(
        fields(&d, "wlan.tag.number")
            .iter()
            .any(|f| f.display == "WMM / WME")
    );
    assert!(!d.is_malformed());
}

#[test]
fn hidden_and_wildcard_ssids() {
    let d = wifi(&beacon(&[0, 0, 0, 0]));
    assert_eq!(d.summary.info, "Beacon frame, SN=1234, SSID=(hidden)");
    assert_eq!(find(&d, "wlan.ssid").display, "(hidden)");

    let mut probe = header([0x40, 0x00], &[[0xff; 6], STATION, [0xff; 6]], Some(0));
    probe.extend(tag(0, &[]));
    probe.extend(tag(1, &[0x02, 0x04]));
    let d = wifi(&probe);
    assert_eq!(d.summary.info, "Probe Request, SN=0, SSID=Wildcard");
    assert_eq!(d.summary.source, "02:11:22:33:44:55");
}

#[test]
fn data_frame_carries_ip_through_snap() {
    let frame = data_to_ap();
    let d = wifi(&frame);
    assert_eq!(protocols(&d), ["frame", "wlan", "llc", "ip", "udp", "data"]);
    // To DS: address 1 is the access point, 3 the final destination.
    assert_eq!(find(&d, "wlan.bssid").value, Value::Mac(BSSID));
    assert_eq!(find(&d, "wlan.ra").value, Value::Mac(BSSID));
    assert_eq!(find(&d, "wlan.sa").value, Value::Mac(STATION));
    assert_eq!(find(&d, "wlan.da").value, Value::Mac(ROUTER));
    assert_eq!(find(&d, "eth.type").value, Value::UInt(0x0800));
    assert_eq!(d.layers[2].title, "Logical-Link Control, SNAP");
    assert_eq!(d.layers[2].offset, 24);
    assert_eq!(d.summary.protocol, "UDP");
    assert_eq!(d.summary.source, "192.168.1.20");
}

#[test]
fn four_address_frames_put_the_source_after_the_sequence() {
    let mut frame = header([0x08, 0x03], &[BSSID, STATION, ROUTER, MAC_A], Some(3));
    frame.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x06]);
    frame.extend(arp(1, MAC_A, IP_A, [0; 6], IP_B));
    let d = wifi(&frame);
    assert_eq!(find(&d, "wlan.sa").value, Value::Mac(MAC_A));
    assert_eq!(find(&d, "wlan.sa").offset, 24);
    assert_eq!(find(&d, "wlan.seq").offset, 22);
    assert_eq!(d.layers[1].length, 30);
    assert_eq!(protocols(&d), ["frame", "wlan", "llc", "arp"]);
}

#[test]
fn protected_payload_is_never_decrypted() {
    let d = wifi(&protected_qos());
    assert_eq!(protocols(&d), ["frame", "wlan", "wlan.ccmp", "data"]);
    assert_eq!(find(&d, "wlan.qos.tid").value, Value::UInt(5));
    assert_eq!(find(&d, "wlan.fc.protected").value, Value::Bool(true));
    assert_eq!(find(&d, "wlan.ccmp.keyid").value, Value::UInt(1));
    assert_eq!(
        d.layers[3].title,
        "Encrypted data (20 bytes, not decrypted)"
    );
    assert_eq!(d.summary.info, "QoS Data, SN=8, protected");
}

#[test]
fn control_and_deauthentication_frames() {
    let ack = header([0xd4, 0x00], &[STATION], None);
    let d = wifi(&ack);
    assert_eq!(d.summary.info, "Acknowledgement");
    assert_eq!(d.summary.destination, "02:11:22:33:44:55");
    assert_eq!(d.layers[1].length, 10);
    assert!(fields(&d, "wlan.ta").is_empty());

    let rts = header([0xb4, 0x00], &[BSSID, STATION], None);
    let d = wifi(&rts);
    assert_eq!(d.summary.info, "Request-to-send");
    assert_eq!(find(&d, "wlan.ta").value, Value::Mac(STATION));

    let mut deauth = header([0xc0, 0x00], &[STATION, BSSID, BSSID], Some(9));
    deauth.extend_from_slice(&7u16.to_le_bytes());
    let d = wifi(&deauth);
    assert_eq!(d.summary.info, "Deauthentication, SN=9, Reason=7");
    assert_eq!(
        find(&d, "wlan.fixed.reason_code").display,
        "Class 3 frame received from nonassociated station (7)"
    );
}

#[test]
fn frame_check_sequence_and_header_padding() {
    // FCS at the end, flagged bad by the radio.
    let mut packet = radiotap_header(FLAG_FCS_BAD);
    packet.extend(header([0xd4, 0x00], &[STATION], None));
    packet.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let d = radio(&packet);
    assert_eq!(protocols(&d), ["frame", "radiotap", "wlan", "wlan.fcs"]);
    assert_eq!(d.layers[2].length, 10);
    assert_eq!(find(&d, "wlan.fcs").display, "0xefbeadde [incorrect]");
    assert!(d.layers[3].malformed);

    // Data padding: the 26-byte QoS header is padded to 28 bytes.
    let mut packet = radiotap_header(0x20);
    let mut frame = header([0x88, 0x01], &[BSSID, STATION, ROUTER], Some(1));
    frame.extend_from_slice(&[0, 0, 0, 0]);
    frame.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
    frame.extend(ipv4(17, IP_A, IP_B, &udp(1, 2, &[])));
    packet.extend(frame);
    let d = radio(&packet);
    let llc = d.layers.iter().find(|l| l.protocol == "llc").unwrap();
    assert_eq!(llc.offset, 23 + 28);
    assert!(d.has_layer("udp"));
}

const FLAG_FCS_BAD: u8 = 0x50;

#[test]
fn broken_frames_are_marked_malformed() {
    // Tag longer than the frame.
    let mut frame = header([0x80, 0x00], &[[0xff; 6], BSSID, BSSID], Some(1));
    frame.extend_from_slice(&[0; 12]);
    frame.extend_from_slice(&[0, 40, b'h', b'o']);
    let d = wifi(&frame);
    assert!(
        d.layers
            .iter()
            .any(|l| l.protocol == "wlan.mgt" && l.malformed)
    );

    // Radiotap length beyond the packet, unknown version.
    let d = radio(&[0, 0, 200, 0, 0, 0, 0, 0]);
    assert!(d.layers[1].malformed);
    let d = radio(&[1, 0, 8, 0, 0, 0, 0, 0, 0xd4, 0]);
    assert!(d.layers[1].malformed);

    // 802.11 header cut inside the addresses.
    let d = wifi(&data_to_ap()[..12]);
    assert!(d.layers[1].malformed);
    assert_eq!(d.summary.protocol, "802.11");
}

#[test]
fn channels_from_frequencies() {
    use super::wlan::channel_of;
    assert_eq!(channel_of(2412), Some(1));
    assert_eq!(channel_of(2484), Some(14));
    assert_eq!(channel_of(5180), Some(36));
    assert_eq!(channel_of(5955), Some(1));
    assert_eq!(channel_of(6115), Some(33));
    assert_eq!(channel_of(900), None);
}
