//! Wi-Fi: the radiotap header that monitor mode puts in front of every
//! frame (signal, channel, rate) and IEEE 802.11 frames themselves –
//! management (beacons, probes, authentication), control and data frames.
//!
//! Written from the radiotap specification (radiotap.org) and IEEE 802.11.
//! Decoding only: protected (encrypted) payloads are shown as bytes and are
//! never decrypted.

use super::{Ctx, Field, Layer, Value, link, printable};
use crate::rawnet::MacAddr;

/// Radiotap `present` words read at most (each one may announce another).
const MAX_PRESENT_WORDS: usize = 8;
/// Tagged parameters read at most in one management frame (a loop guard).
const MAX_TAGS: usize = 256;
/// Cipher / AKM suites read at most per RSN list.
const MAX_SUITES: usize = 16;
/// Longest SSID shown (the standard allows 32 bytes).
const MAX_SSID: usize = 64;

// Radiotap `flags` field bits.
const FLAG_SHORT_PREAMBLE: u8 = 0x02;
const FLAG_DATA_PAD: u8 = 0x20;
const FLAG_FCS: u8 = 0x10;
const FLAG_BAD_FCS: u8 = 0x40;
const FLAG_SHORT_GI: u8 = 0x80;

/// Alignment and size of radiotap fields 0–27, by bit number. A field
/// with an unknown size ends the parsing: what follows cannot be located.
const RADIOTAP_FIELDS: [(usize, usize); 28] = [
    (8, 8),  // 0 TSFT
    (1, 1),  // 1 Flags
    (1, 1),  // 2 Rate
    (2, 4),  // 3 Channel
    (1, 2),  // 4 FHSS
    (1, 1),  // 5 dBm antenna signal
    (1, 1),  // 6 dBm antenna noise
    (2, 2),  // 7 Lock quality
    (2, 2),  // 8 TX attenuation
    (2, 2),  // 9 dB TX attenuation
    (1, 1),  // 10 dBm TX power
    (1, 1),  // 11 Antenna
    (1, 1),  // 12 dB antenna signal
    (1, 1),  // 13 dB antenna noise
    (2, 2),  // 14 RX flags
    (2, 2),  // 15 TX flags
    (1, 1),  // 16 RTS retries
    (1, 1),  // 17 Data retries
    (4, 8),  // 18 XChannel
    (1, 3),  // 19 MCS
    (4, 8),  // 20 A-MPDU status
    (2, 12), // 21 VHT
    (8, 12), // 22 Timestamp
    (2, 12), // 23 HE
    (2, 12), // 24 HE-MU
    (2, 6),  // 25 HE-MU other user
    (1, 1),  // 26 Zero-length PSDU
    (2, 4),  // 27 L-SIG
];

fn le16(ctx: &Ctx, offset: usize) -> Option<u16> {
    ctx.array(offset).map(u16::from_le_bytes)
}

fn le32(ctx: &Ctx, offset: usize) -> Option<u32> {
    ctx.array(offset).map(u32::from_le_bytes)
}

fn le64(ctx: &Ctx, offset: usize) -> Option<u64> {
    ctx.array(offset).map(u64::from_le_bytes)
}

/// Wi-Fi channel number of a centre frequency in MHz.
pub(crate) fn channel_of(freq: u16) -> Option<u16> {
    match freq {
        2484 => Some(14),
        2412..=2472 => Some((freq - 2407) / 5),
        // 6 GHz (Wi-Fi 6E / 7): channel 2 is special, the rest from 5950.
        5935 => Some(2),
        5955..=7115 => Some((freq - 5950) / 5),
        5000..=5925 => Some((freq - 5000) / 5),
        _ => None,
    }
}

/// Radiotap header, then the 802.11 frame it describes.
pub(super) fn radiotap(ctx: &mut Ctx, off: usize) {
    let (Some(version), Some(length)) = (ctx.u8(off), le16(ctx, off + 2)) else {
        truncated_radiotap(ctx, off);
        return;
    };
    let length = usize::from(length);
    if ctx.fits(off, length).is_none() || length < 8 {
        truncated_radiotap(ctx, off);
        return;
    }
    let header_end = off + length;
    let mut layer = Layer::new(
        "radiotap",
        format!("Radiotap Header v{version}, Length {length}"),
        off,
        length,
    );
    layer.push(Field::uint(
        "radiotap.version",
        "Header revision",
        off,
        1,
        version,
    ));
    layer.push(Field::uint(
        "radiotap.length",
        "Header length",
        off + 2,
        2,
        length as u64,
    ));
    if version != 0 {
        layer.invalid(off, 1, "Unknown radiotap version");
        ctx.push(layer);
        ctx.top("Radiotap", "Unknown radiotap version");
        ctx.data_layer(header_end, ctx.data.len());
        return;
    }

    // The present words: bit 31 announces one more.
    let mut words = Vec::new();
    let mut at = off + 4;
    while words.len() < MAX_PRESENT_WORDS && at + 4 <= header_end {
        let Some(word) = le32(ctx, at) else { break };
        words.push(word);
        at += 4;
        if word & 0x8000_0000 == 0 {
            break;
        }
    }
    let present = words.first().copied().unwrap_or_default();
    layer.push(
        Field::uint("radiotap.present", "Present flags", off + 4, 4, present)
            .with_display(format!("0x{present:08x}")),
    );

    let mut info = RadioInfo::default();
    // Fields of the first namespace, in bit order, aligned to the start of
    // the header. Later namespaces (more antennas, vendor data) are skipped.
    let mut pos = at - off;
    for (bit, &(align, size)) in RADIOTAP_FIELDS.iter().enumerate() {
        if present & (1 << bit) == 0 {
            continue;
        }
        pos = pos.next_multiple_of(align);
        let field_at = off + pos;
        if pos + size > length {
            layer.invalid(field_at, 0, "Radiotap field runs past the header");
            break;
        }
        radiotap_field(ctx, &mut layer, &mut info, bit, field_at);
        pos += size;
    }
    ctx.push(layer);
    ctx.top("Radiotap", "");

    // The FCS (when present) is not part of the frame body.
    let mut end = ctx.data.len();
    let fcs = info.flags & FLAG_FCS != 0 && end >= header_end + 4;
    if fcs {
        end -= 4;
    }
    let datapad = info.flags & FLAG_DATA_PAD != 0;
    ieee80211(ctx, header_end, end, datapad);
    if fcs {
        add_fcs(ctx, end, info.flags & FLAG_BAD_FCS != 0);
    }
}

fn truncated_radiotap(ctx: &mut Ctx, off: usize) {
    let mut layer = Layer::new("radiotap", "Radiotap Header", off, ctx.data.len());
    layer.truncated(off);
    ctx.top("Radiotap", "Truncated radiotap header");
    ctx.push(layer);
}

/// What the 802.11 dissector needs from radiotap.
#[derive(Default)]
struct RadioInfo {
    flags: u8,
}

fn radiotap_field(ctx: &Ctx, layer: &mut Layer, info: &mut RadioInfo, bit: usize, at: usize) {
    let byte = ctx.u8(at).unwrap_or_default();
    match bit {
        0 => {
            let tsft = le64(ctx, at).unwrap_or_default();
            layer.push(
                Field::uint("radiotap.tsft", "MAC timestamp", at, 8, tsft)
                    .with_display(format!("{tsft} µs")),
            );
        }
        1 => {
            info.flags = byte;
            let flag = |key, label, mask| Field::flag(key, label, at, byte & mask != 0);
            layer.push(
                Field::uint("radiotap.flags", "Flags", at, 1, byte)
                    .with_display(format!("0x{byte:02x}"))
                    .with_children(vec![
                        flag(
                            "radiotap.flags.preamble",
                            "Short preamble",
                            FLAG_SHORT_PREAMBLE,
                        ),
                        flag("radiotap.flags.fcs", "FCS at end", FLAG_FCS),
                        flag("radiotap.flags.datapad", "Data padding", FLAG_DATA_PAD),
                        flag("radiotap.flags.badfcs", "Bad FCS", FLAG_BAD_FCS),
                        flag(
                            "radiotap.flags.shortgi",
                            "Short guard interval",
                            FLAG_SHORT_GI,
                        ),
                    ]),
            );
        }
        2 => layer.push(Field::text(
            "radiotap.datarate",
            "Data rate",
            at,
            1,
            format!("{} Mb/s", rate_text(byte)),
        )),
        3 => {
            let freq = le16(ctx, at).unwrap_or_default();
            let flags = le16(ctx, at + 2).unwrap_or_default();
            let display = match channel_of(freq) {
                Some(channel) => format!("{freq} MHz (channel {channel})"),
                None => format!("{freq} MHz"),
            };
            layer.push(
                Field::uint("radiotap.channel.freq", "Channel frequency", at, 2, freq)
                    .with_display(display),
            );
            if let Some(channel) = channel_of(freq) {
                layer.push(Field::uint("radiotap.channel", "Channel", at, 2, channel));
            }
            layer.push(
                Field::uint("radiotap.channel.flags", "Channel flags", at + 2, 2, flags)
                    .with_display(format!("0x{flags:04x}")),
            );
        }
        5 => layer.push(Field::text(
            "radiotap.dbm_antsignal",
            "Signal strength",
            at,
            1,
            format!("{} dBm", byte as i8),
        )),
        6 => layer.push(Field::text(
            "radiotap.dbm_antnoise",
            "Noise level",
            at,
            1,
            format!("{} dBm", byte as i8),
        )),
        10 => layer.push(Field::text(
            "radiotap.dbm_tx_power",
            "Transmit power",
            at,
            1,
            format!("{} dBm", byte as i8),
        )),
        11 => layer.push(Field::uint("radiotap.antenna", "Antenna", at, 1, byte)),
        12 => layer.push(Field::uint(
            "radiotap.db_antsignal",
            "Signal (dB)",
            at,
            1,
            byte,
        )),
        19 => mcs_field(ctx, layer, at),
        21 => vht_field(ctx, layer, at),
        23 => layer.push(Field::text(
            "radiotap.he",
            "HE information",
            at,
            12,
            "Wi-Fi 6 (802.11ax)",
        )),
        _ => {}
    }
}

/// Legacy rate in units of 500 kb/s, e.g. `5.5` or `54`.
fn rate_text(units: u8) -> String {
    let half = units & 0x7f;
    if half.is_multiple_of(2) {
        (half / 2).to_string()
    } else {
        format!("{}.5", half / 2)
    }
}

/// 802.11n rate: known bits, flags, MCS index.
fn mcs_field(ctx: &Ctx, layer: &mut Layer, at: usize) {
    let known = ctx.u8(at).unwrap_or_default();
    let flags = ctx.u8(at + 1).unwrap_or_default();
    let index = ctx.u8(at + 2).unwrap_or_default();
    let mut children = Vec::new();
    if known & 0x01 != 0 {
        let width = match flags & 0x03 {
            0 => "20 MHz",
            1 => "40 MHz",
            2 => "20 MHz (lower)",
            _ => "20 MHz (upper)",
        };
        children.push(Field::text(
            "radiotap.mcs.bw",
            "Bandwidth",
            at + 1,
            1,
            width,
        ));
    }
    if known & 0x02 != 0 {
        children.push(Field::uint(
            "radiotap.mcs.index",
            "MCS index",
            at + 2,
            1,
            index,
        ));
    }
    layer.push(
        Field::text(
            "radiotap.mcs",
            "MCS information",
            at,
            3,
            "Wi-Fi 4 (802.11n)",
        )
        .with_children(children),
    );
}

/// 802.11ac rate: bandwidth and the MCS / streams of the first user.
fn vht_field(ctx: &Ctx, layer: &mut Layer, at: usize) {
    let bandwidth = ctx.u8(at + 3).unwrap_or_default();
    let mcs_nss = ctx.u8(at + 4).unwrap_or_default();
    let width = match bandwidth {
        0 => "20 MHz",
        1..=3 => "40 MHz",
        4..=10 => "80 MHz",
        11..=25 => "160 MHz",
        _ => "unknown",
    };
    let mut children = vec![Field::text(
        "radiotap.vht.bw",
        "Bandwidth",
        at + 3,
        1,
        width,
    )];
    if mcs_nss & 0x0f != 0 {
        children.push(Field::uint(
            "radiotap.vht.mcs",
            "MCS index",
            at + 4,
            1,
            mcs_nss >> 4,
        ));
        children.push(Field::uint(
            "radiotap.vht.nss",
            "Spatial streams",
            at + 4,
            1,
            mcs_nss & 0x0f,
        ));
    }
    layer.push(
        Field::text(
            "radiotap.vht",
            "VHT information",
            at,
            12,
            "Wi-Fi 5 (802.11ac)",
        )
        .with_children(children),
    );
}

fn add_fcs(ctx: &mut Ctx, at: usize, bad: bool) {
    let fcs = le32(ctx, at).unwrap_or_default();
    let status = if bad { "incorrect" } else { "not verified" };
    let mut layer = Layer::new("wlan.fcs", "Frame check sequence", at, 4);
    layer.push(
        Field::uint("wlan.fcs", "Frame check sequence", at, 4, fcs)
            .with_display(format!("0x{fcs:08x} [{status}]")),
    );
    if bad {
        layer.invalid(at, 4, "The radio reported a bad frame check sequence");
    }
    ctx.push(layer);
}

const TYPE_MANAGEMENT: u8 = 0;
const TYPE_CONTROL: u8 = 1;
const TYPE_DATA: u8 = 2;

fn frame_name(kind: u8, subtype: u8) -> &'static str {
    match (kind, subtype) {
        (TYPE_MANAGEMENT, 0) => "Association Request",
        (TYPE_MANAGEMENT, 1) => "Association Response",
        (TYPE_MANAGEMENT, 2) => "Reassociation Request",
        (TYPE_MANAGEMENT, 3) => "Reassociation Response",
        (TYPE_MANAGEMENT, 4) => "Probe Request",
        (TYPE_MANAGEMENT, 5) => "Probe Response",
        (TYPE_MANAGEMENT, 6) => "Timing Advertisement",
        (TYPE_MANAGEMENT, 8) => "Beacon frame",
        (TYPE_MANAGEMENT, 9) => "ATIM",
        (TYPE_MANAGEMENT, 10) => "Disassociate",
        (TYPE_MANAGEMENT, 11) => "Authentication",
        (TYPE_MANAGEMENT, 12) => "Deauthentication",
        (TYPE_MANAGEMENT, 13) => "Action",
        (TYPE_MANAGEMENT, 14) => "Action No Ack",
        (TYPE_CONTROL, 2) => "Trigger",
        (TYPE_CONTROL, 4) => "Beamforming Report Poll",
        (TYPE_CONTROL, 5) => "NDP Announcement",
        (TYPE_CONTROL, 6) => "Control Frame Extension",
        (TYPE_CONTROL, 7) => "Control Wrapper",
        (TYPE_CONTROL, 8) => "Block Ack Request",
        (TYPE_CONTROL, 9) => "Block Ack",
        (TYPE_CONTROL, 10) => "Power-Save Poll",
        (TYPE_CONTROL, 11) => "Request-to-send",
        (TYPE_CONTROL, 12) => "Clear-to-send",
        (TYPE_CONTROL, 13) => "Acknowledgement",
        (TYPE_CONTROL, 14) => "CF-End",
        (TYPE_CONTROL, 15) => "CF-End + CF-Ack",
        (TYPE_DATA, 0) => "Data",
        (TYPE_DATA, 1..=3) => "Data + CF",
        (TYPE_DATA, 4) => "Null function (No data)",
        (TYPE_DATA, 5..=7) => "CF (No data)",
        (TYPE_DATA, 8) => "QoS Data",
        (TYPE_DATA, 9..=11) => "QoS Data + CF",
        (TYPE_DATA, 12) => "QoS Null function (No data)",
        (TYPE_DATA, 13..=15) => "QoS CF (No data)",
        (3, 1) => "DMG Beacon",
        (3, 3) => "S1G Beacon",
        _ => "Reserved",
    }
}

fn type_name(kind: u8) -> &'static str {
    match kind {
        TYPE_MANAGEMENT => "Management frame",
        TYPE_CONTROL => "Control frame",
        TYPE_DATA => "Data frame",
        _ => "Extension frame",
    }
}

/// The meaning of one address slot of the header.
type Roles = &'static [(&'static str, &'static str)];

const RA: (&str, &str) = ("wlan.ra", "Receiver address");
const TA: (&str, &str) = ("wlan.ta", "Transmitter address");
const DA: (&str, &str) = ("wlan.da", "Destination address");
const SA: (&str, &str) = ("wlan.sa", "Source address");
const BSSID: (&str, &str) = ("wlan.bssid", "BSS Id");

/// Address roles per slot: they depend on the frame type and on the
/// To DS / From DS bits (IEEE 802.11 table 9-30).
fn address_roles(kind: u8, subtype: u8, ds: u8) -> &'static [Roles] {
    match kind {
        TYPE_CONTROL => match subtype {
            // Clear-to-send and Acknowledgement carry only the receiver.
            12 | 13 => &[&[RA]],
            _ => &[&[RA], &[TA]],
        },
        TYPE_DATA => match ds {
            0 => &[&[RA, DA], &[TA, SA], &[BSSID]],
            1 => &[&[RA, BSSID], &[TA, SA], &[DA]],
            2 => &[&[RA, DA], &[TA, BSSID], &[SA]],
            _ => &[&[RA], &[TA], &[DA], &[SA]],
        },
        _ => &[&[RA, DA], &[TA, SA], &[BSSID]],
    }
}

/// An IEEE 802.11 frame from `off` to `end` (FCS excluded).
pub(super) fn ieee80211(ctx: &mut Ctx, off: usize, end: usize, datapad: bool) {
    let (Some(fc0), Some(flags)) = (ctx.u8(off), ctx.u8(off + 1)) else {
        let mut layer = Layer::new("wlan", "IEEE 802.11", off, end.saturating_sub(off));
        layer.truncated(off);
        ctx.top("802.11", "Truncated 802.11 frame");
        ctx.push(layer);
        return;
    };
    let version = fc0 & 0x03;
    let kind = (fc0 >> 2) & 0x03;
    let subtype = fc0 >> 4;
    let name = frame_name(kind, subtype);
    let ds = flags & 0x03;
    let protected = flags & 0x40 != 0;

    let flag = |key, label, mask: u8| Field::flag(key, label, off + 1, flags & mask != 0);
    let fc = Field::uint(
        "wlan.fc",
        "Frame Control",
        off,
        2,
        u16::from_le_bytes([fc0, flags]),
    )
    .with_display(format!("0x{:04x}", u16::from_be_bytes([fc0, flags])))
    .with_children(vec![
        Field::uint("wlan.fc.version", "Version", off, 1, version),
        Field::uint("wlan.fc.type", "Type", off, 1, kind)
            .with_display(format!("{} ({kind})", type_name(kind))),
        Field::uint("wlan.fc.subtype", "Subtype", off, 1, subtype)
            .with_display(format!("{name} ({subtype})")),
        Field::uint(
            "wlan.fc.type_subtype",
            "Type/Subtype",
            off,
            1,
            (kind << 4) | subtype,
        )
        .with_display(format!("{name} (0x{:04x})", (kind << 4) | subtype)),
        flag("wlan.fc.tods", "To DS", 0x01),
        flag("wlan.fc.fromds", "From DS", 0x02),
        flag("wlan.fc.frag", "More fragments", 0x04),
        flag("wlan.fc.retry", "Retry", 0x08),
        flag("wlan.fc.pwrmgt", "Power management", 0x10),
        flag("wlan.fc.moredata", "More data", 0x20),
        flag("wlan.fc.protected", "Protected", 0x40),
        flag("wlan.fc.order", "+HTC/Order", 0x80),
    ]);

    let mut title = format!("IEEE 802.11 {name}");
    if protected {
        title.push_str(", protected");
    }
    if flags & 0x08 != 0 {
        title.push_str(", retry");
    }
    let mut layer = Layer::new("wlan", title, off, end.saturating_sub(off));
    layer.push(fc);
    if version != 0 {
        layer.invalid(off, 1, "Unknown 802.11 protocol version");
        ctx.push(layer);
        ctx.top("802.11", format!("{name} (unknown version)"));
        return;
    }

    let mut header_ok = true;
    match le16(ctx, off + 2) {
        Some(duration) if off + 4 <= end => {
            layer.push(Field::uint(
                "wlan.duration",
                "Duration/ID",
                off + 2,
                2,
                duration,
            ));
        }
        _ => header_ok = false,
    }

    let mut source: Option<String> = None;
    let mut destination: Option<String> = None;
    let mut transmitter: Option<String> = None;
    let mut receiver: Option<String> = None;
    let slots = address_roles(kind, subtype, ds);
    for (slot, roles) in slots.iter().enumerate() {
        if !header_ok {
            break;
        }
        // The 4th address of a data frame comes after the sequence number.
        let pos = if slot == 3 {
            off + 24
        } else {
            off + 4 + 6 * slot
        };
        let Some(mac) = ctx.mac(pos).filter(|_| pos + 6 <= end) else {
            header_ok = false;
            break;
        };
        let text = MacAddr(mac).to_string();
        for &(key, label) in *roles {
            layer.push(Field::mac(key, label, pos, mac));
            match key {
                "wlan.sa" => source = Some(text.clone()),
                "wlan.da" => destination = Some(text.clone()),
                "wlan.ta" => transmitter = Some(text.clone()),
                "wlan.ra" => receiver = Some(text.clone()),
                _ => {}
            }
        }
    }
    let mut at = off + 4 + 6 * slots.len().min(3);
    if let Some(dst) = destination.or(receiver) {
        ctx.endpoints(source.or(transmitter).unwrap_or_default(), dst);
    }

    // Sequence control: every frame but control frames.
    let mut sequence = None;
    if header_ok && kind != TYPE_CONTROL {
        match le16(ctx, at).filter(|_| at + 2 <= end) {
            Some(control) => {
                sequence = Some(control >> 4);
                layer.push(Field::uint(
                    "wlan.frag",
                    "Fragment number",
                    at,
                    2,
                    control & 0x0f,
                ));
                layer.push(Field::uint(
                    "wlan.seq",
                    "Sequence number",
                    at,
                    2,
                    control >> 4,
                ));
            }
            None => header_ok = false,
        }
        at += 2;
        if ds == 3 && kind == TYPE_DATA {
            at += 6;
        }
    }
    let qos = kind == TYPE_DATA && subtype & 0x08 != 0;
    let mut amsdu = false;
    if header_ok && qos {
        match le16(ctx, at).filter(|_| at + 2 <= end) {
            Some(control) => {
                amsdu = control & 0x80 != 0;
                layer.push(
                    Field::uint("wlan.qos", "QoS Control", at, 2, control)
                        .with_display(format!("0x{control:04x}"))
                        .with_children(vec![
                            Field::uint("wlan.qos.tid", "TID", at, 1, control & 0x0f),
                            Field::flag("wlan.qos.amsdupresent", "A-MSDU present", at, amsdu),
                        ]),
                );
            }
            None => header_ok = false,
        }
        at += 2;
    }
    if header_ok && flags & 0x80 != 0 && (qos || kind == TYPE_MANAGEMENT) {
        match le32(ctx, at).filter(|_| at + 4 <= end) {
            Some(control) => layer.push(
                Field::uint("wlan.htc", "HT Control", at, 4, control)
                    .with_display(format!("0x{control:08x}")),
            ),
            None => header_ok = false,
        }
        at += 4;
    }

    let mut info = name.to_owned();
    if let Some(seq) = sequence {
        info.push_str(&format!(", SN={seq}"));
    }
    if !header_ok {
        layer.truncated(at.min(end));
        layer.length = super::to_u32(end.saturating_sub(off));
        ctx.push(layer);
        ctx.top("802.11", info);
        return;
    }
    layer.length = super::to_u32(at - off);
    ctx.push(layer);

    // Monitor-mode drivers may pad the header to 4 bytes.
    let body = if datapad {
        off + (at - off).next_multiple_of(4)
    } else {
        at
    };
    let body = body.min(end);
    ctx.top("802.11", info.clone());

    if protected && kind != TYPE_CONTROL {
        protected_body(ctx, body, end);
        ctx.top("802.11", format!("{info}, protected"));
        return;
    }
    match kind {
        TYPE_MANAGEMENT => {
            if let Some(extra) = management(ctx, subtype, body, end) {
                ctx.top("802.11", format!("{info}, {extra}"));
            }
        }
        // Null functions carry no data; A-MSDU subframes are not split.
        TYPE_DATA if subtype & 0x04 == 0 && !amsdu && body < end => link::llc(ctx, body, end),
        _ => ctx.data_layer(body, end),
    }
}

/// Encrypted payload: the CCMP / TKIP header, then bytes that stay
/// encrypted (NetScope never decrypts).
fn protected_body(ctx: &mut Ctx, off: usize, end: usize) {
    if off >= end {
        return;
    }
    let mut at = off;
    if let Some(key_byte) = ctx.u8(off + 3).filter(|_| off + 8 <= end) {
        // Extended IV bit: CCMP, GCMP and TKIP use an 8-byte header.
        if key_byte & 0x20 != 0 {
            let mut layer = Layer::new("wlan.ccmp", "CCMP / TKIP parameters", off, 8);
            layer.push(Field::uint(
                "wlan.ccmp.keyid",
                "Key index",
                off + 3,
                1,
                key_byte >> 6,
            ));
            ctx.push(layer);
            at = off + 8;
        }
    }
    if at < end {
        let len = end - at;
        let mut layer = Layer::new(
            "data",
            format!("Encrypted data ({len} bytes, not decrypted)"),
            at,
            len,
        );
        layer.push(Field::uint("data.len", "Length", at, len, len as u64));
        ctx.push(layer);
    }
}

fn reason_name(code: u16) -> &'static str {
    match code {
        1 => "Unspecified reason",
        2 => "Previous authentication no longer valid",
        3 => "Station is leaving (or has left) the network",
        4 => "Disassociated due to inactivity",
        5 => "Access point cannot handle all associated stations",
        6 => "Class 2 frame received from nonauthenticated station",
        7 => "Class 3 frame received from nonassociated station",
        8 => "Station is leaving the BSS",
        9 => "Station is not authenticated",
        14 => "Message integrity code failure",
        15 => "4-way handshake timeout",
        16 => "Group key handshake timeout",
        23 => "IEEE 802.1X authentication failed",
        _ => "Other reason",
    }
}

fn status_name(code: u16) -> &'static str {
    match code {
        0 => "Successful",
        1 => "Unspecified failure",
        12 => "Association denied for another reason",
        13 => "Authentication algorithm not supported",
        15 => "Authentication rejected: challenge failure",
        17 => "Access point cannot handle more stations",
        30 => "Rejected temporarily, try again later",
        53 => "Invalid PMKID",
        _ => "Other status",
    }
}

fn auth_algorithm(code: u16) -> &'static str {
    match code {
        0 => "Open System",
        1 => "Shared Key",
        2 => "Fast BSS Transition",
        3 => "SAE (WPA3)",
        4 => "FILS shared key",
        _ => "Other",
    }
}

/// Fixed fields of a management frame, then its tagged parameters.
/// Returns extra text for the Info column (the SSID, a reason).
fn management(ctx: &mut Ctx, subtype: u8, off: usize, end: usize) -> Option<String> {
    let mut layer = Layer::new(
        "wlan.mgt",
        "IEEE 802.11 Wireless Management",
        off,
        end.saturating_sub(off),
    );
    let mut at = off;
    let mut extra = None;
    let fits = |at: usize, len: usize| at + len <= end;

    macro_rules! need {
        ($len:expr) => {
            if !fits(at, $len) {
                layer.truncated(at);
                ctx.push(layer);
                return extra;
            }
        };
    }
    let capabilities = |ctx: &Ctx, at: usize| {
        let cap = le16(ctx, at).unwrap_or_default();
        let flag = |key, label, mask: u16| Field::flag(key, label, at, cap & mask != 0);
        Field::uint("wlan.fixed.capabilities", "Capabilities", at, 2, cap)
            .with_display(format!("0x{cap:04x}"))
            .with_children(vec![
                flag("wlan.fixed.capabilities.ess", "Access point (ESS)", 0x0001),
                flag("wlan.fixed.capabilities.ibss", "Ad hoc (IBSS)", 0x0002),
                flag(
                    "wlan.fixed.capabilities.privacy",
                    "Privacy (encryption)",
                    0x0010,
                ),
                flag("wlan.fixed.capabilities.preamble", "Short preamble", 0x0020),
                flag(
                    "wlan.fixed.capabilities.short_slot_time",
                    "Short slot time",
                    0x0400,
                ),
            ])
    };

    let tagged = match subtype {
        // Association request: capabilities, listen interval.
        0 | 2 => {
            need!(if subtype == 2 { 10 } else { 4 });
            layer.push(capabilities(ctx, at));
            let listen = le16(ctx, at + 2).unwrap_or_default();
            layer.push(Field::uint(
                "wlan.fixed.listen_ival",
                "Listen interval",
                at + 2,
                2,
                listen,
            ));
            at += 4;
            if subtype == 2 {
                if let Some(mac) = ctx.mac(at) {
                    layer.push(Field::mac("wlan.fixed.current_ap", "Current AP", at, mac));
                }
                at += 6;
            }
            true
        }
        // Association response: capabilities, status, association id.
        1 | 3 => {
            need!(6);
            layer.push(capabilities(ctx, at));
            let status = le16(ctx, at + 2).unwrap_or_default();
            layer.push(
                Field::uint("wlan.fixed.status_code", "Status code", at + 2, 2, status)
                    .with_display(format!("{} ({status})", status_name(status))),
            );
            let aid = le16(ctx, at + 4).unwrap_or_default() & 0x3fff;
            layer.push(Field::uint(
                "wlan.fixed.aid",
                "Association ID",
                at + 4,
                2,
                aid,
            ));
            at += 6;
            true
        }
        4 => true,
        // Beacon and probe response: timestamp, interval, capabilities.
        5 | 8 => {
            need!(12);
            let timestamp = le64(ctx, at).unwrap_or_default();
            layer.push(Field::uint(
                "wlan.fixed.timestamp",
                "Timestamp",
                at,
                8,
                timestamp,
            ));
            let interval = le16(ctx, at + 8).unwrap_or_default();
            layer.push(
                Field::uint("wlan.fixed.beacon", "Beacon interval", at + 8, 2, interval)
                    .with_display(format!(
                        "{interval} TU ({:.1} ms)",
                        f64::from(interval) * 1.024
                    )),
            );
            layer.push(capabilities(ctx, at + 10));
            at += 12;
            true
        }
        // Disassociation and deauthentication: a reason code.
        10 | 12 => {
            need!(2);
            let reason = le16(ctx, at).unwrap_or_default();
            layer.push(
                Field::uint("wlan.fixed.reason_code", "Reason code", at, 2, reason)
                    .with_display(format!("{} ({reason})", reason_name(reason))),
            );
            extra = Some(format!("Reason={reason}"));
            at += 2;
            false
        }
        11 => {
            need!(6);
            let algorithm = le16(ctx, at).unwrap_or_default();
            layer.push(
                Field::uint(
                    "wlan.fixed.auth.alg",
                    "Authentication algorithm",
                    at,
                    2,
                    algorithm,
                )
                .with_display(format!("{} ({algorithm})", auth_algorithm(algorithm))),
            );
            let seq = le16(ctx, at + 2).unwrap_or_default();
            layer.push(Field::uint(
                "wlan.fixed.auth_seq",
                "Authentication sequence",
                at + 2,
                2,
                seq,
            ));
            let status = le16(ctx, at + 4).unwrap_or_default();
            layer.push(
                Field::uint("wlan.fixed.status_code", "Status code", at + 4, 2, status)
                    .with_display(format!("{} ({status})", status_name(status))),
            );
            at += 6;
            // SAE carries its exchange, not tags, after the fixed fields.
            algorithm != 3
        }
        13 | 14 => {
            need!(1);
            let category = ctx.u8(at).unwrap_or_default();
            layer.push(Field::uint(
                "wlan.fixed.category_code",
                "Category code",
                at,
                1,
                category,
            ));
            at += 1;
            false
        }
        _ => false,
    };

    if tagged {
        let mut count = 0;
        while at + 2 <= end && count < MAX_TAGS {
            count += 1;
            let id = ctx.u8(at).unwrap_or_default();
            let len = usize::from(ctx.u8(at + 1).unwrap_or_default());
            if at + 2 + len > end {
                layer.invalid(at, end - at, "Tagged parameter runs past the frame");
                break;
            }
            let (field, ssid) = tag(ctx, id, at, len);
            if let Some(ssid) = ssid
                && extra.is_none()
            {
                extra = Some(format!("SSID={ssid}"));
            }
            layer.push(field);
            at += 2 + len;
        }
    }
    let rest_start = at;
    ctx.push(layer);
    if !tagged && rest_start < end {
        ctx.data_layer(rest_start, end);
    }
    extra
}

fn tag_name(id: u8) -> &'static str {
    match id {
        0 => "SSID parameter set",
        1 => "Supported rates",
        3 => "DS parameter set",
        5 => "Traffic indication map",
        7 => "Country information",
        11 => "BSS load",
        32 => "Power constraint",
        33 => "Power capability",
        36 => "Supported channels",
        42 => "ERP information",
        45 => "HT capabilities",
        48 => "RSN information",
        50 => "Extended supported rates",
        54 => "Mobility domain",
        59 => "Supported operating classes",
        61 => "HT operation",
        70 => "RM enabled capabilities",
        127 => "Extended capabilities",
        191 => "VHT capabilities",
        192 => "VHT operation",
        221 => "Vendor specific",
        255 => "Element ID extension",
        _ => "Tagged parameter",
    }
}

/// One tagged parameter; also returns the SSID text for the Info column.
fn tag(ctx: &Ctx, id: u8, at: usize, len: usize) -> (Field, Option<String>) {
    let value_at = at + 2;
    let bytes = ctx.bytes(value_at, len).unwrap_or_default();
    let mut children = Vec::new();
    let mut ssid_info = None;
    let display = match id {
        0 => {
            let (shown, info) = if bytes.is_empty() {
                ("Wildcard (any network)".to_owned(), "Wildcard".to_owned())
            } else if bytes.iter().all(|&b| b == 0) {
                ("(hidden)".to_owned(), "(hidden)".to_owned())
            } else {
                let text = printable(bytes, MAX_SSID);
                (text.clone(), format!("\"{text}\""))
            };
            children.push(
                Field::new(
                    "wlan.ssid",
                    "SSID",
                    value_at,
                    len,
                    Value::Text(printable(bytes, MAX_SSID)),
                )
                .with_display(shown.clone()),
            );
            ssid_info = Some(info);
            shown
        }
        1 | 50 => {
            let rates: Vec<String> = bytes
                .iter()
                .map(|&r| {
                    let basic = if r & 0x80 != 0 { "(B)" } else { "" };
                    format!("{}{basic}", rate_text(r))
                })
                .collect();
            format!("{} Mb/s", rates.join(", "))
        }
        3 if len >= 1 => {
            let channel = bytes[0];
            children.push(Field::uint(
                "wlan.ds.current_channel",
                "Current channel",
                value_at,
                1,
                channel,
            ));
            format!("Current channel: {channel}")
        }
        5 if len >= 2 => format!("DTIM {} of {}", bytes[0], bytes[1]),
        7 if len >= 2 => {
            let code = printable(&bytes[..2], 2);
            children.push(Field::new(
                "wlan.country_info.code",
                "Code",
                value_at,
                2,
                Value::Text(code.clone()),
            ));
            code
        }
        48 => rsn(bytes, value_at, &mut children),
        61 if len >= 1 => {
            let channel = bytes[0];
            children.push(Field::uint(
                "wlan.ht.info.primarychannel",
                "Primary channel",
                value_at,
                1,
                channel,
            ));
            format!("Primary channel: {channel}")
        }
        221 if len >= 3 => {
            let oui = [bytes[0], bytes[1], bytes[2]];
            let kind = bytes.get(3).copied();
            let what = match (oui, kind) {
                ([0x00, 0x50, 0xf2], Some(1)) => "WPA information element (WPA1)",
                ([0x00, 0x50, 0xf2], Some(2)) => "WMM / WME",
                ([0x00, 0x50, 0xf2], Some(4)) => "Wi-Fi Protected Setup (WPS)",
                ([0x50, 0x6f, 0x9a], _) => "Wi-Fi Alliance",
                _ => "Vendor data",
            };
            children.push(
                Field::uint(
                    "wlan.tag.oui",
                    "OUI",
                    value_at,
                    3,
                    u32::from_be_bytes([0, oui[0], oui[1], oui[2]]),
                )
                .with_display(format!("{:02x}:{:02x}:{:02x}", oui[0], oui[1], oui[2])),
            );
            what.to_owned()
        }
        255 if len >= 1 => match bytes[0] {
            35 => "HE capabilities (Wi-Fi 6)".to_owned(),
            36 => "HE operation (Wi-Fi 6)".to_owned(),
            108 => "EHT operation (Wi-Fi 7)".to_owned(),
            other => format!("Extension {other}"),
        },
        _ => format!("{len} bytes"),
    };
    let field = Field::uint("wlan.tag.number", tag_name(id), at, 2 + len, id)
        .with_display(display)
        .with_children(children);
    (field, ssid_info)
}

fn cipher_name(suite: [u8; 4]) -> String {
    match suite {
        [0x00, 0x0f, 0xac, kind] => match kind {
            1 => "WEP-40",
            2 => "TKIP",
            4 => "CCMP-128 (AES)",
            5 => "WEP-104",
            6 => "BIP-CMAC-128",
            8 => "GCMP-128",
            9 => "GCMP-256",
            10 => "CCMP-256",
            _ => "Other cipher",
        }
        .to_owned(),
        [a, b, c, kind] => format!("{a:02x}:{b:02x}:{c:02x} type {kind}"),
    }
}

fn akm_name(suite: [u8; 4]) -> String {
    match suite {
        [0x00, 0x0f, 0xac, kind] => match kind {
            1 => "802.1X (Enterprise)",
            2 => "PSK (Personal)",
            3 => "FT over 802.1X",
            4 => "FT-PSK",
            5 => "802.1X SHA-256",
            6 => "PSK SHA-256",
            8 => "SAE (WPA3 Personal)",
            9 => "FT-SAE",
            11 => "802.1X Suite B",
            12 => "802.1X Suite B 192-bit",
            18 => "OWE (Enhanced Open)",
            24 => "SAE with group-dependent hash",
            _ => "Other key management",
        }
        .to_owned(),
        [a, b, c, kind] => format!("{a:02x}:{b:02x}:{c:02x} type {kind}"),
    }
}

/// RSN element: the ciphers and key management of WPA2 / WPA3.
fn rsn(bytes: &[u8], at: usize, children: &mut Vec<Field>) -> String {
    let suite = |i: usize| -> Option<[u8; 4]> { bytes.get(i..i + 4)?.try_into().ok() };
    let count = |i: usize| -> Option<usize> {
        Some(usize::from(u16::from_le_bytes(
            bytes.get(i..i + 2)?.try_into().ok()?,
        )))
    };
    let Some(version) = count(0) else {
        return "Too short".to_owned();
    };
    children.push(Field::uint(
        "wlan.rsn.version",
        "RSN version",
        at,
        2,
        version as u64,
    ));
    let mut pos = 2;
    let mut parts = Vec::new();
    if let Some(group) = suite(pos) {
        children.push(Field::new(
            "wlan.rsn.gcs.type",
            "Group cipher",
            at + pos,
            4,
            Value::Text(cipher_name(group)),
        ));
        pos += 4;
    }
    let mut lists = [
        ("wlan.rsn.pcs.type", "Pairwise cipher", Vec::new()),
        ("wlan.rsn.akms.type", "Key management (AKM)", Vec::new()),
    ];
    for (index, (key, label, names)) in lists.iter_mut().enumerate() {
        let Some(n) = count(pos) else { break };
        pos += 2;
        for _ in 0..n.min(MAX_SUITES) {
            let Some(s) = suite(pos) else { break };
            let name = if index == 0 {
                cipher_name(s)
            } else {
                akm_name(s)
            };
            children.push(Field::new(
                key,
                label,
                at + pos,
                4,
                Value::Text(name.clone()),
            ));
            names.push(name);
            pos += 4;
        }
    }
    if let Some(caps) = count(pos) {
        let caps = caps as u16;
        children.push(
            Field::uint(
                "wlan.rsn.capabilities",
                "RSN capabilities",
                at + pos,
                2,
                caps,
            )
            .with_display(format!("0x{caps:04x}"))
            .with_children(vec![
                Field::flag(
                    "wlan.rsn.capabilities.mfpr",
                    "Management frame protection required",
                    at + pos,
                    caps & 0x0040 != 0,
                ),
                Field::flag(
                    "wlan.rsn.capabilities.mfpc",
                    "Management frame protection capable",
                    at + pos,
                    caps & 0x0080 != 0,
                ),
            ]),
        );
    }
    for (_, _, names) in &lists {
        if !names.is_empty() {
            parts.push(names.join(" + "));
        }
    }
    if parts.is_empty() {
        format!("RSN version {version}")
    } else {
        parts.join(", ")
    }
}
