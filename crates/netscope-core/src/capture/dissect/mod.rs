//! Protocol dissectors: turn the bytes of a packet into a tree of layers
//! and fields for the detail view, plus the one-line summary of the packet
//! list (source, destination, protocol, info).
//!
//! Written from the protocol specifications (RFCs, IEEE 802); no code from
//! Wireshark. Every field records its **byte offset and length** in the
//! packet, so the UI can highlight its bytes in the hex view. All reads are
//! bounds-checked: a short or malformed packet yields a layer marked
//! `malformed`, never a panic.

mod app;
mod arp;
#[cfg(test)]
pub(crate) mod build;
mod dhcp;
mod dns;
mod http;
mod icmp;
mod ip;
mod link;
mod tls;
mod transport;
mod wlan;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;
use specta::Type;

use super::LinkType;
use crate::rawnet::MacAddr;

/// A dissected packet.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Dissection {
    /// Outermost first: frame, Ethernet, IP, TCP, …
    pub layers: Vec<Layer>,
    pub summary: Summary,
}

impl Dissection {
    /// All fields of all layers, depth first.
    pub fn fields(&self) -> Vec<&Field> {
        fn walk<'a>(fields: &'a [Field], out: &mut Vec<&'a Field>) {
            for field in fields {
                out.push(field);
                walk(&field.children, out);
            }
        }
        let mut out = Vec::new();
        for layer in &self.layers {
            walk(&layer.fields, &mut out);
        }
        out
    }

    pub fn has_layer(&self, protocol: &str) -> bool {
        self.layers.iter().any(|l| l.protocol == protocol)
    }

    pub fn is_malformed(&self) -> bool {
        self.layers.iter().any(|l| l.malformed)
    }
}

/// The columns of the packet list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub source: String,
    pub destination: String,
    /// Highest protocol recognised (`TCP`, `ARP`, `DNS`, …).
    pub protocol: String,
    pub info: String,
}

/// One protocol header.
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Layer {
    /// Short filter name: `eth`, `ip`, `ipv6`, `tcp`, …
    pub protocol: &'static str,
    /// One-line description, e.g. `Internet Protocol Version 4, Src: …`.
    pub title: String,
    pub offset: u32,
    pub length: u32,
    pub fields: Vec<Field>,
    /// The packet ended early or a value was impossible.
    pub malformed: bool,
}

/// One value of a header, possibly with sub-fields (flags, options).
#[derive(Debug, Clone, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct Field {
    /// Filter name, e.g. `ip.ttl`, `tcp.flags.syn`.
    pub key: &'static str,
    /// English label, e.g. `Time to Live` (the UI may translate by key).
    pub label: &'static str,
    /// Value as shown, e.g. `64` or `0x0800 (IPv4)`.
    pub display: String,
    pub offset: u32,
    pub length: u32,
    pub children: Vec<Field>,
    /// Typed value for the display filter.
    #[serde(skip)]
    #[specta(skip)]
    pub value: Value,
}

/// Typed field value used by the display filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Value {
    /// Structure only (a group of sub-fields, a byte range).
    #[default]
    None,
    UInt(u64),
    Bool(bool),
    Ip(IpAddr),
    Mac([u8; 6]),
    Text(String),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::None => Ok(()),
            Value::UInt(v) => write!(f, "{v}"),
            Value::Bool(true) => f.write_str("Set"),
            Value::Bool(false) => f.write_str("Not set"),
            Value::Ip(ip) => write!(f, "{ip}"),
            Value::Mac(mac) => write!(f, "{}", MacAddr(*mac)),
            Value::Text(text) => f.write_str(text),
        }
    }
}

/// Text from the wire: invalid UTF-8 replaced, control characters escaped,
/// at most `max` characters.
pub(crate) fn printable(bytes: &[u8], max: usize) -> String {
    let mut out = String::new();
    for (i, c) in String::from_utf8_lossy(bytes).chars().enumerate() {
        if i == max {
            out.push('…');
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

fn to_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

impl Field {
    pub(crate) fn new(
        key: &'static str,
        label: &'static str,
        offset: usize,
        length: usize,
        value: Value,
    ) -> Self {
        Self {
            key,
            label,
            display: value.to_string(),
            offset: to_u32(offset),
            length: to_u32(length),
            children: Vec::new(),
            value,
        }
    }

    pub(crate) fn uint(
        key: &'static str,
        label: &'static str,
        offset: usize,
        length: usize,
        value: impl Into<u64>,
    ) -> Self {
        Self::new(key, label, offset, length, Value::UInt(value.into()))
    }

    /// A field without a typed value (groups, byte ranges).
    pub(crate) fn text(
        key: &'static str,
        label: &'static str,
        offset: usize,
        length: usize,
        display: impl Into<String>,
    ) -> Self {
        Self::new(key, label, offset, length, Value::None).with_display(display)
    }

    pub(crate) fn flag(key: &'static str, label: &'static str, offset: usize, set: bool) -> Self {
        Self::new(key, label, offset, 1, Value::Bool(set))
    }

    pub(crate) fn ip(key: &'static str, label: &'static str, offset: usize, ip: IpAddr) -> Self {
        let length = if ip.is_ipv4() { 4 } else { 16 };
        Self::new(key, label, offset, length, Value::Ip(ip))
    }

    /// A MAC address shown with its vendor, e.g. `…:ab (Intel Corporate)`.
    pub(crate) fn mac(key: &'static str, label: &'static str, offset: usize, mac: [u8; 6]) -> Self {
        let field = Self::new(key, label, offset, 6, Value::Mac(mac));
        match mac_vendor(mac) {
            Some(vendor) => {
                let display = format!("{} ({vendor})", field.display);
                field.with_display(display)
            }
            None => field,
        }
    }

    pub(crate) fn with_display(mut self, display: impl Into<String>) -> Self {
        self.display = display.into();
        self
    }

    pub(crate) fn with_children(mut self, children: Vec<Field>) -> Self {
        self.children = children;
        self
    }

    /// Keep the field and all sub-fields inside the captured bytes.
    fn clamp(&mut self, len: u32) {
        self.offset = self.offset.min(len);
        self.length = self.length.min(len - self.offset);
        for child in &mut self.children {
            child.clamp(len);
        }
    }
}

fn mac_vendor(mac: [u8; 6]) -> Option<&'static str> {
    let mac = MacAddr(mac);
    if mac == MacAddr::BROADCAST {
        return Some("Broadcast");
    }
    crate::discovery::oui::vendor(&mac.to_string())
}

impl Layer {
    pub(crate) fn new(
        protocol: &'static str,
        title: impl Into<String>,
        offset: usize,
        length: usize,
    ) -> Self {
        Self {
            protocol,
            title: title.into(),
            offset: to_u32(offset),
            length: to_u32(length),
            fields: Vec::new(),
            malformed: false,
        }
    }

    pub(crate) fn push(&mut self, field: Field) {
        self.fields.push(field);
    }

    /// Mark the layer as cut short at `offset`.
    pub(crate) fn truncated(&mut self, offset: usize) {
        self.malformed = true;
        self.push(Field::text(
            "_malformed",
            "Malformed packet",
            offset,
            0,
            "The packet ends before this header does",
        ));
    }

    /// Mark the layer as holding an impossible value.
    pub(crate) fn invalid(&mut self, offset: usize, length: usize, why: impl Into<String>) {
        self.malformed = true;
        self.push(Field::text(
            "_malformed",
            "Malformed packet",
            offset,
            length,
            why,
        ));
    }
}

/// State shared by the dissectors of one packet.
pub(crate) struct Ctx<'a> {
    pub(crate) data: &'a [u8],
    layers: Vec<Layer>,
    summary: Summary,
    /// TTL / hop limit of the IP header (shown in ICMP echo info).
    pub(crate) hop_limit: Option<u8>,
}

impl<'a> Ctx<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            layers: Vec::new(),
            summary: Summary::default(),
            hop_limit: None,
        }
    }

    pub(crate) fn push(&mut self, mut layer: Layer) {
        let len = to_u32(self.data.len());
        layer.offset = layer.offset.min(len);
        layer.length = layer.length.min(len - layer.offset);
        for field in &mut layer.fields {
            field.clamp(len);
        }
        self.layers.push(layer);
    }

    /// This layer is the highest one so far: it names the Protocol column
    /// and writes the Info column.
    pub(crate) fn top(&mut self, protocol: &str, info: impl Into<String>) {
        self.summary.protocol = protocol.to_owned();
        self.summary.info = info.into();
    }

    pub(crate) fn endpoints(&mut self, source: impl Into<String>, destination: impl Into<String>) {
        self.summary.source = source.into();
        self.summary.destination = destination.into();
    }

    /// Bytes no dissector understands.
    pub(crate) fn data_layer(&mut self, offset: usize, end: usize) {
        let end = end.min(self.data.len());
        if end <= offset {
            return;
        }
        let len = end - offset;
        let mut layer = Layer::new("data", format!("Data ({len} bytes)"), offset, len);
        layer.push(Field::uint("data.len", "Length", offset, len, len as u64));
        self.push(layer);
    }

    /// The end of a header of `len` bytes at `offset`, or `None` when the
    /// packet is shorter.
    pub(crate) fn fits(&self, offset: usize, len: usize) -> Option<usize> {
        let end = offset.checked_add(len)?;
        (end <= self.data.len()).then_some(end)
    }

    pub(crate) fn u8(&self, offset: usize) -> Option<u8> {
        self.data.get(offset).copied()
    }

    pub(crate) fn be16(&self, offset: usize) -> Option<u16> {
        Some(u16::from_be_bytes(self.array(offset)?))
    }

    pub(crate) fn be32(&self, offset: usize) -> Option<u32> {
        Some(u32::from_be_bytes(self.array(offset)?))
    }

    pub(crate) fn mac(&self, offset: usize) -> Option<[u8; 6]> {
        self.array(offset)
    }

    pub(crate) fn ipv4(&self, offset: usize) -> Option<Ipv4Addr> {
        self.array::<4>(offset).map(Ipv4Addr::from)
    }

    pub(crate) fn ipv6(&self, offset: usize) -> Option<Ipv6Addr> {
        self.array::<16>(offset).map(Ipv6Addr::from)
    }

    pub(crate) fn bytes(&self, offset: usize, len: usize) -> Option<&'a [u8]> {
        self.data.get(offset..offset.checked_add(len)?)
    }

    pub(crate) fn array<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        self.data
            .get(offset..offset.checked_add(N)?)?
            .try_into()
            .ok()
    }
}

/// Dissect one packet of a capture with the given link type.
pub fn dissect(link: LinkType, data: &[u8], orig_len: u32) -> Dissection {
    let mut ctx = Ctx::new(data);
    let captured = data.len();
    let mut frame = Layer::new(
        "frame",
        format!(
            "Frame: {orig_len} bytes on wire ({} bits), {captured} bytes captured",
            u64::from(orig_len) * 8
        ),
        0,
        captured,
    );
    frame.push(Field::uint("frame.len", "Frame length", 0, 0, orig_len));
    frame.push(Field::uint(
        "frame.cap_len",
        "Capture length",
        0,
        0,
        captured as u64,
    ));
    frame.push(
        Field::uint("frame.link_type", "Link type", 0, 0, link.0).with_display(format!(
            "{} ({})",
            link_type_name(link),
            link.0
        )),
    );
    ctx.push(frame);

    match link {
        LinkType::ETHERNET => link::ethernet(&mut ctx, 0),
        LinkType::LINUX_SLL => link::linux_sll(&mut ctx, 0),
        LinkType::LINUX_SLL2 => link::linux_sll2(&mut ctx, 0),
        LinkType::NULL => link::null(&mut ctx, 0),
        LinkType::RAW => link::raw(&mut ctx, 0),
        LinkType::IEEE802_11 => wlan::ieee80211(&mut ctx, 0, captured, false),
        LinkType::IEEE802_11_RADIOTAP => wlan::radiotap(&mut ctx, 0),
        other => {
            ctx.top(link_type_name(other), "");
            ctx.data_layer(0, captured);
        }
    }

    Dissection {
        layers: ctx.layers,
        summary: ctx.summary,
    }
}

/// Only the packet-list columns.
pub fn summarize(link: LinkType, data: &[u8], orig_len: u32) -> Summary {
    dissect(link, data, orig_len).summary
}

pub fn link_type_name(link: LinkType) -> &'static str {
    match link {
        LinkType::NULL => "BSD loopback",
        LinkType::ETHERNET => "Ethernet",
        LinkType::RAW => "Raw IP",
        LinkType::IEEE802_11 => "IEEE 802.11",
        LinkType::LINUX_SLL => "Linux cooked capture v1",
        LinkType::IEEE802_11_RADIOTAP => "IEEE 802.11 + radiotap",
        LinkType::LINUX_SLL2 => "Linux cooked capture v2",
        _ => "Unknown link type",
    }
}

#[cfg(test)]
mod app_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod wlan_tests;
