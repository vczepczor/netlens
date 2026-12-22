//! Display filter: choose which recorded packets the list shows, e.g.
//! `dns`, `tcp.port == 443`, `ip.addr == 192.168.1.0/24 and not arp`,
//! `http.host contains "example"`.
//!
//! The syntax follows the familiar Wireshark style, implemented from
//! scratch. A field may occur several times in a packet (`ip.addr` is the
//! source and the destination); a comparison is true when **any**
//! occurrence matches, except `!=`, which means "no occurrence equals".

mod parse;
#[cfg(test)]
mod tests;

use std::cmp::Ordering;
use std::fmt;

use ipnet::IpNet;
use regex::Regex;
use serde::Serialize;
use specta::Type;

use super::dissect::{Dissection, Field, Value};

/// Comparison operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    Matches,
}

/// A value written in a filter, with every reading that fits it (`10` is
/// a number and also text; `10.0.0.1` an address and text).
#[derive(Debug, Clone, Default)]
pub(crate) struct Literal {
    text: String,
    number: Option<u64>,
    net: Option<IpNet>,
    mac: Option<[u8; 6]>,
    boolean: Option<bool>,
    regex: Option<Regex>,
}

#[derive(Debug, Clone)]
pub(crate) enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    /// A protocol (`dns`) or a field (`tcp.options.mss_val`) is present.
    Exists(String),
    Compare {
        field: String,
        op: CmpOp,
        value: Literal,
    },
}

/// What is wrong with a filter; the UI shows it translated, pointing at
/// `position` (a byte offset in the filter text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct FilterError {
    pub kind: FilterErrorKind,
    pub position: u32,
    /// The offending text, if any.
    pub token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum FilterErrorKind {
    UnexpectedEnd,
    UnexpectedToken,
    /// Two tests without `and` / `or` between them.
    ExpectedOperator,
    ExpectedValue,
    /// The protocol of a field name is not known.
    UnknownField,
    UnclosedParenthesis,
    UnclosedString,
    InvalidRegex,
    /// `=` instead of `==`.
    SingleEquals,
    TooComplex,
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} at {}", self.kind, self.position)?;
        if !self.token.is_empty() {
            write!(f, " ({})", self.token)?;
        }
        Ok(())
    }
}

impl std::error::Error for FilterError {}

/// Protocol names a field may start with (dissector layers plus the
/// virtual `frame` and `malformed`).
const PROTOCOLS: &[&str] = &[
    "frame",
    "malformed",
    "eth",
    "llc",
    "vlan",
    "sll",
    "radiotap",
    "wlan",
    "null",
    "arp",
    "ip",
    "ipv6",
    "icmp",
    "icmpv6",
    "tcp",
    "udp",
    "dns",
    "mdns",
    "llmnr",
    "nbns",
    "dhcp",
    "http",
    "ssdp",
    "tls",
    "quic",
    "data",
    "ah",
];

pub(crate) fn is_known_protocol(name: &str) -> bool {
    PROTOCOLS.contains(&name)
}

/// Field names that stand for two real fields.
fn expand(field: &str) -> &[&'static str] {
    match field {
        "ip.addr" => &["ip.src", "ip.dst"],
        "ipv6.addr" => &["ipv6.src", "ipv6.dst"],
        "eth.addr" => &["eth.src", "eth.dst"],
        "wlan.addr" => &["wlan.ra", "wlan.ta", "wlan.da", "wlan.sa", "wlan.bssid"],
        "tcp.port" => &["tcp.srcport", "tcp.dstport"],
        "udp.port" => &["udp.srcport", "udp.dstport"],
        _ => &[],
    }
}

/// One packet as the filter sees it.
pub struct PacketView<'a> {
    pub dissection: &'a Dissection,
    /// Raw bytes (`frame contains "…"`).
    pub data: &'a [u8],
    /// 1-based packet number (`frame.number`).
    pub number: u32,
}

/// A parsed display filter.
#[derive(Debug, Clone)]
pub struct DisplayFilter {
    expr: Expr,
}

impl DisplayFilter {
    /// Parse a filter; `Ok(None)` for an empty filter (all packets).
    pub fn parse(text: &str) -> Result<Option<Self>, FilterError> {
        Ok(parse::parse(text)?.map(|expr| Self { expr }))
    }

    pub fn matches(&self, packet: &PacketView) -> bool {
        let fields = packet.dissection.fields();
        eval(&self.expr, packet, &fields)
    }
}

fn eval(expr: &Expr, packet: &PacketView, fields: &[&Field]) -> bool {
    match expr {
        Expr::And(a, b) => eval(a, packet, fields) && eval(b, packet, fields),
        Expr::Or(a, b) => eval(a, packet, fields) || eval(b, packet, fields),
        Expr::Not(inner) => !eval(inner, packet, fields),
        Expr::Exists(name) => exists(name, packet, fields),
        Expr::Compare { field, op, value } => compare_field(field, *op, value, packet, fields),
    }
}

fn exists(name: &str, packet: &PacketView, fields: &[&Field]) -> bool {
    match name {
        "frame" => true,
        "malformed" => packet.dissection.is_malformed(),
        _ if !name.contains('.') => packet.dissection.has_layer(name),
        // Some layer names have a dot too (`wlan.mgt`, `wlan.ccmp`).
        _ => packet.dissection.has_layer(name) || !values(name, packet, fields).is_empty(),
    }
}

/// The values of a field in this packet as (typed value, display text).
fn values<'a>(name: &str, packet: &PacketView, fields: &[&'a Field]) -> Vec<(Value, &'a str)> {
    if name == "frame.number" {
        return vec![(Value::UInt(u64::from(packet.number)), "")];
    }
    let names = expand(name);
    fields
        .iter()
        .filter(|f| {
            if names.is_empty() {
                f.key == name
            } else {
                names.contains(&f.key)
            }
        })
        .map(|f| (f.value.clone(), f.display.as_str()))
        .collect()
}

fn compare_field(
    name: &str,
    op: CmpOp,
    literal: &Literal,
    packet: &PacketView,
    fields: &[&Field],
) -> bool {
    // Search the raw bytes of the whole packet.
    if name == "frame" {
        let needle = literal.text.as_bytes();
        return match op {
            CmpOp::Contains => {
                !needle.is_empty() && packet.data.windows(needle.len()).any(|w| w == needle)
            }
            CmpOp::Matches => literal
                .regex
                .as_ref()
                .is_some_and(|re| re.is_match(&String::from_utf8_lossy(packet.data))),
            _ => false,
        };
    }
    let found = values(name, packet, fields);
    if op == CmpOp::Ne {
        return !found
            .iter()
            .any(|(value, display)| compare(value, display, CmpOp::Eq, literal));
    }
    found
        .iter()
        .any(|(value, display)| compare(value, display, op, literal))
}

fn ordered(ordering: Option<Ordering>, op: CmpOp) -> bool {
    let Some(ordering) = ordering else {
        return false;
    };
    match op {
        CmpOp::Eq => ordering == Ordering::Equal,
        CmpOp::Ne => ordering != Ordering::Equal,
        CmpOp::Lt => ordering == Ordering::Less,
        CmpOp::Le => ordering != Ordering::Greater,
        CmpOp::Gt => ordering == Ordering::Greater,
        CmpOp::Ge => ordering != Ordering::Less,
        CmpOp::Contains | CmpOp::Matches => false,
    }
}

/// Compare one field value with a literal.
fn compare(value: &Value, display: &str, op: CmpOp, literal: &Literal) -> bool {
    let text_match = |text: &str| match op {
        CmpOp::Contains => text.contains(literal.text.as_str()),
        CmpOp::Matches => literal.regex.as_ref().is_some_and(|re| re.is_match(text)),
        _ => ordered(Some(text.cmp(literal.text.as_str())), op),
    };
    match value {
        Value::UInt(v) => match op {
            CmpOp::Contains | CmpOp::Matches => text_match(display),
            _ => ordered(literal.number.map(|n| v.cmp(&n)), op),
        },
        Value::Bool(b) => {
            let wanted = literal.boolean.or(match literal.number {
                Some(0) => Some(false),
                Some(1) => Some(true),
                _ => None,
            });
            matches!(op, CmpOp::Eq) && wanted == Some(*b)
        }
        Value::Ip(ip) => match (op, literal.net) {
            (CmpOp::Contains | CmpOp::Matches, _) => text_match(&ip.to_string()),
            (CmpOp::Eq, Some(net)) => net.contains(ip),
            (_, Some(net)) if net.prefix_len() == net.max_prefix_len() => {
                ordered(ip.partial_cmp(&net.addr()), op)
            }
            _ => false,
        },
        Value::Mac(mac) => match op {
            CmpOp::Contains | CmpOp::Matches => text_match(display),
            CmpOp::Eq => literal.mac == Some(*mac),
            _ => false,
        },
        Value::Text(text) => text_match(text),
        Value::None => text_match(display),
    }
}
