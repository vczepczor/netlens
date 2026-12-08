//! DNS (RFC 1035) and its relatives with the same message format:
//! Multicast DNS (RFC 6762), LLMNR (RFC 4795) and NetBIOS Name Service
//! (RFC 1002).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{Ctx, Field, Layer, printable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Flavor {
    Dns,
    Mdns,
    Llmnr,
    Nbns,
}

impl Flavor {
    fn layer(self) -> &'static str {
        match self {
            Flavor::Dns => "dns",
            Flavor::Mdns => "mdns",
            Flavor::Llmnr => "llmnr",
            Flavor::Nbns => "nbns",
        }
    }

    fn protocol(self) -> &'static str {
        match self {
            Flavor::Dns => "DNS",
            Flavor::Mdns => "MDNS",
            Flavor::Llmnr => "LLMNR",
            Flavor::Nbns => "NBNS",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Flavor::Dns => "Domain Name System",
            Flavor::Mdns => "Multicast Domain Name System",
            Flavor::Llmnr => "Link-local Multicast Name Resolution",
            Flavor::Nbns => "NetBIOS Name Service",
        }
    }
}

/// Records decoded per section at most (bounds the work per packet).
const MAX_RECORDS: usize = 64;
/// Compression pointers followed per name (a loop guard).
const MAX_POINTER_JUMPS: usize = 32;
/// Longest name in presentation form (RFC 1035: 255 bytes).
const MAX_NAME_LEN: usize = 255;
/// Items listed in the Info column at most.
const MAX_INFO_ITEMS: usize = 6;

/// A first-level encoded NetBIOS name (32 letters A–P) as `NAME<xx>`.
fn netbios_name(label: &[u8]) -> Option<String> {
    if label.len() != 32 || !label.iter().all(|b| (b'A'..=b'P').contains(b)) {
        return None;
    }
    let bytes: Vec<u8> = label
        .chunks(2)
        .map(|pair| ((pair[0] - b'A') << 4) | (pair[1] - b'A'))
        .collect();
    let (name, suffix) = bytes.split_at(15);
    Some(format!(
        "{}<{:02x}>",
        printable(name, 15).trim_end(),
        suffix.first().copied().unwrap_or_default()
    ))
}

/// A (possibly compressed) name starting at `at`; returns the name and
/// where the name ends in place (after the first pointer, if any).
fn read_name(
    ctx: &Ctx,
    msg: usize,
    start: usize,
    end: usize,
    nbns: bool,
) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut at = start;
    let mut end_in_place = None;
    let mut jumps = 0;
    let mut length = 0;
    loop {
        if at >= end {
            return None;
        }
        let len = ctx.u8(at)?;
        match len & 0xc0 {
            0x00 if len == 0 => {
                let name = if labels.is_empty() {
                    "<Root>".to_owned()
                } else {
                    labels.join(".")
                };
                return Some((name, end_in_place.unwrap_or(at + 1)));
            }
            0x00 => {
                let len = usize::from(len);
                if at + 1 + len > end {
                    return None;
                }
                let label = ctx.bytes(at + 1, len)?;
                length += len + 1;
                if length > MAX_NAME_LEN {
                    return None;
                }
                let text = match (nbns && labels.is_empty(), netbios_name(label)) {
                    (true, Some(name)) => name,
                    _ => printable(label, 63),
                };
                labels.push(text);
                at += 1 + len;
            }
            0xc0 => {
                let low = ctx.u8(at + 1).filter(|_| at + 2 <= end)?;
                end_in_place.get_or_insert(at + 2);
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return None;
                }
                at = msg + ((usize::from(len & 0x3f) << 8) | usize::from(low));
            }
            _ => return None,
        }
    }
}

fn type_name(kind: u16, flavor: Flavor) -> String {
    let name = match (kind, flavor) {
        (32, Flavor::Nbns) => "NB",
        (33, Flavor::Nbns) => "NBSTAT",
        (1, _) => "A",
        (2, _) => "NS",
        (5, _) => "CNAME",
        (6, _) => "SOA",
        (12, _) => "PTR",
        (13, _) => "HINFO",
        (15, _) => "MX",
        (16, _) => "TXT",
        (28, _) => "AAAA",
        (33, _) => "SRV",
        (35, _) => "NAPTR",
        (41, _) => "OPT",
        (43, _) => "DS",
        (46, _) => "RRSIG",
        (47, _) => "NSEC",
        (48, _) => "DNSKEY",
        (64, _) => "SVCB",
        (65, _) => "HTTPS",
        (255, _) => "ANY",
        (257, _) => "CAA",
        (other, _) => return format!("Unknown ({other})"),
    };
    name.to_owned()
}

fn class_name(class: u16) -> String {
    match class {
        1 => "IN".to_owned(),
        3 => "CH".to_owned(),
        255 => "ANY".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

fn opcode_name(opcode: u16, flavor: Flavor) -> String {
    let name = match (flavor, opcode) {
        (Flavor::Nbns, 0) => "Name query",
        (Flavor::Nbns, 5) => "Registration",
        (Flavor::Nbns, 6) => "Release",
        (Flavor::Nbns, 7) => "Wait for acknowledgment",
        (Flavor::Nbns, 8 | 9) => "Refresh",
        (Flavor::Nbns, 15) => "Multi-homed registration",
        (_, 0) => "Standard query",
        (_, 1) => "Inverse query",
        (_, 2) => "Server status request",
        (_, 4) => "Zone change notification",
        (_, 5) => "Dynamic update",
        (_, other) => return format!("Opcode {other}"),
    };
    name.to_owned()
}

fn rcode_name(rcode: u16) -> String {
    match rcode {
        0 => "No error".to_owned(),
        1 => "Format error".to_owned(),
        2 => "Server failure".to_owned(),
        3 => "No such name".to_owned(),
        4 => "Not implemented".to_owned(),
        5 => "Refused".to_owned(),
        6 => "Active error".to_owned(),
        7 => "Conflict error".to_owned(),
        other => format!("Error {other}"),
    }
}

fn header_flags(flags: u16, off: usize, flavor: Flavor) -> Field {
    let opcode = (flags >> 11) & 0x0f;
    let rcode = flags & 0x0f;
    let bit = |mask: u16| flags & mask != 0;
    let mut children = vec![
        Field::flag("dns.flags.response", "Response", off, bit(0x8000)),
        Field::uint("dns.flags.opcode", "Opcode", off, 1, opcode)
            .with_display(format!("{} ({opcode})", opcode_name(opcode, flavor))),
        Field::flag("dns.flags.authoritative", "Authoritative", off, bit(0x0400)),
        Field::flag("dns.flags.truncated", "Truncated", off, bit(0x0200)),
        Field::flag(
            "dns.flags.recdesired",
            "Recursion desired",
            off + 1,
            bit(0x0100),
        ),
        Field::flag(
            "dns.flags.recavail",
            "Recursion available",
            off + 1,
            bit(0x0080),
        ),
    ];
    if flavor == Flavor::Nbns {
        children.push(Field::flag(
            "nbns.flags.broadcast",
            "Broadcast",
            off + 1,
            bit(0x0010),
        ));
    }
    children.push(
        Field::uint("dns.flags.rcode", "Reply code", off + 1, 1, rcode)
            .with_display(format!("{} ({rcode})", rcode_name(rcode))),
    );
    Field::uint("dns.flags", "Flags", off, 2, flags)
        .with_display(format!("0x{flags:04x}"))
        .with_children(children)
}

/// One question: field, end offset and Info item.
fn question(
    ctx: &Ctx,
    msg: usize,
    at: usize,
    end: usize,
    flavor: Flavor,
) -> Option<(Field, usize, String)> {
    let (name, name_end) = read_name(ctx, msg, at, end, flavor == Flavor::Nbns)?;
    if name_end + 4 > end {
        return None;
    }
    let kind = ctx.be16(name_end)?;
    let raw_class = ctx.be16(name_end + 2)?;
    // mDNS uses the top bit of the class for "unicast response wanted".
    let (class, unicast) = if flavor == Flavor::Mdns {
        (raw_class & 0x7fff, raw_class & 0x8000 != 0)
    } else {
        (raw_class, false)
    };
    let type_text = type_name(kind, flavor);
    let mut children = vec![
        Field::new(
            "dns.qry.name",
            "Name",
            at,
            name_end - at,
            super::Value::Text(name.clone()),
        ),
        Field::uint("dns.qry.type", "Type", name_end, 2, kind)
            .with_display(format!("{type_text} ({kind})")),
        Field::uint("dns.qry.class", "Class", name_end + 2, 2, class)
            .with_display(class_name(class)),
    ];
    if flavor == Flavor::Mdns {
        children.push(Field::flag(
            "mdns.qu",
            "Unicast response wanted",
            name_end + 2,
            unicast,
        ));
    }
    let field = Field::text(
        "dns.qry",
        "Query",
        at,
        name_end + 4 - at,
        format!("{name}: type {type_text}, class {}", class_name(class)),
    )
    .with_children(children);
    Some((field, name_end + 4, format!("{type_text} {name}")))
}

/// Decoded resource data: sub-fields and a short text.
fn rdata(
    ctx: &Ctx,
    msg: usize,
    at: usize,
    len: usize,
    kind: u16,
    class: u16,
    flavor: Flavor,
) -> (Vec<Field>, String) {
    let end = at + len;
    let mut fields = Vec::new();
    let text = match (kind, flavor) {
        (32, Flavor::Nbns) => {
            let mut addresses = Vec::new();
            let mut entry = at;
            while entry + 6 <= end {
                if let Some(ip) = ctx.ipv4(entry + 2) {
                    fields.push(Field::ip("nbns.addr", "Address", entry + 2, IpAddr::V4(ip)));
                    addresses.push(ip.to_string());
                }
                entry += 6;
            }
            addresses.join(", ")
        }
        (33, Flavor::Nbns) => format!("{len} bytes of node status"),
        (1, _) if len == 4 => {
            let ip = ctx.ipv4(at).unwrap_or(Ipv4Addr::UNSPECIFIED);
            fields.push(Field::ip("dns.a", "Address", at, IpAddr::V4(ip)));
            ip.to_string()
        }
        (28, _) if len == 16 => {
            let ip = ctx.ipv6(at).unwrap_or(Ipv6Addr::UNSPECIFIED);
            fields.push(Field::ip("dns.aaaa", "AAAA address", at, IpAddr::V6(ip)));
            ip.to_string()
        }
        (2 | 5 | 12, _) => match read_name(ctx, msg, at, end, false) {
            Some((name, _)) => {
                let (key, label) = match kind {
                    2 => ("dns.ns", "Name server"),
                    5 => ("dns.cname", "CNAME"),
                    _ => ("dns.ptr.domain_name", "Domain name"),
                };
                fields.push(Field::new(
                    key,
                    label,
                    at,
                    len,
                    super::Value::Text(name.clone()),
                ));
                name
            }
            None => format!("{len} bytes"),
        },
        (15, _) if len >= 3 => {
            let preference = ctx.be16(at).unwrap_or_default();
            let name = read_name(ctx, msg, at + 2, end, false).map_or_else(String::new, |(n, _)| n);
            fields.push(Field::uint(
                "dns.mx.preference",
                "Preference",
                at,
                2,
                preference,
            ));
            fields.push(Field::new(
                "dns.mx.mail_exchange",
                "Mail exchange",
                at + 2,
                len - 2,
                super::Value::Text(name.clone()),
            ));
            format!("{preference} {name}")
        }
        (33, _) if len >= 7 => {
            let priority = ctx.be16(at).unwrap_or_default();
            let weight = ctx.be16(at + 2).unwrap_or_default();
            let port = ctx.be16(at + 4).unwrap_or_default();
            let target =
                read_name(ctx, msg, at + 6, end, false).map_or_else(String::new, |(n, _)| n);
            fields.push(Field::uint("dns.srv.priority", "Priority", at, 2, priority));
            fields.push(Field::uint("dns.srv.weight", "Weight", at + 2, 2, weight));
            fields.push(Field::uint("dns.srv.port", "Port", at + 4, 2, port));
            fields.push(Field::new(
                "dns.srv.target",
                "Target",
                at + 6,
                len - 6,
                super::Value::Text(target.clone()),
            ));
            format!("{priority} {weight} {port} {target}")
        }
        (16, _) => {
            let mut strings = Vec::new();
            let mut item = at;
            while item < end {
                let Some(n) = ctx.u8(item).map(usize::from) else {
                    break;
                };
                let Some(bytes) = ctx.bytes(item + 1, n).filter(|_| item + 1 + n <= end) else {
                    break;
                };
                let text = printable(bytes, 255);
                fields.push(Field::new(
                    "dns.txt",
                    "TXT",
                    item,
                    n + 1,
                    super::Value::Text(text.clone()),
                ));
                strings.push(text);
                item += 1 + n;
            }
            strings.join(", ")
        }
        (41, _) => format!("EDNS0, UDP payload size {class}"),
        _ => format!("{len} bytes"),
    };
    (fields, text)
}

/// One resource record: field, end offset and Info item.
fn record(
    ctx: &Ctx,
    msg: usize,
    at: usize,
    end: usize,
    flavor: Flavor,
) -> Option<(Field, usize, String)> {
    let (name, name_end) = read_name(ctx, msg, at, end, flavor == Flavor::Nbns)?;
    if name_end + 10 > end {
        return None;
    }
    let kind = ctx.be16(name_end)?;
    let raw_class = ctx.be16(name_end + 2)?;
    let ttl = ctx.be32(name_end + 4)?;
    let len = usize::from(ctx.be16(name_end + 8)?);
    let data_at = name_end + 10;
    if data_at + len > end {
        return None;
    }
    // mDNS uses the top bit of the class for "cache flush".
    let (class, flush) = if flavor == Flavor::Mdns && kind != 41 {
        (raw_class & 0x7fff, raw_class & 0x8000 != 0)
    } else {
        (raw_class, false)
    };
    let type_text = type_name(kind, flavor);
    let (data_fields, text) = rdata(ctx, msg, data_at, len, kind, class, flavor);
    let mut children = vec![
        Field::new(
            "dns.resp.name",
            "Name",
            at,
            name_end - at,
            super::Value::Text(name.clone()),
        ),
        Field::uint("dns.resp.type", "Type", name_end, 2, kind)
            .with_display(format!("{type_text} ({kind})")),
    ];
    if kind == 41 {
        children.push(Field::uint(
            "dns.rr.udp_payload_size",
            "UDP payload size",
            name_end + 2,
            2,
            raw_class,
        ));
    } else {
        children.push(
            Field::uint("dns.resp.class", "Class", name_end + 2, 2, class)
                .with_display(class_name(class)),
        );
        if flavor == Flavor::Mdns {
            children.push(Field::flag(
                "mdns.cache_flush",
                "Cache flush",
                name_end + 2,
                flush,
            ));
        }
        children.push(
            Field::uint("dns.resp.ttl", "Time to live", name_end + 4, 4, ttl)
                .with_display(format!("{ttl} s")),
        );
    }
    children.push(Field::uint(
        "dns.resp.len",
        "Data length",
        name_end + 8,
        2,
        len as u64,
    ));
    children.extend(data_fields);
    let field = Field::text(
        "dns.resp",
        "Record",
        at,
        data_at + len - at,
        format!("{name}: type {type_text}, {text}"),
    )
    .with_children(children);
    let item = if kind == 41 {
        "OPT".to_owned()
    } else {
        format!("{type_text} {text}")
    };
    Some((field, data_at + len, item))
}

pub(super) fn dns(ctx: &mut Ctx, off: usize, end: usize, flavor: Flavor, tcp: bool) -> bool {
    let msg = if tcp { off + 2 } else { off };
    if msg + 12 > end || ctx.fits(msg, 12).is_none() {
        return false;
    }
    let id = ctx.be16(msg).unwrap_or_default();
    let flags = ctx.be16(msg + 2).unwrap_or_default();
    let counts = [
        ctx.be16(msg + 4).unwrap_or_default(),
        ctx.be16(msg + 6).unwrap_or_default(),
        ctx.be16(msg + 8).unwrap_or_default(),
        ctx.be16(msg + 10).unwrap_or_default(),
    ];
    let mut layer = Layer::new(flavor.layer(), flavor.title(), off, end - off);
    if tcp {
        layer.push(Field::uint(
            "dns.length",
            "Length",
            off,
            2,
            ctx.be16(off).unwrap_or_default(),
        ));
    }
    layer.push(
        Field::uint("dns.id", "Transaction ID", msg, 2, id).with_display(format!("0x{id:04x}")),
    );
    layer.push(header_flags(flags, msg + 2, flavor));
    for (i, (key, label)) in [
        ("dns.count.queries", "Questions"),
        ("dns.count.answers", "Answer RRs"),
        ("dns.count.auth_rr", "Authority RRs"),
        ("dns.count.add_rr", "Additional RRs"),
    ]
    .into_iter()
    .enumerate()
    {
        layer.push(Field::uint(key, label, msg + 4 + i * 2, 2, counts[i]));
    }

    let mut at = msg + 12;
    let mut items = Vec::new();
    let mut broken = false;

    let mut queries = Vec::new();
    let queries_start = at;
    for _ in 0..usize::from(counts[0]).min(MAX_RECORDS) {
        match question(ctx, msg, at, end, flavor) {
            Some((field, next, item)) => {
                queries.push(field);
                items.push(item);
                at = next;
            }
            None => {
                broken = true;
                break;
            }
        }
    }
    if !queries.is_empty() {
        layer.push(
            Field::text(
                "dns.queries",
                "Queries",
                queries_start,
                at - queries_start,
                format!("{}", queries.len()),
            )
            .with_children(queries),
        );
    }

    let sections = [
        ("dns.answers", "Answers", counts[1]),
        ("dns.authorities", "Authoritative nameservers", counts[2]),
        ("dns.additionals", "Additional records", counts[3]),
    ];
    for (index, (key, label, count)) in sections.into_iter().enumerate() {
        if broken {
            break;
        }
        let start = at;
        let mut records = Vec::new();
        for _ in 0..usize::from(count).min(MAX_RECORDS) {
            match record(ctx, msg, at, end, flavor) {
                Some((field, next, item)) => {
                    records.push(field);
                    // Info lists the answers, not the additional records.
                    if index == 0 {
                        items.push(item);
                    }
                    at = next;
                }
                None => {
                    broken = true;
                    break;
                }
            }
        }
        if !records.is_empty() {
            layer.push(
                Field::text(key, label, start, at - start, format!("{}", records.len()))
                    .with_children(records),
            );
        }
    }
    if broken {
        layer.invalid(at, end - at, "A name or record extends beyond the packet");
    }
    ctx.push(layer);

    let response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0x0f;
    let rcode = flags & 0x0f;
    let mut info = opcode_name(opcode, flavor);
    if response {
        info.push_str(" response");
    }
    if flavor != Flavor::Nbns {
        info.push_str(&format!(" 0x{id:04x}"));
    }
    if rcode != 0 {
        info.push_str(&format!(" {}", rcode_name(rcode)));
    }
    let shown = items.len().min(MAX_INFO_ITEMS);
    for item in &items[..shown] {
        info.push(' ');
        info.push_str(item);
    }
    if items.len() > shown {
        info.push_str(" …");
    }
    ctx.top(flavor.protocol(), info);
    true
}
