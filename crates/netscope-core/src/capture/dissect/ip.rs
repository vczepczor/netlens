//! IPv4 (RFC 791) and IPv6 (RFC 8200) with extension headers.

use std::net::IpAddr;

use super::{Ctx, Field, Layer, icmp, transport};

pub(super) const PROTO_ICMP: u8 = 1;
pub(super) const PROTO_TCP: u8 = 6;
pub(super) const PROTO_UDP: u8 = 17;
pub(super) const PROTO_ICMPV6: u8 = 58;
const PROTO_HOPOPTS: u8 = 0;
const PROTO_ROUTING: u8 = 43;
const PROTO_FRAGMENT: u8 = 44;
const PROTO_AH: u8 = 51;
const PROTO_NONE: u8 = 59;
const PROTO_DSTOPTS: u8 = 60;
/// Extension headers followed at most (a loop guard; real packets use few).
const MAX_EXTENSION_HEADERS: usize = 16;

pub(super) fn proto_name(proto: u8) -> Option<&'static str> {
    Some(match proto {
        PROTO_HOPOPTS => "IPv6 Hop-by-Hop Option",
        PROTO_ICMP => "ICMP",
        2 => "IGMP",
        4 => "IPv4 (IP-in-IP)",
        PROTO_TCP => "TCP",
        PROTO_UDP => "UDP",
        41 => "IPv6 (6in4)",
        PROTO_ROUTING => "IPv6 Routing",
        PROTO_FRAGMENT => "IPv6 Fragment",
        47 => "GRE",
        50 => "ESP",
        PROTO_AH => "AH",
        PROTO_ICMPV6 => "ICMPv6",
        PROTO_NONE => "IPv6 No Next Header",
        PROTO_DSTOPTS => "IPv6 Destination Options",
        89 => "OSPF",
        103 => "PIM",
        112 => "VRRP",
        132 => "SCTP",
        136 => "UDP-Lite",
        _ => return None,
    })
}

fn proto_display(proto: u8) -> String {
    match proto_name(proto) {
        Some(name) => format!("{name} ({proto})"),
        None => proto.to_string(),
    }
}

/// Continue with the payload of an IP packet (`off..end`).
fn payload(ctx: &mut Ctx, proto: u8, off: usize, end: usize, version: u8) {
    match proto {
        PROTO_TCP => transport::tcp(ctx, off, end),
        PROTO_UDP => transport::udp(ctx, off, end),
        PROTO_ICMP if version == 4 => icmp::icmp(ctx, off, end),
        PROTO_ICMPV6 => icmp::icmpv6(ctx, off, end),
        PROTO_NONE => {}
        other => {
            let name = proto_name(other).unwrap_or(if version == 4 { "IPv4" } else { "IPv6" });
            ctx.top(name, proto_display(other));
            ctx.data_layer(off, end);
        }
    }
}

fn option_name(kind: u8) -> &'static str {
    match kind {
        0 => "End of Option List",
        1 => "No-Operation",
        7 => "Record Route",
        68 => "Timestamp",
        130 => "Security",
        131 => "Loose Source Route",
        136 => "Stream ID",
        137 => "Strict Source Route",
        148 => "Router Alert",
        _ => "Unknown option",
    }
}

/// IPv4 options as sub-fields.
fn ipv4_options(ctx: &Ctx, off: usize, end: usize) -> Vec<Field> {
    let mut options = Vec::new();
    let mut at = off;
    while at < end {
        let Some(kind) = ctx.u8(at) else { break };
        let len = match kind {
            0 | 1 => 1,
            _ => match ctx.u8(at + 1) {
                Some(len) if len >= 2 && at + usize::from(len) <= end => usize::from(len),
                _ => {
                    options.push(Field::text(
                        "ip.opt.type",
                        "Option",
                        at,
                        end - at,
                        format!("{} (bad length)", option_name(kind)),
                    ));
                    break;
                }
            },
        };
        options.push(Field::text(
            "ip.opt.type",
            "Option",
            at,
            len,
            format!("{} ({kind})", option_name(kind)),
        ));
        if kind == 0 {
            break;
        }
        at += len;
    }
    options
}

pub(super) fn ipv4(ctx: &mut Ctx, off: usize) {
    let Some(vihl) = ctx.u8(off).filter(|_| ctx.fits(off, 20).is_some()) else {
        let mut layer = Layer::new("ip", "Internet Protocol Version 4", off, ctx.data.len());
        layer.truncated(off);
        ctx.top("IPv4", "Truncated IPv4 header");
        ctx.push(layer);
        return;
    };
    let version = vihl >> 4;
    let header_len = usize::from(vihl & 0x0f) * 4;
    let tos = ctx.u8(off + 1).unwrap_or_default();
    let total_len = ctx.be16(off + 2).unwrap_or_default();
    let id = ctx.be16(off + 4).unwrap_or_default();
    let flags_frag = ctx.be16(off + 6).unwrap_or_default();
    let ttl = ctx.u8(off + 8).unwrap_or_default();
    let proto = ctx.u8(off + 9).unwrap_or_default();
    let checksum = ctx.be16(off + 10).unwrap_or_default();
    let src = ctx
        .ipv4(off + 12)
        .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
    let dst = ctx
        .ipv4(off + 16)
        .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);

    let mut layer = Layer::new(
        "ip",
        format!("Internet Protocol Version 4, Src: {src}, Dst: {dst}"),
        off,
        header_len.max(20),
    );
    layer.push(Field::uint("ip.version", "Version", off, 1, version));
    layer.push(
        Field::uint("ip.hdr_len", "Header length", off, 1, header_len as u64)
            .with_display(format!("{header_len} bytes ({})", vihl & 0x0f)),
    );
    let dscp = tos >> 2;
    let ecn = tos & 0x03;
    layer.push(
        Field::uint("ip.dsfield", "Differentiated services", off + 1, 1, tos)
            .with_display(format!("0x{tos:02x} (DSCP: {dscp}, ECN: {ecn})"))
            .with_children(vec![
                Field::uint("ip.dsfield.dscp", "DSCP", off + 1, 1, dscp),
                Field::uint("ip.dsfield.ecn", "ECN", off + 1, 1, ecn),
            ]),
    );

    let available = ctx.data.len() - off;
    let (end, len_display) = if total_len == 0 {
        // Outgoing packets with TCP segmentation offload carry 0 here.
        (
            ctx.data.len(),
            "0 (presumed TCP segmentation offload)".to_owned(),
        )
    } else {
        let len = usize::from(total_len);
        (off + len.min(available), total_len.to_string())
    };
    layer.push(
        Field::uint("ip.len", "Total length", off + 2, 2, total_len).with_display(len_display),
    );
    layer.push(
        Field::uint("ip.id", "Identification", off + 4, 2, id)
            .with_display(format!("0x{id:04x} ({id})")),
    );
    let df = flags_frag & 0x4000 != 0;
    let mf = flags_frag & 0x2000 != 0;
    let frag_offset = (flags_frag & 0x1fff) * 8;
    let mut flag_names = Vec::new();
    if df {
        flag_names.push("Don't fragment");
    }
    if mf {
        flag_names.push("More fragments");
    }
    let flags_text = if flag_names.is_empty() {
        "0x0".to_owned()
    } else {
        format!("0x{:x}, {}", flags_frag >> 13, flag_names.join(", "))
    };
    layer.push(
        Field::uint("ip.flags", "Flags", off + 6, 1, flags_frag >> 13)
            .with_display(flags_text)
            .with_children(vec![
                Field::flag(
                    "ip.flags.rb",
                    "Reserved bit",
                    off + 6,
                    flags_frag & 0x8000 != 0,
                ),
                Field::flag("ip.flags.df", "Don't fragment", off + 6, df),
                Field::flag("ip.flags.mf", "More fragments", off + 6, mf),
            ]),
    );
    layer.push(Field::uint(
        "ip.frag_offset",
        "Fragment offset",
        off + 6,
        2,
        frag_offset,
    ));
    layer.push(Field::uint("ip.ttl", "Time to live", off + 8, 1, ttl));
    layer.push(
        Field::uint("ip.proto", "Protocol", off + 9, 1, proto).with_display(proto_display(proto)),
    );
    layer.push(
        Field::uint("ip.checksum", "Header checksum", off + 10, 2, checksum)
            .with_display(format!("0x{checksum:04x}")),
    );
    layer.push(Field::ip(
        "ip.src",
        "Source address",
        off + 12,
        IpAddr::V4(src),
    ));
    layer.push(Field::ip(
        "ip.dst",
        "Destination address",
        off + 16,
        IpAddr::V4(dst),
    ));

    ctx.endpoints(src.to_string(), dst.to_string());
    ctx.top("IPv4", proto_display(proto));
    ctx.hop_limit = Some(ttl);

    if version != 4 {
        layer.invalid(off, 1, format!("Version {version} in an IPv4 header"));
        ctx.push(layer);
        return;
    }
    if header_len < 20 {
        layer.invalid(
            off,
            1,
            format!("Header length {header_len} is below 20 bytes"),
        );
        ctx.push(layer);
        return;
    }
    let Some(header_end) = ctx.fits(off, header_len) else {
        layer.truncated(ctx.data.len());
        ctx.push(layer);
        return;
    };
    if header_len > 20 {
        let options = ipv4_options(ctx, off + 20, header_end);
        layer.push(
            Field::text(
                "ip.options",
                "Options",
                off + 20,
                header_len - 20,
                format!("{} bytes", header_len - 20),
            )
            .with_children(options),
        );
    }
    ctx.push(layer);
    let end = end.max(header_end);

    if frag_offset > 0 {
        let name = proto_name(proto).unwrap_or("unknown");
        ctx.top(
            "IPv4",
            format!(
                "Fragmented IP protocol (proto={name} {proto}, off={frag_offset}, ID={id:04x})"
            ),
        );
        ctx.data_layer(header_end, end);
        return;
    }
    payload(ctx, proto, header_end, end, 4);
}

fn extension_name(kind: u8) -> &'static str {
    match kind {
        PROTO_HOPOPTS => "Hop-by-Hop Options",
        PROTO_ROUTING => "Routing Header",
        PROTO_FRAGMENT => "Fragment Header",
        PROTO_AH => "Authentication Header",
        _ => "Destination Options",
    }
}

fn extension_key(kind: u8) -> &'static str {
    match kind {
        PROTO_HOPOPTS => "ipv6.hopopts",
        PROTO_ROUTING => "ipv6.routing",
        PROTO_FRAGMENT => "ipv6.fraghdr",
        PROTO_AH => "ah",
        _ => "ipv6.dstopts",
    }
}

pub(super) fn ipv6(ctx: &mut Ctx, off: usize) {
    let Some(header_end) = ctx.fits(off, 40) else {
        let mut layer = Layer::new("ipv6", "Internet Protocol Version 6", off, ctx.data.len());
        layer.truncated(off);
        ctx.top("IPv6", "Truncated IPv6 header");
        ctx.push(layer);
        return;
    };
    let first = ctx.be32(off).unwrap_or_default();
    let version = (first >> 28) as u8;
    let class = ((first >> 20) & 0xff) as u8;
    let flow = first & 0x000f_ffff;
    let payload_len = ctx.be16(off + 4).unwrap_or_default();
    let mut next = ctx.u8(off + 6).unwrap_or_default();
    let hop_limit = ctx.u8(off + 7).unwrap_or_default();
    let src = ctx.ipv6(off + 8).unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
    let dst = ctx
        .ipv6(off + 24)
        .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);

    let mut layer = Layer::new(
        "ipv6",
        format!("Internet Protocol Version 6, Src: {src}, Dst: {dst}"),
        off,
        40,
    );
    layer.push(Field::uint("ipv6.version", "Version", off, 1, version));
    layer.push(
        Field::uint("ipv6.tclass", "Traffic class", off, 2, class).with_display(format!(
            "0x{class:02x} (DSCP: {}, ECN: {})",
            class >> 2,
            class & 3
        )),
    );
    layer.push(
        Field::uint("ipv6.flow", "Flow label", off + 1, 3, flow)
            .with_display(format!("0x{flow:05x}")),
    );
    layer.push(Field::uint(
        "ipv6.plen",
        "Payload length",
        off + 4,
        2,
        payload_len,
    ));
    layer.push(
        Field::uint("ipv6.nxt", "Next header", off + 6, 1, next).with_display(proto_display(next)),
    );
    layer.push(Field::uint("ipv6.hlim", "Hop limit", off + 7, 1, hop_limit));
    layer.push(Field::ip(
        "ipv6.src",
        "Source address",
        off + 8,
        IpAddr::V6(src),
    ));
    layer.push(Field::ip(
        "ipv6.dst",
        "Destination address",
        off + 24,
        IpAddr::V6(dst),
    ));

    ctx.endpoints(src.to_string(), dst.to_string());
    ctx.top("IPv6", proto_display(next));
    ctx.hop_limit = Some(hop_limit);

    if version != 6 {
        layer.invalid(off, 1, format!("Version {version} in an IPv6 header"));
        ctx.push(layer);
        return;
    }
    let end = if payload_len == 0 {
        // Jumbogram or segmentation offload: use what was captured.
        ctx.data.len()
    } else {
        (header_end + usize::from(payload_len)).min(ctx.data.len())
    };

    // Extension headers.
    let mut at = header_end;
    let mut fragment_offset = 0u16;
    for _ in 0..MAX_EXTENSION_HEADERS {
        if !matches!(
            next,
            PROTO_HOPOPTS | PROTO_ROUTING | PROTO_FRAGMENT | PROTO_AH | PROTO_DSTOPTS
        ) {
            break;
        }
        let (Some(following), Some(len_byte)) = (ctx.u8(at), ctx.u8(at + 1)) else {
            layer.truncated(ctx.data.len());
            ctx.push(layer);
            return;
        };
        let len = match next {
            PROTO_FRAGMENT => 8,
            PROTO_AH => (usize::from(len_byte) + 2) * 4,
            _ => (usize::from(len_byte) + 1) * 8,
        };
        let Some(ext_end) = ctx.fits(at, len) else {
            layer.truncated(ctx.data.len());
            ctx.push(layer);
            return;
        };
        let mut children = vec![
            Field::uint("ipv6.ext.nxt", "Next header", at, 1, following)
                .with_display(proto_display(following)),
            Field::uint("ipv6.ext.len", "Length", at + 1, 1, len as u64)
                .with_display(format!("{len} bytes")),
        ];
        if next == PROTO_FRAGMENT {
            let raw = ctx.be16(at + 2).unwrap_or_default();
            fragment_offset = (raw >> 3) * 8;
            let more = raw & 1 != 0;
            let ident = ctx.be32(at + 4).unwrap_or_default();
            children.push(Field::uint(
                "ipv6.fragment.offset",
                "Offset",
                at + 2,
                2,
                fragment_offset,
            ));
            children.push(Field::flag(
                "ipv6.fragment.more",
                "More fragments",
                at + 3,
                more,
            ));
            children.push(
                Field::uint("ipv6.fragment.id", "Identification", at + 4, 4, ident)
                    .with_display(format!("0x{ident:08x}")),
            );
        }
        layer.push(
            Field::text(
                extension_key(next),
                extension_name(next),
                at,
                len,
                format!("{len} bytes"),
            )
            .with_children(children),
        );
        next = following;
        at = ext_end;
    }
    layer.length = u32::try_from(at - off).unwrap_or(u32::MAX);
    ctx.push(layer);

    if fragment_offset > 0 {
        let name = proto_name(next).unwrap_or("unknown");
        ctx.top(
            "IPv6",
            format!("IPv6 fragment (proto={name} {next}, off={fragment_offset})"),
        );
        ctx.data_layer(at, end);
        return;
    }
    let end = end.max(at);
    payload(ctx, next, at, end, 6);
}
