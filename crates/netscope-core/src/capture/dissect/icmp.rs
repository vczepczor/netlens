//! ICMP (RFC 792) and ICMPv6 (RFC 4443) with Neighbor Discovery
//! (RFC 4861) and the common NDP options.

use std::net::IpAddr;

use super::{Ctx, Field, Layer};
use crate::rawnet::MacAddr;

fn icmp_type_name(kind: u8) -> &'static str {
    match kind {
        0 => "Echo (ping) reply",
        3 => "Destination unreachable",
        4 => "Source quench",
        5 => "Redirect",
        8 => "Echo (ping) request",
        9 => "Router advertisement",
        10 => "Router solicitation",
        11 => "Time-to-live exceeded",
        12 => "Parameter problem",
        13 => "Timestamp request",
        14 => "Timestamp reply",
        _ => "Unknown type",
    }
}

fn icmp_code_name(kind: u8, code: u8) -> Option<&'static str> {
    Some(match (kind, code) {
        (3, 0) => "Network unreachable",
        (3, 1) => "Host unreachable",
        (3, 2) => "Protocol unreachable",
        (3, 3) => "Port unreachable",
        (3, 4) => "Fragmentation needed",
        (3, 5) => "Source route failed",
        (3, 6) => "Destination network unknown",
        (3, 7) => "Destination host unknown",
        (3, 9) => "Network administratively prohibited",
        (3, 10) => "Host administratively prohibited",
        (3, 13) => "Communication administratively filtered",
        (5, 0) => "Redirect for network",
        (5, 1) => "Redirect for host",
        (11, 0) => "Time to live exceeded in transit",
        (11, 1) => "Fragment reassembly time exceeded",
        _ => return None,
    })
}

fn checksum_field(key: &'static str, ctx: &Ctx, off: usize) -> Field {
    let checksum = ctx.be16(off).unwrap_or_default();
    Field::uint(key, "Checksum", off, 2, checksum).with_display(format!("0x{checksum:04x}"))
}

/// Identifier and sequence number of echo messages, plus the info text.
fn echo_fields(ctx: &Ctx, layer: &mut Layer, off: usize, prefix: &'static str) -> String {
    let id = ctx.be16(off + 4).unwrap_or_default();
    let seq = ctx.be16(off + 6).unwrap_or_default();
    let (id_key, seq_key) = if prefix == "icmp" {
        ("icmp.ident", "icmp.seq")
    } else {
        ("icmpv6.echo.identifier", "icmpv6.echo.sequence_number")
    };
    layer.push(
        Field::uint(id_key, "Identifier", off + 4, 2, id)
            .with_display(format!("0x{id:04x} ({id})")),
    );
    layer.push(Field::uint(seq_key, "Sequence number", off + 6, 2, seq));
    let hop = match (ctx.hop_limit, prefix) {
        (Some(ttl), "icmp") => format!(", ttl={ttl}"),
        (Some(hlim), _) => format!(", hop limit={hlim}"),
        (None, _) => String::new(),
    };
    format!("id=0x{id:04x}, seq={seq}{hop}")
}

pub(super) fn icmp(ctx: &mut Ctx, off: usize, end: usize) {
    let (Some(kind), Some(code), Some(_)) = (ctx.u8(off), ctx.u8(off + 1), ctx.fits(off, 4)) else {
        let mut layer = Layer::new("icmp", "Internet Control Message Protocol", off, end - off);
        layer.truncated(off);
        ctx.top("ICMP", "Truncated ICMP message");
        ctx.push(layer);
        return;
    };
    let mut layer = Layer::new("icmp", "Internet Control Message Protocol", off, end - off);
    layer.push(
        Field::uint("icmp.type", "Type", off, 1, kind)
            .with_display(format!("{kind} ({})", icmp_type_name(kind))),
    );
    let code_display = match icmp_code_name(kind, code) {
        Some(name) => format!("{code} ({name})"),
        None => code.to_string(),
    };
    layer.push(Field::uint("icmp.code", "Code", off + 1, 1, code).with_display(code_display));
    layer.push(checksum_field("icmp.checksum", ctx, off + 2));

    let mut info = icmp_type_name(kind).to_owned();
    match kind {
        0 | 8 | 13 | 14 if ctx.fits(off, 8).is_some() => {
            let detail = echo_fields(ctx, &mut layer, off, "icmp");
            info = format!("{info} {detail}");
        }
        3 | 11 | 12 if ctx.fits(off, 8).is_some() => {
            if let Some(name) = icmp_code_name(kind, code) {
                info = format!("{info} ({name})");
            }
            if (kind, code) == (3, 4) {
                let mtu = ctx.be16(off + 6).unwrap_or_default();
                layer.push(Field::uint("icmp.mtu", "MTU of next hop", off + 6, 2, mtu));
            }
            if end > off + 8 {
                layer.push(Field::text(
                    "icmp.original",
                    "Original datagram",
                    off + 8,
                    end - off - 8,
                    format!(
                        "{} bytes (header of the packet that caused it)",
                        end - off - 8
                    ),
                ));
            }
        }
        5 if ctx.fits(off, 8).is_some() => {
            let gateway = ctx.ipv4(off + 4).unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
            layer.push(Field::ip(
                "icmp.redir_gw",
                "Gateway address",
                off + 4,
                IpAddr::V4(gateway),
            ));
            info = format!("{info} to {gateway}");
        }
        _ => {}
    }
    ctx.push(layer);
    ctx.top("ICMP", info);
}

fn icmpv6_type_name(kind: u8) -> &'static str {
    match kind {
        1 => "Destination Unreachable",
        2 => "Packet Too Big",
        3 => "Time Exceeded",
        4 => "Parameter Problem",
        128 => "Echo (ping) request",
        129 => "Echo (ping) reply",
        130 => "Multicast Listener Query",
        131 => "Multicast Listener Report",
        132 => "Multicast Listener Done",
        133 => "Router Solicitation",
        134 => "Router Advertisement",
        135 => "Neighbor Solicitation",
        136 => "Neighbor Advertisement",
        137 => "Redirect",
        143 => "Multicast Listener Report Message v2",
        _ => "Unknown type",
    }
}

fn icmpv6_code_name(kind: u8, code: u8) -> Option<&'static str> {
    Some(match (kind, code) {
        (1, 0) => "No route to destination",
        (1, 1) => "Administratively prohibited",
        (1, 2) => "Beyond scope of source address",
        (1, 3) => "Address unreachable",
        (1, 4) => "Port unreachable",
        (1, 5) => "Source address failed policy",
        (1, 6) => "Reject route to destination",
        (3, 0) => "Hop limit exceeded in transit",
        (3, 1) => "Fragment reassembly time exceeded",
        _ => return None,
    })
}

fn ndp_option_name(kind: u8) -> &'static str {
    match kind {
        1 => "Source link-layer address",
        2 => "Target link-layer address",
        3 => "Prefix information",
        4 => "Redirected header",
        5 => "MTU",
        14 => "Nonce",
        24 => "Route information",
        25 => "Recursive DNS server",
        31 => "DNS search list",
        _ => "Unknown option",
    }
}

/// Neighbor Discovery options (8-byte units); returns the fields and the
/// link-layer address of a source/target option, if any.
fn ndp_options(ctx: &Ctx, off: usize, end: usize) -> (Vec<Field>, Option<[u8; 6]>, bool) {
    let mut fields = Vec::new();
    let mut link_address = None;
    let mut at = off;
    while at + 2 <= end {
        let (Some(kind), Some(units)) = (ctx.u8(at), ctx.u8(at + 1)) else {
            break;
        };
        let len = usize::from(units) * 8;
        if len == 0 || at + len > end {
            fields.push(Field::text(
                "icmpv6.opt",
                "Option",
                at,
                end - at,
                format!("{} (bad length)", ndp_option_name(kind)),
            ));
            return (fields, link_address, true);
        }
        let mut children = vec![
            Field::uint("icmpv6.opt.type", "Type", at, 1, kind)
                .with_display(format!("{} ({kind})", ndp_option_name(kind))),
            Field::uint("icmpv6.opt.length", "Length", at + 1, 1, len as u64)
                .with_display(format!("{units} ({len} bytes)")),
        ];
        let mut display = String::new();
        match kind {
            1 | 2 if len == 8 => {
                if let Some(mac) = ctx.mac(at + 2) {
                    let key = if kind == 1 {
                        "icmpv6.opt.linkaddr.src"
                    } else {
                        "icmpv6.opt.linkaddr.target"
                    };
                    children.push(Field::mac(key, "Link-layer address", at + 2, mac));
                    display = MacAddr(mac).to_string();
                    link_address = Some(mac);
                }
            }
            3 if len == 32 => {
                let prefix_len = ctx.u8(at + 2).unwrap_or_default();
                let valid = ctx.be32(at + 4).unwrap_or_default();
                let preferred = ctx.be32(at + 8).unwrap_or_default();
                let prefix = ctx.ipv6(at + 16).unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
                children.push(Field::uint(
                    "icmpv6.opt.prefix.length",
                    "Prefix length",
                    at + 2,
                    1,
                    prefix_len,
                ));
                children.push(Field::uint(
                    "icmpv6.opt.prefix.valid_lifetime",
                    "Valid lifetime",
                    at + 4,
                    4,
                    valid,
                ));
                children.push(Field::uint(
                    "icmpv6.opt.prefix.preferred_lifetime",
                    "Preferred lifetime",
                    at + 8,
                    4,
                    preferred,
                ));
                children.push(Field::ip(
                    "icmpv6.opt.prefix",
                    "Prefix",
                    at + 16,
                    IpAddr::V6(prefix),
                ));
                display = format!("{prefix}/{prefix_len}");
            }
            5 if len == 8 => {
                let mtu = ctx.be32(at + 4).unwrap_or_default();
                children.push(Field::uint("icmpv6.opt.mtu", "MTU", at + 4, 4, mtu));
                display = mtu.to_string();
            }
            25 if len >= 24 => {
                let lifetime = ctx.be32(at + 4).unwrap_or_default();
                children.push(Field::uint(
                    "icmpv6.opt.rdnss.lifetime",
                    "Lifetime",
                    at + 4,
                    4,
                    lifetime,
                ));
                let mut servers = Vec::new();
                let mut server = at + 8;
                while server + 16 <= at + len {
                    if let Some(addr) = ctx.ipv6(server) {
                        children.push(Field::ip(
                            "icmpv6.opt.rdnss",
                            "DNS server",
                            server,
                            IpAddr::V6(addr),
                        ));
                        servers.push(addr.to_string());
                    }
                    server += 16;
                }
                display = servers.join(", ");
            }
            _ => {}
        }
        let title = if display.is_empty() {
            ndp_option_name(kind).to_owned()
        } else {
            format!("{}: {display}", ndp_option_name(kind))
        };
        fields.push(Field::text("icmpv6.opt", "Option", at, len, title).with_children(children));
        at += len;
    }
    (fields, link_address, false)
}

pub(super) fn icmpv6(ctx: &mut Ctx, off: usize, end: usize) {
    let (Some(kind), Some(code), Some(_)) = (ctx.u8(off), ctx.u8(off + 1), ctx.fits(off, 4)) else {
        let mut layer = Layer::new(
            "icmpv6",
            "Internet Control Message Protocol v6",
            off,
            end - off,
        );
        layer.truncated(off);
        ctx.top("ICMPv6", "Truncated ICMPv6 message");
        ctx.push(layer);
        return;
    };
    let mut layer = Layer::new(
        "icmpv6",
        "Internet Control Message Protocol v6",
        off,
        end - off,
    );
    layer.push(
        Field::uint("icmpv6.type", "Type", off, 1, kind)
            .with_display(format!("{} ({kind})", icmpv6_type_name(kind))),
    );
    let code_display = match icmpv6_code_name(kind, code) {
        Some(name) => format!("{code} ({name})"),
        None => code.to_string(),
    };
    layer.push(Field::uint("icmpv6.code", "Code", off + 1, 1, code).with_display(code_display));
    layer.push(checksum_field("icmpv6.checksum", ctx, off + 2));

    let mut info = icmpv6_type_name(kind).to_owned();
    // Where NDP options start, per message type.
    let mut options_at = None;
    match kind {
        128 | 129 if ctx.fits(off, 8).is_some() => {
            let detail = echo_fields(ctx, &mut layer, off, "icmpv6");
            info = format!("{info} {detail}");
        }
        1 | 3 => {
            if let Some(name) = icmpv6_code_name(kind, code) {
                info = format!("{info} ({name})");
            }
        }
        2 if ctx.fits(off, 8).is_some() => {
            let mtu = ctx.be32(off + 4).unwrap_or_default();
            layer.push(Field::uint("icmpv6.mtu", "MTU", off + 4, 4, mtu));
            info = format!("{info} (MTU {mtu})");
        }
        130..=132 if ctx.fits(off, 24).is_some() => {
            let group = ctx.ipv6(off + 8).unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
            layer.push(Field::ip(
                "icmpv6.mld.multicast_address",
                "Multicast address",
                off + 8,
                IpAddr::V6(group),
            ));
            if !group.is_unspecified() {
                info = format!("{info} for {group}");
            }
        }
        133 => options_at = Some(off + 8),
        134 if ctx.fits(off, 16).is_some() => {
            let hop_limit = ctx.u8(off + 4).unwrap_or_default();
            let flags = ctx.u8(off + 5).unwrap_or_default();
            let lifetime = ctx.be16(off + 6).unwrap_or_default();
            layer.push(Field::uint(
                "icmpv6.nd.ra.cur_hop_limit",
                "Cur hop limit",
                off + 4,
                1,
                hop_limit,
            ));
            layer.push(
                Field::uint("icmpv6.nd.ra.flag", "Flags", off + 5, 1, flags)
                    .with_display(format!("0x{flags:02x}"))
                    .with_children(vec![
                        Field::flag(
                            "icmpv6.nd.ra.flag.m",
                            "Managed address configuration",
                            off + 5,
                            flags & 0x80 != 0,
                        ),
                        Field::flag(
                            "icmpv6.nd.ra.flag.o",
                            "Other configuration",
                            off + 5,
                            flags & 0x40 != 0,
                        ),
                    ]),
            );
            layer.push(
                Field::uint(
                    "icmpv6.nd.ra.router_lifetime",
                    "Router lifetime",
                    off + 6,
                    2,
                    lifetime,
                )
                .with_display(format!("{lifetime} s")),
            );
            options_at = Some(off + 16);
        }
        135 | 136 if ctx.fits(off, 24).is_some() => {
            let target = ctx.ipv6(off + 8).unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
            if kind == 136 {
                let flags = ctx.u8(off + 4).unwrap_or_default();
                let (router, solicited, override_) =
                    (flags & 0x80 != 0, flags & 0x40 != 0, flags & 0x20 != 0);
                layer.push(
                    Field::uint("icmpv6.nd.na.flag", "Flags", off + 4, 1, flags)
                        .with_display(format!("0x{flags:02x}"))
                        .with_children(vec![
                            Field::flag("icmpv6.nd.na.flag.r", "Router", off + 4, router),
                            Field::flag("icmpv6.nd.na.flag.s", "Solicited", off + 4, solicited),
                            Field::flag("icmpv6.nd.na.flag.o", "Override", off + 4, override_),
                        ]),
                );
                let names: Vec<&str> = [(router, "rtr"), (solicited, "sol"), (override_, "ovr")]
                    .into_iter()
                    .filter_map(|(set, name)| set.then_some(name))
                    .collect();
                info = format!("{info} {target}");
                if !names.is_empty() {
                    info = format!("{info} ({})", names.join(", "));
                }
            } else {
                info = format!("{info} for {target}");
            }
            let key = if kind == 135 {
                "icmpv6.nd.ns.target_address"
            } else {
                "icmpv6.nd.na.target_address"
            };
            layer.push(Field::ip(
                key,
                "Target address",
                off + 8,
                IpAddr::V6(target),
            ));
            options_at = Some(off + 24);
        }
        137 if ctx.fits(off, 40).is_some() => {
            let target = ctx.ipv6(off + 8).unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
            let destination = ctx
                .ipv6(off + 24)
                .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
            layer.push(Field::ip(
                "icmpv6.nd.rd.target_address",
                "Target address",
                off + 8,
                IpAddr::V6(target),
            ));
            layer.push(Field::ip(
                "icmpv6.nd.rd.destination_address",
                "Destination address",
                off + 24,
                IpAddr::V6(destination),
            ));
            options_at = Some(off + 40);
        }
        _ => {}
    }
    if let Some(start) = options_at {
        let end = end.min(ctx.data.len());
        if start < end {
            let (options, link_address, bad) = ndp_options(ctx, start, end);
            for option in options {
                layer.push(option);
            }
            if let (Some(mac), 136) = (link_address, kind) {
                info = format!("{info} is at {}", MacAddr(mac));
            }
            if bad {
                layer.malformed = true;
            }
        }
    }
    ctx.push(layer);
    ctx.top("ICMPv6", info);
}
