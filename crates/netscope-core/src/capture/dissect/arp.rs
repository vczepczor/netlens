//! ARP and RARP (RFC 826, RFC 903).

use std::net::{IpAddr, Ipv4Addr};

use super::link::ETHERTYPE_RARP;
use super::{Ctx, Field, Layer};
use crate::rawnet::MacAddr;

fn opcode_name(op: u16) -> &'static str {
    match op {
        1 => "request",
        2 => "reply",
        3 => "reverse request",
        4 => "reverse reply",
        8 => "InARP request",
        9 => "InARP reply",
        _ => "unknown",
    }
}

pub(super) fn arp(ctx: &mut Ctx, off: usize, ethertype: u16) {
    let protocol = if ethertype == ETHERTYPE_RARP {
        "RARP"
    } else {
        "ARP"
    };
    let fixed = (
        ctx.be16(off),
        ctx.be16(off + 2),
        ctx.u8(off + 4),
        ctx.u8(off + 5),
        ctx.be16(off + 6),
    );
    let (Some(htype), Some(ptype), Some(hlen), Some(plen), Some(op)) = fixed else {
        let mut layer = Layer::new("arp", "Address Resolution Protocol", off, ctx.data.len());
        layer.truncated(off);
        ctx.top(protocol, "Truncated ARP packet");
        ctx.push(layer);
        return;
    };
    let (hlen, plen) = (usize::from(hlen), usize::from(plen));
    let sha = off + 8;
    let spa = sha + hlen;
    let tha = spa + plen;
    let tpa = tha + hlen;
    let end = tpa + plen;

    let mut layer = Layer::new(
        "arp",
        format!("Address Resolution Protocol ({})", opcode_name(op)),
        off,
        end - off,
    );
    let hw_name = if htype == 1 { " (Ethernet)" } else { "" };
    layer.push(
        Field::uint("arp.hw.type", "Hardware type", off, 2, htype)
            .with_display(format!("{htype}{hw_name}")),
    );
    layer.push(
        Field::uint("arp.proto.type", "Protocol type", off + 2, 2, ptype)
            .with_display(format!("0x{ptype:04x}")),
    );
    layer.push(Field::uint(
        "arp.hw.size",
        "Hardware size",
        off + 4,
        1,
        hlen as u64,
    ));
    layer.push(Field::uint(
        "arp.proto.size",
        "Protocol size",
        off + 5,
        1,
        plen as u64,
    ));
    layer.push(
        Field::uint("arp.opcode", "Opcode", off + 6, 2, op)
            .with_display(format!("{} ({op})", opcode_name(op))),
    );

    // Only Ethernet + IPv4 addresses are decoded; others stay byte ranges.
    let ethernet_ipv4 = hlen == 6 && plen == 4 && ptype == 0x0800;
    if ctx.fits(off, end - off).is_none() {
        layer.truncated(ctx.data.len());
        ctx.push(layer);
        ctx.top(protocol, format!("ARP {}", opcode_name(op)));
        return;
    }
    if !ethernet_ipv4 {
        layer.push(Field::text(
            "arp.src.hw",
            "Sender hardware address",
            sha,
            hlen,
            "",
        ));
        layer.push(Field::text(
            "arp.src.proto",
            "Sender protocol address",
            spa,
            plen,
            "",
        ));
        layer.push(Field::text(
            "arp.dst.hw",
            "Target hardware address",
            tha,
            hlen,
            "",
        ));
        layer.push(Field::text(
            "arp.dst.proto",
            "Target protocol address",
            tpa,
            plen,
            "",
        ));
        ctx.push(layer);
        ctx.top(protocol, format!("ARP {}", opcode_name(op)));
        return;
    }

    let mac = |o| ctx.mac(o).unwrap_or_default();
    let ip = |o| ctx.ipv4(o).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let (sender_mac, sender_ip, target_mac, target_ip) = (mac(sha), ip(spa), mac(tha), ip(tpa));
    layer.push(Field::mac(
        "arp.src.hw_mac",
        "Sender MAC address",
        sha,
        sender_mac,
    ));
    layer.push(Field::ip(
        "arp.src.proto_ipv4",
        "Sender IP address",
        spa,
        IpAddr::V4(sender_ip),
    ));
    layer.push(Field::mac(
        "arp.dst.hw_mac",
        "Target MAC address",
        tha,
        target_mac,
    ));
    layer.push(Field::ip(
        "arp.dst.proto_ipv4",
        "Target IP address",
        tpa,
        IpAddr::V4(target_ip),
    ));
    ctx.push(layer);

    let info = match op {
        1 if sender_ip == target_ip => format!("ARP Announcement for {sender_ip}"),
        1 if sender_ip.is_unspecified() => format!("Who has {target_ip}? (ARP Probe)"),
        1 => format!("Who has {target_ip}? Tell {sender_ip}"),
        2 => format!("{sender_ip} is at {}", MacAddr(sender_mac)),
        3 => format!(
            "Who is {}? Tell {}",
            MacAddr(target_mac),
            MacAddr(sender_mac)
        ),
        4 => format!("{} is at {target_ip}", MacAddr(target_mac)),
        other => format!("ARP {} ({other})", opcode_name(other)),
    };
    ctx.top(protocol, info);
}
