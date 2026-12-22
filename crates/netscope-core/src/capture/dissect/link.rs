//! Link layer: Ethernet II / IEEE 802.3, 802.1Q VLAN tags, Linux cooked
//! capture (v1 and v2, the `any` device), BSD loopback and raw IP.

use super::{Ctx, Field, Layer, arp, ip};
use crate::rawnet::MacAddr;

pub(super) const ETHERTYPE_IPV4: u16 = 0x0800;
pub(super) const ETHERTYPE_ARP: u16 = 0x0806;
pub(super) const ETHERTYPE_RARP: u16 = 0x8035;
pub(super) const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;
/// Values up to this are an 802.3 length, not an EtherType.
const MAX_8023_LENGTH: u16 = 1500;
/// Nested VLAN tags followed at most (QinQ uses two).
const MAX_VLAN_TAGS: usize = 4;

pub(super) fn ethertype_name(ethertype: u16) -> Option<&'static str> {
    Some(match ethertype {
        ETHERTYPE_IPV4 => "IPv4",
        ETHERTYPE_ARP => "ARP",
        ETHERTYPE_RARP => "RARP",
        ETHERTYPE_IPV6 => "IPv6",
        ETHERTYPE_VLAN => "802.1Q VLAN",
        ETHERTYPE_QINQ => "802.1ad QinQ",
        0x0842 => "Wake-on-LAN",
        0x22f0 => "AVTP",
        0x8808 => "Ethernet flow control",
        0x8809 => "Slow protocols (LACP)",
        0x8847 | 0x8848 => "MPLS",
        0x8863 => "PPPoE Discovery",
        0x8864 => "PPPoE Session",
        0x886d => "Intel ANS",
        0x887b => "HomePlug",
        0x888e => "EAPOL (802.1X)",
        0x8892 => "PROFINET",
        0x88cc => "LLDP",
        0x88e1 => "HomePlug AV",
        0x88e5 => "MACsec",
        0x88f7 => "PTP",
        0x893a => "IEEE 1905.1",
        _ => return None,
    })
}

fn ethertype_display(ethertype: u16) -> String {
    match ethertype_name(ethertype) {
        Some(name) => format!("0x{ethertype:04x} ({name})"),
        None => format!("0x{ethertype:04x}"),
    }
}

fn ethertype_field(offset: usize, ethertype: u16) -> Field {
    Field::uint("eth.type", "Type", offset, 2, ethertype).with_display(ethertype_display(ethertype))
}

/// Continue with the protocol an EtherType names.
pub(super) fn by_ethertype(ctx: &mut Ctx, ethertype: u16, offset: usize, tags: usize) {
    match ethertype {
        ETHERTYPE_IPV4 => ip::ipv4(ctx, offset),
        ETHERTYPE_IPV6 => ip::ipv6(ctx, offset),
        ETHERTYPE_ARP | ETHERTYPE_RARP => arp::arp(ctx, offset, ethertype),
        ETHERTYPE_VLAN | ETHERTYPE_QINQ if tags < MAX_VLAN_TAGS => vlan(ctx, offset, tags + 1),
        other => {
            let name =
                ethertype_name(other).map_or_else(|| format!("0x{other:04x}"), ToOwned::to_owned);
            ctx.top(
                &name,
                format!("Ethernet frame type {}", ethertype_display(other)),
            );
            ctx.data_layer(offset, ctx.data.len());
        }
    }
}

pub(super) fn ethernet(ctx: &mut Ctx, off: usize) {
    let (Some(dst), Some(src), Some(ethertype)) =
        (ctx.mac(off), ctx.mac(off + 6), ctx.be16(off + 12))
    else {
        let mut layer = Layer::new("eth", "Ethernet", off, ctx.data.len());
        layer.truncated(off);
        ctx.top("Ethernet", "Truncated Ethernet frame");
        ctx.push(layer);
        return;
    };
    let (src_text, dst_text) = (MacAddr(src).to_string(), MacAddr(dst).to_string());
    ctx.endpoints(src_text.clone(), dst_text.clone());

    if ethertype <= MAX_8023_LENGTH {
        let mut layer = Layer::new(
            "eth",
            format!("IEEE 802.3 Ethernet, Src: {src_text}, Dst: {dst_text}"),
            off,
            14,
        );
        layer.push(Field::mac("eth.dst", "Destination", off, dst));
        layer.push(Field::mac("eth.src", "Source", off + 6, src));
        layer.push(Field::uint("eth.len", "Length", off + 12, 2, ethertype));
        ctx.push(layer);
        let end = (off + 14 + usize::from(ethertype)).min(ctx.data.len());
        llc(ctx, off + 14, end);
        return;
    }

    let mut layer = Layer::new(
        "eth",
        format!("Ethernet II, Src: {src_text}, Dst: {dst_text}"),
        off,
        14,
    );
    layer.push(Field::mac("eth.dst", "Destination", off, dst));
    layer.push(Field::mac("eth.src", "Source", off + 6, src));
    layer.push(ethertype_field(off + 12, ethertype));
    ctx.push(layer);
    ctx.top("Ethernet", "");
    by_ethertype(ctx, ethertype, off + 14, 0);
}

/// IEEE 802.2 Logical Link Control (spanning tree, NetBIOS over LLC, …),
/// with SNAP carrying an EtherType (how Wi-Fi frames hold IP).
pub(super) fn llc(ctx: &mut Ctx, off: usize, end: usize) {
    let (Some(dsap), Some(ssap), Some(control)) = (ctx.u8(off), ctx.u8(off + 1), ctx.u8(off + 2))
    else {
        let mut layer = Layer::new("llc", "Logical-Link Control", off, end.saturating_sub(off));
        layer.truncated(off);
        ctx.top("LLC", "Truncated LLC header");
        ctx.push(layer);
        return;
    };
    let name = match dsap {
        0x42 => "STP",
        0xaa => "SNAP",
        0xf0 => "NetBIOS",
        0xe0 => "IPX",
        _ => "LLC",
    };
    let mut layer = Layer::new("llc", "Logical-Link Control", off, 3);
    layer.push(Field::uint("llc.dsap", "DSAP", off, 1, dsap).with_display(format!("0x{dsap:02x}")));
    layer.push(
        Field::uint("llc.ssap", "SSAP", off + 1, 1, ssap).with_display(format!("0x{ssap:02x}")),
    );
    layer.push(
        Field::uint("llc.control", "Control field", off + 2, 1, control)
            .with_display(format!("0x{control:02x}")),
    );
    // SNAP: an organisation code and a protocol id follow.
    if (dsap, ssap, control) == (0xaa, 0xaa, 0x03)
        && let (Some(oui), Some(pid)) = (ctx.array::<3>(off + 3), ctx.be16(off + 6))
        && off + 8 <= end
    {
        layer.length = 8;
        layer.title = "Logical-Link Control, SNAP".to_owned();
        layer.push(
            Field::uint(
                "llc.oui",
                "Organization code",
                off + 3,
                3,
                u32::from_be_bytes([0, oui[0], oui[1], oui[2]]),
            )
            .with_display(format!("{:02x}:{:02x}:{:02x}", oui[0], oui[1], oui[2])),
        );
        if oui == [0, 0, 0] {
            layer.push(ethertype_field(off + 6, pid));
            ctx.push(layer);
            ctx.top("LLC", "");
            by_ethertype(ctx, pid, off + 8, 0);
        } else {
            layer.push(Field::uint("llc.pid", "Protocol ID", off + 6, 2, pid));
            ctx.push(layer);
            ctx.top("SNAP", format!("Protocol 0x{pid:04x}"));
            ctx.data_layer(off + 8, end);
        }
        return;
    }
    ctx.push(layer);
    ctx.top(name, format!("DSAP 0x{dsap:02x}, SSAP 0x{ssap:02x}"));
    ctx.data_layer(off + 3, end);
}

/// IEEE 802.1Q / 802.1ad tag: priority, drop eligible, VLAN id.
fn vlan(ctx: &mut Ctx, off: usize, tags: usize) {
    let (Some(tci), Some(ethertype)) = (ctx.be16(off), ctx.be16(off + 2)) else {
        let mut layer = Layer::new("vlan", "802.1Q Virtual LAN", off, ctx.data.len());
        layer.truncated(off);
        ctx.push(layer);
        return;
    };
    let priority = tci >> 13;
    let dei = tci & 0x1000 != 0;
    let id = tci & 0x0fff;
    let mut layer = Layer::new(
        "vlan",
        format!(
            "802.1Q Virtual LAN, PRI: {priority}, DEI: {}, ID: {id}",
            u8::from(dei)
        ),
        off,
        4,
    );
    layer.push(Field::uint("vlan.priority", "Priority", off, 1, priority));
    layer.push(Field::flag("vlan.dei", "Drop eligible", off, dei));
    layer.push(Field::uint("vlan.id", "VLAN ID", off, 2, id));
    layer.push(
        Field::uint("vlan.etype", "Type", off + 2, 2, ethertype)
            .with_display(ethertype_display(ethertype)),
    );
    ctx.push(layer);
    by_ethertype(ctx, ethertype, off + 4, tags);
}

fn sll_packet_type(kind: u16) -> &'static str {
    match kind {
        0 => "Unicast to us",
        1 => "Broadcast",
        2 => "Multicast",
        3 => "Unicast to another host",
        4 => "Sent by us",
        _ => "Unknown",
    }
}

fn arphrd_name(kind: u16) -> &'static str {
    match kind {
        1 => "Ethernet",
        772 => "Loopback",
        776 => "IPv6-in-IPv4",
        778 => "GRE",
        801 => "802.11",
        803 => "802.11 + radiotap",
        65534 => "None (tunnel)",
        _ => "Other",
    }
}

/// Link-layer address of a cooked header (MAC when 6 bytes long).
fn sll_address(ctx: &Ctx, off: usize, len: u8) -> Field {
    let len = usize::from(len.min(8));
    match ctx.mac(off) {
        Some(mac) if len == 6 => Field::mac("sll.src", "Source", off, mac),
        _ => {
            let bytes = ctx.data.get(off..off + len).unwrap_or_default();
            let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
            Field::text("sll.src", "Source", off, len, hex.join(":"))
        }
    }
}

/// Linux cooked capture v1 (16 bytes): what the `any` device delivers.
pub(super) fn linux_sll(ctx: &mut Ctx, off: usize) {
    let Some(end) = ctx.fits(off, 16) else {
        let mut layer = Layer::new("sll", "Linux cooked capture v1", off, ctx.data.len());
        layer.truncated(off);
        ctx.top("SLL", "Truncated cooked header");
        ctx.push(layer);
        return;
    };
    let kind = ctx.be16(off).unwrap_or_default();
    let hatype = ctx.be16(off + 2).unwrap_or_default();
    let halen = ctx.be16(off + 4).unwrap_or_default();
    let protocol = ctx.be16(off + 14).unwrap_or_default();
    let mut layer = Layer::new("sll", "Linux cooked capture v1", off, 16);
    layer.push(
        Field::uint("sll.pkttype", "Packet type", off, 2, kind)
            .with_display(format!("{} ({kind})", sll_packet_type(kind))),
    );
    layer.push(
        Field::uint("sll.hatype", "Link-layer address type", off + 2, 2, hatype)
            .with_display(format!("{} ({hatype})", arphrd_name(hatype))),
    );
    layer.push(Field::uint(
        "sll.halen",
        "Link-layer address length",
        off + 4,
        2,
        halen,
    ));
    let address = sll_address(ctx, off + 6, u8::try_from(halen).unwrap_or(8));
    let source = address.display.clone();
    layer.push(address);
    layer.push(
        Field::uint("sll.etype", "Protocol", off + 14, 2, protocol)
            .with_display(ethertype_display(protocol)),
    );
    ctx.push(layer);
    ctx.endpoints(source, "");
    ctx.top("SLL", "");
    by_ethertype(ctx, protocol, end, 0);
}

/// Linux cooked capture v2 (20 bytes) adds the interface index.
pub(super) fn linux_sll2(ctx: &mut Ctx, off: usize) {
    let Some(end) = ctx.fits(off, 20) else {
        let mut layer = Layer::new("sll", "Linux cooked capture v2", off, ctx.data.len());
        layer.truncated(off);
        ctx.top("SLL", "Truncated cooked header");
        ctx.push(layer);
        return;
    };
    let protocol = ctx.be16(off).unwrap_or_default();
    let ifindex = ctx.be32(off + 4).unwrap_or_default();
    let hatype = ctx.be16(off + 8).unwrap_or_default();
    let kind = ctx.u8(off + 10).unwrap_or_default();
    let halen = ctx.u8(off + 11).unwrap_or_default();
    let mut layer = Layer::new("sll", "Linux cooked capture v2", off, 20);
    layer.push(
        Field::uint("sll.etype", "Protocol", off, 2, protocol)
            .with_display(ethertype_display(protocol)),
    );
    layer.push(Field::uint(
        "sll.ifindex",
        "Interface index",
        off + 4,
        4,
        ifindex,
    ));
    layer.push(
        Field::uint("sll.hatype", "Link-layer address type", off + 8, 2, hatype)
            .with_display(format!("{} ({hatype})", arphrd_name(hatype))),
    );
    layer.push(
        Field::uint("sll.pkttype", "Packet type", off + 10, 1, kind)
            .with_display(format!("{} ({kind})", sll_packet_type(u16::from(kind)))),
    );
    layer.push(Field::uint(
        "sll.halen",
        "Link-layer address length",
        off + 11,
        1,
        halen,
    ));
    let address = sll_address(ctx, off + 12, halen);
    let source = address.display.clone();
    layer.push(address);
    ctx.push(layer);
    ctx.endpoints(source, "");
    ctx.top("SLL", "");
    by_ethertype(ctx, protocol, end, 0);
}

/// A dissector entry point: packet state and the offset of its header.
type Dissector = fn(&mut Ctx, usize);

/// BSD loopback / Npcap loopback adapter: a 4-byte address family in the
/// byte order of the capturing machine, then an IP packet.
pub(super) fn null(ctx: &mut Ctx, off: usize) {
    let Some(raw) = ctx.array::<4>(off) else {
        let mut layer = Layer::new("null", "Null/Loopback", off, ctx.data.len());
        layer.truncated(off);
        ctx.top("Loopback", "Truncated loopback header");
        ctx.push(layer);
        return;
    };
    // The family is small: whichever byte order gives a value < 65536 wins.
    let little = u32::from_le_bytes(raw);
    let family = if little <= 0xffff {
        little
    } else {
        u32::from_be_bytes(raw)
    };
    // AF_INET is 2 everywhere; AF_INET6 is 10, 23, 24, 28 or 30 by OS.
    let (name, next): (&str, Option<Dissector>) = match family {
        2 => ("IPv4", Some(ip::ipv4)),
        10 | 23 | 24 | 28 | 30 => ("IPv6", Some(ip::ipv6)),
        _ => ("Unknown", None),
    };
    let mut layer = Layer::new("null", "Null/Loopback", off, 4);
    layer.push(
        Field::uint("null.family", "Family", off, 4, family)
            .with_display(format!("{name} ({family})")),
    );
    ctx.push(layer);
    ctx.top("Loopback", "");
    match next {
        Some(next) => next(ctx, off + 4),
        None => ctx.data_layer(off + 4, ctx.data.len()),
    }
}

/// Raw IP: no link header, the IP version nibble decides.
pub(super) fn raw(ctx: &mut Ctx, off: usize) {
    match ctx.u8(off).map(|b| b >> 4) {
        Some(4) => ip::ipv4(ctx, off),
        Some(6) => ip::ipv6(ctx, off),
        _ => {
            ctx.top("Raw IP", "Not an IPv4 or IPv6 packet");
            ctx.data_layer(off, ctx.data.len());
        }
    }
}
