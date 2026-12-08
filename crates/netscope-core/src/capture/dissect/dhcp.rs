//! DHCPv4 (RFC 2131) with the common options (RFC 2132).

use std::net::{IpAddr, Ipv4Addr};

use super::{Ctx, Field, Layer, printable};

/// The fixed BOOTP part before the options.
const FIXED_LEN: usize = 236;
const MAGIC_COOKIE: u32 = 0x6382_5363;
/// Options decoded at most (a loop guard).
const MAX_OPTIONS: usize = 128;

fn message_type_name(kind: u8) -> &'static str {
    match kind {
        1 => "Discover",
        2 => "Offer",
        3 => "Request",
        4 => "Decline",
        5 => "ACK",
        6 => "NAK",
        7 => "Release",
        8 => "Inform",
        9 => "Force Renew",
        10 => "Lease Query",
        _ => "Unknown",
    }
}

fn option_name(code: u8) -> &'static str {
    match code {
        1 => "Subnet Mask",
        2 => "Time Offset",
        3 => "Router",
        6 => "Domain Name Server",
        12 => "Host Name",
        15 => "Domain Name",
        26 => "Interface MTU",
        28 => "Broadcast Address",
        42 => "NTP Servers",
        43 => "Vendor-Specific Information",
        44 => "NetBIOS Name Server",
        50 => "Requested IP Address",
        51 => "IP Address Lease Time",
        53 => "DHCP Message Type",
        54 => "DHCP Server Identifier",
        55 => "Parameter Request List",
        57 => "Maximum DHCP Message Size",
        58 => "Renewal Time Value",
        59 => "Rebinding Time Value",
        60 => "Vendor Class Identifier",
        61 => "Client Identifier",
        66 => "TFTP Server Name",
        67 => "Bootfile Name",
        81 => "Client Fully Qualified Domain Name",
        108 => "IPv6-Only Preferred",
        114 => "Captive Portal",
        119 => "Domain Search",
        121 => "Classless Static Route",
        252 => "Private/Proxy autodiscovery",
        _ => "Unknown",
    }
}

fn ipv4_list(
    ctx: &Ctx,
    at: usize,
    len: usize,
    key: &'static str,
    label: &'static str,
) -> (Vec<Field>, String) {
    let mut fields = Vec::new();
    let mut texts = Vec::new();
    for i in 0..len / 4 {
        if let Some(ip) = ctx.ipv4(at + i * 4) {
            fields.push(Field::ip(key, label, at + i * 4, IpAddr::V4(ip)));
            texts.push(ip.to_string());
        }
    }
    (fields, texts.join(", "))
}

/// One option's sub-fields and short value text.
fn option_value(ctx: &Ctx, code: u8, at: usize, len: usize) -> (Vec<Field>, String) {
    let one = |key: &'static str, label: &'static str| -> (Vec<Field>, String) {
        match ctx.ipv4(at).filter(|_| len == 4) {
            Some(ip) => (
                vec![Field::ip(key, label, at, IpAddr::V4(ip))],
                ip.to_string(),
            ),
            None => (Vec::new(), format!("{len} bytes")),
        }
    };
    let seconds = |key: &'static str, label: &'static str| -> (Vec<Field>, String) {
        match ctx.be32(at).filter(|_| len == 4) {
            Some(s) => (
                vec![Field::uint(key, label, at, 4, s).with_display(format!("{s} s"))],
                format!("{s} s"),
            ),
            None => (Vec::new(), format!("{len} bytes")),
        }
    };
    let text = |key: &'static str, label: &'static str| -> (Vec<Field>, String) {
        let value = printable(ctx.bytes(at, len).unwrap_or_default(), 255);
        (
            vec![Field::new(
                key,
                label,
                at,
                len,
                super::Value::Text(value.clone()),
            )],
            value,
        )
    };
    match code {
        53 => {
            let kind = ctx.u8(at).unwrap_or_default();
            (
                vec![
                    Field::uint("dhcp.option.dhcp", "DHCP", at, 1, kind)
                        .with_display(format!("{} ({kind})", message_type_name(kind))),
                ],
                message_type_name(kind).to_owned(),
            )
        }
        1 => one("dhcp.option.subnet_mask", "Subnet mask"),
        28 => one("dhcp.option.broadcast_address", "Broadcast address"),
        50 => one("dhcp.option.requested_ip_address", "Requested IP address"),
        54 => one("dhcp.option.dhcp_server_id", "DHCP server identifier"),
        3 => ipv4_list(ctx, at, len, "dhcp.option.router", "Router"),
        6 => ipv4_list(
            ctx,
            at,
            len,
            "dhcp.option.domain_name_server",
            "Domain name server",
        ),
        42 => ipv4_list(ctx, at, len, "dhcp.option.ntp_server", "NTP server"),
        44 => ipv4_list(
            ctx,
            at,
            len,
            "dhcp.option.netbios_over_tcpip_name_server",
            "NetBIOS name server",
        ),
        51 => seconds("dhcp.option.ip_address_lease_time", "Lease time"),
        58 => seconds("dhcp.option.renewal_time_value", "Renewal time"),
        59 => seconds("dhcp.option.rebinding_time_value", "Rebinding time"),
        12 => text("dhcp.option.hostname", "Host name"),
        15 => text("dhcp.option.domain_name", "Domain name"),
        60 => text("dhcp.option.vendor_class_id", "Vendor class identifier"),
        114 => text("dhcp.option.captive_portal", "Captive portal"),
        55 => {
            let codes = ctx.bytes(at, len).unwrap_or_default();
            let fields = codes
                .iter()
                .enumerate()
                .map(|(i, &c)| {
                    Field::uint(
                        "dhcp.option.request_list_item",
                        "Parameter request list item",
                        at + i,
                        1,
                        c,
                    )
                    .with_display(format!("({c}) {}", option_name(c)))
                })
                .collect();
            (fields, format!("{} items", codes.len()))
        }
        _ => (Vec::new(), format!("{len} bytes")),
    }
}

pub(super) fn dhcp(ctx: &mut Ctx, off: usize, end: usize) -> bool {
    let Some(options_start) = ctx.fits(off, FIXED_LEN + 4).filter(|e| *e <= end) else {
        return false;
    };
    if ctx.be32(off + FIXED_LEN) != Some(MAGIC_COOKIE) {
        return false;
    }
    let op = ctx.u8(off).unwrap_or_default();
    let htype = ctx.u8(off + 1).unwrap_or_default();
    let hlen = ctx.u8(off + 2).unwrap_or_default();
    let hops = ctx.u8(off + 3).unwrap_or_default();
    let xid = ctx.be32(off + 4).unwrap_or_default();
    let secs = ctx.be16(off + 8).unwrap_or_default();
    let flags = ctx.be16(off + 10).unwrap_or_default();
    let addr = |o: usize| ctx.ipv4(off + o).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let (ciaddr, yiaddr, siaddr, giaddr) = (addr(12), addr(16), addr(20), addr(24));

    let mut layer = Layer::new(
        "dhcp",
        "Dynamic Host Configuration Protocol",
        off,
        end - off,
    );
    let op_name = if op == 1 {
        "Boot Request"
    } else {
        "Boot Reply"
    };
    layer.push(
        Field::uint("dhcp.type", "Message type", off, 1, op)
            .with_display(format!("{op_name} ({op})")),
    );
    layer.push(Field::uint(
        "dhcp.hw.type",
        "Hardware type",
        off + 1,
        1,
        htype,
    ));
    layer.push(Field::uint(
        "dhcp.hw.len",
        "Hardware address length",
        off + 2,
        1,
        hlen,
    ));
    layer.push(Field::uint("dhcp.hops", "Hops", off + 3, 1, hops));
    layer.push(
        Field::uint("dhcp.id", "Transaction ID", off + 4, 4, xid)
            .with_display(format!("0x{xid:08x}")),
    );
    layer.push(Field::uint(
        "dhcp.secs",
        "Seconds elapsed",
        off + 8,
        2,
        secs,
    ));
    layer.push(
        Field::uint("dhcp.flags", "Bootp flags", off + 10, 2, flags)
            .with_display(format!("0x{flags:04x}"))
            .with_children(vec![Field::flag(
                "dhcp.flags.bc",
                "Broadcast",
                off + 10,
                flags & 0x8000 != 0,
            )]),
    );
    layer.push(Field::ip(
        "dhcp.ip.client",
        "Client IP address",
        off + 12,
        IpAddr::V4(ciaddr),
    ));
    layer.push(Field::ip(
        "dhcp.ip.your",
        "Your (client) IP address",
        off + 16,
        IpAddr::V4(yiaddr),
    ));
    layer.push(Field::ip(
        "dhcp.ip.server",
        "Next server IP address",
        off + 20,
        IpAddr::V4(siaddr),
    ));
    layer.push(Field::ip(
        "dhcp.ip.relay",
        "Relay agent IP address",
        off + 24,
        IpAddr::V4(giaddr),
    ));
    if let (1, 6, Some(mac)) = (htype, hlen, ctx.mac(off + 28)) {
        layer.push(Field::mac(
            "dhcp.hw.mac_addr",
            "Client MAC address",
            off + 28,
            mac,
        ));
    }
    layer.push(Field::text(
        "dhcp.cookie",
        "Magic cookie",
        off + FIXED_LEN,
        4,
        "DHCP",
    ));

    let mut message = None;
    let mut at = options_start;
    let mut options = 0;
    while at < end && options < MAX_OPTIONS {
        options += 1;
        let Some(code) = ctx.u8(at) else { break };
        match code {
            0 => {
                at += 1;
                continue;
            }
            255 => {
                layer.push(
                    Field::uint("dhcp.option.type", "Option", at, 1, code)
                        .with_display("(255) End"),
                );
                break;
            }
            _ => {}
        }
        let Some(len) = ctx
            .u8(at + 1)
            .map(usize::from)
            .filter(|len| at + 2 + len <= end)
        else {
            layer.invalid(
                at,
                end - at,
                format!("Option {code} extends beyond the packet"),
            );
            break;
        };
        let (mut children, value) = option_value(ctx, code, at + 2, len);
        if code == 53 {
            message = ctx.u8(at + 2);
        }
        children.insert(
            0,
            Field::uint("dhcp.option.length", "Length", at + 1, 1, len as u64),
        );
        layer.push(
            Field::uint("dhcp.option.type", "Option", at, 2 + len, code)
                .with_display(format!("({code}) {}: {value}", option_name(code)))
                .with_children(children),
        );
        at += 2 + len;
    }
    ctx.push(layer);

    let info = match message {
        Some(kind) => format!(
            "DHCP {} - Transaction ID 0x{xid:08x}",
            message_type_name(kind)
        ),
        None => format!("BOOTP {op_name} - Transaction ID 0x{xid:08x}"),
    };
    ctx.top("DHCP", info);
    true
}
