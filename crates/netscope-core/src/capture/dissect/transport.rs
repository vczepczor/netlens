//! TCP (RFC 9293) and UDP (RFC 768).

use super::{Ctx, Field, Layer};

const TCP_FLAGS: [(u16, &str, &str, &str); 9] = [
    (0x100, "tcp.flags.ae", "Accurate ECN", "AE"),
    (0x080, "tcp.flags.cwr", "Congestion window reduced", "CWR"),
    (0x040, "tcp.flags.ece", "ECN-Echo", "ECE"),
    (0x020, "tcp.flags.urg", "Urgent", "URG"),
    (0x010, "tcp.flags.ack", "Acknowledgment", "ACK"),
    (0x008, "tcp.flags.push", "Push", "PSH"),
    (0x004, "tcp.flags.reset", "Reset", "RST"),
    (0x002, "tcp.flags.syn", "Syn", "SYN"),
    (0x001, "tcp.flags.fin", "Fin", "FIN"),
];

/// Names of the set flags, lowest bit first as usual (`SYN, ACK`).
fn flag_names(flags: u16) -> Vec<&'static str> {
    TCP_FLAGS
        .iter()
        .rev()
        .filter(|(bit, ..)| flags & bit != 0)
        .map(|(.., short)| *short)
        .collect()
}

/// TCP options as sub-fields, plus the short info items (`MSS=1460`).
fn tcp_options(ctx: &Ctx, off: usize, end: usize) -> (Vec<Field>, Vec<String>, bool) {
    let mut fields = Vec::new();
    let mut info = Vec::new();
    let mut at = off;
    while at < end {
        let Some(kind) = ctx.u8(at) else { break };
        match kind {
            0 => {
                fields.push(Field::text(
                    "tcp.option_kind",
                    "End of Option List",
                    at,
                    1,
                    "EOL",
                ));
                break;
            }
            1 => {
                fields.push(Field::text("tcp.option_kind", "No-Operation", at, 1, "NOP"));
                at += 1;
                continue;
            }
            _ => {}
        }
        let len = match ctx.u8(at + 1) {
            Some(len) if len >= 2 && at + usize::from(len) <= end => usize::from(len),
            _ => {
                fields.push(Field::text(
                    "tcp.option_kind",
                    "Option",
                    at,
                    end - at,
                    format!("Kind {kind} (bad length)"),
                ));
                return (fields, info, true);
            }
        };
        let field = match (kind, len) {
            (2, 4) => {
                let mss = ctx.be16(at + 2).unwrap_or_default();
                info.push(format!("MSS={mss}"));
                Field::uint("tcp.options.mss_val", "Maximum segment size", at, len, mss)
                    .with_display(format!("{mss} bytes"))
            }
            (3, 3) => {
                let shift = ctx.u8(at + 2).unwrap_or_default();
                info.push(format!("WS={}", 1u32 << shift.min(14)));
                Field::uint("tcp.options.wscale.shift", "Window scale", at, len, shift)
                    .with_display(format!("{shift} (multiply by {})", 1u32 << shift.min(14)))
            }
            (4, 2) => {
                info.push("SACK_PERM".to_owned());
                Field::text("tcp.options.sack_perm", "SACK permitted", at, len, "Yes")
            }
            (5, _) => {
                let blocks: Vec<Field> = (0..(len - 2) / 8)
                    .map(|i| {
                        let o = at + 2 + i * 8;
                        let left = ctx.be32(o).unwrap_or_default();
                        let right = ctx.be32(o + 4).unwrap_or_default();
                        Field::text(
                            "tcp.options.sack",
                            "SACK block",
                            o,
                            8,
                            format!("{left}–{right}"),
                        )
                    })
                    .collect();
                Field::text(
                    "tcp.options.sack",
                    "SACK",
                    at,
                    len,
                    format!("{} blocks", blocks.len()),
                )
                .with_children(blocks)
            }
            (8, 10) => {
                let value = ctx.be32(at + 2).unwrap_or_default();
                let echo = ctx.be32(at + 6).unwrap_or_default();
                info.push(format!("TSval={value} TSecr={echo}"));
                Field::text(
                    "tcp.options.timestamp",
                    "Timestamps",
                    at,
                    len,
                    format!("TSval {value}, TSecr {echo}"),
                )
                .with_children(vec![
                    Field::uint(
                        "tcp.options.timestamp.tsval",
                        "Timestamp value",
                        at + 2,
                        4,
                        value,
                    ),
                    Field::uint(
                        "tcp.options.timestamp.tsecr",
                        "Timestamp echo reply",
                        at + 6,
                        4,
                        echo,
                    ),
                ])
            }
            (30, _) => Field::text(
                "tcp.options.mptcp",
                "Multipath TCP",
                at,
                len,
                format!("{len} bytes"),
            ),
            (34, _) => Field::text(
                "tcp.options.tfo",
                "TCP Fast Open",
                at,
                len,
                format!("{len} bytes"),
            ),
            _ => Field::text(
                "tcp.option_kind",
                "Option",
                at,
                len,
                format!("Kind {kind}, {len} bytes"),
            ),
        };
        fields.push(field);
        at += len;
    }
    (fields, info, false)
}

pub(super) fn tcp(ctx: &mut Ctx, off: usize, end: usize) {
    if ctx.fits(off, 20).is_none() || end < off + 20 {
        let mut layer = Layer::new(
            "tcp",
            "Transmission Control Protocol",
            off,
            end.saturating_sub(off),
        );
        layer.truncated(off);
        ctx.top("TCP", "Truncated TCP header");
        ctx.push(layer);
        return;
    }
    let sport = ctx.be16(off).unwrap_or_default();
    let dport = ctx.be16(off + 2).unwrap_or_default();
    let seq = ctx.be32(off + 4).unwrap_or_default();
    let ack = ctx.be32(off + 8).unwrap_or_default();
    let offset_flags = ctx.be16(off + 12).unwrap_or_default();
    let header_len = usize::from(offset_flags >> 12) * 4;
    let flags = offset_flags & 0x01ff;
    let window = ctx.be16(off + 14).unwrap_or_default();
    let checksum = ctx.be16(off + 16).unwrap_or_default();
    let urgent = ctx.be16(off + 18).unwrap_or_default();

    let names = flag_names(flags);
    let payload_len = end.saturating_sub(off + header_len.max(20));
    let mut layer = Layer::new(
        "tcp",
        format!(
            "Transmission Control Protocol, Src Port: {sport}, Dst Port: {dport}, Seq: {seq}, Len: {payload_len}"
        ),
        off,
        header_len.max(20),
    );
    layer.push(Field::uint("tcp.srcport", "Source port", off, 2, sport));
    layer.push(Field::uint(
        "tcp.dstport",
        "Destination port",
        off + 2,
        2,
        dport,
    ));
    layer.push(Field::uint(
        "tcp.seq_raw",
        "Sequence number",
        off + 4,
        4,
        seq,
    ));
    layer.push(Field::uint(
        "tcp.ack_raw",
        "Acknowledgment number",
        off + 8,
        4,
        ack,
    ));
    layer.push(
        Field::uint(
            "tcp.hdr_len",
            "Header length",
            off + 12,
            1,
            header_len as u64,
        )
        .with_display(format!("{header_len} bytes ({})", offset_flags >> 12)),
    );
    let flag_children: Vec<Field> = TCP_FLAGS
        .iter()
        .map(|(bit, key, label, _)| Field::flag(key, label, off + 12, flags & bit != 0))
        .collect();
    let flags_display = if names.is_empty() {
        format!("0x{flags:03x}")
    } else {
        format!("0x{flags:03x} ({})", names.join(", "))
    };
    layer.push(
        Field::uint("tcp.flags", "Flags", off + 12, 2, flags)
            .with_display(flags_display)
            .with_children(flag_children),
    );
    layer.push(Field::uint(
        "tcp.window_size_value",
        "Window",
        off + 14,
        2,
        window,
    ));
    layer.push(
        Field::uint("tcp.checksum", "Checksum", off + 16, 2, checksum)
            .with_display(format!("0x{checksum:04x}")),
    );
    layer.push(Field::uint(
        "tcp.urgent_pointer",
        "Urgent pointer",
        off + 18,
        2,
        urgent,
    ));
    layer.push(Field::uint(
        "tcp.len",
        "Segment length",
        off,
        0,
        payload_len as u64,
    ));

    let mut info = format!("{sport} → {dport} [{}] Seq={seq}", names.join(", "));
    if flags & 0x010 != 0 {
        info.push_str(&format!(" Ack={ack}"));
    }
    info.push_str(&format!(" Win={window} Len={payload_len}"));

    if header_len < 20 {
        layer.invalid(
            off + 12,
            1,
            format!("Header length {header_len} is below 20 bytes"),
        );
        ctx.push(layer);
        ctx.top("TCP", info);
        return;
    }
    let Some(header_end) = ctx.fits(off, header_len).filter(|e| *e <= end) else {
        layer.truncated(end.min(ctx.data.len()));
        ctx.push(layer);
        ctx.top("TCP", info);
        return;
    };
    if header_len > 20 {
        let (options, items, bad) = tcp_options(ctx, off + 20, header_end);
        layer.push(
            Field::text(
                "tcp.options",
                "Options",
                off + 20,
                header_len - 20,
                format!("{} bytes", header_len - 20),
            )
            .with_children(options),
        );
        if bad {
            layer.malformed = true;
        }
        for item in items {
            info.push(' ');
            info.push_str(&item);
        }
    }
    ctx.push(layer);
    ctx.top("TCP", info);
    payload(ctx, Transport::Tcp, sport, dport, header_end, end);
}

pub(super) fn udp(ctx: &mut Ctx, off: usize, end: usize) {
    if ctx.fits(off, 8).is_none() || end < off + 8 {
        let mut layer = Layer::new(
            "udp",
            "User Datagram Protocol",
            off,
            end.saturating_sub(off),
        );
        layer.truncated(off);
        ctx.top("UDP", "Truncated UDP header");
        ctx.push(layer);
        return;
    }
    let sport = ctx.be16(off).unwrap_or_default();
    let dport = ctx.be16(off + 2).unwrap_or_default();
    let length = ctx.be16(off + 4).unwrap_or_default();
    let checksum = ctx.be16(off + 6).unwrap_or_default();
    let mut layer = Layer::new(
        "udp",
        format!("User Datagram Protocol, Src Port: {sport}, Dst Port: {dport}"),
        off,
        8,
    );
    layer.push(Field::uint("udp.srcport", "Source port", off, 2, sport));
    layer.push(Field::uint(
        "udp.dstport",
        "Destination port",
        off + 2,
        2,
        dport,
    ));
    layer.push(Field::uint("udp.length", "Length", off + 4, 2, length));
    layer.push(
        Field::uint("udp.checksum", "Checksum", off + 6, 2, checksum)
            .with_display(format!("0x{checksum:04x}")),
    );
    // The UDP length wins when it is shorter than the IP payload (padding).
    let end = match usize::from(length) {
        0 => end, // jumbogram / offload
        len if len < 8 => {
            layer.invalid(off + 4, 2, format!("Length {len} is below 8 bytes"));
            end
        }
        len => (off + len).min(end),
    };
    let payload_len = end - off - 8;
    ctx.push(layer);
    ctx.top("UDP", format!("{sport} → {dport} Len={payload_len}"));
    payload(ctx, Transport::Udp, sport, dport, off + 8, end);
}

/// Which transport carried an application payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transport {
    Tcp,
    Udp,
}

/// Application data on top of TCP / UDP: a known protocol, or bytes.
fn payload(ctx: &mut Ctx, transport: Transport, sport: u16, dport: u16, off: usize, end: usize) {
    let end = end.min(ctx.data.len());
    if off >= end {
        return;
    }
    if !super::app::dissect(ctx, transport, sport, dport, off, end) {
        ctx.data_layer(off, end);
    }
}
