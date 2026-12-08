//! TLS records (RFC 8446, RFC 5246) up to the handshake messages that are
//! sent in clear: Client/Server Hello (version, SNI, ALPN, cipher suites)
//! and, in TLS 1.2, the certificate. Nothing is decrypted.
//!
//! Also a minimal QUIC (RFC 9000) header view for UDP 443.

use super::{Ctx, Field, Layer, Value, printable};
use crate::portscan::tls::parse_certificate;
use crate::portscan::tls_legacy;

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION_DATA: u8 = 23;
const CONTENT_HEARTBEAT: u8 = 24;
/// Largest record allowed (2^14 plus expansion).
const MAX_RECORD: usize = 16_384 + 2_048;
/// Longest plausible handshake message (certificate chains included).
const MAX_HANDSHAKE: usize = 0x0001_0000;
/// Records per segment decoded at most.
const MAX_RECORDS: usize = 64;

fn version_name(version: u16) -> String {
    match version {
        0x0300 => "SSL 3.0".to_owned(),
        0x0301 => "TLS 1.0".to_owned(),
        0x0302 => "TLS 1.1".to_owned(),
        0x0303 => "TLS 1.2".to_owned(),
        0x0304 => "TLS 1.3".to_owned(),
        v if is_grease(v) => "Reserved (GREASE)".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

/// GREASE values (RFC 8701) look like 0x?a?a and only test tolerance.
fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && (value >> 8) == (value & 0xff)
}

fn suite_name(id: u16) -> String {
    let name = match id {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0x1304 => "TLS_AES_128_CCM_SHA256",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xc023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        0xc024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0xc027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xc028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x009e => "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        0x009f => "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        0x003c => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003d => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0x00ff => "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        id if is_grease(id) => "Reserved (GREASE)",
        // Older suites known from the legacy TLS probe.
        other => return tls_legacy::suite_name(other),
    };
    name.to_owned()
}

fn group_name(id: u16) -> String {
    match id {
        0x0017 => "secp256r1".to_owned(),
        0x0018 => "secp384r1".to_owned(),
        0x0019 => "secp521r1".to_owned(),
        0x001d => "x25519".to_owned(),
        0x001e => "x448".to_owned(),
        0x0100 => "ffdhe2048".to_owned(),
        0x0101 => "ffdhe3072".to_owned(),
        0x11ec => "X25519MLKEM768".to_owned(),
        0x6399 => "X25519Kyber768Draft00".to_owned(),
        id if is_grease(id) => "Reserved (GREASE)".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

fn extension_name(kind: u16) -> &'static str {
    match kind {
        0 => "server_name",
        5 => "status_request",
        10 => "supported_groups",
        11 => "ec_point_formats",
        13 => "signature_algorithms",
        16 => "application_layer_protocol_negotiation",
        18 => "signed_certificate_timestamp",
        21 => "padding",
        23 => "extended_master_secret",
        27 => "compress_certificate",
        35 => "session_ticket",
        41 => "pre_shared_key",
        43 => "supported_versions",
        45 => "psk_key_exchange_modes",
        51 => "key_share",
        17513 | 17613 => "application_settings",
        65037 => "encrypted_client_hello",
        65281 => "renegotiation_info",
        k if is_grease(k) => "Reserved (GREASE)",
        _ => "unknown",
    }
}

fn handshake_name(kind: u8) -> &'static str {
    match kind {
        0 => "Hello Request",
        1 => "Client Hello",
        2 => "Server Hello",
        4 => "New Session Ticket",
        8 => "Encrypted Extensions",
        11 => "Certificate",
        12 => "Server Key Exchange",
        13 => "Certificate Request",
        14 => "Server Hello Done",
        15 => "Certificate Verify",
        16 => "Client Key Exchange",
        20 => "Finished",
        _ => "Unknown",
    }
}

fn content_name(kind: u8) -> &'static str {
    match kind {
        CONTENT_CHANGE_CIPHER_SPEC => "Change Cipher Spec",
        CONTENT_ALERT => "Alert",
        CONTENT_HANDSHAKE => "Handshake",
        CONTENT_APPLICATION_DATA => "Application Data",
        CONTENT_HEARTBEAT => "Heartbeat",
        _ => "Unknown",
    }
}

fn alert_description(code: u8) -> &'static str {
    match code {
        0 => "Close Notify",
        10 => "Unexpected Message",
        20 => "Bad Record MAC",
        40 => "Handshake Failure",
        42 => "Bad Certificate",
        44 => "Certificate Revoked",
        45 => "Certificate Expired",
        46 => "Certificate Unknown",
        47 => "Illegal Parameter",
        48 => "Unknown CA",
        50 => "Decode Error",
        70 => "Protocol Version",
        80 => "Internal Error",
        90 => "User Canceled",
        112 => "Unrecognized Name",
        116 => "Certificate Required",
        120 => "No Application Protocol",
        _ => "Unknown",
    }
}

fn record_header_ok(ctx: &Ctx, at: usize) -> bool {
    matches!(
        (ctx.u8(at), ctx.u8(at + 1), ctx.u8(at + 2), ctx.be16(at + 3)),
        (Some(20..=24), Some(3), Some(0..=4), Some(len)) if usize::from(len) <= MAX_RECORD
    )
}

/// Does a TCP payload start with a TLS record header?
pub(super) fn looks_like_tls(ctx: &Ctx, off: usize, end: usize) -> bool {
    off + 5 <= end && record_header_ok(ctx, off)
}

/// What the hello messages revealed, for the Info and Protocol columns.
#[derive(Default)]
struct Hello {
    server_name: Option<String>,
    alpn: Vec<String>,
    /// Version chosen by the server (supported_versions or legacy field).
    negotiated: Option<u16>,
}

/// A list prefixed by its length in `prefix` bytes: returns its range.
fn list(ctx: &Ctx, at: usize, prefix: usize, end: usize) -> Option<(usize, usize)> {
    let len = match prefix {
        1 => usize::from(ctx.u8(at)?),
        _ => usize::from(ctx.be16(at)?),
    };
    let start = at + prefix;
    (start + len <= end).then_some((start, start + len))
}

/// Decode one extension's contents.
fn extension(
    ctx: &Ctx,
    kind: u16,
    at: usize,
    end: usize,
    client: bool,
    hello: &mut Hello,
) -> (Vec<Field>, String) {
    let mut fields = Vec::new();
    let mut text = String::new();
    match kind {
        0 if client => {
            // server_name_list: type (0 = host_name) + name.
            if let Some((mut item, stop)) = list(ctx, at, 2, end) {
                while item + 3 <= stop {
                    let Some((name_start, name_end)) = list(ctx, item + 1, 2, stop) else {
                        break;
                    };
                    let name = printable(
                        ctx.bytes(name_start, name_end - name_start)
                            .unwrap_or_default(),
                        255,
                    );
                    fields.push(Field::new(
                        "tls.handshake.extensions_server_name",
                        "Server name",
                        name_start,
                        name_end - name_start,
                        Value::Text(name.clone()),
                    ));
                    hello.server_name.get_or_insert(name.clone());
                    text = name;
                    item = name_end;
                }
            }
        }
        16 => {
            if let Some((mut item, stop)) = list(ctx, at, 2, end) {
                while item < stop {
                    let Some((proto_start, proto_end)) = list(ctx, item, 1, stop) else {
                        break;
                    };
                    let proto = printable(
                        ctx.bytes(proto_start, proto_end - proto_start)
                            .unwrap_or_default(),
                        64,
                    );
                    fields.push(Field::new(
                        "tls.handshake.extensions_alpn_str",
                        "ALPN protocol",
                        proto_start,
                        proto_end - proto_start,
                        Value::Text(proto.clone()),
                    ));
                    hello.alpn.push(proto);
                    item = proto_end;
                }
                text = hello.alpn.join(", ");
            }
        }
        43 => {
            let versions: Vec<(usize, u16)> = if client {
                list(ctx, at, 1, end)
                    .map(|(start, stop)| {
                        (start..stop)
                            .step_by(2)
                            .filter_map(|o| ctx.be16(o).filter(|_| o + 2 <= stop).map(|v| (o, v)))
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                ctx.be16(at)
                    .filter(|_| at + 2 <= end)
                    .map(|v| vec![(at, v)])
                    .unwrap_or_default()
            };
            for &(o, v) in &versions {
                fields.push(
                    Field::uint(
                        "tls.handshake.extensions.supported_version",
                        "Supported version",
                        o,
                        2,
                        v,
                    )
                    .with_display(version_name(v)),
                );
            }
            if !client {
                hello.negotiated = versions.first().map(|(_, v)| *v);
            }
            text = versions
                .iter()
                .filter(|(_, v)| !is_grease(*v))
                .map(|(_, v)| version_name(*v))
                .collect::<Vec<_>>()
                .join(", ");
        }
        10 => {
            if let Some((start, stop)) = list(ctx, at, 2, end) {
                let names: Vec<String> = (start..stop)
                    .step_by(2)
                    .filter_map(|o| ctx.be16(o).filter(|_| o + 2 <= stop))
                    .map(group_name)
                    .collect();
                text = names.join(", ");
            }
        }
        51 => {
            // Client: list of (group, key); server: one (group, key).
            let (mut item, stop) = if client {
                list(ctx, at, 2, end).unwrap_or((end, end))
            } else {
                (at, end)
            };
            let mut groups = Vec::new();
            while item + 4 <= stop {
                let group = ctx.be16(item).unwrap_or_default();
                let len = usize::from(ctx.be16(item + 2).unwrap_or_default());
                groups.push(group_name(group));
                item += 4 + len;
            }
            text = groups.join(", ");
        }
        _ => {
            text = format!("{} bytes", end.saturating_sub(at));
        }
    }
    (fields, text)
}

/// Client Hello / Server Hello body.
fn hello_message(ctx: &Ctx, at: usize, end: usize, client: bool, hello: &mut Hello) -> Vec<Field> {
    let mut fields = Vec::new();
    let Some(version) = ctx.be16(at).filter(|_| at + 34 <= end) else {
        return fields;
    };
    fields.push(
        Field::uint("tls.handshake.version", "Version", at, 2, version)
            .with_display(version_name(version)),
    );
    fields.push(Field::text(
        "tls.handshake.random",
        "Random",
        at + 2,
        32,
        "32 bytes",
    ));
    let Some((sid_start, sid_end)) = list(ctx, at + 34, 1, end) else {
        return fields;
    };
    fields.push(Field::uint(
        "tls.handshake.session_id_length",
        "Session ID length",
        at + 34,
        1,
        (sid_end - sid_start) as u64,
    ));
    let mut cursor = sid_end;
    if client {
        let Some((cs_start, cs_end)) = list(ctx, cursor, 2, end) else {
            return fields;
        };
        let suites: Vec<Field> = (cs_start..cs_end)
            .step_by(2)
            .filter_map(|o| ctx.be16(o).filter(|_| o + 2 <= cs_end).map(|id| (o, id)))
            .map(|(o, id)| {
                Field::uint("tls.handshake.ciphersuite", "Cipher suite", o, 2, id)
                    .with_display(format!("{} (0x{id:04x})", suite_name(id)))
            })
            .collect();
        fields.push(
            Field::text(
                "tls.handshake.ciphersuites",
                "Cipher suites",
                cursor,
                cs_end - cursor,
                format!("{} suites", suites.len()),
            )
            .with_children(suites),
        );
        let Some((_, comp_end)) = list(ctx, cs_end, 1, end) else {
            return fields;
        };
        cursor = comp_end;
    } else {
        let Some(id) = ctx.be16(cursor).filter(|_| cursor + 3 <= end) else {
            return fields;
        };
        fields.push(
            Field::uint("tls.handshake.ciphersuite", "Cipher suite", cursor, 2, id)
                .with_display(format!("{} (0x{id:04x})", suite_name(id))),
        );
        hello.negotiated = Some(version);
        cursor += 3;
    }
    let Some((mut ext, ext_end)) = list(ctx, cursor, 2, end) else {
        return fields;
    };
    let mut extensions = Vec::new();
    while ext + 4 <= ext_end {
        let kind = ctx.be16(ext).unwrap_or_default();
        let len = usize::from(ctx.be16(ext + 2).unwrap_or_default());
        let body_end = ext + 4 + len;
        if body_end > ext_end {
            break;
        }
        let (mut children, text) = extension(ctx, kind, ext + 4, body_end, client, hello);
        children.insert(
            0,
            Field::uint("tls.handshake.extension.type", "Type", ext, 2, kind),
        );
        let name = extension_name(kind);
        let display = if text.is_empty() {
            name.to_owned()
        } else {
            format!("{name}: {text}")
        };
        extensions.push(
            Field::text(
                "tls.handshake.extension",
                "Extension",
                ext,
                4 + len,
                display,
            )
            .with_children(children),
        );
        ext = body_end;
    }
    fields.push(
        Field::text(
            "tls.handshake.extensions",
            "Extensions",
            cursor,
            ext_end - cursor,
            format!("{} extensions", extensions.len()),
        )
        .with_children(extensions),
    );
    fields
}

/// TLS 1.2 Certificate message: the chain with subject and issuer.
fn certificates(ctx: &Ctx, at: usize, end: usize) -> Vec<Field> {
    let Some(total) = ctx.array::<3>(at) else {
        return Vec::new();
    };
    let total =
        (usize::from(total[0]) << 16) | (usize::from(total[1]) << 8) | usize::from(total[2]);
    let stop = (at + 3 + total).min(end);
    let mut fields = Vec::new();
    let mut item = at + 3;
    while item + 3 <= stop {
        let Some(len) = ctx.array::<3>(item) else {
            break;
        };
        let len = (usize::from(len[0]) << 16) | (usize::from(len[1]) << 8) | usize::from(len[2]);
        if item + 3 + len > stop {
            fields.push(Field::text(
                "tls.handshake.certificate",
                "Certificate",
                item,
                stop - item,
                "continues in the next segment",
            ));
            break;
        }
        let der = ctx.bytes(item + 3, len).unwrap_or_default();
        let display = match parse_certificate(der) {
            Some(cert) => {
                let until = jiff::Timestamp::from_millisecond(cert.not_after_ms as i64)
                    .map(|t| t.strftime("%Y-%m-%d").to_string())
                    .unwrap_or_default();
                format!(
                    "{} (issuer: {}, valid until {until})",
                    cert.subject, cert.issuer
                )
            }
            None => format!("{len} bytes"),
        };
        fields.push(Field::text(
            "tls.handshake.certificate",
            "Certificate",
            item + 3,
            len,
            display,
        ));
        item += 3 + len;
    }
    fields
}

/// Handshake messages inside one record body.
fn handshakes(
    ctx: &Ctx,
    at: usize,
    end: usize,
    hello: &mut Hello,
    names: &mut Vec<String>,
) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut msg = at;
    while msg + 4 <= end {
        let kind = ctx.u8(msg).unwrap_or_default();
        let len = ctx.array::<3>(msg + 1).map_or(0, |b| {
            (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2])
        });
        let known = !matches!(handshake_name(kind), "Unknown");
        // After Change Cipher Spec the handshake is encrypted: random bytes
        // that rarely form a known type with a plausible length.
        if !known || len > MAX_HANDSHAKE {
            names.push("Encrypted Handshake Message".to_owned());
            fields.push(Field::text(
                "tls.handshake",
                "Handshake",
                msg,
                end - msg,
                "Encrypted Handshake Message",
            ));
            return fields;
        }
        let body_end = (msg + 4 + len).min(end);
        let mut children = vec![
            Field::uint("tls.handshake.type", "Handshake type", msg, 1, kind)
                .with_display(format!("{} ({kind})", handshake_name(kind))),
            Field::uint("tls.handshake.length", "Length", msg + 1, 3, len as u64),
        ];
        match kind {
            1 | 2 => children.extend(hello_message(ctx, msg + 4, body_end, kind == 1, hello)),
            11 => children.extend(certificates(ctx, msg + 4, body_end)),
            _ => {}
        }
        let mut name = handshake_name(kind).to_owned();
        if kind == 1
            && let Some(sni) = &hello.server_name
        {
            name = format!("{name} (SNI={sni})");
        }
        names.push(name.clone());
        fields.push(
            Field::text("tls.handshake", "Handshake", msg, body_end - msg, name)
                .with_children(children),
        );
        if msg + 4 + len > end {
            break; // continues in the next record / segment
        }
        msg += 4 + len;
    }
    fields
}

pub(super) fn tls(ctx: &mut Ctx, off: usize, end: usize) -> bool {
    let mut layer = Layer::new("tls", "Transport Layer Security", off, end - off);
    let mut hello = Hello::default();
    let mut names: Vec<String> = Vec::new();
    let mut at = off;
    let mut records = 0;
    while at + 5 <= end && records < MAX_RECORDS {
        if !record_header_ok(ctx, at) {
            layer.push(Field::text(
                "tls.continuation",
                "Continuation data",
                at,
                end - at,
                format!("{} bytes", end - at),
            ));
            break;
        }
        records += 1;
        let kind = ctx.u8(at).unwrap_or_default();
        let version = ctx.be16(at + 1).unwrap_or_default();
        let len = usize::from(ctx.be16(at + 3).unwrap_or_default());
        let body = at + 5;
        let body_end = (body + len).min(end);
        let mut children = vec![
            Field::uint("tls.record.content_type", "Content type", at, 1, kind)
                .with_display(format!("{} ({kind})", content_name(kind))),
            Field::uint("tls.record.version", "Version", at + 1, 2, version)
                .with_display(version_name(version)),
            Field::uint("tls.record.length", "Length", at + 3, 2, len as u64),
        ];
        match kind {
            CONTENT_HANDSHAKE => {
                children.extend(handshakes(ctx, body, body_end, &mut hello, &mut names))
            }
            CONTENT_ALERT if len == 2 => {
                let level = ctx.u8(body).unwrap_or_default();
                let code = ctx.u8(body + 1).unwrap_or_default();
                let level_name = if level == 2 { "Fatal" } else { "Warning" };
                children.push(
                    Field::uint("tls.alert_message.level", "Level", body, 1, level)
                        .with_display(level_name),
                );
                children.push(
                    Field::uint("tls.alert_message.desc", "Description", body + 1, 1, code)
                        .with_display(format!("{} ({code})", alert_description(code))),
                );
                names.push(format!("Alert ({level_name}, {})", alert_description(code)));
            }
            CONTENT_ALERT => names.push("Encrypted Alert".to_owned()),
            other => names.push(content_name(other).to_owned()),
        }
        if body + len > end {
            children.push(Field::text(
                "tls.record.continued",
                "Record",
                end,
                0,
                "continues in the next segment",
            ));
        }
        layer.push(
            Field::text(
                "tls.record",
                "Record",
                at,
                body_end - at,
                format!(
                    "{} Record Layer: {}",
                    version_name(version),
                    content_name(kind)
                ),
            )
            .with_children(children),
        );
        at = body + len;
    }
    ctx.push(layer);

    names.dedup();
    let mut info = names.join(", ");
    if !hello.alpn.is_empty() && names.iter().any(|n| n.starts_with("Client Hello")) {
        info.push_str(&format!(" [ALPN {}]", hello.alpn.join(", ")));
    }
    let protocol = match hello.negotiated {
        Some(0x0304) => "TLSv1.3",
        Some(0x0303) => "TLSv1.2",
        Some(0x0302) => "TLSv1.1",
        Some(0x0301) => "TLSv1",
        _ => "TLS",
    };
    ctx.top(protocol, info);
    true
}

/// QUIC packet header (UDP 443): packet type, version and connection IDs.
/// The payload is encrypted and shown as such.
pub(super) fn quic(ctx: &mut Ctx, off: usize, end: usize) -> bool {
    let Some(first) = ctx.u8(off) else {
        return false;
    };
    let mut layer = Layer::new("quic", "QUIC IETF", off, end - off);
    let info = if first & 0x80 != 0 {
        let Some(version) = ctx.be32(off + 1) else {
            return false;
        };
        let Some(dcid_len) = ctx.u8(off + 5).map(usize::from).filter(|l| *l <= 20) else {
            return false;
        };
        let dcid = ctx.bytes(off + 6, dcid_len).unwrap_or_default();
        let kind = match (version, (first >> 4) & 0x03) {
            (0, _) => "Version Negotiation",
            (_, 0) => "Initial",
            (_, 1) => "0-RTT",
            (_, 2) => "Handshake",
            _ => "Retry",
        };
        let dcid_hex: String = dcid.iter().map(|b| format!("{b:02x}")).collect();
        layer.push(Field::text(
            "quic.header_form",
            "Header form",
            off,
            1,
            "Long header",
        ));
        layer.push(Field::text(
            "quic.long.packet_type",
            "Packet type",
            off,
            1,
            kind,
        ));
        layer.push(
            Field::uint("quic.version", "Version", off + 1, 4, version)
                .with_display(format!("0x{version:08x}")),
        );
        layer.push(Field::uint(
            "quic.dcil",
            "Destination connection ID length",
            off + 5,
            1,
            dcid_len as u64,
        ));
        layer.push(Field::text(
            "quic.dcid",
            "Destination connection ID",
            off + 6,
            dcid_len,
            dcid_hex.clone(),
        ));
        format!("{kind}, DCID={dcid_hex}")
    } else if first & 0x40 != 0 {
        layer.push(Field::text(
            "quic.header_form",
            "Header form",
            off,
            1,
            "Short header",
        ));
        "Protected Payload".to_owned()
    } else {
        return false;
    };
    layer.push(Field::text(
        "quic.protected_payload",
        "Protected payload",
        off,
        end - off,
        format!("{} bytes", end - off),
    ));
    ctx.push(layer);
    ctx.top("QUIC", info);
    true
}
