//! HTTP/1.x (RFC 9112) and SSDP, which uses the same text format over UDP.
//!
//! Values of headers that carry credentials or session tokens are **not
//! shown** in the tree (`(hidden)`); NetScope does not harvest logins. The
//! raw bytes stay visible in the hex view – they are the user's own traffic.

use super::{Ctx, Field, Layer, Value, printable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Http,
    Ssdp,
}

const METHODS: [&str; 14] = [
    "GET ",
    "POST ",
    "PUT ",
    "DELETE ",
    "HEAD ",
    "OPTIONS ",
    "PATCH ",
    "CONNECT ",
    "TRACE ",
    "NOTIFY ",
    "M-SEARCH ",
    "SUBSCRIBE ",
    "UNSUBSCRIBE ",
    "PROPFIND ",
];
/// Headers read at most (a loop guard).
const MAX_HEADERS: usize = 100;
/// Longest line shown.
const MAX_LINE: usize = 2048;

/// Headers whose values are credentials or session tokens.
const SENSITIVE: [&str; 8] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
];

/// Does a TCP payload start like an HTTP request or response?
pub(super) fn looks_like_http(ctx: &Ctx, off: usize, end: usize) -> bool {
    let Some(start) = ctx.bytes(off, (end - off).min(16)) else {
        return false;
    };
    start.starts_with(b"HTTP/1.") || METHODS.iter().any(|m| start.starts_with(m.as_bytes()))
}

/// Split `off..end` into lines (without CR LF); the flag tells whether the
/// header block ended with an empty line.
fn lines(ctx: &Ctx, off: usize, end: usize) -> (Vec<(usize, usize)>, Option<usize>) {
    let mut lines = Vec::new();
    let mut at = off;
    let bytes = ctx.bytes(off, end - off).unwrap_or_default();
    while at < end && lines.len() <= MAX_HEADERS {
        let rest = &bytes[at - off..];
        let Some(newline) = rest.iter().position(|b| *b == b'\n') else {
            lines.push((at, end));
            return (lines, None);
        };
        let line_end = if newline > 0 && rest[newline - 1] == b'\r' {
            at + newline - 1
        } else {
            at + newline
        };
        if line_end == at {
            return (lines, Some(at + newline + 1));
        }
        lines.push((at, line_end));
        at += newline + 1;
    }
    (lines, None)
}

fn header_key(name: &str) -> (&'static str, &'static str) {
    match name {
        "host" => ("http.host", "Host"),
        "user-agent" => ("http.user_agent", "User-Agent"),
        "server" => ("http.server", "Server"),
        "content-type" => ("http.content_type", "Content-Type"),
        "content-length" => ("http.content_length", "Content-Length"),
        "location" => ("http.location", "Location"),
        "referer" => ("http.referer", "Referer"),
        "connection" => ("http.connection", "Connection"),
        "accept" => ("http.accept", "Accept"),
        "authorization" | "proxy-authorization" => ("http.authorization", "Authorization"),
        "cookie" => ("http.cookie", "Cookie"),
        "set-cookie" => ("http.set_cookie", "Set-Cookie"),
        // SSDP
        "st" => ("ssdp.st", "Search target"),
        "nt" => ("ssdp.nt", "Notification type"),
        "nts" => ("ssdp.nts", "Notification sub type"),
        "usn" => ("ssdp.usn", "Unique service name"),
        _ => ("http.header", "Header"),
    }
}

pub(super) fn http(ctx: &mut Ctx, off: usize, end: usize, kind: Kind) -> bool {
    if !looks_like_http(ctx, off, end) {
        return false;
    }
    let (lines, body_start) = lines(ctx, off, end);
    let Some(&(first_start, first_end)) = lines.first() else {
        return false;
    };
    let text = |(start, stop): (usize, usize)| {
        printable(ctx.bytes(start, stop - start).unwrap_or_default(), MAX_LINE)
    };
    let start_line = text((first_start, first_end));
    let (layer_name, protocol, title) = match kind {
        Kind::Http => ("http", "HTTP", "Hypertext Transfer Protocol"),
        Kind::Ssdp => ("ssdp", "SSDP", "Simple Service Discovery Protocol"),
    };
    let mut layer = Layer::new(layer_name, title, off, end - off);

    // Start line: request `METHOD target VERSION` or response `VERSION code phrase`.
    let parts: Vec<&str> = start_line.splitn(3, ' ').collect();
    let line_len = first_end - first_start;
    let mut children = Vec::new();
    if start_line.starts_with("HTTP/") {
        let code = parts.get(1).and_then(|c| c.parse::<u16>().ok());
        children.push(Field::new(
            "http.response.version",
            "Version",
            first_start,
            parts.first().map_or(0, |p| p.len()),
            Value::Text(parts.first().copied().unwrap_or_default().to_owned()),
        ));
        if let Some(code) = code {
            children.push(Field::uint(
                "http.response.code",
                "Status code",
                first_start,
                line_len,
                code,
            ));
        }
        children.push(Field::new(
            "http.response.phrase",
            "Response phrase",
            first_start,
            line_len,
            Value::Text(parts.get(2).copied().unwrap_or_default().to_owned()),
        ));
    } else {
        let method = parts.first().copied().unwrap_or_default();
        children.push(Field::new(
            "http.request.method",
            "Request method",
            first_start,
            method.len(),
            Value::Text(method.to_owned()),
        ));
        children.push(Field::new(
            "http.request.uri",
            "Request URI",
            first_start,
            line_len,
            Value::Text(parts.get(1).copied().unwrap_or_default().to_owned()),
        ));
        children.push(Field::new(
            "http.request.version",
            "Request version",
            first_start,
            line_len,
            Value::Text(parts.get(2).copied().unwrap_or_default().to_owned()),
        ));
    }
    let (start_key, start_label) = if start_line.starts_with("HTTP/") {
        ("http.response.line", "Response line")
    } else {
        ("http.request.line", "Request line")
    };
    layer.push(
        Field::text(
            start_key,
            start_label,
            first_start,
            line_len,
            start_line.clone(),
        )
        .with_children(children),
    );

    for &(start, stop) in lines.iter().skip(1) {
        let line = text((start, stop));
        let Some((name, value)) = line.split_once(':') else {
            layer.push(Field::text(
                "http.header",
                "Header",
                start,
                stop - start,
                line,
            ));
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        let value = value.trim();
        let (key, label) = header_key(&lower);
        let field = if SENSITIVE.contains(&lower.as_str()) {
            Field::new(
                key,
                label,
                start,
                stop - start,
                Value::Text("(hidden)".to_owned()),
            )
            .with_display(format!("{}: (hidden)", name.trim()))
        } else if key == "http.content_length" {
            match value.parse::<u64>() {
                Ok(n) => Field::uint(key, label, start, stop - start, n)
                    .with_display(format!("{}: {n}", name.trim())),
                Err(_) => Field::text(key, label, start, stop - start, line.clone()),
            }
        } else {
            Field::new(
                key,
                label,
                start,
                stop - start,
                Value::Text(value.to_owned()),
            )
            .with_display(format!("{}: {value}", name.trim()))
        };
        layer.push(field);
    }
    match body_start {
        Some(body) if body < end => {
            layer.push(Field::text(
                "http.file_data",
                "Body",
                body,
                end - body,
                format!("{} bytes", end - body),
            ));
        }
        Some(_) => {}
        None => layer.push(Field::text(
            "http.continued",
            "Headers",
            end,
            0,
            "continue in the next segment",
        )),
    }
    ctx.push(layer);
    ctx.top(protocol, start_line);
    true
}
