//! Identify the service behind an open TCP port without changing anything:
//!
//! 1. connect and **listen** (SSH, FTP, SMTP, MySQL… introduce themselves),
//! 2. if silent: `GET / HTTP/1.0` on HTTP-like/unknown ports,
//! 3. TLS handshake on TLS-like ports (or when the answer looked like TLS),
//!    then `GET /` inside TLS on HTTPS-like ports,
//! 4. on TLS ports: legacy ClientHello probes (TLS 1.0/1.1, weak ciphers),
//! 5. on the SMB port: one SMB1 `NEGOTIATE` (is SMBv1 still enabled?),
//! 6. on SSH: identification + the server's algorithm offer (KEXINIT),
//! 7. on ports of services that wait for the client (RDP, databases…): the
//!    first message of that protocol, see `confirm`.
//!
//! Mail and FTP services are asked for STARTTLS after their banner (see
//! `starttls`); if they offer it, steps 3 and 4 run behind it.
//!
//! Raw printing ports (9100, 515) only get step 1 – anything sent there
//! would be printed.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use specta::Type;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::confirm;
use super::rules::{Confidence, RULES, RuleSource, Rules, ServiceInfo};
use super::smb::{self, SmbInfo};
use super::ssh::{self, SshInfo};
use super::starttls::{self, Endpoint, StartTlsInfo, StartTlsProtocol};
use super::tls::{self, TlsInfo};
use super::tls_legacy;

/// Bytes kept from a banner/response.
const MAX_READ: usize = 4096;
/// How long mail and FTP servers may take to greet us: many first look up
/// the name of the client, which takes seconds without a reverse DNS record.
const SLOW_GREETING: Duration = Duration::from_secs(8);
/// Characters of the banner stored and shown.
const MAX_BANNER_CHARS: usize = 512;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct HttpInfo {
    pub status: u16,
    pub server: Option<String>,
    pub title: Option<String>,
}

/// What we learned about one open port.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub service: ServiceInfo,
    /// First bytes the service sent, non-printable bytes shown as '.'.
    pub banner: Option<String>,
    pub http: Option<HttpInfo>,
    pub tls: Option<TlsInfo>,
    pub smb: Option<SmbInfo>,
    pub ssh: Option<SshInfo>,
    pub starttls: Option<StartTlsInfo>,
}

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub connect_timeout: Duration,
    /// How long to wait for a banner / response.
    pub read_timeout: Duration,
    /// Allow the TLS handshake step (and asking for STARTTLS).
    pub tls: bool,
    /// Hostname for TLS SNI / certificate name check, if known.
    pub server_name: Option<String>,
    /// Probe outdated TLS versions and weak cipher suites on TLS ports.
    pub legacy_tls: bool,
    /// Check whether SMB1 is enabled on the SMB port.
    pub smb: bool,
    /// Read the SSH algorithm offer (KEXINIT) from SSH servers.
    pub ssh: bool,
    /// Confirm silent services guessed from the port number.
    pub confirm: bool,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_millis(1500),
            tls: true,
            server_name: None,
            legacy_tls: true,
            smb: true,
            ssh: true,
            confirm: true,
        }
    }
}

/// Printable text for display/matching: control bytes become '.'.
pub fn sanitize(bytes: &[u8], max_chars: usize) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\r' && c != '\t' {
                '.'
            } else {
                c
            }
        })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Read what the peer sends within `timeout` (a first chunk plus anything
/// arriving shortly after it).
async fn read_some<S: AsyncRead + Unpin>(stream: &mut S, timeout: Duration) -> Vec<u8> {
    let mut buf = vec![0u8; MAX_READ];
    let mut len = 0;
    let mut wait = timeout;
    while len < MAX_READ {
        match tokio::time::timeout(wait, stream.read(&mut buf[len..])).await {
            Ok(Ok(n)) if n > 0 => {
                len += n;
                wait = Duration::from_millis(200);
            }
            _ => break,
        }
    }
    buf.truncate(len);
    buf
}

fn http_request(host: IpAddr) -> String {
    let host = match host {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    format!(
        "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NetScope/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    )
}

async fn http_get<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: IpAddr,
    timeout: Duration,
) -> Vec<u8> {
    if stream
        .write_all(http_request(host).as_bytes())
        .await
        .is_err()
    {
        return Vec::new();
    }
    read_some(stream, timeout).await
}

/// Parse an HTTP response (status, `Server` header, `<title>`).
pub fn parse_http(response: &[u8]) -> Option<HttpInfo> {
    let text = String::from_utf8_lossy(response);
    let mut lines = text.lines();
    let status_line = lines.next()?;
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let status = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let mut server = None;
    for line in lines.by_ref() {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("server")
        {
            server = Some(sanitize(v.trim().as_bytes(), 200));
        }
    }
    let lower = text.to_ascii_lowercase();
    let title = lower.find("<title").and_then(|start| {
        let open_end = start + lower[start..].find('>')? + 1;
        let close = open_end + lower[open_end..].find("</title")?;
        let t = sanitize(text.get(open_end..close)?.trim().as_bytes(), 120);
        (!t.is_empty()).then_some(t)
    });
    Some(HttpInfo {
        status,
        server,
        title,
    })
}

/// A TLS record header (alert 0x15 / handshake 0x16, version 3.x).
fn looks_like_tls(bytes: &[u8]) -> bool {
    matches!(bytes, [0x15 | 0x16, 0x03, ..])
}

/// Telnet servers usually start with IAC (0xFF) option negotiation.
fn looks_like_telnet(bytes: &[u8]) -> bool {
    bytes.first() == Some(&0xff)
}

/// Combine everything we saw into a [`ServiceInfo`]. `http` comes with the
/// text of the whole answer.
fn identify(
    rules: &Rules,
    port: u16,
    banner: Option<&[u8]>,
    http: Option<(&HttpInfo, &str)>,
    tls: Option<&TlsInfo>,
) -> ServiceInfo {
    let hint = rules.hint(port).map(str::to_owned);
    if let Some(bytes) = banner {
        let text = sanitize(bytes, MAX_READ);
        if let Some(found) = rules.identify(RuleSource::Banner, &text) {
            return found;
        }
        if looks_like_telnet(bytes) {
            return ServiceInfo {
                name: Some("telnet".into()),
                product: None,
                version: None,
                confidence: Confidence::Medium,
                rule: Some("telnet-iac".into()),
            };
        }
    }
    if let Some((http, answer)) = http {
        if let Some(found) = rules.identify(RuleSource::HttpBody, answer) {
            return found;
        }
        let scheme = if tls.is_some() { "https" } else { "http" };
        if let Some(mut found) = http
            .server
            .as_deref()
            .and_then(|s| rules.identify(RuleSource::HttpServer, s))
        {
            if found.name.as_deref() == Some("http") {
                found.name = Some(scheme.into());
            }
            return found;
        }
        return ServiceInfo {
            name: Some(scheme.into()),
            product: http.server.clone(),
            version: None,
            confidence: Confidence::Medium,
            rule: None,
        };
    }
    if tls.is_some() {
        return ServiceInfo {
            name: hint.or(Some("tls".into())),
            product: None,
            version: None,
            confidence: Confidence::Medium,
            rule: None,
        };
    }
    ServiceInfo {
        name: hint,
        product: None,
        version: None,
        // We saw *something* from the service, so the port hint is a bit
        // more credible than a silent port.
        confidence: if banner.is_some() {
            Confidence::Medium
        } else {
            Confidence::Low
        },
        rule: None,
    }
}

/// Probe one open port.
pub async fn probe(addr: SocketAddr, config: &ProbeConfig) -> ProbeResult {
    probe_with(&RULES, addr, config).await
}

async fn probe_with(rules: &Rules, addr: SocketAddr, config: &ProbeConfig) -> ProbeResult {
    let port = addr.port();
    let mut banner: Option<Vec<u8>> = None;
    let mut http: Option<HttpInfo> = None;
    let mut http_answer = String::new();
    let mut tls_info: Option<TlsInfo> = None;
    let mut tls_hint = false;
    let mut starttls: Option<StartTlsInfo> = None;
    // Connection with nothing but the greeting read from it.
    let mut greeted: Option<TcpStream> = None;
    let mut greeting_delay = Duration::ZERO;

    // 1. Listen; 2. plain HTTP on the same connection if it stayed silent.
    if let Ok(Ok(mut stream)) =
        tokio::time::timeout(config.connect_timeout, TcpStream::connect(addr)).await
    {
        let started = Instant::now();
        let mut first = read_some(&mut stream, config.read_timeout).await;
        if first.is_empty() && StartTlsProtocol::expected(rules.hint(port)) {
            first = read_some(&mut stream, SLOW_GREETING).await;
        }
        if !first.is_empty() {
            greeting_delay = started.elapsed();
            greeted = Some(stream);
            banner = Some(first);
        } else if !rules.is_no_probe(port)
            && !rules.is_silent_known(port)
            && !rules.is_tls_port(port)
        {
            let response = http_get(&mut stream, addr.ip(), config.read_timeout).await;
            if looks_like_tls(&response) {
                tls_hint = true;
            } else if let Some(parsed) = parse_http(&response) {
                http = Some(parsed);
                http_answer = sanitize(&response, MAX_READ);
            } else if !response.is_empty() {
                banner = Some(response);
            } else if !rules.is_http_port(port) {
                // Silent even after a request: may be TLS on an unusual port.
                tls_hint = true;
            }
        }
    }

    // STARTTLS offer. A greeting that came only after our web request (slow
    // server on an unusual port) needs a new connection.
    if config.tls
        && !rules.is_no_probe(port)
        && let Some(greeting) = &banner
        && let name = identify(rules, port, Some(greeting), None, None).name
        && let Some(protocol) = StartTlsProtocol::detect(name.as_deref(), greeting)
    {
        let started = Instant::now();
        let fresh = greeted.is_none();
        let ask = async {
            match greeted {
                Some(stream) => starttls::ask(stream, greeting.clone(), protocol).await,
                None => {
                    let stream = TcpStream::connect(addr).await.ok()?;
                    starttls::ask(stream, Vec::new(), protocol).await
                }
            }
        };
        let limit = config.connect_timeout + config.read_timeout + SLOW_GREETING;
        starttls = tokio::time::timeout(limit, ask).await.ok().flatten();
        if fresh {
            greeting_delay = started.elapsed();
        }
    }
    // A STARTTLS dialog takes a few round trips more than a plain connect,
    // and every connection waits for the greeting again.
    let dialog_timeout = config.connect_timeout + config.read_timeout + greeting_delay;

    // 3. TLS.
    let endpoint = Endpoint {
        addr,
        starttls: starttls.as_ref().filter(|s| s.offered).map(|s| s.protocol),
    };
    let direct_tls = config.tls
        && banner.is_none()
        && http.is_none()
        && !rules.is_no_probe(port)
        && (rules.is_tls_port(port) || tls_hint);
    let try_tls = direct_tls || endpoint.starttls.is_some();
    let handshake_timeout = if direct_tls {
        config.connect_timeout
    } else {
        dialog_timeout
    };
    if try_tls
        && let Some((info, mut stream)) =
            tls::handshake(endpoint, config.server_name.as_deref(), handshake_timeout).await
    {
        // An HTTPS check is useful on web-like TLS ports; skip for e.g. IMAPS.
        let name_hint = rules.hint(port).unwrap_or("");
        if direct_tls
            && (name_hint.contains("http")
                || name_hint.is_empty()
                || matches!(port, 443 | 4443 | 5001 | 7443 | 8443 | 9443))
        {
            let response = http_get(&mut stream, addr.ip(), config.read_timeout).await;
            http = parse_http(&response);
            http_answer = sanitize(&response, MAX_READ);
            if http.is_none() && !response.is_empty() {
                banner = Some(response);
            }
        }
        tls_info = Some(info);
    }

    // 4. Legacy TLS – also finds servers that rustls cannot talk to at all.
    if try_tls && config.legacy_tls {
        let name = config.server_name.as_deref();
        let report = tls_legacy::probe(endpoint, name, dialog_timeout).await;
        match tls_info.as_mut() {
            Some(info) => {
                info.legacy_versions = report.versions;
                info.weak_ciphers = report.weak_ciphers;
            }
            None => tls_info = tls_legacy::tls_info(&report, addr, name).await,
        }
    }

    // 5. SMBv1.
    let smb = if config.smb && rules.hint(port) == Some("smb") && !rules.is_no_probe(port) {
        Some(smb::probe(addr, config.connect_timeout + config.read_timeout).await)
    } else {
        None
    };

    // 6. SSH algorithm offer.
    let ssh = if config.ssh && banner.as_deref().is_some_and(|b| b.starts_with(b"SSH-")) {
        ssh::probe(addr, config.connect_timeout + config.read_timeout).await
    } else {
        None
    };

    let mut service = identify(
        rules,
        port,
        banner.as_deref(),
        http.as_ref().map(|h| (h, http_answer.as_str())),
        tls_info.as_ref(),
    );
    let mut banner = banner
        .map(|b| sanitize(&b, MAX_BANNER_CHARS))
        .filter(|b| !b.is_empty());

    // 7. Silent so far: does the service guessed from the port answer?
    if config.confirm
        && banner.is_none()
        && http.is_none()
        && tls_info.is_none()
        && !rules.is_no_probe(port)
        && let Some(answer) = confirm::confirm(
            rules.hint(port),
            addr,
            config.connect_timeout + config.read_timeout,
        )
        .await
    {
        service = answer.service;
        banner = answer.banner;
    } else if smb.as_ref().is_some_and(|s| s.smb1) {
        // It answered in step 5, only not to the newer protocol.
        service.confidence = service.confidence.max(Confidence::Medium);
    }

    ProbeResult {
        service,
        banner,
        http,
        tls: tls_info,
        smb,
        ssh,
        starttls,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpListener;

    use super::*;

    /// Server that sends `greeting` on connect and `reply` after any request.
    async fn server(
        greeting: &'static [u8],
        reply: &'static [u8],
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let counter = received.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    if !greeting.is_empty() {
                        let _ = s.write_all(greeting).await;
                    }
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = s.read(&mut buf).await {
                        counter.fetch_add(n, Ordering::SeqCst);
                        if n > 0 && !reply.is_empty() {
                            let _ = s.write_all(reply).await;
                        }
                    }
                });
            }
        });
        (addr, received)
    }

    fn fast() -> ProbeConfig {
        ProbeConfig {
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_millis(300),
            tls: true,
            server_name: None,
            legacy_tls: true,
            smb: true,
            ssh: true,
            confirm: true,
        }
    }

    #[test]
    fn parses_http_responses() {
        let r = b"HTTP/1.1 401 Unauthorized\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n<html><head><TITLE> Router Login </TITLE></head>";
        let http = parse_http(r).unwrap();
        assert_eq!(http.status, 401);
        assert_eq!(http.server.as_deref(), Some("nginx/1.24.0"));
        assert_eq!(http.title.as_deref(), Some("Router Login"));
        assert!(parse_http(b"SSH-2.0-x").is_none());
    }

    #[test]
    fn sanitizes_binary_banners() {
        assert_eq!(sanitize(b"\x00\x01ab\r\ncd\xff", 100), "..ab\r\ncd\u{fffd}");
        assert_eq!(sanitize(b"abcdef", 3), "abc");
    }

    #[tokio::test]
    async fn reads_a_passive_ssh_banner_without_sending_anything() {
        let (addr, received) = server(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n", b"").await;
        // The SSH algorithm probe deliberately sends an identification line on
        // its own connection (see `ssh.rs`); here only the banner step runs.
        let passive = ProbeConfig {
            ssh: false,
            ..fast()
        };
        let r = probe(addr, &passive).await;
        assert_eq!(r.service.product.as_deref(), Some("OpenSSH"));
        assert_eq!(r.service.version.as_deref(), Some("9.6p1"));
        assert_eq!(r.service.confidence, Confidence::High);
        assert_eq!(r.banner.as_deref(), Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu"));
        assert_eq!(
            received.load(Ordering::SeqCst),
            0,
            "nothing must be sent to a talking service"
        );
    }

    #[tokio::test]
    async fn sends_http_get_to_silent_services() {
        let (addr, received) = server(
            b"",
            b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.58 (Debian)\r\n\r\n<title>It works</title>",
        )
        .await;
        let r = probe(addr, &fast()).await;
        assert!(received.load(Ordering::SeqCst) > 0);
        assert_eq!(r.service.name.as_deref(), Some("http"));
        assert_eq!(r.service.product.as_deref(), Some("Apache httpd"));
        assert_eq!(r.service.version.as_deref(), Some("2.4.58"));
        assert_eq!(r.http.unwrap().title.as_deref(), Some("It works"));
    }

    #[tokio::test]
    async fn inspects_tls_and_https() {
        let addr = tls::tests::tls_server("HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n").await;
        let r = probe(addr, &fast()).await;
        let tls = r
            .tls
            .expect("TLS detected on an unusual port via the TLS hint");
        assert!(tls.certificate.unwrap().self_signed);
        assert_eq!(r.service.name.as_deref(), Some("https"));
        assert_eq!(r.service.product.as_deref(), Some("Caddy"));
    }

    #[tokio::test]
    async fn inspects_the_certificate_behind_starttls() {
        use crate::portscan::starttls::tests as mock;
        let cases = [
            ("220 mail ESMTP Postfix\r\n", mock::SMTP, "STARTTLS", "smtp"),
            ("* OK Dovecot ready.\r\n", mock::IMAP, "a1 STARTTLS", "imap"),
            ("+OK Dovecot ready.\r\n", mock::POP3, "STLS", "pop3"),
            ("220 (vsFTPd 3.0.5)\r\n", mock::FTP, "AUTH TLS", "ftp"),
        ];
        for (greeting, script, last, name) in cases {
            let addr =
                tls::tests::starttls_server(Some((greeting, script, last)), Duration::ZERO, "")
                    .await;
            let r = probe(addr, &fast()).await;
            assert_eq!(r.service.name.as_deref(), Some(name));
            assert_eq!(r.banner.as_deref(), Some(greeting.trim()));
            assert!(r.starttls.expect(name).offered);
            let tls = r.tls.expect(name);
            assert!(tls.version.starts_with("TLS 1."));
            assert!(tls.certificate.expect(name).self_signed);
            assert!(tls.legacy_versions.is_empty() && tls.weak_ciphers.is_empty());
            assert!(r.http.is_none(), "no web request inside a {name} session");
        }
    }

    #[tokio::test]
    async fn slow_greeting_does_not_hide_starttls() {
        use crate::portscan::starttls::tests as mock;
        let plain = Some(("220 mail ESMTP Postfix\r\n", mock::SMTP, "STARTTLS"));
        // Arrives in the middle of the second wait (after the web request).
        let config = ProbeConfig {
            read_timeout: Duration::from_millis(800),
            legacy_tls: false, // each connection waits for the greeting
            ..fast()
        };
        let delay = Duration::from_millis(1200);
        let addr = tls::tests::starttls_server(plain, delay, "").await;
        let r = probe(addr, &config).await;
        assert_eq!(r.service.product.as_deref(), Some("Postfix"));
        assert!(r.starttls.unwrap().offered);
        assert!(r.tls.unwrap().certificate.is_some());

        // On a mail port we wait for the greeting instead of sending a web
        // request, so the banner stays clean.
        let addr = tls::tests::starttls_server(plain, delay, "").await;
        let rules = Rules::from_json(&format!(
            r#"{{"noProbePorts":[],"tlsPorts":[],"httpPorts":[],"silentKnownPorts":[],"portHints":{{"{}":"smtp"}},"rules":[]}}"#,
            addr.port()
        ))
        .unwrap();
        let r = probe_with(&rules, addr, &config).await;
        assert_eq!(r.banner.as_deref(), Some("220 mail ESMTP Postfix"));
        assert!(r.starttls.unwrap().offered);
        assert!(r.tls.is_some());
    }

    #[tokio::test]
    async fn service_without_starttls_has_no_tls() {
        let (addr, _) = server(b"220 mail ESMTP Postfix\r\n", b"250 AUTH LOGIN\r\n").await;
        let r = probe(addr, &fast()).await;
        assert!(r.tls.is_none());
        let info = r.starttls.unwrap();
        assert!(!info.offered);
        assert_eq!(info.plain_login, Some(false), "first line is the greeting");

        let no_tls = ProbeConfig {
            tls: false,
            ..fast()
        };
        let (addr, received) = server(b"220 mail ESMTP Postfix\r\n", b"").await;
        assert!(probe(addr, &no_tls).await.starttls.is_none());
        assert_eq!(received.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn never_sends_data_to_raw_print_ports() {
        let rules = Rules::from_json(
            r#"{"noProbePorts":[],"tlsPorts":[],"httpPorts":[],"silentKnownPorts":[],"portHints":{},"rules":[]}"#,
        )
        .unwrap();
        let (addr, received) = server(b"", b"HTTP/1.0 200 OK\r\n\r\n").await;
        // Same server, but declared as a no-probe (raw printing) port.
        let mut guarded = rules;
        guarded.mark_no_probe(addr.port());
        let r = probe_with(&guarded, addr, &fast()).await;
        assert_eq!(
            received.load(Ordering::SeqCst),
            0,
            "a raw print port must not receive any bytes"
        );
        assert!(r.http.is_none() && r.tls.is_none());
    }

    #[tokio::test]
    async fn recognizes_databases_by_their_web_answer() {
        let cases: [(&'static [u8], &str); 3] = [
            (
                b"HTTP/1.1 200 OK\r\n\r\n{\"cluster_name\" : \"es\", \"tagline\" : \"You Know, for Search\"}",
                "elasticsearch",
            ),
            (
                b"HTTP/1.1 200 OK\r\n\r\n{\"couchdb\":\"Welcome\",\"version\":\"3.3.3\"}",
                "couchdb",
            ),
            (
                b"HTTP/1.1 404 Not Found\r\nServer: Docker/27.1 (linux)\r\n\r\n{}",
                "docker",
            ),
        ];
        for (reply, name) in cases {
            let (addr, _) = server(b"", reply).await;
            let r = probe(addr, &fast()).await;
            assert_eq!(r.service.name.as_deref(), Some(name));
            assert_eq!(r.service.confidence, Confidence::Medium);
        }
    }

    #[tokio::test]
    async fn confirms_a_silent_service_or_leaves_it_a_guess() {
        let rules = |port: u16| {
            Rules::from_json(&format!(
                r#"{{"noProbePorts":[],"tlsPorts":[],"httpPorts":[],"silentKnownPorts":[{port}],"portHints":{{"{port}":"redis"}},"rules":[]}}"#
            ))
            .unwrap()
        };
        let (addr, _) = server(b"", b"+PONG\r\n").await;
        let r = probe_with(&rules(addr.port()), addr, &fast()).await;
        assert_eq!(r.service.confidence, Confidence::Medium);
        assert_eq!(r.banner.as_deref(), Some("+PONG"));

        let (addr, _) = server(b"", b"what?\r\n").await;
        let r = probe_with(&rules(addr.port()), addr, &fast()).await;
        assert_eq!(r.service.name.as_deref(), Some("redis"));
        assert_eq!(r.service.confidence, Confidence::Low);
    }

    #[test]
    fn falls_back_to_port_hints_with_low_confidence() {
        let s = identify(&RULES, 3389, None, None, None);
        assert_eq!(s.name.as_deref(), Some("rdp"));
        assert_eq!(s.confidence, Confidence::Low);
        let telnet = identify(&RULES, 23, Some(&[0xff, 0xfd, 0x18]), None, None);
        assert_eq!(telnet.name.as_deref(), Some("telnet"));
    }
}
