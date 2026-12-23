//! STARTTLS: services that start in plain text and switch to TLS on request
//! (SMTP, IMAP, POP3 and FTP with `AUTH TLS`).
//!
//! Two things happen here:
//!
//! 1. [`ask`] continues the connection the banner was read from and asks what
//!    the server offers before encryption,
//! 2. [`Endpoint::connect`] opens a connection that is ready for a TLS
//!    ClientHello, so the certificate and legacy TLS probes work the same for
//!    STARTTLS services as for TLS-only ports.
//!
//! No sign-in is attempted and no message is sent.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use specta::Type;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Most bytes accepted from a server in one plain-text dialog.
const MAX_DIALOG: usize = 16 * 1024;

/// Protocols whose switch to TLS we know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum StartTlsProtocol {
    Smtp,
    Imap,
    Pop3,
    Ftp,
}

impl StartTlsProtocol {
    /// The protocol of an identified service, if its greeting agrees. Nothing
    /// is ever sent to a service that did not greet us accordingly.
    pub fn detect(service: Option<&str>, greeting: &[u8]) -> Option<Self> {
        let protocol = Self::of_service(service?)?;
        let prefix: &[u8] = match protocol {
            Self::Smtp | Self::Ftp => b"220",
            Self::Imap => b"* OK",
            Self::Pop3 => b"+OK",
        };
        greeting.starts_with(prefix).then_some(protocol)
    }

    /// Does the usual service of a port (its hint) greet clients first?
    pub fn expected(port_hint: Option<&str>) -> bool {
        port_hint.and_then(Self::of_service).is_some()
    }

    fn of_service(name: &str) -> Option<Self> {
        match name {
            "smtp" | "smtp-submission" => Some(Self::Smtp),
            "imap" => Some(Self::Imap),
            "pop3" => Some(Self::Pop3),
            "ftp" => Some(Self::Ftp),
            _ => None,
        }
    }
}

/// What a service offers before the connection is encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct StartTlsInfo {
    pub protocol: StartTlsProtocol,
    /// The server can switch this connection to TLS.
    pub offered: bool,
    /// The server advertises sign-in with a readable password on the
    /// unencrypted connection. `None` = the protocol does not tell (FTP).
    pub plain_login: Option<bool>,
}

/// Where and how to start a TLS handshake.
#[derive(Debug, Clone, Copy)]
pub struct Endpoint {
    pub addr: SocketAddr,
    /// `None` = TLS from the first byte.
    pub starttls: Option<StartTlsProtocol>,
}

impl Endpoint {
    /// Connect up to the point where the ClientHello is expected. The caller
    /// sets the time limit.
    pub async fn connect(&self) -> Option<TcpStream> {
        let stream = TcpStream::connect(self.addr).await.ok()?;
        let Some(protocol) = self.starttls else {
            return Some(stream);
        };
        let helo = helo_name(&stream);
        let mut dialog = Dialog::new(stream, Vec::new());
        dialog.greeting(protocol).await?;
        let ready = match protocol {
            StartTlsProtocol::Smtp => {
                // STARTTLS is only valid after EHLO.
                dialog.command(&format!("EHLO {helo}")).await?;
                dialog.command("STARTTLS").await?.code == 220
            }
            StartTlsProtocol::Ftp => dialog.command("AUTH TLS").await?.code == 234,
            StartTlsProtocol::Imap => dialog.imap("a1", "STARTTLS").await?.0,
            StartTlsProtocol::Pop3 => dialog.pop3("STLS").await?,
        };
        if ready { dialog.into_clean() } else { None }
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Self {
            addr,
            starttls: None,
        }
    }
}

/// Our address as an SMTP address literal (RFC 5321, 4.1.3): valid without a
/// host name and does not reveal the computer's name.
fn helo_name(stream: &TcpStream) -> String {
    match stream.local_addr().map(|a| a.ip()) {
        Ok(IpAddr::V4(ip)) => format!("[{ip}]"),
        Ok(IpAddr::V6(ip)) => format!("[IPv6:{ip}]"),
        Err(_) => "[127.0.0.1]".to_owned(),
    }
}

/// Ask what the server offers, on the connection the `greeting` came from.
/// `None` = it did not answer as the protocol requires. The caller sets the
/// time limit.
pub async fn ask(
    stream: TcpStream,
    greeting: Vec<u8>,
    protocol: StartTlsProtocol,
) -> Option<StartTlsInfo> {
    let helo = helo_name(&stream);
    let mut dialog = Dialog::new(stream, greeting);
    dialog.greeting(protocol).await?;
    let (offered, plain_login) = match protocol {
        StartTlsProtocol::Smtp => {
            let reply = dialog.command(&format!("EHLO {helo}")).await?;
            match reply.code {
                250 => smtp_offer(&reply.lines),
                // Pre-ESMTP server: no extensions, so neither TLS nor AUTH.
                500 | 502 => (false, Some(false)),
                _ => return None,
            }
        }
        StartTlsProtocol::Imap => {
            let (ok, lines) = dialog.imap("a1", "CAPABILITY").await?;
            if !ok {
                return None;
            }
            imap_offer(&lines)?
        }
        StartTlsProtocol::Pop3 => {
            if dialog.pop3("CAPA").await? {
                pop3_offer(&dialog.until_dot().await?)
            } else {
                // STLS requires CAPA (RFC 2595).
                (false, None)
            }
        }
        StartTlsProtocol::Ftp => match dialog.command("AUTH TLS").await?.code {
            234 => (true, None),
            500..=599 => (false, None),
            _ => return None,
        },
    };
    // Leave politely, except where the server now waits for a ClientHello.
    if !(protocol == StartTlsProtocol::Ftp && offered) {
        let bye = match protocol {
            StartTlsProtocol::Imap => "a9 LOGOUT",
            _ => "QUIT",
        };
        let _ = dialog.send(bye).await;
    }
    Some(StartTlsInfo {
        protocol,
        offered,
        plain_login,
    })
}

/// SASL mechanisms that send the password itself.
fn is_plain_mechanism(word: &str) -> bool {
    word.eq_ignore_ascii_case("PLAIN") || word.eq_ignore_ascii_case("LOGIN")
}

/// (STARTTLS offered, plain sign-in advertised) from the EHLO answer.
fn smtp_offer(lines: &[String]) -> (bool, Option<bool>) {
    let mut offered = false;
    let mut plain = false;
    // The first line is the server's greeting, not an extension.
    for line in lines.iter().skip(1) {
        // Some servers also announce the obsolete form `AUTH=LOGIN`.
        let mut words = line.split([' ', '=']).filter(|w| !w.is_empty());
        match words.next() {
            Some(k) if k.eq_ignore_ascii_case("STARTTLS") => offered = true,
            Some(k) if k.eq_ignore_ascii_case("AUTH") => plain |= words.any(is_plain_mechanism),
            _ => {}
        }
    }
    (offered, Some(plain))
}

/// The same from IMAP's `* CAPABILITY …`; `None` without such a line.
fn imap_offer(lines: &[String]) -> Option<(bool, Option<bool>)> {
    let words: Vec<String> = lines.iter().map(|l| l.to_ascii_uppercase()).find_map(|l| {
        l.strip_prefix("* CAPABILITY ")
            .map(|rest| rest.split_whitespace().map(str::to_owned).collect())
    })?;
    let has = |word: &str| words.iter().any(|w| w == word);
    // The LOGIN command is allowed unless the server says otherwise
    // (RFC 3501, 6.2.3).
    Some((has("STARTTLS"), Some(!has("LOGINDISABLED"))))
}

/// The same from POP3's CAPA list.
fn pop3_offer(lines: &[String]) -> (bool, Option<bool>) {
    let mut offered = false;
    let mut plain = false;
    for line in lines {
        let mut words = line.split_whitespace();
        match words.next() {
            Some(k) if k.eq_ignore_ascii_case("STLS") => offered = true,
            Some(k) if k.eq_ignore_ascii_case("USER") => plain = true,
            Some(k) if k.eq_ignore_ascii_case("SASL") => plain |= words.any(is_plain_mechanism),
            _ => {}
        }
    }
    (offered, Some(plain))
}

/// A numeric reply (SMTP, FTP); texts without the code.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Reply {
    pub(super) code: u16,
    pub(super) lines: Vec<String>,
}

/// Line-based plain-text conversation with a bounded amount of input.
pub(super) struct Dialog<S> {
    stream: S,
    buf: Vec<u8>,
    received: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Dialog<S> {
    /// `buf`: bytes already read from the stream.
    pub(super) fn new(stream: S, buf: Vec<u8>) -> Self {
        Self {
            stream,
            received: buf.len(),
            buf,
        }
    }

    pub(super) async fn send(&mut self, line: &str) -> Option<()> {
        self.stream
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .ok()?;
        self.stream.flush().await.ok()
    }

    /// Next line without its line end; `None` when the peer closed the
    /// connection or sent too much.
    async fn line(&mut self) -> Option<String> {
        loop {
            if let Some(end) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=end).collect();
                return Some(String::from_utf8_lossy(&line).trim_end().to_owned());
            }
            if self.received >= MAX_DIALOG {
                return None;
            }
            let mut chunk = [0u8; 1024];
            let n = self.stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            self.received += n;
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// A numeric reply. `220-…` starts a multi-line one that ends with
    /// `220 …`; FTP allows lines without a code in between.
    pub(super) async fn reply(&mut self) -> Option<Reply> {
        let first = self.line().await?;
        let prefix = first.get(..3)?.to_owned();
        let code: u16 = prefix.parse().ok()?;
        let mut more = first.as_bytes().get(3) == Some(&b'-');
        let mut lines = vec![first.get(4..).unwrap_or_default().to_owned()];
        while more {
            let line = self.line().await?;
            let text = match line.strip_prefix(prefix.as_str()) {
                Some("") => {
                    more = false;
                    ""
                }
                Some(rest) if rest.starts_with(' ') => {
                    more = false;
                    &rest[1..]
                }
                Some(rest) if rest.starts_with('-') => &rest[1..],
                _ => line.as_str(),
            };
            lines.push(text.to_owned());
        }
        Some(Reply { code, lines })
    }

    pub(super) async fn command(&mut self, line: &str) -> Option<Reply> {
        self.send(line).await?;
        self.reply().await
    }

    /// IMAP command: (`OK`?, untagged lines before the tagged answer).
    async fn imap(&mut self, tag: &str, command: &str) -> Option<(bool, Vec<String>)> {
        self.send(&format!("{tag} {command}")).await?;
        let mut untagged = Vec::new();
        loop {
            let line = self.line().await?;
            match line.strip_prefix(tag).and_then(|r| r.strip_prefix(' ')) {
                Some(status) => {
                    let ok = status
                        .split_whitespace()
                        .next()
                        .is_some_and(|s| s.eq_ignore_ascii_case("OK"));
                    return Some((ok, untagged));
                }
                None => untagged.push(line),
            }
        }
    }

    /// POP3 command: was the status line `+OK`?
    async fn pop3(&mut self, command: &str) -> Option<bool> {
        self.send(command).await?;
        Some(self.line().await?.starts_with("+OK"))
    }

    /// Lines of a POP3 multi-line answer up to the closing dot.
    async fn until_dot(&mut self) -> Option<Vec<String>> {
        let mut lines = Vec::new();
        loop {
            let line = self.line().await?;
            if line == "." {
                return Some(lines);
            }
            lines.push(line);
        }
    }

    /// Read the greeting; `None` when the server does not want to talk.
    async fn greeting(&mut self, protocol: StartTlsProtocol) -> Option<()> {
        let welcome = match protocol {
            StartTlsProtocol::Smtp | StartTlsProtocol::Ftp => self.reply().await?.code == 220,
            StartTlsProtocol::Imap => self.line().await?.starts_with("* OK"),
            StartTlsProtocol::Pop3 => self.line().await?.starts_with("+OK"),
        };
        welcome.then_some(())
    }

    /// The stream, if nothing unread is left. Plain text that arrives after
    /// the go-ahead must not be taken for part of the TLS session.
    fn into_clean(self) -> Option<S> {
        self.buf.is_empty().then_some(self.stream)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use tokio::net::TcpListener;

    use super::*;

    /// One exchange of a scripted server: expected command prefix → answer.
    pub(crate) type Script = &'static [(&'static str, &'static str)];

    pub(crate) const SMTP: Script = &[
        (
            "EHLO [127.0.0.1]",
            "250-mail.test\r\n250-SIZE 100\r\n250-STARTTLS\r\n250 AUTH CRAM-MD5\r\n",
        ),
        ("STARTTLS", "220 Ready\r\n"),
    ];
    pub(crate) const IMAP: Script = &[
        (
            "a1 CAPABILITY",
            "* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\na1 OK done\r\n",
        ),
        ("a1 STARTTLS", "a1 OK begin\r\n"),
    ];
    pub(crate) const POP3: Script = &[
        ("CAPA", "+OK\r\nTOP\r\nSTLS\r\nUSER\r\n.\r\n"),
        ("STLS", "+OK begin\r\n"),
    ];
    pub(crate) const FTP: Script = &[("AUTH TLS", "234 go\r\n")];

    /// Speak the plain part of `script` until a command in `then_tls` was
    /// answered (`true`) or the client left (`false`).
    pub(crate) async fn speak(
        stream: &mut TcpStream,
        greeting: &str,
        script: Script,
        then_tls: &str,
    ) -> bool {
        if stream.write_all(greeting.as_bytes()).await.is_err() {
            return false;
        }
        loop {
            // Byte by byte: must not swallow the ClientHello.
            let mut line = Vec::new();
            while !line.ends_with(b"\r\n") {
                match stream.read_u8().await {
                    Ok(b) => line.push(b),
                    Err(_) => return false,
                }
            }
            let line = String::from_utf8_lossy(&line).trim_end().to_owned();
            // Unknown commands are answered as real servers do. Closing with
            // unread input would reset the connection and lose the greeting.
            let (command, answer) = script
                .iter()
                .find(|(c, _)| *c == line)
                .unwrap_or(&("\0", "500 unknown\r\n"));
            if stream.write_all(answer.as_bytes()).await.is_err() {
                return false;
            }
            if *command == then_tls {
                return true;
            }
        }
    }

    async fn scripted(greeting: &'static str, script: Script) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    speak(&mut s, greeting, script, "").await;
                });
            }
        });
        addr
    }

    async fn ask_script(
        greeting: &'static str,
        script: Script,
        protocol: StartTlsProtocol,
    ) -> Option<StartTlsInfo> {
        let addr = scripted(greeting, script).await;
        let stream = TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), ask(stream, Vec::new(), protocol))
            .await
            .expect("the dialog must end")
    }

    fn info(protocol: StartTlsProtocol, offered: bool, plain: Option<bool>) -> StartTlsInfo {
        StartTlsInfo {
            protocol,
            offered,
            plain_login: plain,
        }
    }

    #[test]
    fn detects_the_protocol_only_with_a_matching_greeting() {
        use StartTlsProtocol::*;
        let cases: [(&str, &[u8], Option<StartTlsProtocol>); 8] = [
            ("smtp", b"220 mail ESMTP", Some(Smtp)),
            ("smtp-submission", b"220 mail", Some(Smtp)),
            ("ftp", b"220 hi", Some(Ftp)),
            ("imap", b"* OK ready", Some(Imap)),
            ("pop3", b"+OK ready", Some(Pop3)),
            ("smtp", b"554 no access", None),
            ("imap", b"* PREAUTH hi", None),
            ("ssh", b"SSH-2.0-x", None),
        ];
        for (service, greeting, expected) in cases {
            assert_eq!(
                StartTlsProtocol::detect(Some(service), greeting),
                expected,
                "{service}"
            );
        }
        assert_eq!(StartTlsProtocol::detect(None, b"220 x"), None);
    }

    #[tokio::test]
    async fn asks_every_protocol() {
        use StartTlsProtocol::*;
        assert_eq!(
            ask_script("220 mail ESMTP\r\n", SMTP, Smtp).await,
            Some(info(Smtp, true, Some(false)))
        );
        assert_eq!(
            ask_script("* OK hi\r\n", IMAP, Imap).await,
            Some(info(Imap, true, Some(false)))
        );
        assert_eq!(
            ask_script("+OK hi\r\n", POP3, Pop3).await,
            Some(info(Pop3, true, Some(true)))
        );
        // Multi-line greeting with a line that has no code.
        assert_eq!(
            ask_script("220-Welcome\r\n rules apply\r\n220 ok\r\n", FTP, Ftp).await,
            Some(info(Ftp, true, None))
        );
    }

    #[tokio::test]
    async fn servers_without_starttls() {
        use StartTlsProtocol::*;
        let smtp: Script = &[("EHLO [127.0.0.1]", "250-x\r\n250 AUTH PLAIN LOGIN\r\n")];
        assert_eq!(
            ask_script("220 x\r\n", smtp, Smtp).await,
            Some(info(Smtp, false, Some(true)))
        );
        let old: Script = &[("EHLO [127.0.0.1]", "502 what?\r\n")];
        assert_eq!(
            ask_script("220 x\r\n", old, Smtp).await,
            Some(info(Smtp, false, Some(false)))
        );
        let imap: Script = &[("a1 CAPABILITY", "* CAPABILITY IMAP4rev1\r\na1 OK done\r\n")];
        assert_eq!(
            ask_script("* OK hi\r\n", imap, Imap).await,
            Some(info(Imap, false, Some(true)))
        );
        let pop3: Script = &[("CAPA", "-ERR unknown\r\n")];
        assert_eq!(
            ask_script("+OK hi\r\n", pop3, Pop3).await,
            Some(info(Pop3, false, None))
        );
        let ftp: Script = &[("AUTH TLS", "530 Please login\r\n")];
        assert_eq!(
            ask_script("220 x\r\n", ftp, Ftp).await,
            Some(info(Ftp, false, None))
        );
    }

    #[tokio::test]
    async fn unclear_answers_are_not_a_result() {
        use StartTlsProtocol::*;
        let refused: Script = &[("EHLO [127.0.0.1]", "554 go away\r\n")];
        assert_eq!(ask_script("220 x\r\n", refused, Smtp).await, None);
        let garbage: Script = &[("EHLO [127.0.0.1]", "\u{fffd}\u{fffd}\r\n")];
        assert_eq!(ask_script("220 x\r\n", garbage, Smtp).await, None);
        let bad: Script = &[("a1 CAPABILITY", "a1 BAD no\r\n")];
        assert_eq!(ask_script("* OK x\r\n", bad, Imap).await, None);
        let no_list: Script = &[("a1 CAPABILITY", "a1 OK done\r\n")];
        assert_eq!(ask_script("* OK x\r\n", no_list, Imap).await, None);
        let busy: Script = &[("AUTH TLS", "421 later\r\n")];
        assert_eq!(ask_script("220 x\r\n", busy, Ftp).await, None);
        // The server leaves in the middle of a multi-line answer.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.write_all(b"220-half\r\n").await;
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), ask(stream, Vec::new(), Smtp));
        assert_eq!(answer.await.expect("must stop by itself"), None);
    }

    #[tokio::test]
    async fn endless_answers_are_cut_off() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            while s.write_all(b"220-more\r\n").await.is_ok() {}
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            ask(stream, Vec::new(), StartTlsProtocol::Ftp),
        )
        .await
        .expect("must stop by itself");
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn plain_text_after_the_go_ahead_is_refused() {
        let injected: Script = &[("AUTH TLS", "234 go\r\n220 injected\r\n")];
        let endpoint = Endpoint {
            addr: scripted("220 x\r\n", injected).await,
            starttls: Some(StartTlsProtocol::Ftp),
        };
        assert!(endpoint.connect().await.is_none());

        let endpoint = Endpoint {
            addr: scripted("220 x\r\n", FTP).await,
            starttls: Some(StartTlsProtocol::Ftp),
        };
        assert!(endpoint.connect().await.is_some());
    }

    #[test]
    fn plain_sign_in_from_capabilities() {
        let lines = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            smtp_offer(&lines(&["PLAIN mail", "auth=LOGIN", "starttls"])),
            (true, Some(true))
        );
        // The greeting line is not an extension.
        assert_eq!(
            smtp_offer(&lines(&["STARTTLS", "AUTH SCRAM-SHA-256"])),
            (false, Some(false))
        );
        assert_eq!(
            pop3_offer(&lines(&["SASL PLAIN", "STLS"])),
            (true, Some(true))
        );
        assert_eq!(
            pop3_offer(&lines(&["SASL CRAM-MD5", "TOP"])),
            (false, Some(false))
        );
    }
}
