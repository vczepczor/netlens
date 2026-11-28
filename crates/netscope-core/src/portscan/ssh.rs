//! SSH identification and algorithm offer.
//!
//! We read the server's identification line (`SSH-2.0-…`), send our own and
//! read the server's first binary packet, `SSH_MSG_KEXINIT` (RFC 4253 §7.1),
//! which lists the algorithms it supports. Then the connection is closed:
//! no key exchange is completed and nothing is authenticated.

use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use specta::Type;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::probe::sanitize;

const SSH_MSG_KEXINIT: u8 = 20;
/// RFC 4253 §6.1: implementations must handle packets of at least 35000 bytes.
const MAX_PACKET: usize = 35_000;
/// Lines a server may send before its identification line (RFC 4253 §4.2).
const MAX_PRE_LINES: usize = 32;
/// The identification line is at most 255 characters including CR LF.
const MAX_IDENT: usize = 255;
const MAX_LIST_ITEMS: usize = 128;

/// Parsed SSH identification string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SshIdent {
    /// The whole line as sent (without CR LF), e.g.
    /// `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`.
    pub raw: String,
    /// Protocol version, `2.0` (or `1.99`).
    pub proto_version: String,
    /// Software part, e.g. `OpenSSH_9.6p1`.
    pub software: String,
    /// e.g. `OpenSSH`, `dropbear`.
    pub product: Option<String>,
    /// Numeric version, e.g. `9.6`.
    pub version: Option<String>,
    /// Portable patch level, e.g. `p1`.
    pub patch: Option<String>,
    /// Text after the first space (often the distribution), e.g.
    /// `Ubuntu-3ubuntu13.5`.
    pub comment: Option<String>,
}

/// Algorithms offered by the server in `SSH_MSG_KEXINIT`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub cipher_c2s: Vec<String>,
    pub cipher_s2c: Vec<String>,
    pub mac_c2s: Vec<String>,
    pub mac_s2c: Vec<String>,
    pub compression_c2s: Vec<String>,
    pub compression_s2c: Vec<String>,
}

/// What the SSH probe learned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SshInfo {
    pub ident: SshIdent,
    /// `None` when the server did not send a readable KEXINIT.
    pub kex_init: Option<KexInit>,
}

/// Parse `SSH-protoversion-softwareversion SP comments`.
pub fn parse_ident(line: &str) -> Option<SshIdent> {
    let line = line.trim_end_matches(['\r', '\n']);
    let rest = line.strip_prefix("SSH-")?;
    let (proto, rest) = rest.split_once('-')?;
    if proto.is_empty() || !proto.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    let (software, comment) = match rest.split_once(' ') {
        Some((s, c)) => (s, Some(c.trim()).filter(|c| !c.is_empty())),
        None => (rest, None),
    };
    if software.is_empty() {
        return None;
    }
    let (product, version_text) = match software.split_once('_') {
        Some((p, v)) => (Some(p), v),
        None => (None, ""),
    };
    // Version: the first run of digits and dots, then an optional `pN`.
    let (version, patch) = match version_text.find(|c: char| c.is_ascii_digit()) {
        Some(start) => {
            let tail = &version_text[start..];
            let end = tail
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .unwrap_or(tail.len());
            let version = tail[..end].trim_end_matches('.').to_owned();
            let after = &tail[end..];
            let patch = after
                .strip_prefix('p')
                .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
                .map(|p| format!("p{p}"));
            ((!version.is_empty()).then_some(version), patch)
        }
        None => (None, None),
    };
    Some(SshIdent {
        raw: line.to_owned(),
        proto_version: proto.to_owned(),
        software: software.to_owned(),
        product: product.filter(|p| !p.is_empty()).map(str::to_owned),
        version,
        patch,
        comment: comment.map(str::to_owned),
    })
}

/// Bounds-checked big-endian reader.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn name_list(&mut self) -> Option<Vec<String>> {
        let len = usize::try_from(self.u32()?).ok()?;
        let bytes = self.take(len)?;
        if !bytes.is_ascii() {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        Some(
            text.split(',')
                .filter(|s| !s.is_empty())
                .take(MAX_LIST_ITEMS)
                .map(str::to_owned)
                .collect(),
        )
    }
}

/// Outcome of parsing the bytes after the identification line.
#[derive(Debug, PartialEq, Eq)]
pub enum Packet {
    /// Wait for more bytes.
    Incomplete,
    KexInit(KexInit),
    /// Not a valid first packet (bad length, other message, garbage).
    Invalid,
}

/// Parse the first binary packet (unencrypted, no MAC yet).
pub fn parse_kexinit_packet(bytes: &[u8]) -> Packet {
    let Some(len_bytes) = bytes.get(..4) else {
        return Packet::Incomplete;
    };
    let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    if !(16..=MAX_PACKET).contains(&len) {
        return Packet::Invalid;
    }
    let Some(packet) = bytes.get(4..4 + len) else {
        return Packet::Incomplete;
    };
    let padding = usize::from(packet[0]);
    let Some(payload_len) = len.checked_sub(padding + 1) else {
        return Packet::Invalid;
    };
    let Some(payload) = packet.get(1..1 + payload_len) else {
        return Packet::Invalid;
    };
    if payload.first() != Some(&SSH_MSG_KEXINIT) {
        return Packet::Invalid;
    }
    let mut r = Reader {
        buf: payload,
        pos: 1,
    };
    let parsed = (|| {
        r.take(16)?; // cookie
        Some(KexInit {
            kex: r.name_list()?,
            host_key: r.name_list()?,
            cipher_c2s: r.name_list()?,
            cipher_s2c: r.name_list()?,
            mac_c2s: r.name_list()?,
            mac_s2c: r.name_list()?,
            compression_c2s: r.name_list()?,
            compression_s2c: r.name_list()?,
        })
    })();
    parsed.map_or(Packet::Invalid, Packet::KexInit)
}

/// Our identification line (RFC 4253 §4.2).
fn client_ident() -> String {
    format!("SSH-2.0-NetScope_{}\r\n", env!("CARGO_PKG_VERSION"))
}

/// Read the identification line and the server's KEXINIT.
pub async fn probe(addr: SocketAddr, timeout: Duration) -> Option<SshInfo> {
    let mut ident: Option<SshIdent> = None;
    let kex_init = tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut lines = 0;
        // 1. Identification line (other lines may come first).
        let rest = loop {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let line = sanitize(&buf[..pos], MAX_IDENT);
                let rest = buf[pos + 1..].to_vec();
                if line.starts_with("SSH-") {
                    ident = parse_ident(&line);
                    break rest;
                }
                lines += 1;
                if lines > MAX_PRE_LINES {
                    return None;
                }
                buf = rest;
                continue;
            }
            if buf.len() > MAX_IDENT * 4 {
                return None;
            }
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        ident.as_ref()?;
        // 2. Our identification; the server then sends KEXINIT.
        stream.write_all(client_ident().as_bytes()).await.ok()?;
        let mut buf = rest;
        loop {
            match parse_kexinit_packet(&buf) {
                Packet::KexInit(k) => return Some(k),
                Packet::Invalid => return None,
                Packet::Incomplete => {}
            }
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        // Dropping the stream closes the connection before key exchange.
    })
    .await
    .ok()
    .flatten();
    ident.map(|ident| SshInfo { ident, kex_init })
}

#[cfg(test)]
pub(crate) mod tests {
    use tokio::net::TcpListener;

    use super::*;

    fn name_list(out: &mut Vec<u8>, items: &[&str]) {
        let text = items.join(",");
        out.extend_from_slice(&(text.len() as u32).to_be_bytes());
        out.extend_from_slice(text.as_bytes());
    }

    /// A KEXINIT packet as a server sends it.
    pub(crate) fn kexinit_packet(k: &KexInit) -> Vec<u8> {
        let mut payload = vec![SSH_MSG_KEXINIT];
        payload.extend_from_slice(&[0xAB; 16]);
        for list in [
            &k.kex,
            &k.host_key,
            &k.cipher_c2s,
            &k.cipher_s2c,
            &k.mac_c2s,
            &k.mac_s2c,
            &k.compression_c2s,
            &k.compression_s2c,
        ] {
            let items: Vec<&str> = list.iter().map(String::as_str).collect();
            name_list(&mut payload, &items);
        }
        name_list(&mut payload, &[]); // languages c2s
        name_list(&mut payload, &[]); // languages s2c
        payload.push(0); // first_kex_packet_follows
        payload.extend_from_slice(&[0; 4]); // reserved
        let padding = 8 - ((payload.len() + 5) % 8) + 4;
        let len = (payload.len() + padding + 1) as u32;
        let mut packet = len.to_be_bytes().to_vec();
        packet.push(padding as u8);
        packet.extend_from_slice(&payload);
        packet.extend(std::iter::repeat_n(0u8, padding));
        packet
    }

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    /// Fixture A: the device at 192.168.33.1 as probed on 2026-11-28 (banner
    /// claims OpenSSH 6.6.0, offers only SHA-1 Diffie-Hellman key exchange).
    pub(crate) fn fixture_a() -> (&'static str, KexInit) {
        let ciphers = list(&["aes128-cbc", "aes192-cbc", "aes256-cbc", "aes128-ctr"]);
        let macs = list(&["hmac-sha1", "hmac-sha1-96", "hmac-md5", "hmac-md5-96"]);
        (
            "SSH-2.0-OpenSSH_6.6.0",
            KexInit {
                kex: list(&["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"]),
                host_key: list(&["ssh-dss"]),
                cipher_c2s: ciphers.clone(),
                cipher_s2c: ciphers,
                mac_c2s: macs.clone(),
                mac_s2c: macs,
                compression_c2s: list(&["none"]),
                compression_s2c: list(&["none"]),
            },
        )
    }

    /// Fixture B: genuine, current OpenSSH on Ubuntu.
    pub(crate) fn fixture_b() -> (&'static str, KexInit) {
        (
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
            KexInit {
                kex: list(&[
                    "sntrup761x25519-sha512@openssh.com",
                    "curve25519-sha256",
                    "curve25519-sha256@libssh.org",
                    "ecdh-sha2-nistp256",
                    "diffie-hellman-group16-sha512",
                    "kex-strict-s-v00@openssh.com",
                ]),
                host_key: list(&[
                    "rsa-sha2-512",
                    "rsa-sha2-256",
                    "ecdsa-sha2-nistp256",
                    "ssh-ed25519",
                ]),
                cipher_c2s: list(&[
                    "chacha20-poly1305@openssh.com",
                    "aes128-ctr",
                    "aes256-gcm@openssh.com",
                ]),
                cipher_s2c: list(&[
                    "chacha20-poly1305@openssh.com",
                    "aes128-ctr",
                    "aes256-gcm@openssh.com",
                ]),
                mac_c2s: list(&["umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"]),
                mac_s2c: list(&["umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"]),
                compression_c2s: list(&["none", "zlib@openssh.com"]),
                compression_s2c: list(&["none", "zlib@openssh.com"]),
            },
        )
    }

    #[test]
    fn parses_identification_lines() {
        let b = parse_ident("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n").unwrap();
        assert_eq!(b.raw, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5");
        assert_eq!(b.proto_version, "2.0");
        assert_eq!(b.software, "OpenSSH_9.6p1");
        assert_eq!(b.product.as_deref(), Some("OpenSSH"));
        assert_eq!(b.version.as_deref(), Some("9.6"));
        assert_eq!(b.patch.as_deref(), Some("p1"));
        assert_eq!(b.comment.as_deref(), Some("Ubuntu-3ubuntu13.5"));

        let a = parse_ident("SSH-2.0-OpenSSH_6.6.0").unwrap();
        assert_eq!(
            (a.version.as_deref(), a.patch, a.comment),
            (Some("6.6.0"), None, None)
        );

        let win = parse_ident("SSH-2.0-OpenSSH_for_Windows_9.5").unwrap();
        assert_eq!(win.version.as_deref(), Some("9.5"));
        let db = parse_ident("SSH-2.0-dropbear_2020.81").unwrap();
        assert_eq!(
            (db.product.as_deref(), db.version.as_deref()),
            (Some("dropbear"), Some("2020.81"))
        );
        let bare = parse_ident("SSH-1.99-Cisco-1.25").unwrap();
        assert_eq!((bare.product, bare.version), (None, None));

        assert!(parse_ident("HTTP/1.1 400").is_none());
        assert!(parse_ident("SSH-x-y").is_none());
        assert!(parse_ident("SSH-2.0-").is_none());
    }

    #[test]
    fn parses_a_valid_kexinit() {
        let (_, kex) = fixture_b();
        let packet = kexinit_packet(&kex);
        assert_eq!(parse_kexinit_packet(&packet), Packet::KexInit(kex));
    }

    #[test]
    fn handles_truncated_and_invalid_packets() {
        let (_, kex) = fixture_a();
        let packet = kexinit_packet(&kex);
        // Every prefix is incomplete – never a panic, never a false result.
        for cut in 0..packet.len() {
            assert_eq!(
                parse_kexinit_packet(&packet[..cut]),
                Packet::Incomplete,
                "cut {cut}"
            );
        }
        // Nonsense lengths.
        assert_eq!(
            parse_kexinit_packet(&[0xFF, 0xFF, 0xFF, 0xFF, 0]),
            Packet::Invalid
        );
        assert_eq!(parse_kexinit_packet(&[0, 0, 0, 2, 0, 0]), Packet::Invalid);
        // Padding longer than the packet.
        let mut bad = packet.clone();
        bad[4] = 255;
        assert_eq!(parse_kexinit_packet(&bad), Packet::Invalid);
        // Another message type.
        let mut other = packet.clone();
        other[5] = 21;
        assert_eq!(parse_kexinit_packet(&other), Packet::Invalid);
        // A name-list longer than the payload.
        let mut long = packet;
        long[22..26].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(parse_kexinit_packet(&long), Packet::Invalid);
    }

    async fn ssh_server(
        banner: &'static str,
        kex: Option<KexInit>,
        wait_for_client: bool,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let kex = kex.clone();
                tokio::spawn(async move {
                    let _ = s.write_all(b"Welcome!\r\n").await;
                    let _ = s.write_all(format!("{banner}\r\n").as_bytes()).await;
                    if wait_for_client {
                        let mut buf = [0u8; 256];
                        let _ = s.read(&mut buf).await;
                        assert!(buf.starts_with(b"SSH-2.0-NetScope_"));
                    }
                    if let Some(k) = kex {
                        let packet = kexinit_packet(&k);
                        // Two writes: the reader must reassemble.
                        let _ = s.write_all(&packet[..10]).await;
                        let _ = s.write_all(&packet[10..]).await;
                    }
                    // Keep the socket open until the client goes away.
                    let mut rest = [0u8; 64];
                    let _ = s.read(&mut rest).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn probes_banner_and_kexinit() {
        let (banner, kex) = fixture_a();
        let addr = ssh_server(banner, Some(kex.clone()), true).await;
        let info = probe(addr, Duration::from_secs(3)).await.unwrap();
        assert_eq!(info.ident.raw, banner);
        assert_eq!(info.kex_init, Some(kex));
    }

    #[tokio::test]
    async fn keeps_the_banner_when_kexinit_times_out() {
        let addr = ssh_server("SSH-2.0-OpenSSH_9.6p1", None, true).await;
        let info = probe(addr, Duration::from_millis(500)).await.unwrap();
        assert_eq!(info.ident.version.as_deref(), Some("9.6"));
        assert_eq!(info.kex_init, None);
    }

    #[tokio::test]
    async fn non_ssh_services_yield_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(b"220 ftp ready\r\n").await;
            }
        });
        assert!(probe(addr, Duration::from_millis(500)).await.is_none());
    }
}
