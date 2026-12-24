//! Confirm services that wait for the client to speak first (RDP and
//! databases). Without this, "Redis on 6379" is only a guess from the port
//! number.
//!
//! Each service gets the very first message its clients send – no sign-in,
//! no data is read – and the connection is closed. The formats come from
//! public protocol documentation (MS-RDPBCGR, PostgreSQL and MongoDB wire
//! protocols, Redis and memcached commands).

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::probe::sanitize;
use super::rules::{Confidence, ServiceInfo};

/// Longest answer read.
const MAX_ANSWER: usize = 4096;
/// Characters of a text answer kept as the banner.
const MAX_BANNER_CHARS: usize = 200;

/// X.224 connection request with an RDP negotiation request (TLS, CredSSP).
const RDP_REQUEST: &[u8] = &[
    0x03, 0x00, 0x00, 0x13, // TPKT, 19 bytes
    0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 connection request
    0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ
];
/// PostgreSQL `SSLRequest`: "do you support TLS?", answered by one byte.
const POSTGRES_REQUEST: &[u8] = &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// What the service said.
#[derive(Debug, Clone, PartialEq)]
pub struct Confirmation {
    pub service: ServiceInfo,
    /// Text answer worth showing.
    pub banner: Option<String>,
}

/// MongoDB `OP_MSG` with `{ hello: 1, $db: "admin" }` – the handshake every
/// driver starts with, allowed without signing in.
fn mongodb_request() -> Vec<u8> {
    let mut document = vec![0; 4];
    document.extend_from_slice(b"\x10hello\0");
    document.extend_from_slice(&1i32.to_le_bytes());
    document.extend_from_slice(b"\x02$db\0");
    document.extend_from_slice(&6i32.to_le_bytes());
    document.extend_from_slice(b"admin\0\0");
    let len = document.len() as u32;
    document[..4].copy_from_slice(&len.to_le_bytes());

    let mut message = Vec::with_capacity(21 + document.len());
    message.extend_from_slice(&(21 + len).to_le_bytes());
    message.extend_from_slice(&1u32.to_le_bytes()); // request id
    message.extend_from_slice(&0u32.to_le_bytes()); // response to
    message.extend_from_slice(&2013u32.to_le_bytes()); // OP_MSG
    message.extend_from_slice(&0u32.to_le_bytes()); // flags
    message.push(0); // section: body
    message.extend_from_slice(&document);
    message
}

fn found(name: &str, product: Option<&str>, version: Option<String>) -> Confirmation {
    Confirmation {
        service: ServiceInfo {
            name: Some(name.to_owned()),
            product: product.map(str::to_owned),
            confidence: if version.is_some() {
                Confidence::High
            } else {
                Confidence::Medium
            },
            version,
            rule: Some(format!("confirm-{name}")),
        },
        banner: None,
    }
}

/// First line of a text answer, once it arrived completely.
fn first_line(answer: &[u8]) -> Option<String> {
    let end = answer.iter().position(|b| *b == b'\n')?;
    Some(sanitize(&answer[..end], MAX_BANNER_CHARS))
}

/// Judge the answer to the first message of `service`.
fn parse(service: &str, answer: &[u8]) -> Option<Confirmation> {
    match service {
        // TPKT header + X.224 connection confirm.
        "rdp" => {
            matches!(answer, [0x03, 0x00, _, _, _, 0xd0, ..]).then(|| found("rdp", None, None))
        }
        "postgresql" => {
            matches!(answer, b"S" | b"N").then(|| found("postgresql", Some("PostgreSQL"), None))
        }
        "mongodb" => {
            let op_msg = answer.get(12..16) == Some(&2013u32.to_le_bytes());
            let field = b"maxWireVersion";
            (op_msg && answer.windows(field.len()).any(|w| w == field))
                .then(|| found("mongodb", Some("MongoDB"), None))
        }
        "redis" => {
            let text = first_line(answer)?;
            ["+PONG", "-NOAUTH", "-DENIED", "-ERR"]
                .iter()
                .any(|start| text.starts_with(start))
                .then(|| Confirmation {
                    banner: Some(text),
                    ..found("redis", Some("Redis"), None)
                })
        }
        "memcached" => {
            let text = first_line(answer)?;
            let version = text.strip_prefix("VERSION ")?.trim();
            let valid = !version.is_empty()
                && version
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-_+".contains(c));
            valid.then(|| Confirmation {
                banner: Some(text.clone()),
                ..found("memcached", Some("memcached"), Some(version.to_owned()))
            })
        }
        _ => None,
    }
}

/// Ask `addr` whether it really runs `service` (a port hint). `None` when
/// there is no question for that service or no convincing answer.
pub async fn confirm(
    service: Option<&str>,
    addr: SocketAddr,
    timeout: Duration,
) -> Option<Confirmation> {
    let service = service?;
    let request = match service {
        "rdp" => RDP_REQUEST.to_vec(),
        "postgresql" => POSTGRES_REQUEST.to_vec(),
        "mongodb" => mongodb_request(),
        "redis" => b"PING\r\n".to_vec(),
        "memcached" => b"version\r\n".to_vec(),
        _ => return None,
    };
    let mut answer = Vec::new();
    let ask = async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream.write_all(&request).await.ok()?;
        let mut chunk = [0u8; 1024];
        while answer.len() < MAX_ANSWER {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            answer.extend_from_slice(&chunk[..n]);
            if let Some(result) = parse(service, &answer) {
                return Some(result);
            }
        }
        None
    };
    tokio::time::timeout(timeout, ask).await.ok().flatten()
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// Answers the first message with `reply`; returns what it received.
    async fn server(reply: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 256];
            let n = s.read(&mut buf).await.unwrap();
            // In two parts: answers may arrive split.
            let (a, b) = reply.split_at(reply.len() / 2);
            s.write_all(a).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = s.write_all(b).await;
            let _ = s.read(&mut [0; 16]).await;
            buf.truncate(n);
            buf
        });
        (addr, task)
    }

    const RDP_CONFIRM: &[u8] = &[
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00,
        0x02, 0x00, 0x00, 0x00,
    ];
    const MONGO_REPLY: &[u8] = b"\x40\0\0\0\x01\0\0\0\x01\0\0\0\xdd\x07\0\0\0\0\0\0\0\x20\0\0\0\x10maxWireVersion\0\x15\0\0\0\0";

    #[tokio::test]
    async fn confirms_services_by_their_first_answer() {
        // Service, its answer, expected banner and version.
        type Case = (
            &'static str,
            &'static [u8],
            Option<&'static str>,
            Option<&'static str>,
        );
        let cases: [Case; 6] = [
            ("rdp", RDP_CONFIRM, None, None),
            ("postgresql", b"S", None, None),
            ("mongodb", MONGO_REPLY, None, None),
            ("redis", b"+PONG\r\n", Some("+PONG"), None),
            (
                "redis",
                b"-NOAUTH Authentication required.\r\n",
                Some("-NOAUTH Authentication required."),
                None,
            ),
            (
                "memcached",
                b"VERSION 1.6.21\r\n",
                Some("VERSION 1.6.21"),
                Some("1.6.21"),
            ),
        ];
        for (name, reply, banner, version) in cases {
            let (addr, task) = server(reply).await;
            let result = confirm(Some(name), addr, Duration::from_secs(3))
                .await
                .expect(name);
            assert_eq!(result.service.name.as_deref(), Some(name));
            assert!(result.service.confidence > Confidence::Low);
            assert_eq!(result.service.version.as_deref(), version);
            assert_eq!(result.banner.as_deref(), banner);
            assert!(!task.await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn other_answers_confirm_nothing() {
        for (name, reply) in [
            ("rdp", b"HTTP/1.1 400 Bad Request\r\n\r\n".as_slice()),
            ("postgresql", b"SSH-2.0-x\r\n"),
            (
                "mongodb",
                b"It looks like you are trying to access MongoDB over HTTP",
            ),
            ("redis", b"ERROR\r\n"),
            ("memcached", b"ERROR\r\n"),
        ] {
            let (addr, _task) = server(reply).await;
            assert_eq!(
                confirm(Some(name), addr, Duration::from_millis(300)).await,
                None,
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn asks_only_known_services() {
        let addr = "127.0.0.1:9".parse().unwrap();
        for name in [None, Some("mqtt"), Some("adb"), Some("smb")] {
            assert_eq!(confirm(name, addr, Duration::from_secs(1)).await, None);
        }
    }

    #[test]
    fn mongodb_message_has_consistent_lengths() {
        let message = mongodb_request();
        let len = |at: usize| u32::from_le_bytes(message[at..at + 4].try_into().unwrap()) as usize;
        assert_eq!(len(0), message.len());
        assert_eq!(len(21), message.len() - 21);
        assert_eq!(message.last(), Some(&0));
    }
}
