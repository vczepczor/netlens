//! Confirm services that wait for the client to speak first (RDP, file
//! sharing, databases, MQTT and ADB). Without this, "Redis on 6379" is only a guess from the port
//! number.
//!
//! Each service gets the very first message its clients send – no sign-in,
//! no data is read – and the connection is closed. The formats come from
//! public protocol documentation (MS-RDPBCGR, MS-SMB2, RFC 1002, the
//! PostgreSQL and MongoDB wire protocols, Redis and memcached commands,
//! MQTT 3.1.1 and the ADB protocol description of the Android project).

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

/// MQTT `CONNECT` with a protocol version that does not exist: a broker
/// must refuse it with `CONNACK` code 1, so nobody gets signed in.
const MQTT_REQUEST: &[u8] = &[
    0x10, 0x0c, // CONNECT, 12 bytes follow
    0x00, 0x04, b'M', b'Q', b'T', b'T', 0x7f, // protocol name, version 127
    0x02, // clean session, no user name or password
    0x00, 0x3c, // keep alive 60 s
    0x00, 0x00, // empty client id
];
/// Commands of the ADB protocol (little-endian ASCII).
const ADB_CONNECT: &[u8; 4] = b"CNXN";
/// SMB2 `NEGOTIATE` dialects offered: 2.0.2, 2.1, 3.0 and 3.0.2.
const SMB2_DIALECTS: [u16; 4] = [0x0202, 0x0210, 0x0300, 0x0302];

/// SMB2 `NEGOTIATE`, the first message of every current SMB client. No
/// session is set up.
fn smb2_request() -> Vec<u8> {
    let mut smb = Vec::with_capacity(108);
    smb.extend_from_slice(b"\xfeSMB");
    smb.extend_from_slice(&64u16.to_le_bytes()); // header size
    smb.extend_from_slice(&[0; 8]); // credit charge, status, NEGOTIATE
    smb.extend_from_slice(&1u16.to_le_bytes()); // credits requested
    smb.extend_from_slice(&[0; 48]); // flags … signature
    smb.extend_from_slice(&36u16.to_le_bytes()); // body size
    smb.extend_from_slice(&(SMB2_DIALECTS.len() as u16).to_le_bytes());
    smb.extend_from_slice(&1u16.to_le_bytes()); // signing enabled
    smb.extend_from_slice(&[0; 6]); // reserved, capabilities
    smb.extend_from_slice(b"NetScope-confirm"); // client GUID (16 bytes)
    smb.extend_from_slice(&[0; 8]); // start time
    for dialect in SMB2_DIALECTS {
        smb.extend_from_slice(&dialect.to_le_bytes());
    }
    let mut message = (smb.len() as u32).to_be_bytes().to_vec(); // type 0 + length
    message.extend_from_slice(&smb);
    message
}

/// NetBIOS session request (RFC 1002) for the generic name `*SMBSERVER`.
fn netbios_request() -> Vec<u8> {
    let encoded = |name: &str, suffix: u8| {
        let mut out = vec![32];
        let padded = name.bytes().chain(std::iter::repeat(b' ')).take(15);
        for byte in padded.chain([suffix]) {
            out.extend([b'A' + (byte >> 4), b'A' + (byte & 0x0f)]);
        }
        out.push(0);
        out
    };
    let mut names = encoded("*SMBSERVER", 0x20);
    names.extend(encoded("NETSCOPE", 0x00));
    let mut message = vec![0x81, 0x00];
    message.extend_from_slice(&(names.len() as u16).to_be_bytes());
    message.extend_from_slice(&names);
    message
}

/// ADB `CNXN`, the hello of the `adb` tool. A device with authorization
/// answers `AUTH`; NetScope never offers a key, so no dialog appears on it.
fn adb_request() -> Vec<u8> {
    let banner = b"host::\0";
    let command = u32::from_le_bytes(*ADB_CONNECT);
    let mut message = Vec::with_capacity(24 + banner.len());
    for word in [
        command,
        0x0100_0000, // protocol version
        4096,        // largest message accepted
        banner.len() as u32,
        banner.iter().map(|b| u32::from(*b)).sum(), // checksum
        !command,
    ] {
        message.extend_from_slice(&word.to_le_bytes());
    }
    message.extend_from_slice(banner);
    message
}

/// An ADB message header: a known command followed by its complement.
fn is_adb_answer(answer: &[u8]) -> bool {
    let (Some(command), Some(magic)) = (answer.get(..4), answer.get(20..24)) else {
        return false;
    };
    [ADB_CONNECT, b"AUTH", b"STLS"]
        .iter()
        .any(|c| command == *c)
        && command.iter().zip(magic).all(|(c, m)| *c == !*m)
}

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
        "smb" => {
            // SMB2 or SMB1 inside a NetBIOS session message.
            matches!(answer, [0, _, _, _, 0xfe | 0xff, b'S', b'M', b'B', ..])
                .then(|| found("smb", None, None))
        }
        // Accepted, refused or redirected – always with a fixed length.
        "netbios-ssn" => matches!(
            answer,
            [0x82, 0, 0, 0, ..] | [0x83, 0, 0, 1, _, ..] | [0x84, 0, 0, 6, ..]
        )
        .then(|| found("netbios-ssn", None, None)),
        "mqtt" => matches!(answer, [0x20, len, 0 | 1, _, ..] if *len >= 2)
            .then(|| found("mqtt", None, None)),
        "adb" => is_adb_answer(answer).then(|| found("adb", None, None)),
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

/// The first message of `service`, if NetScope knows one.
fn request(service: &str) -> Option<Vec<u8>> {
    Some(match service {
        "rdp" => RDP_REQUEST.to_vec(),
        "smb" => smb2_request(),
        "netbios-ssn" => netbios_request(),
        "mqtt" => MQTT_REQUEST.to_vec(),
        "adb" => adb_request(),
        "postgresql" => POSTGRES_REQUEST.to_vec(),
        "mongodb" => mongodb_request(),
        "redis" => b"PING\r\n".to_vec(),
        "memcached" => b"version\r\n".to_vec(),
        _ => return None,
    })
}

/// Ask `addr` whether it really runs `service` (a port hint). `None` when
/// there is no question for that service or no convincing answer.
pub async fn confirm(
    service: Option<&str>,
    addr: SocketAddr,
    timeout: Duration,
) -> Option<Confirmation> {
    let service = service?;
    let request = request(service)?;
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
    const ADB_ANSWER: &[u8] = b"CNXN\0\0\0\x01\0\x10\0\0\x08\0\0\0\0\0\0\0\xbc\xb1\xa7\xb1device::";
    const ADB_AUTH: &[u8] = b"AUTH\x01\0\0\0\0\0\0\0\x14\0\0\0\0\0\0\0\xbe\xaa\xab\xb7";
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
        let cases: [Case; 11] = [
            ("rdp", RDP_CONFIRM, None, None),
            ("smb", b"\0\0\x01\x04\xfeSMB\x40\0", None, None),
            ("netbios-ssn", b"\x83\0\0\x01\x82", None, None),
            ("mqtt", b"\x20\x02\0\x01", None, None),
            ("adb", ADB_ANSWER, None, None),
            ("adb", ADB_AUTH, None, None),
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
            ("smb", b"\xfeSMB without a session header"),
            ("netbios-ssn", b"\x82\x01\x02\x03\x04"),
            ("mqtt", b"\x15\x03\x01\0\x02\x02\x28"),
            ("adb", b"CNXN but nothing like a message header"),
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
        for name in [None, Some("ssh"), Some("mysql")] {
            assert_eq!(confirm(name, addr, Duration::from_secs(1)).await, None);
        }
    }

    /// Every service that a security rule recognizes by its port alone is
    /// either asked here or introduces itself. Otherwise its findings would
    /// be played down as guesses although nobody asked.
    #[tokio::test]
    async fn services_with_port_rules_can_be_confirmed() {
        const SPEAK_FIRST: [&str; 3] = ["telnet", "vnc", "mysql"];
        const HTTP: [&str; 3] = ["docker", "elasticsearch", "couchdb"];
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../../data/security_rules.json")).unwrap();
        fn ports(when: &serde_json::Value, out: &mut Vec<u16>) {
            match when {
                serde_json::Value::Object(map) => {
                    for (key, value) in map {
                        match value.as_array() {
                            Some(list) if key == "port" => {
                                out.extend(list.iter().map(|p| p.as_u64().unwrap() as u16));
                            }
                            _ => ports(value, out),
                        }
                    }
                }
                serde_json::Value::Array(list) => list.iter().for_each(|v| ports(v, out)),
                _ => {}
            }
        }
        let mut found = Vec::new();
        ports(&json, &mut found);
        assert!(found.contains(&5555));
        for port in found {
            let name = crate::portscan::RULES.hint(port).unwrap_or("");
            let known = SPEAK_FIRST.contains(&name) || HTTP.contains(&name);
            assert!(known || request(name).is_some(), "port {port} ({name})");
        }
    }

    #[test]
    fn messages_have_consistent_lengths() {
        let smb = smb2_request();
        assert_eq!(smb.len(), 4 + 64 + 36 + 2 * SMB2_DIALECTS.len());
        assert_eq!(usize::from(smb[3]), smb.len() - 4);
        let netbios = netbios_request();
        assert_eq!((usize::from(netbios[3]), netbios.len()), (68, 72));
        assert_eq!(usize::from(MQTT_REQUEST[1]), MQTT_REQUEST.len() - 2);
        let adb = adb_request();
        assert!(is_adb_answer(&adb));
        assert_eq!(usize::from(adb[12]), adb.len() - 24);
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
