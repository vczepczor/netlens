//! SMBv1 detection: send one SMB1 `NEGOTIATE` request offering only the
//! classic `NT LM 0.12` dialect and see whether the server accepts it.
//!
//! This is the very first message every SMB1 client sends; no session is set
//! up, no credentials are sent and the connection is closed right after.

use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use specta::Type;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SMB1_MAGIC: [u8; 4] = [0xff, b'S', b'M', b'B'];
const SMB_COM_NEGOTIATE: u8 = 0x72;
const DIALECT: &[u8] = b"NT LM 0.12";
/// SMB1 header (32) + word count + first parameter word (dialect index).
const MIN_RESPONSE: usize = 32 + 1 + 2;
const MAX_RESPONSE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SmbInfo {
    /// The server accepted the SMB1 (`NT LM 0.12`) dialect.
    pub smb1: bool,
}

/// NetBIOS session message carrying an SMB1 NEGOTIATE request.
pub fn negotiate_request() -> Vec<u8> {
    let mut smb = Vec::with_capacity(64);
    smb.extend_from_slice(&SMB1_MAGIC);
    smb.push(SMB_COM_NEGOTIATE);
    smb.extend_from_slice(&[0; 4]); // status
    smb.push(0x18); // flags: case-insensitive paths, canonicalized names
    smb.extend_from_slice(&0xc853u16.to_le_bytes()); // flags2: unicode, NT status, long names
    smb.extend_from_slice(&[0; 2]); // PID high
    smb.extend_from_slice(&[0; 8]); // security features
    smb.extend_from_slice(&[0; 2]); // reserved
    smb.extend_from_slice(&0xffffu16.to_le_bytes()); // TID
    smb.extend_from_slice(&0xfeffu16.to_le_bytes()); // PID
    smb.extend_from_slice(&[0; 2]); // UID
    smb.extend_from_slice(&[0; 2]); // MID
    smb.push(0); // word count
    let byte_count = 1 + DIALECT.len() + 1;
    smb.extend_from_slice(&(byte_count as u16).to_le_bytes());
    smb.push(0x02); // dialect buffer format
    smb.extend_from_slice(DIALECT);
    smb.push(0);

    let mut out = vec![0x00]; // NetBIOS session message
    let len = u32::try_from(smb.len()).unwrap_or(0);
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.extend_from_slice(&smb);
    out
}

/// `Some(true)` = SMB1 accepted, `Some(false)` = answered but refused,
/// `None` = not (yet) a complete SMB1 answer.
pub fn parse_negotiate_response(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 4 || bytes[0] != 0x00 {
        return None;
    }
    let len = (usize::from(bytes[1]) << 16) | (usize::from(bytes[2]) << 8) | usize::from(bytes[3]);
    let smb = bytes.get(4..4 + len)?;
    if smb.len() < MIN_RESPONSE || smb[..4] != SMB1_MAGIC || smb[4] != SMB_COM_NEGOTIATE {
        // E.g. an SMB2 answer (`\xFESMB`) – not SMB1.
        return Some(false);
    }
    let status = u32::from_le_bytes([smb[5], smb[6], smb[7], smb[8]]);
    let word_count = smb[32];
    if status != 0 || word_count == 0 {
        return Some(false);
    }
    let dialect_index = u16::from_le_bytes([smb[33], smb[34]]);
    // 0xFFFF = "none of the offered dialects".
    Some(dialect_index != 0xffff)
}

/// Ask the server at `addr` whether it still speaks SMB1.
pub async fn probe(addr: SocketAddr, timeout: Duration) -> SmbInfo {
    let accepted = tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream.write_all(&negotiate_request()).await.ok()?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                // Closed / reset without an answer: typical when SMB1 is off.
                return Some(false);
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(result) = parse_negotiate_response(&buf) {
                return Some(result);
            }
            if buf.len() >= MAX_RESPONSE {
                return Some(false);
            }
        }
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(false);
    SmbInfo { smb1: accepted }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// SMB1 NEGOTIATE response with `status` and `dialect_index`.
    fn response(status: u32, dialect_index: u16) -> Vec<u8> {
        let mut smb = Vec::new();
        smb.extend_from_slice(&SMB1_MAGIC);
        smb.push(SMB_COM_NEGOTIATE);
        smb.extend_from_slice(&status.to_le_bytes());
        smb.extend_from_slice(&[0x98, 0x53, 0xc8]);
        smb.extend_from_slice(&[0; 20]);
        smb.push(17); // word count of an NT LM 0.12 response
        smb.extend_from_slice(&dialect_index.to_le_bytes());
        smb.extend_from_slice(&[0; 32]);
        let mut out = vec![0x00];
        out.extend_from_slice(&(smb.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&smb);
        out
    }

    async fn server(reply: Option<Vec<u8>>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let reply = reply.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    // Only answer a well-formed SMB1 negotiate.
                    let request = &buf[..n];
                    if request.len() > 8
                        && request[4..8] == SMB1_MAGIC
                        && request.windows(DIALECT.len()).any(|w| w == DIALECT)
                        && let Some(reply) = reply
                    {
                        // Send in two pieces to exercise buffering.
                        let _ = s.write_all(&reply[..10]).await;
                        let _ = s.write_all(&reply[10..]).await;
                    }
                });
            }
        });
        addr
    }

    const T: Duration = Duration::from_secs(3);

    #[test]
    fn request_is_well_formed() {
        let req = negotiate_request();
        let len = (usize::from(req[1]) << 16) | (usize::from(req[2]) << 8) | usize::from(req[3]);
        assert_eq!(len, req.len() - 4);
        assert_eq!(req[4..8], SMB1_MAGIC);
        assert_eq!(req[8], SMB_COM_NEGOTIATE);
        assert!(req.ends_with(b"\x02NT LM 0.12\x00"));
    }

    #[test]
    fn parses_responses() {
        assert_eq!(parse_negotiate_response(&response(0, 0)), Some(true));
        assert_eq!(parse_negotiate_response(&response(0, 0xffff)), Some(false));
        assert_eq!(
            parse_negotiate_response(&response(0xc000_0022, 0)),
            Some(false)
        );
        let full = response(0, 0);
        for cut in 0..full.len() {
            assert_eq!(parse_negotiate_response(&full[..cut]), None, "cut {cut}");
        }
        let mut smb2 = response(0, 0);
        smb2[4] = 0xfe;
        assert_eq!(parse_negotiate_response(&smb2), Some(false));
    }

    #[tokio::test]
    async fn detects_smb1() {
        let addr = server(Some(response(0, 0))).await;
        assert!(probe(addr, T).await.smb1);
    }

    #[tokio::test]
    async fn smb1_refused_or_connection_closed() {
        let refused = server(Some(response(0, 0xffff))).await;
        assert!(!probe(refused, T).await.smb1);
        let closed = server(None).await;
        assert!(!probe(closed, T).await.smb1);
    }
}
