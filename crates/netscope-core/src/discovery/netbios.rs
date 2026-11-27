//! NetBIOS node status (NBSTAT, RFC 1002 §4.2.17): ask one host for its
//! NetBIOS names and MAC address over UDP 137. Windows PCs and Samba servers
//! answer; it is a single read-only query per host.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;

use super::sources::SourceRecord;

pub const NETBIOS_PORT: u16 = 137;

/// Result of a node status query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    /// Computer name (unique name with suffix 0x00).
    pub name: Option<String>,
    /// Workgroup/domain (group name with suffix 0x00).
    pub workgroup: Option<String>,
    /// "Unit ID" – the MAC address reported by the host.
    pub mac: Option<String>,
}

/// Build an NBSTAT request for the wildcard name `*`.
pub fn build_request(transaction_id: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(50);
    packet.extend_from_slice(&transaction_id.to_be_bytes());
    packet.extend_from_slice(&[0x00, 0x00]); // flags: query
    packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // 1 question
    // First-level encoded name "*" padded with zero bytes to 16 bytes.
    let mut raw = [0u8; 16];
    raw[0] = b'*';
    packet.push(32);
    for byte in raw {
        packet.push(b'A' + (byte >> 4));
        packet.push(b'A' + (byte & 0x0f));
    }
    packet.push(0x00);
    packet.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // type NBSTAT, class IN
    packet
}

/// Parse an NBSTAT response; `None` when malformed or not a response to
/// `transaction_id`.
pub fn parse_response(data: &[u8], transaction_id: u16) -> Option<NodeStatus> {
    if data.len() < 12 || u16::from_be_bytes([data[0], data[1]]) != transaction_id {
        return None;
    }
    if data[2] & 0x80 == 0 {
        return None; // not a response
    }
    let mut pos = 12;
    // Answer name: a compression pointer or a sequence of labels.
    if *data.get(pos)? & 0xc0 == 0xc0 {
        pos += 2;
    } else {
        loop {
            let len = usize::from(*data.get(pos)?);
            pos += 1;
            if len == 0 {
                break;
            }
            pos += len;
        }
    }
    let rr_type = u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]);
    if rr_type != 0x0021 {
        return None;
    }
    pos += 10; // type, class, ttl, rdlength
    let count = usize::from(*data.get(pos)?);
    pos += 1;

    let mut status = NodeStatus {
        name: None,
        workgroup: None,
        mac: None,
    };
    for _ in 0..count {
        let entry = data.get(pos..pos + 18)?;
        pos += 18;
        let name = String::from_utf8_lossy(&entry[..15]).trim_end().to_string();
        let suffix = entry[15];
        let is_group = entry[16] & 0x80 != 0;
        if suffix != 0x00 || name.is_empty() {
            continue;
        }
        if is_group {
            status.workgroup.get_or_insert(name);
        } else {
            status.name.get_or_insert(name);
        }
    }
    if let Some(mac) = data.get(pos..pos + 6) {
        let text = mac
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        status.mac = super::host::normalize_mac(&text);
    }
    Some(status)
}

/// Query `addr` (normally `ip:137`) and wait up to `timeout`.
pub async fn query(addr: SocketAddr, timeout: Duration) -> Option<NodeStatus> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let transaction_id = (std::process::id() as u16) ^ addr.port();
    socket
        .send_to(&build_request(transaction_id), addr)
        .await
        .ok()?;
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let (len, from) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        if from.ip() != addr.ip() {
            continue;
        }
        if let Some(status) = parse_response(&buf[..len], transaction_id) {
            return Some(status);
        }
    }
}

/// Query one host and convert the answer to a [`SourceRecord`].
pub async fn lookup(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<SourceRecord> {
    let status = query(SocketAddr::new(IpAddr::V4(ip), port), timeout).await?;
    let name = status.name?;
    Some(SourceRecord {
        ip: Some(ip),
        names: vec![name],
        services: Vec::new(),
        mac: status.mac,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build a node status response like Windows sends.
    pub(crate) fn sample_response(transaction_id: u16, mac: [u8; 6]) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&transaction_id.to_be_bytes());
        r.extend_from_slice(&[0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
        r.push(32);
        r.extend_from_slice(b"CK");
        r.extend_from_slice(&[b'A'; 30]);
        r.push(0);
        r.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]);
        let names: [(&str, u8, u8); 3] = [
            ("DESKTOP-ABC", 0x00, 0x04),
            ("WORKGROUP", 0x00, 0x84),
            ("DESKTOP-ABC", 0x20, 0x04),
        ];
        let rdlen = 1 + names.len() * 18 + 6;
        r.extend_from_slice(&(rdlen as u16).to_be_bytes());
        r.push(names.len() as u8);
        for (name, suffix, flags) in names {
            let mut field = [b' '; 15];
            field[..name.len()].copy_from_slice(name.as_bytes());
            r.extend_from_slice(&field);
            r.push(suffix);
            r.extend_from_slice(&[flags, 0x00]);
        }
        r.extend_from_slice(&mac);
        r
    }

    #[test]
    fn request_has_the_expected_layout() {
        let p = build_request(0x1234);
        assert_eq!(p.len(), 50);
        assert_eq!(&p[0..2], &[0x12, 0x34]);
        assert_eq!(p[12], 32);
        assert_eq!(&p[13..15], b"CK"); // '*' = 0x2A → 'C','K'
        assert_eq!(&p[46..50], &[0x00, 0x21, 0x00, 0x01]);
    }

    #[test]
    fn parses_names_workgroup_and_mac() {
        let data = sample_response(7, [0x6c, 0x4b, 0x90, 0x01, 0x02, 0x03]);
        let status = parse_response(&data, 7).unwrap();
        assert_eq!(status.name.as_deref(), Some("DESKTOP-ABC"));
        assert_eq!(status.workgroup.as_deref(), Some("WORKGROUP"));
        assert_eq!(status.mac.as_deref(), Some("6c:4b:90:01:02:03"));
    }

    #[test]
    fn rejects_wrong_transaction_and_garbage() {
        let data = sample_response(7, [0; 6]);
        assert!(parse_response(&data, 8).is_none());
        assert!(parse_response(&[1, 2, 3], 7).is_none());
        // Samba reports an all-zero MAC: no MAC, but still a name.
        assert_eq!(parse_response(&data, 7).unwrap().mac, None);
    }

    #[tokio::test]
    async fn queries_a_local_mock_responder() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 128];
            if let Ok((len, peer)) = server.recv_from(&mut buf).await {
                assert_eq!(len, 50);
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let _ = server
                    .send_to(&sample_response(id, [0x6c, 0x4b, 0x90, 9, 9, 9]), peer)
                    .await;
            }
        });
        let record = lookup(Ipv4Addr::LOCALHOST, port, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(record.names, vec!["DESKTOP-ABC".to_string()]);
        assert_eq!(record.mac.as_deref(), Some("6c:4b:90:09:09:09"));
    }

    #[tokio::test]
    async fn silent_host_times_out() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        assert!(
            lookup(Ipv4Addr::LOCALHOST, port, Duration::from_millis(200))
                .await
                .is_none()
        );
        drop(server);
    }
}
