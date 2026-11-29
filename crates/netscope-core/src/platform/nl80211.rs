//! Minimal generic-netlink / nl80211 messages for the Linux Wi-Fi scanner:
//! build the few requests NetScope sends and parse the replies.
//!
//! Pure byte handling, compiled and tested on every OS; only
//! `wifi_linux.rs` (Linux) talks to the kernel. Replies are parsed with
//! bounds checks everywhere – a malformed message is skipped, never a panic.

use crate::wifi::RawBss;

/// `NLMSG_ERROR`, `NLMSG_DONE`.
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
/// Generic netlink controller family id.
pub const GENL_ID_CTRL: u16 = 16;
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_DUMP: u16 = 0x300;

pub const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;

pub const NL80211_CMD_GET_INTERFACE: u8 = 5;
pub const NL80211_CMD_GET_SCAN: u8 = 32;
pub const NL80211_CMD_TRIGGER_SCAN: u8 = 33;
pub const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFNAME: u16 = 4;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_ATTR_BSS: u16 = 47;
const NL80211_BSS_BSSID: u16 = 1;
const NL80211_BSS_FREQUENCY: u16 = 2;
const NL80211_BSS_CAPABILITY: u16 = 5;
const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
const NL80211_BSS_SIGNAL_MBM: u16 = 7;
const NL80211_BSS_STATUS: u16 = 9;
/// `NL80211_IFTYPE_STATION`: a normal Wi-Fi client interface.
pub const NL80211_IFTYPE_STATION: u32 = 2;
/// `NL80211_BSS_STATUS_ASSOCIATED`.
const BSS_STATUS_ASSOCIATED: u32 = 1;
const CAP_PRIVACY: u16 = 0x0010;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NLMSG_HDR: usize = 16;
const GENL_HDR: usize = 4;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One netlink attribute (type, payload) to send.
pub fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
    let len = 4 + payload.len();
    let mut out = Vec::with_capacity(align4(len));
    out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align4(len), 0);
    out
}

/// A generic-netlink request: netlink header, genl header, attributes.
pub fn request(family: u16, flags: u16, seq: u32, cmd: u8, attrs: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = attrs.concat();
    let len = NLMSG_HDR + GENL_HDR + body.len();
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_ne_bytes());
    out.extend_from_slice(&family.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // port id: the kernel fills it in
    out.extend_from_slice(&[cmd, 1, 0, 0]); // cmd, version, reserved
    out.extend_from_slice(&body);
    out
}

/// A received netlink message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Generic-netlink payload (after the genl header).
    Data { seq: u32, attrs: Vec<u8> },
    /// End of a dump.
    Done { seq: u32 },
    /// Error (negative errno) or 0 for an ACK.
    Error { seq: u32, code: i32 },
}

/// Split a receive buffer into messages.
pub fn messages(buf: &[u8]) -> Vec<Message> {
    let mut out = Vec::new();
    let mut rest = buf;
    while rest.len() >= NLMSG_HDR {
        let Some(len) = read_u32(rest, 0).map(|l| l as usize) else {
            break;
        };
        if len < NLMSG_HDR || len > rest.len() {
            break;
        }
        let kind = read_u16(rest, 4).unwrap_or(0);
        let seq = read_u32(rest, 8).unwrap_or(0);
        let body = &rest[NLMSG_HDR..len];
        out.push(match kind {
            NLMSG_DONE => Message::Done { seq },
            NLMSG_ERROR => Message::Error {
                seq,
                code: body
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .map_or(-1, i32::from_ne_bytes),
            },
            _ => Message::Data {
                seq,
                attrs: body.get(GENL_HDR..).unwrap_or_default().to_vec(),
            },
        });
        rest = rest.get(align4(len)..).unwrap_or_default();
    }
    out
}

/// Attributes of a message or nested attribute: (type, payload).
pub fn attributes(data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut rest = data;
    while rest.len() >= 4 {
        let len = usize::from(read_u16(rest, 0).unwrap_or(0));
        if len < 4 || len > rest.len() {
            break;
        }
        let kind = read_u16(rest, 2).unwrap_or(0) & NLA_TYPE_MASK;
        out.push((kind, &rest[4..len]));
        rest = rest.get(align4(len)..).unwrap_or_default();
    }
    out
}

fn find<'a>(attrs: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
}

fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

/// Family id from a CTRL_CMD_GETFAMILY reply.
pub fn family_id(attrs: &[u8]) -> Option<u16> {
    read_u16(find(&attributes(attrs), CTRL_ATTR_FAMILY_ID)?, 0)
}

/// A Wi-Fi interface from a GET_INTERFACE reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub index: u32,
    pub name: String,
    pub kind: u32,
}

pub fn interface(attrs: &[u8]) -> Option<Interface> {
    let list = attributes(attrs);
    let name = find(&list, NL80211_ATTR_IFNAME)?;
    let name = name.split(|b| *b == 0).next().unwrap_or_default();
    Some(Interface {
        index: read_u32(find(&list, NL80211_ATTR_IFINDEX)?, 0)?,
        name: String::from_utf8_lossy(name).into_owned(),
        kind: find(&list, NL80211_ATTR_IFTYPE)
            .and_then(|v| read_u32(v, 0))
            .unwrap_or(0),
    })
}

/// One access point from a GET_SCAN reply, and whether we are associated.
pub fn bss(attrs: &[u8]) -> Option<(RawBss, bool)> {
    let outer = attributes(attrs);
    let nested = attributes(find(&outer, NL80211_ATTR_BSS)?);
    let bssid: [u8; 6] = find(&nested, NL80211_BSS_BSSID)?
        .get(..6)?
        .try_into()
        .ok()?;
    let ies = find(&nested, NL80211_BSS_INFORMATION_ELEMENTS).unwrap_or_default();
    let ssid = crate::wifi::ie::parse(ies).ssid.unwrap_or_default();
    let signal_mbm = find(&nested, NL80211_BSS_SIGNAL_MBM)
        .and_then(|v| read_u32(v, 0))
        .map_or(-10_000, |v| v as i32);
    let raw = RawBss {
        ssid,
        bssid,
        frequency_mhz: find(&nested, NL80211_BSS_FREQUENCY)
            .and_then(|v| read_u32(v, 0))
            .unwrap_or(0),
        rssi_dbm: signal_mbm / 100,
        privacy: find(&nested, NL80211_BSS_CAPABILITY)
            .and_then(|v| read_u16(v, 0))
            .is_some_and(|c| c & CAP_PRIVACY != 0),
        ies: ies.to_vec(),
    };
    let associated = find(&nested, NL80211_BSS_STATUS).and_then(|v| read_u32(v, 0))
        == Some(BSS_STATUS_ASSOCIATED);
    Some((raw, associated))
}

/// The NUL-terminated family name attribute for CTRL_CMD_GETFAMILY.
pub fn family_name_attr(name: &str) -> Vec<u8> {
    let mut payload = name.as_bytes().to_vec();
    payload.push(0);
    attr(CTRL_ATTR_FAMILY_NAME, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wifi::ie::tests::{element, rsn};

    /// A reply message as the kernel would send it.
    fn reply(kind: u16, seq: u32, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut msg = request(kind, 0, seq, 0, attrs);
        let len = msg.len();
        msg.resize(align4(len), 0);
        msg
    }

    fn nested_bss(bssid: [u8; 6], freq: u32, mbm: i32, status: Option<u32>, ies: &[u8]) -> Vec<u8> {
        let mut inner = vec![
            attr(NL80211_BSS_BSSID, &bssid),
            attr(NL80211_BSS_FREQUENCY, &freq.to_ne_bytes()),
            attr(NL80211_BSS_CAPABILITY, &0x0411u16.to_ne_bytes()),
            attr(NL80211_BSS_INFORMATION_ELEMENTS, ies),
            attr(NL80211_BSS_SIGNAL_MBM, &mbm.to_ne_bytes()),
        ];
        if let Some(s) = status {
            inner.push(attr(NL80211_BSS_STATUS, &s.to_ne_bytes()));
        }
        // Nested flag set as the kernel does.
        attr(NL80211_ATTR_BSS | 0x8000, &inner.concat())
    }

    #[test]
    fn builds_a_family_request() {
        let msg = request(
            GENL_ID_CTRL,
            NLM_F_REQUEST,
            7,
            CTRL_CMD_GETFAMILY,
            &[family_name_attr("nl80211")],
        );
        assert_eq!(read_u32(&msg, 0), Some(msg.len() as u32));
        assert_eq!(read_u16(&msg, 4), Some(GENL_ID_CTRL));
        assert_eq!(read_u32(&msg, 8), Some(7));
        assert_eq!(msg[16], CTRL_CMD_GETFAMILY);
        let attrs = attributes(&msg[20..]);
        assert_eq!(attrs, vec![(CTRL_ATTR_FAMILY_NAME, &b"nl80211\0"[..])]);
    }

    #[test]
    fn parses_family_interface_and_scan_replies() {
        let mut buf = reply(
            GENL_ID_CTRL,
            1,
            &[attr(CTRL_ATTR_FAMILY_ID, &28u16.to_ne_bytes())],
        );
        buf.extend(reply(
            28,
            2,
            &[
                attr(NL80211_ATTR_IFINDEX, &3u32.to_ne_bytes()),
                attr(NL80211_ATTR_IFNAME, b"wlan0\0"),
                attr(NL80211_ATTR_IFTYPE, &NL80211_IFTYPE_STATION.to_ne_bytes()),
            ],
        ));
        let ies = [element(0, b"home"), rsn(&[4], &[2])].concat();
        buf.extend(reply(
            28,
            3,
            &[nested_bss([2, 0, 0, 0, 0, 9], 5180, -4_700, Some(1), &ies)],
        ));
        buf.extend(reply(NLMSG_DONE, 3, &[]));

        let msgs = messages(&buf);
        assert_eq!(msgs.len(), 4);
        let Message::Data { attrs, .. } = &msgs[0] else {
            panic!()
        };
        assert_eq!(family_id(attrs), Some(28));
        let Message::Data { attrs, .. } = &msgs[1] else {
            panic!()
        };
        assert_eq!(
            interface(attrs),
            Some(Interface {
                index: 3,
                name: "wlan0".into(),
                kind: NL80211_IFTYPE_STATION
            })
        );
        let Message::Data { attrs, .. } = &msgs[2] else {
            panic!()
        };
        let (raw, associated) = bss(attrs).unwrap();
        assert!(associated);
        assert_eq!(raw.ssid, b"home");
        assert_eq!(raw.bssid, [2, 0, 0, 0, 0, 9]);
        assert_eq!(raw.frequency_mhz, 5180);
        assert_eq!(raw.rssi_dbm, -47);
        assert!(raw.privacy);
        assert_eq!(msgs[3], Message::Done { seq: 3 });
    }

    #[test]
    fn error_messages_carry_the_errno() {
        let mut msg = reply(NLMSG_ERROR, 5, &[]);
        msg.truncate(NLMSG_HDR);
        msg.extend_from_slice(&(-1i32).to_ne_bytes());
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(messages(&msg), vec![Message::Error { seq: 5, code: -1 }]);
    }

    #[test]
    fn malformed_buffers_never_panic() {
        let ies = [element(0, b"x"), rsn(&[4], &[2])].concat();
        let good = reply(28, 1, &[nested_bss([1; 6], 2412, -6000, None, &ies)]);
        for len in 0..good.len() {
            for m in messages(&good[..len]) {
                if let Message::Data { attrs, .. } = m {
                    let _ = bss(&attrs);
                    let _ = interface(&attrs);
                }
            }
            let _ = bss(&good[..len]);
            let _ = attributes(&good[..len]);
        }
        let mut lying = good.clone();
        lying[0..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(messages(&lying).is_empty());
    }
}
