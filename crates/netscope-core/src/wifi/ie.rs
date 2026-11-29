//! 802.11 information elements (IEs) from beacons / probe responses: the
//! raw bytes every OS hands out. Parsed here once for all platforms.
//!
//! Only reading – the same data any Wi-Fi client sees when it lists
//! networks. Malformed elements never panic (tests below).

use serde::{Deserialize, Serialize};
use specta::Type;

/// How a network is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum WifiSecurity {
    /// No encryption at all.
    Open,
    /// Opportunistic Wireless Encryption ("Enhanced Open"): encrypted, no password.
    Owe,
    /// WEP – broken since 2001.
    Wep,
    /// WPA (first generation, usually TKIP).
    Wpa,
    /// WPA and WPA2 side by side (mixed mode).
    WpaWpa2,
    Wpa2,
    /// WPA2 and WPA3 transition mode.
    Wpa2Wpa3,
    Wpa3,
    Unknown,
}

/// Everything read from the IEs of one access point.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IeSummary {
    pub ssid: Option<Vec<u8>>,
    /// Channel from the DS parameter set (2.4 GHz beacons).
    pub ds_channel: Option<u16>,
    pub rsn: Option<CipherInfo>,
    pub wpa: Option<CipherInfo>,
    /// WPS is advertised (PIN method has known weaknesses).
    pub wps: bool,
    pub ht: bool,
    pub vht: bool,
    pub he: bool,
    pub eht: bool,
}

/// Ciphers and key management of an RSN or WPA element.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CipherInfo {
    pub group: Option<Cipher>,
    pub pairwise: Vec<Cipher>,
    pub akm: Vec<Akm>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum Cipher {
    Wep,
    Tkip,
    Ccmp,
    Gcmp,
    Other,
}

/// Authentication and key management.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Akm {
    /// 802.1X / EAP (enterprise).
    Ieee8021x,
    Psk,
    Sae,
    /// 802.1X Suite B 192-bit (WPA3-Enterprise 192).
    SuiteB,
    Owe,
    Other,
}

const IE_SSID: u8 = 0;
const IE_DS_PARAMS: u8 = 3;
const IE_HT_CAPS: u8 = 45;
const IE_RSN: u8 = 48;
const IE_VHT_CAPS: u8 = 191;
const IE_VENDOR: u8 = 221;
const IE_EXTENSION: u8 = 255;
const EXT_HE_CAPS: u8 = 35;
const EXT_EHT_CAPS: u8 = 108;
const OUI_IEEE: [u8; 3] = [0x00, 0x0f, 0xac];
const OUI_MICROSOFT: [u8; 3] = [0x00, 0x50, 0xf2];

/// Walk the TLV list of IEs.
fn elements(data: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = data;
    std::iter::from_fn(move || {
        let (&id, after) = rest.split_first()?;
        let (&len, after) = after.split_first()?;
        let body = after.get(..usize::from(len))?;
        rest = after.get(usize::from(len)..)?;
        Some((id, body))
    })
}

pub fn parse(data: &[u8]) -> IeSummary {
    let mut out = IeSummary::default();
    for (id, body) in elements(data) {
        match id {
            IE_SSID => out.ssid = Some(body.to_vec()),
            IE_DS_PARAMS => out.ds_channel = body.first().map(|c| u16::from(*c)),
            IE_HT_CAPS => out.ht = true,
            IE_VHT_CAPS => out.vht = true,
            IE_RSN => out.rsn = parse_suites(body.get(2..).unwrap_or_default(), OUI_IEEE),
            IE_VENDOR => match body {
                [0x00, 0x50, 0xf2, 1, rest @ ..] => {
                    out.wpa = parse_suites(rest.get(2..).unwrap_or_default(), OUI_MICROSOFT);
                }
                [0x00, 0x50, 0xf2, 4, ..] => out.wps = true,
                _ => {}
            },
            IE_EXTENSION => match body.first() {
                Some(&EXT_HE_CAPS) => out.he = true,
                Some(&EXT_EHT_CAPS) => out.eht = true,
                _ => {}
            },
            _ => {}
        }
    }
    out
}

/// Group cipher, pairwise list and AKM list (after the 2-byte version).
fn parse_suites(data: &[u8], oui: [u8; 3]) -> Option<CipherInfo> {
    let mut info = CipherInfo::default();
    let suite = |s: &[u8]| -> Option<(bool, u8)> { Some((s.get(..3)? == oui, *s.get(3)?)) };
    let Some(group) = data.get(..4) else {
        // Only a version: defaults (CCMP / 802.1X for RSN) – treat as unknown.
        return Some(info);
    };
    info.group = suite(group).map(|(ours, t)| cipher(ours, t));
    let mut pos = 4;
    let count = |pos: usize| -> Option<usize> {
        Some(usize::from(u16::from_le_bytes(
            data.get(pos..pos + 2)?.try_into().ok()?,
        )))
    };
    if let Some(n) = count(pos) {
        pos += 2;
        for _ in 0..n {
            let Some(s) = data.get(pos..pos + 4).and_then(suite) else {
                return Some(info);
            };
            info.pairwise.push(cipher(s.0, s.1));
            pos += 4;
        }
    }
    if let Some(n) = count(pos) {
        pos += 2;
        for _ in 0..n {
            let Some(s) = data.get(pos..pos + 4).and_then(suite) else {
                return Some(info);
            };
            info.akm.push(akm(s.0, s.1));
            pos += 4;
        }
    }
    Some(info)
}

fn cipher(ours: bool, kind: u8) -> Cipher {
    match (ours, kind) {
        (true, 1 | 5) => Cipher::Wep,
        (true, 2) => Cipher::Tkip,
        (true, 4 | 10) => Cipher::Ccmp,
        (true, 8 | 9) => Cipher::Gcmp,
        _ => Cipher::Other,
    }
}

fn akm(ours: bool, kind: u8) -> Akm {
    match (ours, kind) {
        (true, 1 | 3 | 5) => Akm::Ieee8021x,
        (true, 2 | 4 | 6) => Akm::Psk,
        (true, 8 | 9 | 24 | 25) => Akm::Sae,
        (true, 11..=13) => Akm::SuiteB,
        (true, 18) => Akm::Owe,
        _ => Akm::Other,
    }
}

impl IeSummary {
    /// Overall security. `privacy` is the "Privacy" bit of the capability
    /// field: set without RSN/WPA elements it means WEP.
    pub fn security(&self, privacy: bool) -> WifiSecurity {
        if let Some(rsn) = &self.rsn {
            let has = |a: Akm| rsn.akm.contains(&a);
            let sae = has(Akm::Sae) || has(Akm::SuiteB);
            let legacy = has(Akm::Psk) || has(Akm::Ieee8021x);
            if has(Akm::Owe) && !legacy && !sae {
                return WifiSecurity::Owe;
            }
            return match (sae, legacy, self.wpa.is_some()) {
                (true, false, _) => WifiSecurity::Wpa3,
                (true, true, _) => WifiSecurity::Wpa2Wpa3,
                (false, _, true) => WifiSecurity::WpaWpa2,
                (false, _, false) => WifiSecurity::Wpa2,
            };
        }
        if self.wpa.is_some() {
            return WifiSecurity::Wpa;
        }
        if privacy {
            WifiSecurity::Wep
        } else {
            WifiSecurity::Open
        }
    }

    /// 802.1X / EAP authentication (company networks).
    pub fn enterprise(&self) -> bool {
        [&self.rsn, &self.wpa].into_iter().flatten().any(|c| {
            c.akm
                .iter()
                .any(|a| matches!(a, Akm::Ieee8021x | Akm::SuiteB))
        })
    }

    /// Ciphers in use (pairwise of RSN and WPA), deduplicated.
    pub fn ciphers(&self) -> Vec<Cipher> {
        let mut out: Vec<Cipher> = Vec::new();
        for info in [&self.rsn, &self.wpa].into_iter().flatten() {
            for c in &info.pairwise {
                if !out.contains(c) {
                    out.push(*c);
                }
            }
        }
        out
    }

    /// Marketing generation: 7, 6 (6E on 6 GHz), 5, 4 or older (None).
    pub fn generation(&self, six_ghz: bool) -> Option<String> {
        let name = if self.eht {
            "Wi-Fi 7"
        } else if self.he && six_ghz {
            "Wi-Fi 6E"
        } else if self.he {
            "Wi-Fi 6"
        } else if self.vht {
            "Wi-Fi 5"
        } else if self.ht {
            "Wi-Fi 4"
        } else {
            return None;
        };
        Some(name.to_owned())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// RSN element body: version 1, group CCMP, pairwise list, AKM list.
    pub(crate) fn rsn(pairwise: &[u8], akms: &[u8]) -> Vec<u8> {
        let mut body = vec![1, 0, 0x00, 0x0f, 0xac, 4];
        body.extend_from_slice(&u16::try_from(pairwise.len()).unwrap().to_le_bytes());
        for p in pairwise {
            body.extend_from_slice(&[0x00, 0x0f, 0xac, *p]);
        }
        body.extend_from_slice(&u16::try_from(akms.len()).unwrap().to_le_bytes());
        for a in akms {
            body.extend_from_slice(&[0x00, 0x0f, 0xac, *a]);
        }
        body.extend_from_slice(&[0, 0]); // RSN capabilities
        element(48, &body)
    }

    pub(crate) fn element(id: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![id, u8::try_from(body.len()).unwrap()];
        out.extend_from_slice(body);
        out
    }

    fn wpa1() -> Vec<u8> {
        let body = [
            0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00,
            0x50, 0xf2, 2,
        ];
        element(221, &body)
    }

    fn ies(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn classifies_security() {
        let wpa2 = parse(&ies(&[element(0, b"home"), rsn(&[4], &[2])]));
        assert_eq!(wpa2.ssid.as_deref(), Some(&b"home"[..]));
        assert_eq!(wpa2.security(true), WifiSecurity::Wpa2);
        assert_eq!(wpa2.ciphers(), vec![Cipher::Ccmp]);
        assert!(!wpa2.enterprise());

        assert_eq!(parse(&rsn(&[4], &[8])).security(true), WifiSecurity::Wpa3);
        assert_eq!(
            parse(&rsn(&[4], &[2, 8])).security(true),
            WifiSecurity::Wpa2Wpa3
        );
        assert_eq!(parse(&rsn(&[4], &[18])).security(true), WifiSecurity::Owe);
        let mixed = parse(&ies(&[rsn(&[4, 2], &[2]), wpa1()]));
        assert_eq!(mixed.security(true), WifiSecurity::WpaWpa2);
        assert_eq!(mixed.ciphers(), vec![Cipher::Ccmp, Cipher::Tkip]);
        assert_eq!(parse(&wpa1()).security(true), WifiSecurity::Wpa);
        assert_eq!(parse(&[]).security(true), WifiSecurity::Wep);
        assert_eq!(parse(&[]).security(false), WifiSecurity::Open);
        assert!(parse(&rsn(&[4], &[1])).enterprise());
    }

    #[test]
    fn reads_wps_channel_and_generation() {
        let data = ies(&[
            element(3, &[11]),
            element(45, &[0; 26]),
            element(221, &[0x00, 0x50, 0xf2, 4, 0x10, 0x4a]),
            element(255, &[35, 0, 0]),
        ]);
        let s = parse(&data);
        assert_eq!(s.ds_channel, Some(11));
        assert!(s.wps);
        assert_eq!(s.generation(false).as_deref(), Some("Wi-Fi 6"));
        assert_eq!(s.generation(true).as_deref(), Some("Wi-Fi 6E"));
        assert_eq!(
            parse(&element(191, &[0; 12])).generation(false).as_deref(),
            Some("Wi-Fi 5")
        );
        assert_eq!(parse(&[]).generation(false), None);
    }

    #[test]
    fn malformed_elements_never_panic() {
        let good = ies(&[
            element(0, b"x"),
            rsn(&[4, 2], &[2, 8]),
            wpa1(),
            element(3, &[6]),
        ]);
        for len in 0..good.len() {
            let _ = parse(&good[..len]);
        }
        // Lying counts inside RSN.
        let _ = parse(&element(48, &[1, 0, 0, 0x0f, 0xac, 4, 0xff, 0xff, 0, 0x0f]));
        let _ = parse(&[48, 255, 1]);
        let noise: Vec<u8> = (0..300u16).map(|i| (i * 31 % 253) as u8).collect();
        let _ = parse(&noise);
    }
}
