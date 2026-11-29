//! Wi-Fi analysis: nearby networks, channels, signal and security.
//!
//! Passive only: NetScope reads the list of networks the operating system
//! already sees (optionally asking it for a fresh scan, as the Wi-Fi menu
//! of the OS does). It never connects to a network or tries passwords.
//!
//! Platform code (in `platform/`) only collects raw BSS entries – SSID,
//! BSSID, frequency, RSSI, the privacy bit and the information elements –
//! and [`network_from_raw`] turns them into [`WifiNetwork`] the same way on
//! every OS.

pub mod advice;
pub mod channel;
pub mod ie;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use specta::Type;
use thiserror::Error;

pub use advice::{ChannelUsage, WifiAdvice, WifiAdviceCode};
pub use channel::WifiBand;
pub use ie::{Cipher, WifiSecurity};

/// One access point (BSS) as seen by this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct WifiNetwork {
    /// `None` for a hidden network.
    pub ssid: Option<String>,
    /// MAC address of the access point radio.
    pub bssid: String,
    pub band: Option<WifiBand>,
    pub channel: Option<u16>,
    pub frequency_mhz: u32,
    pub rssi_dbm: i32,
    /// 0–100 % derived from the RSSI.
    pub signal_percent: u8,
    pub security: WifiSecurity,
    /// 802.1X / EAP (company network).
    pub enterprise: bool,
    pub ciphers: Vec<Cipher>,
    /// WPS advertised.
    pub wps: bool,
    /// "Wi-Fi 4" … "Wi-Fi 7", `None` for older or unknown.
    pub generation: Option<String>,
    /// This computer is connected to exactly this access point.
    pub connected: bool,
}

/// The current connection of a Wi-Fi adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct WifiConnection {
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub signal_percent: Option<u8>,
    /// Link speed in Mbit/s, when the OS reports it.
    pub rx_rate_mbps: Option<u32>,
    pub tx_rate_mbps: Option<u32>,
}

/// A Wi-Fi adapter of this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct WifiAdapter {
    pub name: String,
    pub connection: Option<WifiConnection>,
}

/// Result of one Wi-Fi scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct WifiScan {
    pub adapters: Vec<WifiAdapter>,
    /// Strongest first.
    pub networks: Vec<WifiNetwork>,
    /// The OS was asked for a fresh scan (otherwise its cached list).
    pub refreshed: bool,
    /// Advice for the connected network(s), most severe first.
    pub advice: Vec<WifiAdvice>,
    /// Networks per channel.
    pub channels: Vec<ChannelUsage>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WifiError {
    #[error("this computer has no Wi-Fi adapter")]
    NoAdapter,
    /// Windows WLAN AutoConfig service stopped, NetworkManager missing, …
    #[error("the Wi-Fi service of the operating system is not running")]
    ServiceUnavailable,
    /// Windows 11 24H2+ and macOS need the location permission to list
    /// networks (SSIDs and BSSIDs reveal where you are).
    #[error("the operating system requires the location permission to list Wi-Fi networks")]
    LocationDenied,
    #[error("Wi-Fi analysis is not supported on this system yet")]
    Unsupported,
    #[error("Wi-Fi query failed: {0}")]
    Os(String),
}

impl WifiError {
    pub fn code(&self) -> &'static str {
        match self {
            WifiError::NoAdapter => "wifi.no_adapter",
            WifiError::ServiceUnavailable => "wifi.service_unavailable",
            WifiError::LocationDenied => "wifi.location_denied",
            WifiError::Unsupported => "wifi.unsupported",
            WifiError::Os(_) => "wifi.os_error",
        }
    }
}

/// What a platform reports for one access point.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawBss {
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub frequency_mhz: u32,
    pub rssi_dbm: i32,
    /// "Privacy" bit of the capability field.
    pub privacy: bool,
    /// Information elements of the beacon / probe response.
    pub ies: Vec<u8>,
}

/// What a platform reports for one adapter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawAdapter {
    pub name: String,
    pub connected_ssid: Option<Vec<u8>>,
    pub connected_bssid: Option<[u8; 6]>,
    pub signal_percent: Option<u8>,
    pub rx_rate_mbps: Option<u32>,
    pub tx_rate_mbps: Option<u32>,
    pub networks: Vec<RawBss>,
}

/// Lists networks. Implementations are **blocking**; use [`scan`].
pub trait WifiScanner: Send + Sync + 'static {
    /// `refresh` asks the OS for a new scan first (takes a few seconds).
    fn scan_blocking(&self, refresh: bool) -> Result<Vec<RawAdapter>, WifiError>;
}

/// Scan on the blocking thread pool and build the result.
pub async fn scan(scanner: Arc<dyn WifiScanner>, refresh: bool) -> Result<WifiScan, WifiError> {
    let adapters = tokio::task::spawn_blocking(move || scanner.scan_blocking(refresh))
        .await
        .map_err(|e| WifiError::Os(e.to_string()))??;
    Ok(build_scan(adapters, refresh))
}

/// Turn raw platform data into the result (pure, tested).
pub fn build_scan(adapters: Vec<RawAdapter>, refreshed: bool) -> WifiScan {
    let connected: Vec<[u8; 6]> = adapters.iter().filter_map(|a| a.connected_bssid).collect();
    let mut networks: Vec<WifiNetwork> = Vec::new();
    for raw in adapters.iter().flat_map(|a| &a.networks) {
        let net = network_from_raw(raw, &connected);
        // Several adapters may see the same access point: keep the strongest.
        match networks.iter_mut().find(|n| n.bssid == net.bssid) {
            Some(existing) if existing.rssi_dbm >= net.rssi_dbm => {}
            Some(existing) => *existing = net,
            None => networks.push(net),
        }
    }
    networks.sort_by(|a, b| {
        b.rssi_dbm
            .cmp(&a.rssi_dbm)
            .then_with(|| a.bssid.cmp(&b.bssid))
    });
    let adapters: Vec<WifiAdapter> = adapters
        .into_iter()
        .map(|a| {
            let connection =
                (a.connected_ssid.is_some() || a.connected_bssid.is_some()).then(|| {
                    WifiConnection {
                        ssid: a.connected_ssid.as_deref().and_then(ssid_text),
                        bssid: a.connected_bssid.map(|b| mac_text(&b)),
                        signal_percent: a.signal_percent,
                        rx_rate_mbps: a.rx_rate_mbps,
                        tx_rate_mbps: a.tx_rate_mbps,
                    }
                });
            WifiAdapter {
                name: a.name,
                connection,
            }
        })
        .collect();
    WifiScan {
        advice: advice::advise(&adapters, &networks),
        channels: advice::channel_usage(&networks),
        adapters,
        networks,
        refreshed,
    }
}

/// One network from raw data; `connected` lists BSSIDs this computer uses.
pub fn network_from_raw(raw: &RawBss, connected: &[[u8; 6]]) -> WifiNetwork {
    let ies = ie::parse(&raw.ies);
    let by_freq = channel::channel_of(raw.frequency_mhz);
    let band = by_freq.map(|(b, _)| b);
    let channel = by_freq.map(|(_, c)| c).or(ies.ds_channel);
    let ssid = ssid_text(&raw.ssid).or_else(|| ies.ssid.as_deref().and_then(ssid_text));
    WifiNetwork {
        ssid,
        bssid: mac_text(&raw.bssid),
        band,
        channel,
        frequency_mhz: raw.frequency_mhz,
        rssi_dbm: raw.rssi_dbm,
        signal_percent: channel::quality_from_dbm(raw.rssi_dbm),
        security: ies.security(raw.privacy),
        enterprise: ies.enterprise(),
        ciphers: ies.ciphers(),
        wps: ies.wps,
        generation: ies.generation(band == Some(WifiBand::Band6)),
        connected: connected.contains(&raw.bssid),
    }
}

/// SSID bytes as text; empty or all-zero (hidden network) → `None`.
pub fn ssid_text(bytes: &[u8]) -> Option<String> {
    if bytes.iter().all(|b| *b == 0) {
        return None;
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// Parse a BSSID like `aa:bb:cc:dd:ee:ff`; single-digit parts (`0:1e:…`,
/// as macOS prints them) are accepted.
pub fn parse_bssid(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split(':');
    for byte in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn mac_text(mac: &[u8; 6]) -> String {
    crate::rawnet::MacAddr(*mac).to_string()
}

#[cfg(test)]
mod tests {
    use super::ie::tests::{element, rsn};
    use super::*;

    fn bss(ssid: &[u8], last: u8, freq: u32, rssi: i32, ies: Vec<u8>) -> RawBss {
        RawBss {
            ssid: ssid.to_vec(),
            bssid: [2, 0, 0, 0, 0, last],
            frequency_mhz: freq,
            rssi_dbm: rssi,
            privacy: true,
            ies,
        }
    }

    #[test]
    fn builds_networks_sorted_by_signal() {
        let adapter = RawAdapter {
            name: "Wi-Fi".into(),
            connected_ssid: Some(b"home".to_vec()),
            connected_bssid: Some([2, 0, 0, 0, 0, 1]),
            signal_percent: Some(80),
            rx_rate_mbps: Some(866),
            tx_rate_mbps: Some(780),
            networks: vec![
                bss(b"neighbour", 2, 2437, -80, rsn(&[4], &[2])),
                bss(
                    b"home",
                    1,
                    5180,
                    -45,
                    [element(255, &[35]), rsn(&[4], &[2, 8])].concat(),
                ),
                bss(&[0; 8], 3, 2412, -60, vec![]),
            ],
        };
        let scan = build_scan(vec![adapter], true);
        assert!(scan.refreshed);
        let home = &scan.networks[0];
        assert_eq!(home.ssid.as_deref(), Some("home"));
        assert_eq!(home.bssid, "02:00:00:00:00:01");
        assert_eq!((home.band, home.channel), (Some(WifiBand::Band5), Some(36)));
        assert_eq!(home.security, WifiSecurity::Wpa2Wpa3);
        assert_eq!(home.generation.as_deref(), Some("Wi-Fi 6"));
        assert!(home.connected);
        assert_eq!(home.signal_percent, 100);

        let hidden = &scan.networks[1];
        assert_eq!(hidden.ssid, None);
        assert_eq!(hidden.security, WifiSecurity::Wep);
        assert_eq!(scan.networks[2].channel, Some(6));
        assert!(!scan.networks[2].connected);

        let conn = scan.adapters[0].connection.as_ref().unwrap();
        assert_eq!(conn.ssid.as_deref(), Some("home"));
        assert_eq!(conn.rx_rate_mbps, Some(866));
    }

    #[test]
    fn the_same_access_point_from_two_adapters_is_listed_once() {
        let a = RawAdapter {
            name: "a".into(),
            networks: vec![bss(b"x", 7, 2412, -70, vec![])],
            ..Default::default()
        };
        let b = RawAdapter {
            name: "b".into(),
            networks: vec![bss(b"x", 7, 2412, -50, vec![])],
            ..Default::default()
        };
        let scan = build_scan(vec![a, b], false);
        assert_eq!(scan.networks.len(), 1);
        assert_eq!(scan.networks[0].rssi_dbm, -50);
        assert!(scan.adapters.iter().all(|a| a.connection.is_none()));
    }

    #[test]
    fn parses_bssids_with_short_parts() {
        assert_eq!(
            parse_bssid("0:1e:c2:a:b:ff"),
            Some([0, 0x1e, 0xc2, 0x0a, 0x0b, 0xff])
        );
        assert_eq!(
            parse_bssid("aa:bb:cc:dd:ee:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(parse_bssid("aa:bb:cc:dd:ee"), None);
        assert_eq!(parse_bssid("aa:bb:cc:dd:ee:ff:00"), None);
        assert_eq!(parse_bssid("aa::cc:dd:ee:ff"), None);
        assert_eq!(parse_bssid("abc:bb:cc:dd:ee:ff"), None);
    }

    #[test]
    fn errors_have_stable_codes() {
        assert_eq!(WifiError::NoAdapter.code(), "wifi.no_adapter");
        assert_eq!(WifiError::LocationDenied.code(), "wifi.location_denied");
    }
}
