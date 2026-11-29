//! Advice for the network this computer is connected to, and how crowded
//! the channels are. Pure functions over a scan result.
//!
//! Every piece of advice carries a severity and a confidence like security
//! findings: security comes straight from the access point's own beacon
//! (high confidence); channel suggestions depend on what this computer
//! happens to hear right now (medium).

use serde::{Deserialize, Serialize};
use specta::Type;

use super::channel::{NON_OVERLAPPING_2G, WifiBand, overlaps_2g};
use super::ie::{Cipher, WifiSecurity};
use super::{WifiAdapter, WifiNetwork};
use crate::portscan::rules::Confidence;
use crate::security::Severity;

/// Below this signal the connection is weak (dBm).
pub const WEAK_SIGNAL_DBM: i32 = -70;
/// From this many overlapping neighbours a 2.4 GHz channel counts as crowded.
pub const CROWDED_2G: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum WifiAdviceCode {
    /// No encryption: anyone nearby can read the traffic.
    OpenNetwork,
    /// WEP can be cracked in minutes.
    WepNetwork,
    /// WPA (TKIP) or WPA/WPA2 mixed mode still allowed.
    LegacyWpa,
    /// WPS advertised – the PIN method can be brute-forced on many routers.
    WpsEnabled,
    WeakSignal,
    /// Many neighbours on the same or overlapping 2.4 GHz channels.
    CrowdedChannel,
    /// 2.4 GHz channel other than 1, 6 or 11 overlaps two of them.
    OverlappingChannel,
    /// Connected on 2.4 GHz although the network also offers 5/6 GHz.
    FasterBandAvailable,
    /// Hidden SSID – no security benefit, devices reveal it anyway.
    HiddenNetwork,
}

/// One piece of advice; texts come from the UI translations by `code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct WifiAdvice {
    pub code: WifiAdviceCode,
    pub severity: Severity,
    pub confidence: Confidence,
    pub ssid: Option<String>,
    pub channel: Option<u16>,
    /// A better channel, for channel advice.
    pub suggested_channel: Option<u16>,
    /// Number of neighbours, for channel advice.
    pub count: Option<u32>,
}

/// Networks heard on one channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ChannelUsage {
    pub band: WifiBand,
    pub channel: u16,
    pub networks: u32,
    pub strongest_dbm: i32,
    /// This computer is connected on this channel.
    pub own: bool,
}

/// Count networks per channel, sorted by band and channel.
pub fn channel_usage(networks: &[WifiNetwork]) -> Vec<ChannelUsage> {
    let mut out: Vec<ChannelUsage> = Vec::new();
    for n in networks {
        let (Some(band), Some(channel)) = (n.band, n.channel) else {
            continue;
        };
        match out
            .iter_mut()
            .find(|u| u.band == band && u.channel == channel)
        {
            Some(u) => {
                u.networks += 1;
                u.strongest_dbm = u.strongest_dbm.max(n.rssi_dbm);
                u.own |= n.connected;
            }
            None => out.push(ChannelUsage {
                band,
                channel,
                networks: 1,
                strongest_dbm: n.rssi_dbm,
                own: n.connected,
            }),
        }
    }
    out.sort_by_key(|u| (u.band, u.channel));
    out
}

/// Interference on a 2.4 GHz channel from networks of *other* SSIDs:
/// overlapping neighbours weighted by how strong they are here.
fn interference_2g(channel: u16, networks: &[WifiNetwork], own_ssid: Option<&str>) -> f64 {
    networks
        .iter()
        .filter(|n| n.band == Some(WifiBand::Band2) && !n.connected)
        .filter(|n| own_ssid.is_none() || n.ssid.as_deref() != own_ssid)
        .filter(|n| n.channel.is_some_and(|c| overlaps_2g(c, channel)))
        // -90 dBm counts 0.5, -40 dBm counts 5.5.
        .map(|n| f64::from((n.rssi_dbm + 95).clamp(1, 60)) / 10.0)
        .sum()
}

/// Advice for every network this computer is connected to.
pub fn advise(adapters: &[WifiAdapter], networks: &[WifiNetwork]) -> Vec<WifiAdvice> {
    let mut out = Vec::new();
    for own in networks.iter().filter(|n| n.connected) {
        let ssid = own.ssid.clone().or_else(|| {
            adapters
                .iter()
                .filter_map(|a| a.connection.as_ref())
                .find(|c| c.bssid.as_deref() == Some(own.bssid.as_str()))
                .and_then(|c| c.ssid.clone())
        });
        let advice = |code, severity, confidence| WifiAdvice {
            code,
            severity,
            confidence,
            ssid: ssid.clone(),
            channel: own.channel,
            suggested_channel: None,
            count: None,
        };
        match own.security {
            WifiSecurity::Open => out.push(advice(
                WifiAdviceCode::OpenNetwork,
                Severity::High,
                Confidence::High,
            )),
            WifiSecurity::Wep => out.push(advice(
                WifiAdviceCode::WepNetwork,
                Severity::High,
                Confidence::High,
            )),
            WifiSecurity::Wpa | WifiSecurity::WpaWpa2 => {
                out.push(advice(
                    WifiAdviceCode::LegacyWpa,
                    Severity::Medium,
                    Confidence::High,
                ));
            }
            _ if own.ciphers.contains(&Cipher::Tkip) => {
                out.push(advice(
                    WifiAdviceCode::LegacyWpa,
                    Severity::Medium,
                    Confidence::High,
                ));
            }
            _ => {}
        }
        if own.wps {
            out.push(advice(
                WifiAdviceCode::WpsEnabled,
                Severity::Low,
                Confidence::Medium,
            ));
        }
        if own.rssi_dbm < WEAK_SIGNAL_DBM {
            out.push(advice(
                WifiAdviceCode::WeakSignal,
                Severity::Low,
                Confidence::High,
            ));
        }
        if own.ssid.is_none() && ssid.is_some() {
            out.push(advice(
                WifiAdviceCode::HiddenNetwork,
                Severity::Info,
                Confidence::High,
            ));
        }
        if own.band == Some(WifiBand::Band2) {
            let faster = networks.iter().any(|n| {
                n.ssid.is_some()
                    && n.ssid == ssid
                    && matches!(n.band, Some(WifiBand::Band5 | WifiBand::Band6))
            });
            if faster {
                out.push(advice(
                    WifiAdviceCode::FasterBandAvailable,
                    Severity::Info,
                    Confidence::Medium,
                ));
            }
            if let Some(channel) = own.channel {
                out.extend(channel_advice(channel, networks, ssid.as_deref(), &advice));
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.severity));
    out
}

fn channel_advice(
    channel: u16,
    networks: &[WifiNetwork],
    own_ssid: Option<&str>,
    advice: &dyn Fn(WifiAdviceCode, Severity, Confidence) -> WifiAdvice,
) -> Vec<WifiAdvice> {
    let neighbours = networks
        .iter()
        .filter(|n| {
            n.band == Some(WifiBand::Band2) && !n.connected && n.ssid.as_deref() != own_ssid
        })
        .filter(|n| n.channel.is_some_and(|c| overlaps_2g(c, channel)))
        .count();
    let best = NON_OVERLAPPING_2G
        .into_iter()
        .map(|c| (c, interference_2g(c, networks, own_ssid)))
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(c, _)| c);
    let mut out = Vec::new();
    if !NON_OVERLAPPING_2G.contains(&channel) {
        let mut a = advice(
            WifiAdviceCode::OverlappingChannel,
            Severity::Low,
            Confidence::High,
        );
        a.suggested_channel = best;
        out.push(a);
    }
    if neighbours >= CROWDED_2G && best.is_some_and(|b| b != channel) {
        let mut a = advice(
            WifiAdviceCode::CrowdedChannel,
            Severity::Info,
            Confidence::Medium,
        );
        a.suggested_channel = best;
        a.count = u32::try_from(neighbours).ok();
        out.push(a);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(ssid: &str, last: u8, band: WifiBand, channel: u16, rssi: i32) -> WifiNetwork {
        WifiNetwork {
            ssid: Some(ssid.to_owned()),
            bssid: format!("02:00:00:00:00:{last:02x}"),
            band: Some(band),
            channel: Some(channel),
            frequency_mhz: 0,
            rssi_dbm: rssi,
            signal_percent: 50,
            security: WifiSecurity::Wpa2,
            enterprise: false,
            ciphers: vec![Cipher::Ccmp],
            wps: false,
            generation: None,
            connected: false,
        }
    }

    fn own(mut n: WifiNetwork) -> WifiNetwork {
        n.connected = true;
        n
    }

    fn codes(advice: &[WifiAdvice]) -> Vec<WifiAdviceCode> {
        advice.iter().map(|a| a.code).collect()
    }

    #[test]
    fn a_good_network_gets_no_advice() {
        let nets = [
            own(net("home", 1, WifiBand::Band5, 36, -50)),
            net("other", 2, WifiBand::Band2, 6, -80),
        ];
        assert!(advise(&[], &nets).is_empty());
    }

    #[test]
    fn weak_security_comes_first() {
        let mut home = own(net("home", 1, WifiBand::Band5, 36, -75));
        home.security = WifiSecurity::Wep;
        home.wps = true;
        let advice = advise(&[], &[home]);
        assert_eq!(
            codes(&advice),
            [
                WifiAdviceCode::WepNetwork,
                WifiAdviceCode::WpsEnabled,
                WifiAdviceCode::WeakSignal
            ]
        );
        assert_eq!(advice[0].severity, Severity::High);
        assert_eq!(advice[0].ssid.as_deref(), Some("home"));

        let mut tkip = own(net("home", 1, WifiBand::Band5, 36, -50));
        tkip.ciphers = vec![Cipher::Tkip];
        assert_eq!(codes(&advise(&[], &[tkip])), [WifiAdviceCode::LegacyWpa]);
    }

    #[test]
    fn suggests_a_quieter_2g_channel() {
        let nets = [
            own(net("home", 1, WifiBand::Band2, 6, -50)),
            net("a", 2, WifiBand::Band2, 6, -45),
            net("b", 3, WifiBand::Band2, 7, -60),
            net("c", 4, WifiBand::Band2, 4, -55),
            net("d", 5, WifiBand::Band2, 1, -85),
            net("home", 6, WifiBand::Band5, 44, -60),
        ];
        let advice = advise(&[], &nets);
        assert_eq!(
            codes(&advice),
            [
                WifiAdviceCode::FasterBandAvailable,
                WifiAdviceCode::CrowdedChannel
            ]
        );
        let crowded = &advice[1];
        assert_eq!(crowded.suggested_channel, Some(11));
        assert_eq!(crowded.count, Some(3));
    }

    #[test]
    fn flags_overlapping_channels() {
        let advice = advise(&[], &[own(net("home", 1, WifiBand::Band2, 3, -50))]);
        assert_eq!(codes(&advice), [WifiAdviceCode::OverlappingChannel]);
        assert!(advice[0].suggested_channel.is_some());
    }

    #[test]
    fn counts_networks_per_channel() {
        let nets = [
            own(net("home", 1, WifiBand::Band2, 6, -50)),
            net("a", 2, WifiBand::Band2, 6, -40),
            net("b", 3, WifiBand::Band5, 36, -70),
        ];
        let usage = channel_usage(&nets);
        assert_eq!(usage.len(), 2);
        assert_eq!(
            usage[0],
            ChannelUsage {
                band: WifiBand::Band2,
                channel: 6,
                networks: 2,
                strongest_dbm: -40,
                own: true
            }
        );
        assert_eq!(usage[1].band, WifiBand::Band5);
    }
}
