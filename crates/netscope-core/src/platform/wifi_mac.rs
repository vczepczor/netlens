//! Wi-Fi on macOS through CoreWLAN. Since macOS 14 SSIDs and BSSIDs are
//! only visible to apps with the location permission; without it every
//! network comes back anonymous, which is reported as
//! [`WifiError::LocationDenied`].

use objc2_core_wlan::{CWChannelBand, CWInterface, CWNetwork, CWSecurity, CWWiFiClient};

use crate::wifi::channel::{WifiBand, frequency_of, quality_from_dbm};
use crate::wifi::{RawAdapter, RawBss, WifiError, WifiScanner, parse_bssid};

pub struct MacWifi;

impl WifiScanner for MacWifi {
    fn scan_blocking(&self, refresh: bool) -> Result<Vec<RawAdapter>, WifiError> {
        // SAFETY: CoreWLAN getters on the process-wide client; every
        // returned object is retained and used on this thread only.
        let interfaces = unsafe { CWWiFiClient::sharedWiFiClient().interfaces() }
            .map(|list| list.to_vec())
            .unwrap_or_default();
        if interfaces.is_empty() {
            return Err(WifiError::NoAdapter);
        }
        let adapters: Vec<RawAdapter> = interfaces.iter().map(|i| adapter(i, refresh)).collect();
        let networks: Vec<&RawBss> = adapters.iter().flat_map(|a| &a.networks).collect();
        if !networks.is_empty()
            && networks
                .iter()
                .all(|n| n.ssid.is_empty() && n.bssid == [0; 6])
        {
            return Err(WifiError::LocationDenied);
        }
        Ok(adapters)
    }
}

fn adapter(iface: &CWInterface, refresh: bool) -> RawAdapter {
    // SAFETY: plain property getters of a retained CWInterface.
    unsafe {
        let scanned = if refresh {
            iface.scanForNetworksWithName_error(None).ok()
        } else {
            None
        };
        let networks = scanned
            .or_else(|| iface.cachedScanResults())
            .map(|set| set.to_vec().iter().map(|n| bss(n)).collect())
            .unwrap_or_default();
        let rssi = iface.rssiValue();
        let tx = iface.transmitRate();
        RawAdapter {
            name: iface
                .interfaceName()
                .map(|s| s.to_string())
                .unwrap_or_default(),
            connected_ssid: iface.ssidData().map(|d| d.to_vec()),
            connected_bssid: iface.bssid().and_then(|s| parse_bssid(&s.to_string())),
            signal_percent: (rssi != 0)
                .then(|| quality_from_dbm(i32::try_from(rssi).unwrap_or(-100))),
            rx_rate_mbps: None,
            tx_rate_mbps: (tx > 0.0).then_some(tx as u32),
            networks,
        }
    }
}

fn bss(network: &CWNetwork) -> RawBss {
    // SAFETY: plain property getters of a retained CWNetwork.
    unsafe {
        let channel = network.wlanChannel();
        let frequency_mhz = channel
            .as_ref()
            .and_then(|c| {
                let band = match c.channelBand() {
                    CWChannelBand::Band2GHz => WifiBand::Band2,
                    CWChannelBand::Band5GHz => WifiBand::Band5,
                    CWChannelBand::Band6GHz => WifiBand::Band6,
                    _ => return None,
                };
                Some(frequency_of(band, u16::try_from(c.channelNumber()).ok()?))
            })
            .unwrap_or(0);
        RawBss {
            ssid: network.ssidData().map(|d| d.to_vec()).unwrap_or_default(),
            bssid: network
                .bssid()
                .and_then(|s| parse_bssid(&s.to_string()))
                .unwrap_or([0; 6]),
            frequency_mhz,
            rssi_dbm: i32::try_from(network.rssiValue()).unwrap_or(-100),
            // CoreWLAN has no capability field; anything but "none" means
            // encrypted (only matters for WEP, which has no RSN/WPA element).
            privacy: !network.supportsSecurity(CWSecurity::None),
            ies: network
                .informationElementData()
                .map(|d| d.to_vec())
                .unwrap_or_default(),
        }
    }
}
