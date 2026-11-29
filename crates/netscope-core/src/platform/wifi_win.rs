//! Wi-Fi on Windows through the Native Wifi (WLAN) API. Works for standard
//! users; Windows 11 24H2+ additionally requires the location permission
//! for desktop apps (the API then fails with ACCESS_DENIED).

use std::time::Duration;

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_STATE, ERROR_SERVICE_NOT_ACTIVE, ERROR_SUCCESS, HANDLE,
};
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_BSS_ENTRY, WLAN_BSS_LIST, WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO,
    WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
    WlanGetNetworkBssList, WlanOpenHandle, WlanQueryInterface, WlanScan, dot11_BSS_type_any,
    wlan_intf_opcode_current_connection,
};

use crate::wifi::{RawAdapter, RawBss, WifiError, WifiScanner};

/// WLAN API version 2 (Vista and newer).
const CLIENT_VERSION: u32 = 2;
/// How long the adapter needs for a fresh scan (Windows asks for < 4 s).
const SCAN_WAIT: Duration = Duration::from_secs(4);
/// Capability bit "Privacy" (encryption required).
const CAP_PRIVACY: u16 = 0x0010;

pub struct WindowsWifi;

impl WifiScanner for WindowsWifi {
    fn scan_blocking(&self, refresh: bool) -> Result<Vec<RawAdapter>, WifiError> {
        let client = Client::open()?;
        let interfaces = client.interfaces()?;
        if interfaces.is_empty() {
            return Err(WifiError::NoAdapter);
        }
        if refresh {
            for iface in &interfaces {
                // SAFETY: valid handle and GUID; a failed scan request only
                // means the cached list is used.
                let _ = unsafe { WlanScan(client.0, &iface.InterfaceGuid, None, None, None) };
            }
            std::thread::sleep(SCAN_WAIT);
        }
        interfaces
            .iter()
            .map(|iface| client.adapter(iface))
            .collect()
    }
}

fn check(code: u32) -> Result<(), WifiError> {
    match code {
        c if c == ERROR_SUCCESS.0 => Ok(()),
        c if c == ERROR_SERVICE_NOT_ACTIVE.0 => Err(WifiError::ServiceUnavailable),
        c if c == ERROR_ACCESS_DENIED.0 => Err(WifiError::LocationDenied),
        c => Err(WifiError::Os(format!("WLAN API error {c}"))),
    }
}

/// An open WLAN client handle, closed on drop.
struct Client(HANDLE);

impl Client {
    fn open() -> Result<Self, WifiError> {
        let mut version = 0u32;
        let mut handle = HANDLE::default();
        // SAFETY: valid out-pointers; the handle is closed in Drop.
        check(unsafe { WlanOpenHandle(CLIENT_VERSION, None, &mut version, &mut handle) })?;
        Ok(Self(handle))
    }

    fn interfaces(&self) -> Result<Vec<WLAN_INTERFACE_INFO>, WifiError> {
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        // SAFETY: valid handle and out-pointer; freed with WlanFreeMemory.
        check(unsafe { WlanEnumInterfaces(self.0, None, &mut list) })?;
        let _guard = WlanMemory(list.cast());
        // SAFETY: on success `list` points to a header followed by
        // `dwNumberOfItems` entries (variable-length C array).
        let items = unsafe {
            let Some(header) = list.as_ref() else {
                return Ok(Vec::new());
            };
            let first = std::ptr::addr_of!((*list).InterfaceInfo).cast::<WLAN_INTERFACE_INFO>();
            std::slice::from_raw_parts(first, header.dwNumberOfItems as usize).to_vec()
        };
        Ok(items)
    }

    fn adapter(&self, iface: &WLAN_INTERFACE_INFO) -> Result<RawAdapter, WifiError> {
        let mut adapter = RawAdapter {
            name: utf16(&iface.strInterfaceDescription),
            ..Default::default()
        };
        if let Some(conn) = self.connection(iface)? {
            let assoc = conn.wlanAssociationAttributes;
            adapter.connected_ssid = Some(ssid_bytes(
                assoc.dot11Ssid.uSSIDLength,
                &assoc.dot11Ssid.ucSSID,
            ));
            adapter.connected_bssid = Some(assoc.dot11Bssid);
            adapter.signal_percent = u8::try_from(assoc.wlanSignalQuality.min(100)).ok();
            // Rates are reported in kbit/s.
            adapter.rx_rate_mbps = Some(assoc.ulRxRate / 1000);
            adapter.tx_rate_mbps = Some(assoc.ulTxRate / 1000);
        }
        adapter.networks = self.bss_list(iface)?;
        Ok(adapter)
    }

    fn connection(
        &self,
        iface: &WLAN_INTERFACE_INFO,
    ) -> Result<Option<WLAN_CONNECTION_ATTRIBUTES>, WifiError> {
        let mut size = 0u32;
        let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: valid handle, GUID and out-pointers; freed below.
        let code = unsafe {
            WlanQueryInterface(
                self.0,
                &iface.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                None,
                &mut size,
                &mut data,
                None,
            )
        };
        if code == ERROR_INVALID_STATE.0 {
            return Ok(None); // not connected
        }
        check(code)?;
        let _guard = WlanMemory(data);
        if (size as usize) < std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
            return Ok(None);
        }
        // SAFETY: the API returned a WLAN_CONNECTION_ATTRIBUTES of `size` bytes.
        Ok(unsafe { data.cast::<WLAN_CONNECTION_ATTRIBUTES>().as_ref() }.copied())
    }

    fn bss_list(&self, iface: &WLAN_INTERFACE_INFO) -> Result<Vec<RawBss>, WifiError> {
        let mut list: *mut WLAN_BSS_LIST = std::ptr::null_mut();
        // SAFETY: valid handle, GUID and out-pointer; freed with WlanFreeMemory.
        check(unsafe {
            WlanGetNetworkBssList(
                self.0,
                &iface.InterfaceGuid,
                None,
                dot11_BSS_type_any,
                false,
                None,
                &mut list,
            )
        })?;
        let _guard = WlanMemory(list.cast());
        let mut out = Vec::new();
        // SAFETY: the list header is followed by `dwNumberOfItems` entries;
        // each entry's IEs lie inside the same allocation at `ulIeOffset`
        // from the entry start, bounded by `dwTotalSize`.
        unsafe {
            let Some(header) = list.as_ref() else {
                return Ok(out);
            };
            let base = list.cast::<u8>();
            let total = header.dwTotalSize as usize;
            let first = std::ptr::addr_of!((*list).wlanBssEntries).cast::<WLAN_BSS_ENTRY>();
            for i in 0..header.dwNumberOfItems as usize {
                let entry_ptr = first.add(i);
                let entry = &*entry_ptr;
                let entry_offset = entry_ptr.cast::<u8>().offset_from(base) as usize;
                let ie_start = entry_offset + entry.ulIeOffset as usize;
                let ie_len = entry.ulIeSize as usize;
                let ies = if ie_start.saturating_add(ie_len) <= total {
                    std::slice::from_raw_parts(base.add(ie_start), ie_len).to_vec()
                } else {
                    Vec::new()
                };
                out.push(RawBss {
                    ssid: ssid_bytes(entry.dot11Ssid.uSSIDLength, &entry.dot11Ssid.ucSSID),
                    bssid: entry.dot11Bssid,
                    // Reported in kHz.
                    frequency_mhz: entry.ulChCenterFrequency / 1000,
                    rssi_dbm: entry.lRssi,
                    privacy: entry.usCapabilityInformation & CAP_PRIVACY != 0,
                    ies,
                });
            }
        }
        Ok(out)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: the handle came from WlanOpenHandle and is closed once.
        let _ = unsafe { WlanCloseHandle(self.0, None) };
    }
}

/// Memory returned by the WLAN API, freed on drop.
struct WlanMemory(*mut core::ffi::c_void);

impl Drop for WlanMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by the WLAN API and freed once.
            unsafe { WlanFreeMemory(self.0) };
        }
    }
}

fn ssid_bytes(len: u32, raw: &[u8; 32]) -> Vec<u8> {
    raw[..(len as usize).min(32)].to_vec()
}

fn utf16(raw: &[u16]) -> String {
    let end = raw.iter().position(|c| *c == 0).unwrap_or(raw.len());
    String::from_utf16_lossy(&raw[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_fixed_buffers() {
        let mut raw = [0u8; 32];
        raw[..4].copy_from_slice(b"home");
        assert_eq!(ssid_bytes(4, &raw), b"home");
        assert_eq!(ssid_bytes(99, &raw).len(), 32);
        let mut name = [0u16; 8];
        for (i, c) in "Wi-Fi".encode_utf16().enumerate() {
            name[i] = c;
        }
        assert_eq!(utf16(&name), "Wi-Fi");
    }

    /// Real call: on a machine without Wi-Fi it reports that cleanly.
    #[test]
    fn real_scan_never_panics() {
        match WindowsWifi.scan_blocking(false) {
            Ok(adapters) => eprintln!("{} Wi-Fi adapter(s)", adapters.len()),
            Err(err) => eprintln!("Wi-Fi unavailable: {err}"),
        }
    }
}
