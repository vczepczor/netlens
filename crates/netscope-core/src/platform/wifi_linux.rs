//! Wi-Fi on Linux through nl80211 (generic netlink), the kernel interface
//! `iw` and NetworkManager use. Reading the last scan results needs no
//! root; asking for a fresh scan needs `CAP_NET_ADMIN` – without it the
//! cached results are used.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use super::nl80211::{self, Message};
use crate::wifi::channel::quality_from_dbm;
use crate::wifi::{RawAdapter, WifiError, WifiScanner};

/// Time the driver needs for a fresh scan.
const SCAN_WAIT: Duration = Duration::from_secs(4);
const RECV_BUFFER: usize = 64 * 1024;

pub struct LinuxWifi;

impl WifiScanner for LinuxWifi {
    fn scan_blocking(&self, refresh: bool) -> Result<Vec<RawAdapter>, WifiError> {
        let mut sock = Netlink::open()?;
        let family = sock.family_id()?;
        let interfaces: Vec<nl80211::Interface> = sock
            .dump(family, nl80211::NL80211_CMD_GET_INTERFACE, &[])?
            .iter()
            .filter_map(|attrs| nl80211::interface(attrs))
            .filter(|i| i.kind == nl80211::NL80211_IFTYPE_STATION)
            .collect();
        if interfaces.is_empty() {
            return Err(WifiError::NoAdapter);
        }
        if refresh {
            let mut triggered = false;
            for iface in &interfaces {
                // EPERM without CAP_NET_ADMIN, EBUSY while scanning: fine,
                // the cached results are read below.
                triggered |= sock.trigger_scan(family, iface.index).is_ok();
            }
            if triggered {
                std::thread::sleep(SCAN_WAIT);
            }
        }
        let mut adapters = Vec::new();
        for iface in interfaces {
            let index = nl80211::attr(nl80211::NL80211_ATTR_IFINDEX, &iface.index.to_ne_bytes());
            let mut adapter = RawAdapter {
                name: iface.name,
                ..Default::default()
            };
            for attrs in sock.dump(family, nl80211::NL80211_CMD_GET_SCAN, &[index])? {
                let Some((raw, associated)) = nl80211::bss(&attrs) else {
                    continue;
                };
                if associated {
                    adapter.connected_ssid = Some(raw.ssid.clone());
                    adapter.connected_bssid = Some(raw.bssid);
                    adapter.signal_percent = Some(quality_from_dbm(raw.rssi_dbm));
                }
                adapter.networks.push(raw);
            }
            adapters.push(adapter);
        }
        Ok(adapters)
    }
}

fn os_error(err: io::Error) -> WifiError {
    match err.raw_os_error() {
        Some(libc::EPROTONOSUPPORT | libc::ENOENT) => WifiError::ServiceUnavailable,
        _ => WifiError::Os(err.to_string()),
    }
}

struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

impl Netlink {
    fn open() -> Result<Self, WifiError> {
        // SAFETY: plain socket call; the descriptor is owned right away.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_GENERIC,
            )
        };
        if raw < 0 {
            return Err(os_error(io::Error::last_os_error()));
        }
        // SAFETY: `raw` is a fresh, valid descriptor owned by nobody else.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let timeout = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        // SAFETY: valid descriptor and option buffer of the right size.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::from_ref(&timeout).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(Self { fd, seq: 1 })
    }

    fn send(
        &mut self,
        family: u16,
        flags: u16,
        cmd: u8,
        attrs: &[Vec<u8>],
    ) -> Result<u32, WifiError> {
        self.seq = self.seq.wrapping_add(1);
        let msg = nl80211::request(family, flags | nl80211::NLM_F_REQUEST, self.seq, cmd, attrs);
        // SAFETY: zeroed sockaddr_nl addresses the kernel (pid 0).
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: valid descriptor, buffer and address for the call.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                std::ptr::from_ref(&addr).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(os_error(io::Error::last_os_error()));
        }
        Ok(self.seq)
    }

    /// Read replies to `seq` until DONE / an error / an ACK.
    fn collect(&mut self, seq: u32) -> Result<Vec<Vec<u8>>, WifiError> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; RECV_BUFFER];
        loop {
            // SAFETY: valid descriptor and buffer.
            let n =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(os_error(io::Error::last_os_error()));
            }
            let n = usize::try_from(n).unwrap_or(0);
            if n == 0 {
                return Ok(out);
            }
            for msg in nl80211::messages(&buf[..n]) {
                match msg {
                    Message::Data { seq: s, attrs } if s == seq => out.push(attrs),
                    Message::Done { seq: s } if s == seq => return Ok(out),
                    Message::Error { seq: s, code } if s == seq => {
                        if code == 0 {
                            return Ok(out); // ACK
                        }
                        return Err(match -code {
                            libc::EPERM | libc::EACCES => WifiError::Os("permission denied".into()),
                            libc::ENOENT => WifiError::ServiceUnavailable,
                            errno => WifiError::Os(format!("netlink error {errno}")),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    fn family_id(&mut self) -> Result<u16, WifiError> {
        // ACK requested: the reply is one message followed by the ACK.
        let seq = self.send(
            nl80211::GENL_ID_CTRL,
            nl80211::NLM_F_ACK,
            nl80211::CTRL_CMD_GETFAMILY,
            &[nl80211::family_name_attr("nl80211")],
        )?;
        self.collect(seq)?
            .iter()
            .find_map(|attrs| nl80211::family_id(attrs))
            // No nl80211 in the kernel: no Wi-Fi stack at all.
            .ok_or(WifiError::NoAdapter)
    }

    fn dump(&mut self, family: u16, cmd: u8, attrs: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, WifiError> {
        let seq = self.send(family, nl80211::NLM_F_DUMP, cmd, attrs)?;
        self.collect(seq)
    }

    fn trigger_scan(&mut self, family: u16, ifindex: u32) -> Result<(), WifiError> {
        let index = nl80211::attr(nl80211::NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        let seq = self.send(
            family,
            nl80211::NLM_F_ACK,
            nl80211::NL80211_CMD_TRIGGER_SCAN,
            &[index],
        )?;
        self.collect(seq).map(|_| ())
    }
}
