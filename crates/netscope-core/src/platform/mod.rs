//! Platform-specific code hidden behind traits. The rest of the engine does
//! not know which OS it runs on.
//!
//! ICMP echo works **without administrator rights** everywhere:
//! * Windows: IP Helper API `IcmpSendEcho2` / `Icmp6SendEcho2`.
//! * Linux/macOS: unprivileged `SOCK_DGRAM` ICMP sockets (on Linux allowed by
//!   `net.ipv4.ping_group_range`; when not allowed the engine falls back to
//!   TCP ping).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::diag::DiagError;

// Packet building/parsing is used by the socket implementation on unix; on
// Windows the OS API parses replies, so there it is only exercised by tests.
pub mod elevate;
#[cfg_attr(not(unix), allow(dead_code))]
mod icmp_packet;
pub mod neighbors;
pub mod pcap;
pub mod privilege;
#[cfg(unix)]
mod unix;
#[cfg(target_os = "linux")]
mod wifi_linux;
#[cfg(target_os = "macos")]
mod wifi_mac;
#[cfg(windows)]
mod wifi_win;
// nl80211 message handling is pure and tested on every OS; only Linux uses it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod nl80211;
#[cfg(windows)]
mod win;
#[cfg(windows)]
mod win_neighbors;

pub use neighbors::{Neighbor, NeighborTable, default_neighbor_table};

/// Payload carried by every echo request (ASCII "NetScope diag" padded).
pub(crate) const ECHO_PAYLOAD: &[u8; 32] = b"NetScope diagnostic echo payload";

/// One ICMP echo request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EchoRequest {
    pub dest: IpAddr,
    /// IP TTL / hop limit; `None` = OS default.
    pub ttl: Option<u8>,
    pub timeout: Duration,
    /// Sequence number used to match the reply.
    pub seq: u16,
}

/// Result of one ICMP echo request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchoOutcome {
    /// Echo reply from the destination.
    Reply { from: IpAddr, rtt: Duration },
    /// A router on the path answered "time exceeded" (used by traceroute).
    TtlExpired { from: IpAddr, rtt: Duration },
    /// Destination/network unreachable, optionally reported by a router.
    Unreachable { from: Option<IpAddr> },
    /// No answer within the timeout.
    Timeout,
}

/// Sends ICMP echo requests. Implementations are **blocking**; call
/// [`echo`] from async code, which runs them on the blocking thread pool.
pub trait IcmpProber: Send + Sync + 'static {
    /// Check that ICMP can be used for this address family (socket/handle
    /// can be created). Returns [`DiagError::IcmpUnavailable`] otherwise.
    fn check_available(&self, ipv6: bool) -> Result<(), DiagError>;

    /// Send one echo request and wait for the outcome.
    fn echo_blocking(&self, request: &EchoRequest) -> Result<EchoOutcome, DiagError>;
}

/// The ICMP implementation for the current OS.
pub fn default_prober() -> Arc<dyn IcmpProber> {
    #[cfg(windows)]
    {
        Arc::new(win::WindowsIcmp)
    }
    #[cfg(unix)]
    {
        Arc::new(unix::UnixIcmp)
    }
}

/// The Wi-Fi implementation for the current OS.
pub fn default_wifi_scanner() -> Arc<dyn crate::wifi::WifiScanner> {
    #[cfg(windows)]
    {
        Arc::new(wifi_win::WindowsWifi)
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(wifi_mac::MacWifi)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(wifi_linux::LinuxWifi)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Arc::new(UnsupportedWifi)
    }
}

/// Other systems (BSD, …) have no Wi-Fi implementation.
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
struct UnsupportedWifi;

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
impl crate::wifi::WifiScanner for UnsupportedWifi {
    fn scan_blocking(
        &self,
        _refresh: bool,
    ) -> Result<Vec<crate::wifi::RawAdapter>, crate::wifi::WifiError> {
        Err(crate::wifi::WifiError::Unsupported)
    }
}

/// Async wrapper: run a blocking echo on the blocking thread pool.
pub async fn echo(
    prober: Arc<dyn IcmpProber>,
    request: EchoRequest,
) -> Result<EchoOutcome, DiagError> {
    tokio::task::spawn_blocking(move || prober.echo_blocking(&request))
        .await
        .map_err(|e| DiagError::Io(format!("echo task failed: {e}")))?
}

/// Async wrapper for [`IcmpProber::check_available`].
pub async fn check_available(prober: Arc<dyn IcmpProber>, ipv6: bool) -> Result<(), DiagError> {
    tokio::task::spawn_blocking(move || prober.check_available(ipv6))
        .await
        .map_err(|e| DiagError::Io(format!("ICMP check failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real ICMP to localhost. Works without admin on Windows and macOS; on
    /// Linux only when `net.ipv4.ping_group_range` allows it — then the test
    /// accepts `IcmpUnavailable` (the engine falls back to TCP ping).
    #[tokio::test]
    async fn echo_to_localhost() {
        let prober = default_prober();
        let request = EchoRequest {
            dest: "127.0.0.1".parse().unwrap(),
            ttl: None,
            timeout: Duration::from_secs(2),
            seq: 1,
        };
        match echo(prober, request).await {
            Ok(EchoOutcome::Reply { from, .. }) => assert!(from.is_loopback()),
            Err(DiagError::IcmpUnavailable(reason)) => {
                eprintln!("ICMP unavailable on this host, skipping: {reason}");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}
