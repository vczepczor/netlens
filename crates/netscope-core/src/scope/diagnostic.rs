//! Limits for single-host diagnostics (ping, traceroute, DNS).
//!
//! Every value coming from the UI or CLI is checked here before any packet is
//! sent. The limits are deliberately conservative: diagnostics must never turn
//! into a sweep or a flood.

use std::net::IpAddr;
use std::ops::RangeInclusive;

use super::ScopeError;

/// Number of echo requests in one ping run.
pub const PING_COUNT: RangeInclusive<u32> = 1..=100;
/// Pause between two echo requests (ms). Minimum 200 ms = at most 5 packets/s.
pub const PING_INTERVAL_MS: RangeInclusive<u32> = 200..=10_000;
/// Per-probe timeout (ms).
pub const TIMEOUT_MS: RangeInclusive<u32> = 100..=5_000;
/// Maximum TTL / hop count for traceroute.
pub const MAX_HOPS: RangeInclusive<u32> = 1..=30;
/// Probes sent per traceroute hop.
pub const PROBES_PER_HOP: RangeInclusive<u32> = 1..=3;

/// Ensure `value` lies within `range`.
pub fn check_range(
    what: &'static str,
    value: u32,
    range: &RangeInclusive<u32>,
) -> Result<(), ScopeError> {
    if range.contains(&value) {
        Ok(())
    } else {
        Err(ScopeError::LimitExceeded {
            what,
            value,
            min: *range.start(),
            max: *range.end(),
        })
    }
}

/// Reject addresses that do not identify one single host: the unspecified
/// address, multicast and the IPv4 limited broadcast address.
pub fn check_host(ip: &IpAddr) -> Result<(), ScopeError> {
    let not_single_host = match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    };
    if not_single_host {
        Err(ScopeError::NotUnicastHost(*ip))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_values_inside_limits() {
        assert!(check_range("count", 1, &PING_COUNT).is_ok());
        assert!(check_range("count", 100, &PING_COUNT).is_ok());
        assert!(check_range("intervalMs", 200, &PING_INTERVAL_MS).is_ok());
    }

    #[test]
    fn rejects_values_outside_limits() {
        assert_eq!(
            check_range("count", 101, &PING_COUNT),
            Err(ScopeError::LimitExceeded {
                what: "count",
                value: 101,
                min: 1,
                max: 100
            })
        );
        assert!(check_range("intervalMs", 50, &PING_INTERVAL_MS).is_err());
        assert!(check_range("maxHops", 31, &MAX_HOPS).is_err());
        assert!(check_range("timeoutMs", 0, &TIMEOUT_MS).is_err());
    }

    #[test]
    fn accepts_unicast_hosts_private_and_public() {
        for ip in [
            "192.168.1.1",
            "10.0.0.5",
            "8.8.8.8",
            "127.0.0.1",
            "::1",
            "2606:4700::1111",
        ] {
            assert!(check_host(&ip.parse().unwrap()).is_ok(), "{ip}");
        }
    }

    #[test]
    fn rejects_non_unicast_targets() {
        for ip in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"] {
            let addr: IpAddr = ip.parse().unwrap();
            assert_eq!(
                check_host(&addr),
                Err(ScopeError::NotUnicastHost(addr)),
                "{ip}"
            );
        }
    }
}
