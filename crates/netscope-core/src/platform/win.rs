//! Windows ICMP via the IP Helper API (`IcmpSendEcho2`, `Icmp6SendEcho2`).
//! These functions work for standard (non-admin) users.

use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use windows::Win32::Foundation::{GetLastError, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_DEST_ADDR_UNREACHABLE, IP_DEST_NET_UNREACHABLE,
    IP_DEST_PORT_UNREACHABLE, IP_DEST_PROT_UNREACHABLE, IP_DEST_UNREACHABLE, IP_OPTION_INFORMATION,
    IP_REQ_TIMED_OUT, IP_SUCCESS, IP_TTL_EXPIRED_REASSEM, IP_TTL_EXPIRED_TRANSIT, Icmp6CreateFile,
    Icmp6ParseReplies, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2,
};
use windows::Win32::Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6};

use super::{ECHO_PAYLOAD, EchoOutcome, EchoRequest, IcmpProber};

/// Status code of the last failed IP Helper call on this thread.
fn last_error() -> u32 {
    // SAFETY: GetLastError only reads thread-local state.
    unsafe { GetLastError() }.0
}
use crate::diag::DiagError;

/// Default TTL when the caller does not set one (Windows default is 128).
const DEFAULT_TTL: u8 = 128;

pub struct WindowsIcmp;

impl IcmpProber for WindowsIcmp {
    fn check_available(&self, ipv6: bool) -> Result<(), DiagError> {
        IcmpHandle::open(ipv6).map(|_| ())
    }

    fn echo_blocking(&self, request: &EchoRequest) -> Result<EchoOutcome, DiagError> {
        match request.dest {
            IpAddr::V4(dest) => echo_v4(dest, request),
            IpAddr::V6(dest) => echo_v6(dest, request),
        }
    }
}

/// Owned ICMP handle, closed on drop.
struct IcmpHandle(HANDLE);

impl IcmpHandle {
    fn open(ipv6: bool) -> Result<Self, DiagError> {
        // SAFETY: plain FFI calls without arguments; the handle is owned by us.
        let handle = unsafe {
            if ipv6 {
                Icmp6CreateFile()
            } else {
                IcmpCreateFile()
            }
        }
        .map_err(|e| DiagError::IcmpUnavailable(e.to_string()))?;
        Ok(Self(handle))
    }
}

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from Icmp(6)CreateFile and is closed once.
        let _ = unsafe { IcmpCloseHandle(self.0) };
    }
}

/// Reply buffer: one reply struct + payload + 8 bytes for an ICMP error +
/// generous slack. `u64` elements guarantee pointer alignment for the reply
/// structs that the API writes at the start of the buffer.
fn reply_buffer<T>() -> Vec<u64> {
    let bytes = size_of::<T>() + ECHO_PAYLOAD.len() + 8 + 256;
    vec![0u64; bytes.div_ceil(size_of::<u64>())]
}

fn buffer_len_bytes(buf: &[u64]) -> u32 {
    u32::try_from(std::mem::size_of_val(buf)).unwrap_or(u32::MAX)
}

fn timeout_ms(request: &EchoRequest) -> u32 {
    u32::try_from(request.timeout.as_millis()).unwrap_or(u32::MAX)
}

fn options(request: &EchoRequest) -> IP_OPTION_INFORMATION {
    IP_OPTION_INFORMATION {
        Ttl: request.ttl.unwrap_or(DEFAULT_TTL),
        ..Default::default()
    }
}

/// Map an IP Helper status code to an outcome.
fn outcome(status: u32, from: IpAddr, rtt: std::time::Duration) -> EchoOutcome {
    match status {
        IP_SUCCESS => EchoOutcome::Reply { from, rtt },
        IP_TTL_EXPIRED_TRANSIT | IP_TTL_EXPIRED_REASSEM => EchoOutcome::TtlExpired { from, rtt },
        IP_REQ_TIMED_OUT => EchoOutcome::Timeout,
        IP_DEST_NET_UNREACHABLE
        | IP_DEST_ADDR_UNREACHABLE
        | IP_DEST_PROT_UNREACHABLE
        | IP_DEST_PORT_UNREACHABLE
        | IP_DEST_UNREACHABLE => EchoOutcome::Unreachable {
            from: (!from.is_unspecified()).then_some(from),
        },
        _ => EchoOutcome::Unreachable { from: None },
    }
}

/// Outcome when the API returned zero replies (status in `GetLastError`).
fn outcome_without_reply(code: u32) -> Result<EchoOutcome, DiagError> {
    match code {
        IP_REQ_TIMED_OUT => Ok(EchoOutcome::Timeout),
        IP_DEST_NET_UNREACHABLE
        | IP_DEST_ADDR_UNREACHABLE
        | IP_DEST_PROT_UNREACHABLE
        | IP_DEST_PORT_UNREACHABLE
        | IP_DEST_UNREACHABLE => Ok(EchoOutcome::Unreachable { from: None }),
        other => Err(DiagError::Io(format!("ICMP request failed (code {other})"))),
    }
}

fn echo_v4(dest: Ipv4Addr, request: &EchoRequest) -> Result<EchoOutcome, DiagError> {
    let handle = IcmpHandle::open(false)?;
    let mut buf = reply_buffer::<ICMP_ECHO_REPLY>();
    let opts = options(request);
    let start = Instant::now();

    // SAFETY: all pointers are valid for the duration of the call; the reply
    // buffer is large enough (see `reply_buffer`) and suitably aligned. The
    // destination is an IPv4 address in network byte order.
    let count = unsafe {
        IcmpSendEcho2(
            handle.0,
            None,
            None,
            None,
            u32::from_ne_bytes(dest.octets()),
            ECHO_PAYLOAD.as_ptr().cast(),
            ECHO_PAYLOAD.len() as u16,
            Some(&opts),
            buf.as_mut_ptr().cast(),
            buffer_len_bytes(&buf),
            timeout_ms(request),
        )
    };
    let rtt = start.elapsed();

    // SAFETY: the buffer starts with an ICMP_ECHO_REPLY written by the API
    // (or zeroes); alignment is guaranteed by the u64 backing storage.
    let reply = unsafe { &*(buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
    let from = IpAddr::V4(Ipv4Addr::from(reply.Address.to_ne_bytes()));

    if count == 0 {
        let code = last_error();
        // Some Windows versions report TTL-expired via the error code while
        // still filling the reply buffer.
        if matches!(code, IP_TTL_EXPIRED_TRANSIT | IP_TTL_EXPIRED_REASSEM) && reply.Address != 0 {
            return Ok(EchoOutcome::TtlExpired { from, rtt });
        }
        return outcome_without_reply(code);
    }
    Ok(outcome(reply.Status, from, rtt))
}

fn echo_v6(dest: Ipv6Addr, request: &EchoRequest) -> Result<EchoOutcome, DiagError> {
    let handle = IcmpHandle::open(true)?;
    let mut buf = reply_buffer::<ICMPV6_ECHO_REPLY_LH>();
    let opts = options(request);
    let source = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..Default::default()
    };
    let destination = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: dest.octets(),
            },
        },
        ..Default::default()
    };
    let start = Instant::now();

    // SAFETY: as in `echo_v4`; both sockaddr structs live until the call returns.
    let count = unsafe {
        Icmp6SendEcho2(
            handle.0,
            None,
            None,
            None,
            &source,
            &destination,
            ECHO_PAYLOAD.as_ptr().cast(),
            ECHO_PAYLOAD.len() as u16,
            Some(&opts),
            buf.as_mut_ptr().cast(),
            buffer_len_bytes(&buf),
            timeout_ms(request),
        )
    };
    let rtt = start.elapsed();

    if count == 0 {
        return outcome_without_reply(last_error());
    }
    // SAFETY: Icmp6ParseReplies only reads the buffer we passed to the API.
    let parsed = unsafe { Icmp6ParseReplies(buf.as_mut_ptr().cast(), buffer_len_bytes(&buf)) };
    if parsed == 0 {
        return outcome_without_reply(last_error());
    }
    // SAFETY: after a successful parse the buffer starts with an
    // ICMPV6_ECHO_REPLY_LH; alignment is guaranteed by the u64 storage.
    let reply = unsafe { &*(buf.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()) };
    // sin6_addr holds eight 16-bit words in network byte order.
    let mut octets = [0u8; 16];
    // IPV6_ADDRESS_EX is packed: copy the field out instead of borrowing it.
    let words: [u16; 8] = reply.Address.sin6_addr;
    for (i, word) in words.iter().enumerate() {
        octets[i * 2..i * 2 + 2].copy_from_slice(&word.to_ne_bytes());
    }
    let from = IpAddr::V6(Ipv6Addr::from(octets));
    Ok(outcome(reply.Status, from, rtt))
}
