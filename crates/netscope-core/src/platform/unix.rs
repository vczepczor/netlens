//! Linux/macOS ICMP via unprivileged `SOCK_DGRAM` ICMP sockets.
//!
//! * Echo replies arrive as normal datagrams.
//! * Router errors (time exceeded, unreachable): macOS delivers them as normal
//!   datagrams; Linux reports them through the socket error queue
//!   (`IP_RECVERR` / `IPV6_RECVERR`), the same mechanism `tracepath` uses.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

use super::icmp_packet::{build_echo_request, parse_reply};
use super::{ECHO_PAYLOAD, EchoOutcome, EchoRequest, IcmpProber};
use crate::diag::DiagError;

/// Maximum datagram we expect (Ethernet MTU).
const RECV_BUFFER: usize = 1500;

pub struct UnixIcmp;

impl IcmpProber for UnixIcmp {
    fn check_available(&self, ipv6: bool) -> Result<(), DiagError> {
        open_socket(ipv6, None).map(|_| ())
    }

    fn echo_blocking(&self, request: &EchoRequest) -> Result<EchoOutcome, DiagError> {
        let ipv6 = request.dest.is_ipv6();
        let socket = open_socket(ipv6, request.ttl)?;

        // Linux rewrites the identifier with the socket's "port", so only the
        // sequence number can be matched there.
        let ident = (std::process::id() & 0xffff) as u16;
        let match_ident = if cfg!(target_os = "linux") {
            None
        } else {
            Some(ident)
        };

        let packet = build_echo_request(ipv6, ident, request.seq, ECHO_PAYLOAD);
        let start = Instant::now();
        socket
            .send_to(&packet, SocketAddr::new(request.dest, 0))
            .map_err(io_error)?;

        let deadline = start + request.timeout;
        let mut buf = [0u8; RECV_BUFFER];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(EchoOutcome::Timeout);
            }
            let revents = poll_readable(&socket, deadline - now)?;
            if revents == 0 {
                continue; // timeout or EINTR; loop re-checks the deadline
            }

            #[cfg(target_os = "linux")]
            if revents & libc::POLLERR != 0 {
                if let Some(outcome) = linux::read_error_queue(&socket, request.seq, start)? {
                    return Ok(outcome);
                }
                continue;
            }

            if revents & libc::POLLIN != 0 {
                let (len, from) = match socket.recv_from(&mut buf) {
                    Ok(r) => r,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(io_error(e)),
                };
                let data = buf.get(..len).unwrap_or_default();
                if let Some(outcome) = parse_reply(
                    data,
                    ipv6,
                    match_ident,
                    request.seq,
                    Some(from.ip()),
                    start.elapsed(),
                ) {
                    return Ok(outcome);
                }
            }
        }
    }
}

fn io_error(err: io::Error) -> DiagError {
    DiagError::Io(err.to_string())
}

/// Open an ICMP datagram socket. Permission errors mean the OS does not allow
/// unprivileged ICMP (e.g. Linux `ping_group_range`), reported as
/// [`DiagError::IcmpUnavailable`] so callers can fall back to TCP ping.
fn open_socket(ipv6: bool, ttl: Option<u8>) -> Result<UdpSocket, DiagError> {
    let (domain, protocol) = if ipv6 {
        (Domain::IPV6, Protocol::ICMPV6)
    } else {
        (Domain::IPV4, Protocol::ICMPV4)
    };
    let socket =
        Socket::new(domain, Type::DGRAM, Some(protocol)).map_err(|e| match e.raw_os_error() {
            Some(libc::EACCES | libc::EPERM | libc::EPROTONOSUPPORT | libc::EAFNOSUPPORT) => {
                DiagError::IcmpUnavailable(e.to_string())
            }
            _ => io_error(e),
        })?;

    if let Some(ttl) = ttl {
        if ipv6 {
            socket
                .set_unicast_hops_v6(u32::from(ttl))
                .map_err(io_error)?;
        } else {
            socket.set_ttl_v4(u32::from(ttl)).map_err(io_error)?;
        }
    }

    #[cfg(target_os = "linux")]
    linux::enable_recverr(&socket, ipv6)?;

    Ok(socket.into())
}

/// Wait until the socket is readable or has a pending error. Returns the
/// `revents` bits (0 on timeout or interruption).
fn poll_readable(socket: &UdpSocket, timeout: Duration) -> Result<libc::c_short, DiagError> {
    let mut pfd = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = timeout.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
    // SAFETY: `pfd` is a valid, initialized pollfd and we pass a count of 1.
    let rc = unsafe { libc::poll(&mut pfd, 1, millis) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(0);
        }
        return Err(io_error(err));
    }
    Ok(pfd.revents)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::mem::{size_of, size_of_val, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::time::Instant;

    use socket2::Socket;

    use super::io_error;
    use crate::diag::DiagError;
    use crate::platform::EchoOutcome;

    /// Ask the kernel to queue ICMP errors (time exceeded, unreachable) for
    /// this socket so traceroute can read them without raw sockets.
    pub(super) fn enable_recverr(socket: &Socket, ipv6: bool) -> Result<(), DiagError> {
        let (level, name) = if ipv6 {
            (libc::SOL_IPV6, libc::IPV6_RECVERR)
        } else {
            (libc::SOL_IP, libc::IP_RECVERR)
        };
        let on: libc::c_int = 1;
        // SAFETY: valid fd, pointer to a live c_int and its exact size.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&on as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io_error(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Read one entry from the error queue. Returns `None` when the entry
    /// belongs to a different probe or the queue is empty.
    pub(super) fn read_error_queue(
        socket: &UdpSocket,
        seq: u16,
        start: Instant,
    ) -> Result<Option<EchoOutcome>, DiagError> {
        let mut data = [0u8; 576];
        // u64 storage keeps the control buffer aligned for cmsghdr.
        let mut control = [0u64; 64];
        // SAFETY: an all-zero sockaddr_storage / msghdr is a valid value.
        let mut name: libc::sockaddr_storage = unsafe { zeroed() };
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        // SAFETY: see above.
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;

        // SAFETY: msg points to buffers that outlive the call.
        let len = unsafe {
            libc::recvmsg(
                socket.as_raw_fd(),
                &mut msg,
                libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
            )
        };
        if len < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(io_error(err));
        }

        // The payload is the packet we sent: check its sequence number.
        let len = usize::try_from(len).unwrap_or(0);
        if len >= 8 && u16::from_be_bytes([data[6], data[7]]) != seq {
            return Ok(None);
        }

        // SAFETY: CMSG_* walk the control buffer filled in by recvmsg.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg.is_null() {
            // SAFETY: non-null cmsg points into our control buffer.
            let header = unsafe { cmsg.read_unaligned() };
            let is_recverr = (header.cmsg_level == libc::SOL_IP
                && header.cmsg_type == libc::IP_RECVERR)
                || (header.cmsg_level == libc::SOL_IPV6 && header.cmsg_type == libc::IPV6_RECVERR);
            if is_recverr {
                // SAFETY: for IP(V6)_RECVERR the data is a sock_extended_err
                // followed by the offender's sockaddr (SO_EE_OFFENDER).
                let (ee, offender) = unsafe {
                    let ee_ptr = libc::CMSG_DATA(cmsg).cast::<libc::sock_extended_err>();
                    (
                        ee_ptr.read_unaligned(),
                        sockaddr_ip(libc::SO_EE_OFFENDER(ee_ptr)),
                    )
                };
                let rtt = start.elapsed();
                let time_exceeded = matches!(
                    (ee.ee_origin, ee.ee_type),
                    (libc::SO_EE_ORIGIN_ICMP, 11) | (libc::SO_EE_ORIGIN_ICMP6, 3)
                );
                return Ok(Some(match (time_exceeded, offender) {
                    (true, Some(from)) => EchoOutcome::TtlExpired { from, rtt },
                    _ => EchoOutcome::Unreachable { from: offender },
                }));
            }
            // SAFETY: as above.
            cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
        }
        Ok(None)
    }

    /// Read an IPv4/IPv6 address from a (possibly unaligned) sockaddr.
    ///
    /// # Safety
    /// `addr` must point to a sockaddr inside a live buffer.
    unsafe fn sockaddr_ip(addr: *const libc::sockaddr) -> Option<IpAddr> {
        if addr.is_null() {
            return None;
        }
        // SAFETY: guaranteed by the caller; reads are unaligned-safe.
        unsafe {
            match i32::from(addr.read_unaligned().sa_family) {
                libc::AF_INET => {
                    let sin = addr.cast::<libc::sockaddr_in>().read_unaligned();
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                        sin.sin_addr.s_addr,
                    ))))
                }
                libc::AF_INET6 => {
                    let sin6 = addr.cast::<libc::sockaddr_in6>().read_unaligned();
                    Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
                }
                _ => None,
            }
        }
    }
}
