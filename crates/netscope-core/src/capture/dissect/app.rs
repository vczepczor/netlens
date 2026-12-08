//! Which application protocol a TCP / UDP payload carries.
//!
//! Well-known ports decide for UDP; for TCP the content decides (TLS and
//! HTTP run on many ports). Each dissector returns `false` when the bytes do
//! not look like its protocol, and the payload is then shown as data.
//!
//! Login protocols (FTP, POP3, IMAP, Telnet, …) are deliberately not
//! dissected: NetScope does not pick credentials out of traffic.

use super::transport::Transport;
use super::{Ctx, dhcp, dns, http, tls};

pub(super) fn dissect(
    ctx: &mut Ctx,
    transport: Transport,
    sport: u16,
    dport: u16,
    off: usize,
    end: usize,
) -> bool {
    let port = |p: u16| sport == p || dport == p;
    match transport {
        Transport::Udp => {
            if port(53) {
                dns::dns(ctx, off, end, dns::Flavor::Dns, false)
            } else if port(5353) {
                dns::dns(ctx, off, end, dns::Flavor::Mdns, false)
            } else if port(5355) {
                dns::dns(ctx, off, end, dns::Flavor::Llmnr, false)
            } else if port(137) {
                dns::dns(ctx, off, end, dns::Flavor::Nbns, false)
            } else if port(67) || port(68) {
                dhcp::dhcp(ctx, off, end)
            } else if port(1900) {
                http::http(ctx, off, end, http::Kind::Ssdp)
            } else if port(443) {
                tls::quic(ctx, off, end)
            } else {
                false
            }
        }
        Transport::Tcp => {
            if tls::looks_like_tls(ctx, off, end) {
                tls::tls(ctx, off, end)
            } else if http::looks_like_http(ctx, off, end) {
                http::http(ctx, off, end, http::Kind::Http)
            } else if port(53) {
                dns::dns(ctx, off, end, dns::Flavor::Dns, true)
            } else {
                false
            }
        }
    }
}
