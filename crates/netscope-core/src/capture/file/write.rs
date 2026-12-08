//! pcapng writer (IETF draft "PCAP Next Generation Dump File Format"):
//! one Section Header Block, one Interface Description Block and an
//! Enhanced Packet Block per packet. Microsecond timestamps (the default
//! resolution), little-endian like the machines NetScope runs on.

use std::io::{self, Write};

use crate::capture::{LinkType, RawPacket};

pub(super) const BLOCK_SHB: u32 = 0x0A0D_0D0A;
pub(super) const BLOCK_IDB: u32 = 0x0000_0001;
pub(super) const BLOCK_EPB: u32 = 0x0000_0006;
pub(super) const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
const OPT_END: u16 = 0;
const OPT_SHB_USERAPPL: u16 = 4;
const OPT_IF_NAME: u16 = 2;

fn pad4(len: usize) -> usize {
    (4 - len % 4) % 4
}

fn option(out: &mut Vec<u8>, code: u16, value: &[u8]) {
    let len = value.len().min(usize::from(u16::MAX) - 3);
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&value[..len]);
    out.extend(std::iter::repeat_n(0, pad4(len)));
}

fn block(w: &mut impl Write, kind: u32, body: &[u8]) -> io::Result<()> {
    let total = u32::try_from(12 + body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block too large"))?;
    w.write_all(&kind.to_le_bytes())?;
    w.write_all(&total.to_le_bytes())?;
    w.write_all(body)?;
    w.write_all(&total.to_le_bytes())
}

/// Write a capture as pcapng. `interface` is stored as the interface name
/// (optional – leave it out to keep adapter names private).
pub fn write_pcapng(
    w: &mut impl Write,
    link: LinkType,
    snaplen: u32,
    interface: Option<&str>,
    packets: &[RawPacket],
) -> io::Result<()> {
    // Section Header Block.
    let mut shb = Vec::new();
    shb.extend_from_slice(&BYTE_ORDER_MAGIC.to_le_bytes());
    shb.extend_from_slice(&1u16.to_le_bytes()); // major
    shb.extend_from_slice(&0u16.to_le_bytes()); // minor
    shb.extend_from_slice(&(-1i64).to_le_bytes()); // section length unknown
    let app = format!("NetScope {}", env!("CARGO_PKG_VERSION"));
    option(&mut shb, OPT_SHB_USERAPPL, app.as_bytes());
    option(&mut shb, OPT_END, &[]);
    block(w, BLOCK_SHB, &shb)?;

    // Interface Description Block (default resolution: microseconds).
    let mut idb = Vec::new();
    idb.extend_from_slice(&link.0.to_le_bytes());
    idb.extend_from_slice(&0u16.to_le_bytes());
    idb.extend_from_slice(&snaplen.to_le_bytes());
    if let Some(name) = interface {
        option(&mut idb, OPT_IF_NAME, name.as_bytes());
        option(&mut idb, OPT_END, &[]);
    }
    block(w, BLOCK_IDB, &idb)?;

    // Enhanced Packet Blocks.
    let mut epb = Vec::new();
    for packet in packets {
        epb.clear();
        let ts = packet.ts_us.max(0) as u64;
        let captured = u32::try_from(packet.data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;
        epb.extend_from_slice(&0u32.to_le_bytes()); // interface 0
        epb.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(ts as u32).to_le_bytes());
        epb.extend_from_slice(&captured.to_le_bytes());
        epb.extend_from_slice(&packet.orig_len.max(captured).to_le_bytes());
        epb.extend_from_slice(&packet.data);
        epb.extend(std::iter::repeat_n(0, pad4(packet.data.len())));
        block(w, BLOCK_EPB, &epb)?;
    }
    w.flush()
}
