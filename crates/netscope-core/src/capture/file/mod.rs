//! Capture files: read classic pcap and pcapng (as a [`PacketSource`], so a
//! file is "recorded" by the same loop as a live interface) and write
//! pcapng. Implemented from the public format descriptions; files from
//! Wireshark, tcpdump and NetScope itself open the same way.
//!
//! Files are untrusted input: every length is checked before allocating,
//! and a file cut short simply ends early.

#[cfg(test)]
mod tests;
mod write;

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

use super::source::{Next, PacketSource, SourceNotes};
use super::{CaptureError, LinkType, RawPacket};
pub use write::write_pcapng;
use write::{BLOCK_EPB, BLOCK_IDB, BLOCK_SHB};

/// Largest packet accepted from a file.
const MAX_PACKET: usize = 256 * 1024;
/// Largest pcapng block accepted (a packet plus generous options).
const MAX_BLOCK: usize = MAX_PACKET + 64 * 1024;
const BLOCK_PACKET_OBSOLETE: u32 = 0x0000_0002;
const BLOCK_SIMPLE_PACKET: u32 = 0x0000_0003;
const OPT_IF_TSRESOL: u16 = 9;

/// Timestamp resolution of a pcapng interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolution {
    /// 10^-n seconds.
    Decimal(u32),
    /// 2^-n seconds.
    Binary(u32),
}

impl Resolution {
    fn to_micros(self, ticks: u64) -> i64 {
        let ticks = u128::from(ticks);
        let micros = match self {
            Resolution::Decimal(n) if n <= 6 => ticks * 10u128.pow(6 - n),
            Resolution::Decimal(n) => ticks / 10u128.pow((n - 6).min(30)),
            Resolution::Binary(n) => (ticks * 1_000_000) >> n.min(100),
        };
        i64::try_from(micros).unwrap_or(i64::MAX)
    }
}

#[derive(Debug, Clone, Copy)]
struct Interface {
    link: LinkType,
    snaplen: u32,
    resolution: Resolution,
}

#[derive(Debug)]
enum Format {
    Pcap {
        big_endian: bool,
        nanos: bool,
    },
    Pcapng {
        big_endian: bool,
        interfaces: Vec<Interface>,
    },
}

/// A pcap or pcapng file being read.
pub struct FileSource<R> {
    reader: R,
    format: Format,
    link_type: LinkType,
    /// Packets of interfaces with another link type than the first one.
    skipped: u32,
    /// The file ended in the middle of a block or packet.
    truncated: bool,
}

fn invalid(detail: impl Into<String>) -> CaptureError {
    CaptureError::InvalidFile(detail.into())
}

fn io_error(err: io::Error) -> CaptureError {
    CaptureError::Io(err.to_string())
}

fn u16_at(bytes: &[u8], at: usize, big_endian: bool) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
    Some(if big_endian {
        u16::from_be_bytes(raw)
    } else {
        u16::from_le_bytes(raw)
    })
}

fn u32_at(bytes: &[u8], at: usize, big_endian: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(if big_endian {
        u32::from_be_bytes(raw)
    } else {
        u32::from_le_bytes(raw)
    })
}

/// Open a capture file for reading.
pub fn open_file(path: &Path) -> Result<FileSource<BufReader<File>>, CaptureError> {
    let file = File::open(path).map_err(io_error)?;
    FileSource::new(BufReader::new(file))
}

impl<R: Read + Send> FileSource<R> {
    /// Read the file header (and, for pcapng, up to the first interface).
    pub fn new(mut reader: R) -> Result<Self, CaptureError> {
        let mut magic = [0u8; 4];
        reader
            .read_exact(&mut magic)
            .map_err(|_| invalid("the file is empty or too short"))?;
        let pcap = match magic {
            [0xa1, 0xb2, 0xc3, 0xd4] => Some((true, false)),
            [0xd4, 0xc3, 0xb2, 0xa1] => Some((false, false)),
            [0xa1, 0xb2, 0x3c, 0x4d] => Some((true, true)),
            [0x4d, 0x3c, 0xb2, 0xa1] => Some((false, true)),
            _ => None,
        };
        if let Some((big_endian, nanos)) = pcap {
            let mut header = [0u8; 20];
            reader
                .read_exact(&mut header)
                .map_err(|_| invalid("the pcap header is cut short"))?;
            let network = u32_at(&header, 16, big_endian).unwrap_or_default();
            return Ok(Self {
                reader,
                format: Format::Pcap { big_endian, nanos },
                link_type: LinkType((network & 0xffff) as u16),
                skipped: 0,
                truncated: false,
            });
        }
        if magic != BLOCK_SHB.to_le_bytes() {
            return Err(invalid("not a pcap or pcapng file"));
        }
        let mut source = Self {
            reader,
            format: Format::Pcapng {
                big_endian: false,
                interfaces: Vec::new(),
            },
            link_type: LinkType::ETHERNET,
            skipped: 0,
            truncated: false,
        };
        let mut length = [0u8; 4];
        if !source.fill(&mut length)? {
            return Err(invalid("the section header is cut short"));
        }
        let mut head = [0u8; 8];
        head[..4].copy_from_slice(&magic);
        head[4..].copy_from_slice(&length);
        if !source.section_header(&head)? {
            return Err(invalid("the section header is cut short"));
        }
        // Read up to the first interface to learn the link type.
        loop {
            match source.read_block()? {
                None => break,
                Some((BLOCK_IDB, body)) => {
                    source.add_interface(&body)?;
                    break;
                }
                Some((BLOCK_SHB, _)) => {}
                Some((BLOCK_EPB | BLOCK_SIMPLE_PACKET | BLOCK_PACKET_OBSOLETE, _)) => {
                    return Err(invalid("packet before any interface description"));
                }
                Some(_) => {}
            }
        }
        if let Format::Pcapng { interfaces, .. } = &source.format
            && let Some(first) = interfaces.first()
        {
            source.link_type = first.link;
        }
        Ok(source)
    }

    /// Packets left out because their interface had another link type.
    pub fn skipped(&self) -> u32 {
        self.skipped
    }

    /// The file ended in the middle of a packet.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Fill `buf`; `Ok(false)` at a clean end of file before any byte,
    /// and also (with `truncated` set) when the file stops mid-way.
    fn fill(&mut self, buf: &mut [u8]) -> Result<bool, CaptureError> {
        let mut read = 0;
        while read < buf.len() {
            match self.reader.read(&mut buf[read..]) {
                Ok(0) => {
                    if read > 0 {
                        self.truncated = true;
                    }
                    return Ok(false);
                }
                Ok(n) => read += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(io_error(err)),
            }
        }
        Ok(true)
    }

    fn big_endian(&self) -> bool {
        match self.format {
            Format::Pcap { big_endian, .. } | Format::Pcapng { big_endian, .. } => big_endian,
        }
    }

    /// Next pcapng block as (type, body without the trailing length).
    fn read_block(&mut self) -> Result<Option<(u32, Vec<u8>)>, CaptureError> {
        let mut head = [0u8; 8];
        if !self.fill(&mut head)? {
            return Ok(None);
        }
        let kind_raw = [head[0], head[1], head[2], head[3]];
        if kind_raw == BLOCK_SHB.to_le_bytes() {
            // A new section; its header decides the byte order again.
            if !self.section_header(&head)? {
                return Ok(None);
            }
            return Ok(Some((BLOCK_SHB, Vec::new())));
        }
        let big_endian = self.big_endian();
        let kind = u32_at(&head, 0, big_endian).unwrap_or_default();
        let total = u32_at(&head, 4, big_endian).unwrap_or_default() as usize;
        if !(12..=MAX_BLOCK).contains(&total) || !total.is_multiple_of(4) {
            return Err(invalid(format!("bad block length {total}")));
        }
        let mut body = vec![0u8; total - 8];
        if !self.fill(&mut body)? {
            return Ok(None);
        }
        body.truncate(total - 12);
        Ok(Some((kind, body)))
    }

    /// A Section Header Block: `head` holds its type and length. Reads the
    /// byte-order magic and the rest, and forgets the interfaces of the
    /// previous section. `Ok(false)` when the file ends inside it.
    fn section_header(&mut self, head: &[u8; 8]) -> Result<bool, CaptureError> {
        let mut magic = [0u8; 4];
        if !self.fill(&mut magic)? {
            return Ok(false);
        }
        let big_endian = match magic {
            [0x1a, 0x2b, 0x3c, 0x4d] => true,
            [0x4d, 0x3c, 0x2b, 0x1a] => false,
            _ => return Err(invalid("bad byte-order magic")),
        };
        let total = u32_at(head, 4, big_endian).unwrap_or_default() as usize;
        if !(28..=MAX_BLOCK).contains(&total) || !total.is_multiple_of(4) {
            return Err(invalid("bad section header length"));
        }
        let mut rest = vec![0u8; total - 12];
        if !self.fill(&mut rest)? {
            return Ok(false);
        }
        self.format = Format::Pcapng {
            big_endian,
            interfaces: Vec::new(),
        };
        Ok(true)
    }

    fn add_interface(&mut self, body: &[u8]) -> Result<(), CaptureError> {
        let big_endian = self.big_endian();
        let (Some(link), Some(snaplen)) =
            (u16_at(body, 0, big_endian), u32_at(body, 4, big_endian))
        else {
            return Err(invalid("interface description is cut short"));
        };
        let mut resolution = Resolution::Decimal(6);
        let mut at = 8;
        while let (Some(code), Some(len)) = (
            u16_at(body, at, big_endian),
            u16_at(body, at + 2, big_endian),
        ) {
            let len = usize::from(len);
            if code == 0 {
                break;
            }
            if code == OPT_IF_TSRESOL
                && len == 1
                && let Some(&value) = body.get(at + 4)
            {
                resolution = if value & 0x80 == 0 {
                    Resolution::Decimal(u32::from(value))
                } else {
                    Resolution::Binary(u32::from(value & 0x7f))
                };
            }
            at += 4 + len + (4 - len % 4) % 4;
        }
        if let Format::Pcapng { interfaces, .. } = &mut self.format {
            interfaces.push(Interface {
                link: LinkType(link),
                snaplen,
                resolution,
            });
        }
        Ok(())
    }

    fn interface(&self, id: u32) -> Option<Interface> {
        match &self.format {
            Format::Pcapng { interfaces, .. } => interfaces.get(id as usize).copied(),
            Format::Pcap { .. } => None,
        }
    }

    /// Turn a packet block into a packet of the capture's link type.
    fn packet_block(&mut self, kind: u32, body: &[u8]) -> Result<Option<RawPacket>, CaptureError> {
        let big_endian = self.big_endian();
        let read32 = |at| u32_at(body, at, big_endian);
        let (interface_id, ts, captured, original, data_at) = match kind {
            BLOCK_EPB => {
                let (Some(id), Some(hi), Some(lo), Some(cap), Some(orig)) =
                    (read32(0), read32(4), read32(8), read32(12), read32(16))
                else {
                    return Err(invalid("packet block is cut short"));
                };
                (
                    id,
                    (u64::from(hi) << 32) | u64::from(lo),
                    cap as usize,
                    orig,
                    20,
                )
            }
            BLOCK_PACKET_OBSOLETE => {
                let (Some(id), Some(hi), Some(lo), Some(cap), Some(orig)) = (
                    u16_at(body, 0, big_endian),
                    read32(4),
                    read32(8),
                    read32(12),
                    read32(16),
                ) else {
                    return Err(invalid("packet block is cut short"));
                };
                (
                    u32::from(id),
                    (u64::from(hi) << 32) | u64::from(lo),
                    cap as usize,
                    orig,
                    20,
                )
            }
            _ => {
                // Simple Packet Block: no interface id, no time.
                let Some(orig) = read32(0) else {
                    return Err(invalid("packet block is cut short"));
                };
                let snaplen = self.interface(0).map_or(u32::MAX, |i| i.snaplen.max(1));
                let cap = (orig.min(snaplen) as usize).min(body.len().saturating_sub(4));
                (0, 0, cap, orig, 4)
            }
        };
        if captured > MAX_PACKET || data_at + captured > body.len() {
            return Err(invalid("packet length beyond its block"));
        }
        let Some(interface) = self.interface(interface_id) else {
            return Err(invalid("packet of an undeclared interface"));
        };
        if interface.link != self.link_type {
            self.skipped += 1;
            return Ok(None);
        }
        Ok(Some(RawPacket {
            ts_us: interface.resolution.to_micros(ts),
            orig_len: original.max(captured as u32),
            data: body[data_at..data_at + captured].to_vec(),
        }))
    }

    fn next_pcap(&mut self, big_endian: bool, nanos: bool) -> Result<Next, CaptureError> {
        let mut header = [0u8; 16];
        if !self.fill(&mut header)? {
            return Ok(Next::End);
        }
        let read = |at| u32_at(&header, at, big_endian).unwrap_or_default();
        let (sec, frac, captured, original) = (read(0), read(4), read(8) as usize, read(12));
        if captured > MAX_PACKET {
            return Err(invalid(format!("packet of {captured} bytes")));
        }
        let mut data = vec![0u8; captured];
        if !self.fill(&mut data)? {
            return Ok(Next::End);
        }
        let micros = if nanos {
            i64::from(frac) / 1000
        } else {
            i64::from(frac)
        };
        Ok(Next::Packet(RawPacket {
            ts_us: i64::from(sec) * 1_000_000 + micros,
            orig_len: original.max(captured as u32),
            data,
        }))
    }
}

impl<R: Read + Send> PacketSource for FileSource<R> {
    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn notes(&self) -> SourceNotes {
        SourceNotes {
            skipped: self.skipped,
            truncated: self.truncated,
        }
    }

    fn next(&mut self) -> Result<Next, CaptureError> {
        if let Format::Pcap { big_endian, nanos } = self.format {
            return self.next_pcap(big_endian, nanos);
        }
        loop {
            let Some((kind, body)) = self.read_block()? else {
                return Ok(Next::End);
            };
            match kind {
                BLOCK_IDB => self.add_interface(&body)?,
                BLOCK_EPB | BLOCK_SIMPLE_PACKET | BLOCK_PACKET_OBSOLETE => {
                    if let Some(packet) = self.packet_block(kind, &body)? {
                        return Ok(Next::Packet(packet));
                    }
                }
                // Section headers are handled while reading; statistics,
                // name resolution and custom blocks are not needed.
                _ => {}
            }
        }
    }
}
