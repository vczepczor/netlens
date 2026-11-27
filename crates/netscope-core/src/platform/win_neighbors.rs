//! Windows neighbour table via `GetIpNetTable2` (IPv4 and IPv6, no admin).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpNetTable2, MIB_IPNET_TABLE2};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, NlnsIncomplete, NlnsUnreachable,
};

use super::neighbors::{Neighbor, NeighborTable, neighbor};
use crate::diag::DiagError;

pub struct WindowsNeighbors;

/// Frees the table allocated by `GetIpNetTable2`.
struct TableGuard(*mut MIB_IPNET_TABLE2);

impl Drop for TableGuard {
    fn drop(&mut self) {
        // SAFETY: the pointer came from GetIpNetTable2 and is freed once.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

impl NeighborTable for WindowsNeighbors {
    fn neighbors(&self) -> Result<Vec<Neighbor>, DiagError> {
        let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        // SAFETY: GetIpNetTable2 allocates the table and writes its address.
        let status = unsafe { GetIpNetTable2(AF_UNSPEC, &mut table) };
        if status.0 != 0 || table.is_null() {
            return Err(DiagError::Io(format!(
                "GetIpNetTable2 failed (code {})",
                status.0
            )));
        }
        let guard = TableGuard(table);

        // SAFETY: the table holds NumEntries rows laid out contiguously
        // starting at `Table`; it stays alive until `guard` is dropped.
        let rows = unsafe {
            let count = (*guard.0).NumEntries as usize;
            std::slice::from_raw_parts((*guard.0).Table.as_ptr(), count)
        };

        let mut out = Vec::new();
        for row in rows {
            if row.State == NlnsUnreachable || row.State == NlnsIncomplete {
                continue;
            }
            let len = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
            if len != 6 {
                continue;
            }
            let mac = row.PhysicalAddress[..len]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":");
            // SAFETY: si_family tells which union member is valid.
            let ip = unsafe {
                match row.Address.si_family {
                    f if f == AF_INET => {
                        let raw = row.Address.Ipv4.sin_addr.S_un.S_addr;
                        IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
                    }
                    f if f == AF_INET6 => {
                        IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte))
                    }
                    _ => continue,
                }
            };
            if let Some(n) = neighbor(ip, &mac) {
                out.push(n);
            }
        }
        Ok(out)
    }
}
