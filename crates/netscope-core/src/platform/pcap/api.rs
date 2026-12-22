//! Minimal FFI to libpcap / Npcap, loaded at run time with `libloading`.
//!
//! Nothing is linked at build time: the app starts (and CI builds) without
//! Npcap, and NetScope never ships Npcap (its license forbids redistribution).
//! Only the functions NetScope needs are resolved.

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use libloading::Library;

/// `PCAP_ERRBUF_SIZE` from `pcap.h`.
const ERRBUF_SIZE: usize = 256;

/// `pcap_activate` error: the user lacks the rights to capture.
pub const PCAP_ERROR_PERM_DENIED: c_int = -8;
/// `pcap_activate` error: the device cannot do monitor mode.
const PCAP_ERROR_RFMON_NOTSUP: c_int = -6;

/// Opaque `pcap_t`.
#[repr(C)]
pub struct RawPcap {
    _private: [u8; 0],
}

/// `struct pcap_addr`.
#[repr(C)]
struct PcapAddr {
    next: *mut PcapAddr,
    addr: *mut c_void,
    netmask: *mut c_void,
    broadaddr: *mut c_void,
    dstaddr: *mut c_void,
}

/// `struct pcap_if` (`pcap_if_t`).
#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut PcapAddr,
    flags: c_uint,
}

type FnLibVersion = unsafe extern "C" fn() -> *const c_char;
type FnFindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FnFreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type FnCreate = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut RawPcap;
type FnSetInt = unsafe extern "C" fn(*mut RawPcap, c_int) -> c_int;
type FnActivate = unsafe extern "C" fn(*mut RawPcap) -> c_int;
type FnCanSetRfmon = unsafe extern "C" fn(*mut RawPcap) -> c_int;
type FnGetErr = unsafe extern "C" fn(*mut RawPcap) -> *const c_char;
type FnClose = unsafe extern "C" fn(*mut RawPcap);
type FnDatalink = unsafe extern "C" fn(*mut RawPcap) -> c_int;
type FnSendPacket = unsafe extern "C" fn(*mut RawPcap, *const u8, c_int) -> c_int;
type FnNextEx = unsafe extern "C" fn(*mut RawPcap, *mut *mut PktHeader, *mut *const u8) -> c_int;
type FnCompile =
    unsafe extern "C" fn(*mut RawPcap, *mut BpfProgram, *const c_char, c_int, c_uint) -> c_int;
type FnSetFilter = unsafe extern "C" fn(*mut RawPcap, *mut BpfProgram) -> c_int;
type FnFreeCode = unsafe extern "C" fn(*mut BpfProgram);
type FnStats = unsafe extern "C" fn(*mut RawPcap, *mut PcapStat) -> c_int;

/// `struct timeval` as used in `pcap_pkthdr`: two 32-bit longs on Windows,
/// the platform `timeval` elsewhere.
#[cfg(windows)]
#[repr(C)]
struct TimeVal {
    sec: i32,
    usec: i32,
}
#[cfg(unix)]
type TimeVal = libc::timeval;

/// Microseconds since the Unix epoch.
fn timeval_micros(ts: &TimeVal) -> i64 {
    #[cfg(windows)]
    let (sec, usec) = (i64::from(ts.sec), i64::from(ts.usec));
    #[cfg(unix)]
    #[allow(clippy::useless_conversion)] // field widths differ per platform
    let (sec, usec) = (i64::from(ts.tv_sec), i64::from(ts.tv_usec));
    sec.saturating_mul(1_000_000).saturating_add(usec)
}

/// `struct pcap_pkthdr`.
#[repr(C)]
pub struct PktHeader {
    ts: TimeVal,
    caplen: u32,
    len: u32,
}

/// `struct pcap_stat`. Windows adds three more counters after these; the
/// spare room keeps the call safe whichever layout the library uses.
#[repr(C)]
#[derive(Default)]
pub struct PcapStat {
    ps_recv: c_uint,
    ps_drop: c_uint,
    ps_ifdrop: c_uint,
    _spare: [c_uint; 5],
}

/// `struct bpf_program`.
#[repr(C)]
pub struct BpfProgram {
    bf_len: c_uint,
    bf_insns: *mut c_void,
}

/// `PCAP_NETMASK_UNKNOWN`.
const NETMASK_UNKNOWN: c_uint = 0xffff_ffff;
/// `DLT_EN10MB`: Ethernet (and Wi-Fi adapters in Ethernet emulation).
pub const DLT_EN10MB: i32 = 1;
/// `PCAP_IF_LOOPBACK` flag of `pcap_if.flags`.
const PCAP_IF_LOOPBACK: c_uint = 0x0000_0001;
/// Kernel buffer requested for interactive captures (fewer drops in bursts).
const CAPTURE_BUFFER_BYTES: c_int = 8 * 1024 * 1024;

/// Resolved libpcap functions. The `Library` is kept alive for as long as
/// the function pointers exist (the struct is never dropped while shared).
pub struct PcapApi {
    _library: Library,
    lib_version: FnLibVersion,
    findalldevs: FnFindAllDevs,
    freealldevs: FnFreeAllDevs,
    create: FnCreate,
    set_snaplen: FnSetInt,
    set_promisc: FnSetInt,
    set_timeout: FnSetInt,
    set_immediate_mode: FnSetInt,
    activate: FnActivate,
    geterr: FnGetErr,
    close: FnClose,
    datalink: FnDatalink,
    sendpacket: FnSendPacket,
    next_ex: FnNextEx,
    compile: FnCompile,
    setfilter: FnSetFilter,
    freecode: FnFreeCode,
    /// Optional: old or unusual builds may lack them; capture still works.
    stats: Option<FnStats>,
    set_buffer_size: Option<FnSetInt>,
    /// Wi-Fi monitor mode (libpcap ≥ 1.0; Npcap with raw 802.11 support).
    can_set_rfmon: Option<FnCanSetRfmon>,
    set_rfmon: Option<FnSetInt>,
}

/// A capture device as libpcap lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapDevice {
    /// Name for `pcap_create` (`eth0`, `en0`, `\Device\NPF_{GUID}`).
    pub name: String,
    /// Human-readable description (Windows adapter name), may be empty.
    pub description: String,
    pub ipv4: Vec<Ipv4Addr>,
    pub is_loopback: bool,
}

/// How to open a live capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenOptions {
    /// Bytes kept of each packet.
    pub snaplen: i32,
    /// Read timeout: `next_*` returns `None` when it expires.
    pub timeout_ms: i32,
    /// Also receive frames addressed to other machines.
    pub promiscuous: bool,
    /// Ask for a larger kernel buffer (interactive capture).
    pub large_buffer: bool,
    /// Wi-Fi monitor mode: receive all 802.11 frames on the channel. The
    /// adapter leaves its network while the handle is open.
    pub monitor: bool,
}

/// One captured packet with its pcap header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapPacket {
    /// Capture time, microseconds since the Unix epoch.
    pub ts_us: i64,
    /// Length on the wire (may exceed `data.len()` when cut by the snaplen).
    pub orig_len: u32,
    pub data: Vec<u8>,
}

/// Counters of the capture driver since the handle was opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PcapStats {
    pub received: u32,
    /// Dropped because the buffer was full (NetScope too slow).
    pub dropped: u32,
    /// Dropped by the network interface or its driver.
    pub if_dropped: u32,
}

/// The library is loaded once and then kept for the process lifetime
/// (unloading native code that may still run is unsafe). A failed load is
/// retried next time, so installing Npcap while the app runs works.
static LOADED: Mutex<Option<Arc<PcapApi>>> = Mutex::new(None);

/// Load libpcap / Npcap (or return the already loaded one).
pub fn load() -> Result<Arc<PcapApi>, String> {
    let mut slot = LOADED
        .lock()
        .map_err(|_| "pcap loader poisoned".to_owned())?;
    if let Some(api) = slot.as_ref() {
        return Ok(api.clone());
    }
    let library = open_library()?;
    let api = Arc::new(PcapApi::resolve(library)?);
    *slot = Some(api.clone());
    Ok(api)
}

/// Npcap is loaded **only** from `<System32>\Npcap\wpcap.dll`; its
/// dependency `Packet.dll` is searched in that folder and System32 only, so
/// a DLL planted next to NetScope or in the working directory is never used.
#[cfg(windows)]
fn open_library() -> Result<Library, String> {
    use libloading::os::windows::{
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, Library as WinLibrary,
    };
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut buf = [0u16; 260];
    // SAFETY: the buffer is valid for its whole length.
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 || len >= buf.len() {
        return Err("cannot determine the system directory".to_owned());
    }
    let path = std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len]))
        .join("Npcap")
        .join("wpcap.dll");
    if !path.is_file() {
        return Err(format!("{} not found", path.display()));
    }
    // SAFETY: loading Npcap runs its initialisers; it is a trusted system
    // component installed by the user into a folder only admins can write.
    unsafe {
        WinLibrary::load_with_flags(
            &path,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map(Library::from)
    .map_err(|e| format!("cannot load {}: {e}", path.display()))
}

/// System libpcap. Linux distributions ship it as `libpcap.so.1` (older
/// Debian also as `libpcap.so.0.8`); macOS has it in the dyld shared cache.
#[cfg(unix)]
fn open_library() -> Result<Library, String> {
    #[cfg(target_os = "macos")]
    const CANDIDATES: &[&str] = &["/usr/lib/libpcap.A.dylib", "libpcap.dylib"];
    #[cfg(not(target_os = "macos"))]
    const CANDIDATES: &[&str] = &["libpcap.so.1", "libpcap.so.0.8", "libpcap.so"];

    let mut errors = Vec::new();
    for name in CANDIDATES {
        // SAFETY: libpcap is a system library; its initialisers are trusted.
        match unsafe { Library::new(*name) } {
            Ok(library) => return Ok(library),
            Err(err) => errors.push(format!("{name}: {err}")),
        }
    }
    Err(errors.join("; "))
}

impl PcapApi {
    fn resolve(library: Library) -> Result<Self, String> {
        /// Copy a function pointer out of the library.
        ///
        /// SAFETY (for callers): `T` must match the C signature of `name`.
        unsafe fn sym<T: Copy>(library: &Library, name: &str) -> Result<T, String> {
            // SAFETY: guaranteed by the caller (signature matches).
            unsafe { library.get::<T>(name.as_bytes()) }
                .map(|s| *s)
                .map_err(|e| format!("missing symbol {name}: {e}"))
        }
        // SAFETY: every type alias above matches the libpcap prototype.
        unsafe {
            Ok(Self {
                lib_version: sym(&library, "pcap_lib_version")?,
                findalldevs: sym(&library, "pcap_findalldevs")?,
                freealldevs: sym(&library, "pcap_freealldevs")?,
                create: sym(&library, "pcap_create")?,
                set_snaplen: sym(&library, "pcap_set_snaplen")?,
                set_promisc: sym(&library, "pcap_set_promisc")?,
                set_timeout: sym(&library, "pcap_set_timeout")?,
                set_immediate_mode: sym(&library, "pcap_set_immediate_mode")?,
                activate: sym(&library, "pcap_activate")?,
                geterr: sym(&library, "pcap_geterr")?,
                close: sym(&library, "pcap_close")?,
                datalink: sym(&library, "pcap_datalink")?,
                sendpacket: sym(&library, "pcap_sendpacket")?,
                next_ex: sym(&library, "pcap_next_ex")?,
                compile: sym(&library, "pcap_compile")?,
                setfilter: sym(&library, "pcap_setfilter")?,
                freecode: sym(&library, "pcap_freecode")?,
                stats: sym(&library, "pcap_stats").ok(),
                set_buffer_size: sym(&library, "pcap_set_buffer_size").ok(),
                can_set_rfmon: sym(&library, "pcap_can_set_rfmon").ok(),
                set_rfmon: sym(&library, "pcap_set_rfmon").ok(),
                _library: library,
            })
        }
    }

    /// Library version, e.g. `Npcap version 1.80, based on libpcap version 1.10.5`.
    pub fn version(&self) -> String {
        // SAFETY: returns a static NUL-terminated string.
        unsafe { cstr((self.lib_version)()) }
    }

    /// All capture devices with their IPv4 addresses.
    pub fn devices(&self) -> Result<Vec<PcapDevice>, String> {
        let mut errbuf = [0 as c_char; ERRBUF_SIZE];
        let mut head: *mut PcapIf = std::ptr::null_mut();
        // SAFETY: valid out-pointer and error buffer of the documented size.
        if unsafe { (self.findalldevs)(&mut head, errbuf.as_mut_ptr()) } != 0 {
            // SAFETY: libpcap wrote a NUL-terminated message into errbuf.
            return Err(unsafe { cstr(errbuf.as_ptr()) });
        }
        let mut devices = Vec::new();
        let mut node = head;
        // SAFETY: we only walk the list libpcap returned, then free it once.
        unsafe {
            while let Some(dev) = node.as_ref() {
                let mut ipv4 = Vec::new();
                let mut addr = dev.addresses;
                while let Some(a) = addr.as_ref() {
                    if let Some(ip) = sockaddr_ipv4(a.addr) {
                        ipv4.push(ip);
                    }
                    addr = a.next;
                }
                devices.push(PcapDevice {
                    name: cstr(dev.name),
                    description: cstr(dev.description),
                    ipv4,
                    is_loopback: dev.flags & PCAP_IF_LOOPBACK != 0,
                });
                node = dev.next;
            }
            if !head.is_null() {
                (self.freealldevs)(head);
            }
        }
        Ok(devices)
    }

    /// Open and activate a live capture on `device` (not promiscuous,
    /// default kernel buffer) – for the short-lived handles of scans.
    pub fn open(
        self: &Arc<Self>,
        device: &str,
        snaplen: i32,
        timeout_ms: i32,
    ) -> Result<PcapHandle, OpenError> {
        self.open_with(
            device,
            &OpenOptions {
                snaplen,
                timeout_ms,
                promiscuous: false,
                large_buffer: false,
                monitor: false,
            },
        )
    }

    /// A created, not yet activated handle (closed on drop).
    fn create(self: &Arc<Self>, device: &str) -> Result<PcapHandle, OpenError> {
        let name = CString::new(device).map_err(|_| OpenError::Failed {
            code: 0,
            detail: "device name contains NUL".to_owned(),
        })?;
        let mut errbuf = [0 as c_char; ERRBUF_SIZE];
        // SAFETY: valid C string and error buffer.
        let raw = unsafe { (self.create)(name.as_ptr(), errbuf.as_mut_ptr()) };
        if raw.is_null() {
            return Err(OpenError::Failed {
                code: 0,
                // SAFETY: libpcap wrote a NUL-terminated message.
                detail: unsafe { cstr(errbuf.as_ptr()) },
            });
        }
        Ok(PcapHandle {
            api: self.clone(),
            raw,
        })
    }

    /// Whether `device` supports Wi-Fi monitor mode. Opens nothing for
    /// capture: libpcap only asks the driver. `false` when unknown.
    pub fn can_monitor(self: &Arc<Self>, device: &str) -> bool {
        let (Some(can_set_rfmon), Some(_)) = (self.can_set_rfmon, self.set_rfmon) else {
            return false;
        };
        let Ok(handle) = self.create(device) else {
            return false;
        };
        // SAFETY: `handle.raw` is created and not activated.
        unsafe { can_set_rfmon(handle.raw) == 1 }
    }

    /// Open and activate a live capture on `device`.
    pub fn open_with(
        self: &Arc<Self>,
        device: &str,
        options: &OpenOptions,
    ) -> Result<PcapHandle, OpenError> {
        // From here on the handle is closed by Drop, also on errors.
        let handle = self.create(device)?;
        let raw = handle.raw;
        if options.monitor {
            let (Some(can_set_rfmon), Some(set_rfmon)) = (self.can_set_rfmon, self.set_rfmon)
            else {
                return Err(OpenError::MonitorUnsupported(
                    "this pcap library has no monitor mode".to_owned(),
                ));
            };
            // SAFETY: `raw` is a created, not yet activated handle.
            match unsafe { can_set_rfmon(raw) } {
                1 => {}
                0 => {
                    return Err(OpenError::MonitorUnsupported(
                        "the adapter or its driver cannot do monitor mode".to_owned(),
                    ));
                }
                PCAP_ERROR_PERM_DENIED => {
                    return Err(OpenError::PermissionDenied(handle.last_error()));
                }
                code => {
                    return Err(OpenError::Failed {
                        code,
                        detail: handle.last_error(),
                    });
                }
            }
            // SAFETY: as above.
            unsafe { set_rfmon(raw, 1) };
        }
        // SAFETY: `raw` is a created, not yet activated handle.
        let status = unsafe {
            (self.set_snaplen)(raw, options.snaplen);
            (self.set_promisc)(raw, c_int::from(options.promiscuous));
            (self.set_timeout)(raw, options.timeout_ms);
            (self.set_immediate_mode)(raw, 1);
            if let (true, Some(set_buffer_size)) = (options.large_buffer, self.set_buffer_size) {
                set_buffer_size(raw, CAPTURE_BUFFER_BYTES);
            }
            (self.activate)(raw)
        };
        if status < 0 {
            let detail = handle.last_error();
            return Err(if status == PCAP_ERROR_PERM_DENIED {
                OpenError::PermissionDenied(detail)
            } else if status == PCAP_ERROR_RFMON_NOTSUP {
                OpenError::MonitorUnsupported(detail)
            } else {
                OpenError::Failed {
                    code: status,
                    detail,
                }
            });
        }
        Ok(handle)
    }
}

/// Why a capture could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    PermissionDenied(String),
    /// Monitor mode was asked for, but the adapter cannot do it.
    MonitorUnsupported(String),
    Failed {
        code: i32,
        detail: String,
    },
}

/// An activated capture handle, closed on drop.
pub struct PcapHandle {
    api: Arc<PcapApi>,
    raw: *mut RawPcap,
}

// SAFETY: a pcap_t may be used from any thread as long as only one thread
// uses it at a time, which `&mut self`/ownership guarantees.
unsafe impl Send for PcapHandle {}

impl PcapHandle {
    fn last_error(&self) -> String {
        // SAFETY: valid handle; returns a NUL-terminated buffer it owns.
        unsafe { cstr((self.api.geterr)(self.raw)) }
    }

    /// Link-layer type (`DLT_*`), see [`DLT_EN10MB`].
    pub fn datalink(&self) -> i32 {
        // SAFETY: activated handle.
        unsafe { (self.api.datalink)(self.raw) }
    }

    /// Only deliver packets matching a BPF filter expression (tcpdump syntax).
    pub fn set_filter(&mut self, expression: &str) -> Result<(), String> {
        let expr = CString::new(expression).map_err(|_| "filter contains NUL".to_owned())?;
        let mut program = BpfProgram {
            bf_len: 0,
            bf_insns: std::ptr::null_mut(),
        };
        // SAFETY: activated handle, valid C string and program struct.
        if unsafe { (self.api.compile)(self.raw, &mut program, expr.as_ptr(), 1, NETMASK_UNKNOWN) }
            != 0
        {
            return Err(self.last_error());
        }
        // SAFETY: `program` was filled by pcap_compile and is freed once.
        let result = unsafe { (self.api.setfilter)(self.raw, &mut program) };
        // SAFETY: frees the code compiled above exactly once.
        unsafe { (self.api.freecode)(&mut program) };
        if result != 0 {
            return Err(self.last_error());
        }
        Ok(())
    }

    /// Send one complete link-layer frame.
    pub fn send(&mut self, frame: &[u8]) -> Result<(), String> {
        let len = c_int::try_from(frame.len()).map_err(|_| "frame too large".to_owned())?;
        // SAFETY: the buffer is valid for `len` bytes during the call.
        if unsafe { (self.api.sendpacket)(self.raw, frame.as_ptr(), len) } != 0 {
            return Err(self.last_error());
        }
        Ok(())
    }

    /// Next captured frame, or `None` when the read timeout of the handle
    /// expired without a packet.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.next_packet()?.map(|packet| packet.data))
    }

    /// Next captured packet with its time and original length, or `None`
    /// when the read timeout of the handle expired without a packet.
    pub fn next_packet(&mut self) -> Result<Option<PcapPacket>, String> {
        let mut header: *mut PktHeader = std::ptr::null_mut();
        let mut data: *const u8 = std::ptr::null();
        // SAFETY: valid out-pointers; the returned buffers stay valid until
        // the next call, and we copy them right away.
        match unsafe { (self.api.next_ex)(self.raw, &mut header, &mut data) } {
            1 => {
                // SAFETY: on success both pointers are set by libpcap.
                let Some(header) = (unsafe { header.as_ref() }) else {
                    return Ok(None);
                };
                if data.is_null() {
                    return Ok(None);
                }
                let len = header.caplen as usize;
                // SAFETY: libpcap guarantees `caplen` readable bytes at `data`.
                let data = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
                Ok(Some(PcapPacket {
                    ts_us: timeval_micros(&header.ts),
                    orig_len: header.len,
                    data,
                }))
            }
            0 => Ok(None),
            _ => Err(self.last_error()),
        }
    }

    /// Driver counters, `None` when the library cannot report them.
    pub fn stats(&mut self) -> Option<PcapStats> {
        let stats_fn = self.api.stats?;
        let mut raw = PcapStat::default();
        // SAFETY: activated handle; `raw` is larger than any `pcap_stat`.
        if unsafe { stats_fn(self.raw, &mut raw) } != 0 {
            return None;
        }
        Some(PcapStats {
            received: raw.ps_recv,
            dropped: raw.ps_drop,
            if_dropped: raw.ps_ifdrop,
        })
    }
}

impl Drop for PcapHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from pcap_create and is closed once.
        unsafe { (self.api.close)(self.raw) }
    }
}

/// Copy a C string (NULL → empty).
///
/// SAFETY: `ptr` is NULL or points to a NUL-terminated string.
unsafe fn cstr(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

/// `AF_INET` is 2 on Windows, Linux and macOS.
const AF_INET: u8 = 2;

/// Read an IPv4 address from a `sockaddr` (NULL or other families → None).
///
/// `sockaddr_in` keeps the port at bytes 2..4 and the address at 4..8 on all
/// three systems; only the family field differs (BSD has a length byte
/// first, Windows/Linux a native-endian u16).
///
/// SAFETY: `ptr` is NULL or points to a valid `sockaddr` of at least 8 bytes
/// when its family is `AF_INET`.
unsafe fn sockaddr_ipv4(ptr: *const c_void) -> Option<Ipv4Addr> {
    if ptr.is_null() {
        return None;
    }
    let bytes = ptr.cast::<u8>();
    // SAFETY: every sockaddr has at least the 2-byte family header.
    let header = unsafe { [*bytes, *bytes.add(1)] };
    if sockaddr_family(header) != AF_INET {
        return None;
    }
    // SAFETY: AF_INET sockaddrs are at least 16 bytes long.
    let octets = unsafe { [*bytes.add(4), *bytes.add(5), *bytes.add(6), *bytes.add(7)] };
    Some(Ipv4Addr::from(octets))
}

fn sockaddr_family(header: [u8; 2]) -> u8 {
    if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )) {
        header[1]
    } else {
        // Native-endian u16; every supported target is little-endian, so
        // a family below 256 sits in the first byte.
        u16::from_ne_bytes(header).try_into().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sockaddr_in(ip: [u8; 4]) -> [u8; 16] {
        let mut raw = [0u8; 16];
        if cfg!(target_os = "macos") {
            raw[0] = 16;
            raw[1] = AF_INET;
        } else {
            raw[..2].copy_from_slice(&u16::from(AF_INET).to_ne_bytes());
        }
        raw[4..8].copy_from_slice(&ip);
        raw
    }

    #[test]
    fn reads_ipv4_sockaddr() {
        let raw = sockaddr_in([192, 168, 1, 20]);
        let ip = unsafe { sockaddr_ipv4(raw.as_ptr().cast()) };
        assert_eq!(ip, Some(Ipv4Addr::new(192, 168, 1, 20)));
    }

    #[test]
    fn ignores_null_and_other_families() {
        assert_eq!(unsafe { sockaddr_ipv4(std::ptr::null()) }, None);
        let mut raw = sockaddr_in([10, 0, 0, 1]);
        if cfg!(target_os = "macos") {
            raw[1] = 30; // AF_INET6 on macOS
        } else {
            raw[0] = 23; // AF_INET6 on Windows (10 on Linux; anything but 2)
        }
        assert_eq!(unsafe { sockaddr_ipv4(raw.as_ptr().cast()) }, None);
    }

    #[test]
    fn converts_packet_times_to_microseconds() {
        #[cfg(windows)]
        let ts = TimeVal {
            sec: 1_700_000_000,
            usec: 123_456,
        };
        #[cfg(unix)]
        let ts = libc::timeval {
            tv_sec: 1_700_000_000,
            tv_usec: 123_456,
        };
        assert_eq!(timeval_micros(&ts), 1_700_000_000_123_456);
    }

    #[test]
    fn copies_c_strings() {
        let s = CString::new("Npcap version 1.80").unwrap();
        assert_eq!(unsafe { cstr(s.as_ptr()) }, "Npcap version 1.80");
        assert_eq!(unsafe { cstr(std::ptr::null()) }, "");
    }
}
