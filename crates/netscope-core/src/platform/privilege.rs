//! Does the process run with administrator (Windows) or root (Unix) rights?
//!
//! This is informational: whether raw packets actually work is decided by
//! opening a capture handle (see [`super::pcap`]). On Windows, Npcap may allow
//! standard users to capture; on Linux, `CAP_NET_RAW` is enough without root.

/// `true` when the process runs elevated (UAC "Run as administrator") on
/// Windows or as root on Unix.
pub fn is_elevated() -> bool {
    imp::is_elevated()
}

#[cfg(windows)]
mod imp {
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub fn is_elevated() -> bool {
        let mut token = HANDLE::default();
        // SAFETY: the pseudo handle of the current process needs no closing;
        // `token` receives a handle that we close below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let size = u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0);
        // SAFETY: the buffer is a properly sized and aligned TOKEN_ELEVATION.
        let result = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                Some(std::ptr::from_mut(&mut elevation).cast()),
                size,
                &mut returned,
            )
        };
        // SAFETY: `token` was opened above and is closed exactly once.
        let _ = unsafe { CloseHandle(token) };
        result.is_ok() && elevation.TokenIsElevated != 0
    }
}

#[cfg(unix)]
mod imp {
    pub fn is_elevated() -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevation_check_does_not_panic() {
        // CI runs elevated on some runners and not on others; only check
        // that the query works and is stable.
        assert_eq!(is_elevated(), is_elevated());
    }
}
