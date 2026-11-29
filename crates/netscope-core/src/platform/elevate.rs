//! "Restart as administrator" (Windows only).
//!
//! The running app asks Windows (UAC) to start a second copy of itself with
//! administrator rights and passes `--wait-for-pid <own pid>`. The new copy
//! waits for the old one to exit **before** the single-instance check runs,
//! otherwise it would find the old instance still alive and quit.
//!
//! On Linux/macOS a GUI app should not run as root; the UI shows
//! instructions (`setcap`, `sudo`) instead.

use std::time::Duration;

use thiserror::Error;

/// Command-line flag of the relaunched instance.
pub const WAIT_FOR_PID_ARG: &str = "--wait-for-pid";

/// How long the new instance waits for the old one to exit.
pub const WAIT_FOR_PREVIOUS: Duration = Duration::from_secs(15);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ElevateError {
    /// The user answered "No" in the UAC prompt.
    #[error("the administrator prompt was cancelled")]
    Cancelled,
    #[error("could not start as administrator: {0}")]
    Failed(String),
    #[error("restarting as administrator is not supported on this system")]
    Unsupported,
}

impl ElevateError {
    pub fn code(&self) -> &'static str {
        match self {
            ElevateError::Cancelled => "privilege.elevation_cancelled",
            ElevateError::Failed(_) => "privilege.elevation_failed",
            ElevateError::Unsupported => "privilege.elevation_unsupported",
        }
    }
}

/// Whether [`relaunch_elevated`] is possible here: Windows and not elevated yet.
pub fn can_relaunch_elevated(elevated: bool) -> bool {
    cfg!(windows) && !elevated
}

/// Arguments for the elevated copy: wait for this process, keep the rest
/// of the original arguments except an earlier wait flag.
pub fn relaunch_args(current: &[String], own_pid: u32) -> Vec<String> {
    let mut args = vec![WAIT_FOR_PID_ARG.to_owned(), own_pid.to_string()];
    let mut iter = current.iter();
    while let Some(arg) = iter.next() {
        if arg == WAIT_FOR_PID_ARG {
            iter.next();
        } else {
            args.push(arg.clone());
        }
    }
    args
}

/// The process id after `--wait-for-pid`, if present and valid.
pub fn wait_for_pid_arg(args: &[String]) -> Option<u32> {
    let pos = args.iter().position(|a| a == WAIT_FOR_PID_ARG)?;
    args.get(pos + 1)?.parse().ok()
}

/// Quote one argument for the Windows command line (CommandLineToArgvW
/// rules): wrap in quotes, double backslashes before quotes, escape quotes.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// Start this program again as administrator (shows the UAC prompt and
/// blocks until it is answered – call it off the main thread). On success
/// the caller should exit so the new instance can take over.
pub fn relaunch_elevated(args: &[String]) -> Result<(), ElevateError> {
    imp::relaunch_elevated(args)
}

/// Block until process `pid` has exited or `timeout` elapsed. Returns
/// immediately when the process does not exist (any more).
pub fn wait_for_process_exit(pid: u32, timeout: Duration) {
    imp::wait_for_process_exit(pid, timeout);
}

#[cfg(windows)]
mod imp {
    use std::mem::size_of;
    use std::time::Duration;

    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    use windows::Win32::UI::Shell::{SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::PCWSTR;

    use super::{ElevateError, quote_windows_arg};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn relaunch_elevated(args: &[String]) -> Result<(), ElevateError> {
        let exe = std::env::current_exe().map_err(|e| ElevateError::Failed(e.to_string()))?;
        let file = wide(&exe.to_string_lossy());
        let params = wide(
            &args
                .iter()
                .map(|a| quote_windows_arg(a))
                .collect::<Vec<_>>()
                .join(" "),
        );
        let verb = wide("runas");
        let mut info = SHELLEXECUTEINFOW {
            cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
            fMask: SEE_MASK_NOASYNC,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        // SAFETY: all strings are NUL-terminated and outlive the call.
        match unsafe { ShellExecuteExW(&mut info) } {
            Ok(()) => Ok(()),
            Err(err) if err.code() == ERROR_CANCELLED.to_hresult() => Err(ElevateError::Cancelled),
            Err(err) => Err(ElevateError::Failed(err.message())),
        }
    }

    pub fn wait_for_process_exit(pid: u32, timeout: Duration) {
        // SAFETY: plain FFI; a failure means the process is already gone.
        let Ok(handle) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }) else {
            return;
        };
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: valid handle with SYNCHRONIZE access, closed once below.
        unsafe {
            let _ = WaitForSingleObject(handle, ms);
            let _ = CloseHandle(handle);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::time::Duration;

    use super::ElevateError;

    pub fn relaunch_elevated(_args: &[String]) -> Result<(), ElevateError> {
        Err(ElevateError::Unsupported)
    }

    pub fn wait_for_process_exit(_pid: u32, _timeout: Duration) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn relaunch_args_replace_an_older_wait_flag() {
        let current = strings(&["--wait-for-pid", "11", "--foo"]);
        assert_eq!(
            relaunch_args(&current, 42),
            strings(&["--wait-for-pid", "42", "--foo"])
        );
    }

    #[test]
    fn parses_the_wait_flag() {
        assert_eq!(
            wait_for_pid_arg(&strings(&["app", "--wait-for-pid", "1234"])),
            Some(1234)
        );
        assert_eq!(wait_for_pid_arg(&strings(&["app", "--wait-for-pid"])), None);
        assert_eq!(
            wait_for_pid_arg(&strings(&["app", "--wait-for-pid", "x"])),
            None
        );
        assert_eq!(wait_for_pid_arg(&strings(&["app"])), None);
    }

    #[test]
    fn quotes_windows_arguments() {
        assert_eq!(quote_windows_arg("--wait-for-pid"), "--wait-for-pid");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg("a b"), "\"a b\"");
        assert_eq!(quote_windows_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(
            quote_windows_arg(r"C:\dir with space\"),
            r#""C:\dir with space\\""#
        );
    }

    #[test]
    fn only_windows_can_relaunch_and_only_when_not_elevated() {
        assert_eq!(can_relaunch_elevated(false), cfg!(windows));
        assert!(!can_relaunch_elevated(true));
        assert_eq!(
            ElevateError::Cancelled.code(),
            "privilege.elevation_cancelled"
        );
    }

    #[test]
    fn waiting_for_a_missing_process_returns_at_once() {
        let start = std::time::Instant::now();
        // PID 0 / an unused PID cannot be opened with SYNCHRONIZE access.
        wait_for_process_exit(u32::MAX - 3, Duration::from_secs(5));
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
