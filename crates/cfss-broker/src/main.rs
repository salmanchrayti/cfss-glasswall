//! cfss-broker binary entry point.
//!
//! Registers and runs the CFSS Broker Windows Service. The service main
//! function dispatches to `cfss_broker::service::service_main`.

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use windows_sys::Win32::Foundation::GetLastError;
#[cfg(windows)]
use windows_sys::Win32::System::Services::*;

/// Service dispatch table entry. The SCM calls `service_main` for the named
/// service.
#[cfg(windows)]
unsafe fn start_service_ctrl_dispatcher() -> u32 {
    let service_name = OsStr::new(cfss_broker::service::SERVICE_NAME);
    let wide: Vec<u16> = service_name.encode_wide().chain(Some(0)).collect();

    // The dispatch table must end with an all-null entry.
    let mut wide = wide;
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: wide.as_mut_ptr(),
            lpServiceProc: Some(cfss_broker::service::service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];

    if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
        GetLastError()
    } else {
        0
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("cfss-broker runs only as a Windows service");
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    let rc = unsafe { start_service_ctrl_dispatcher() };
    if rc != 0 {
        eprintln!(
            "cfss-broker: StartServiceCtrlDispatcherW failed: {rc} \
             (this binary must be started by the Service Control Manager)"
        );
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn service_name_is_non_empty() {
        assert!(!cfss_broker::service::SERVICE_NAME.is_empty());
    }
}
