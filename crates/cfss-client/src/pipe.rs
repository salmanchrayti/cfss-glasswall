//! Client side of the broker pipe (bounded overlapped I/O).

use crate::ClientError;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::System::IO::*;

/// Name of the account that must own the broker's pipe.
const BROKER_ACCOUNT: &str = r"NT SERVICE\CFSSBroker";

/// How long to wait for a free pipe instance, per attempt.
const BUSY_WAIT_MS: u32 = 5000;
const BUSY_ATTEMPTS: u32 = 3;
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(5);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn failed(api: &str) -> ClientError {
    // SAFETY: reads the last-error value.
    let code = unsafe { GetLastError() };
    ClientError::Connection(format!("{api} failed: {code}"))
}

/// The SID that must own the pipe.
pub(crate) struct Server(Vec<u32>);

impl Server {
    pub(crate) fn broker() -> Result<Self, ClientError> {
        let name = wide(BROKER_ACCOUNT);
        let mut sid = vec![0u32; 17]; // SECURITY_MAX_SID_SIZE is 68 bytes.
        let mut sid_len = 68u32;
        let mut domain = [0u16; 256];
        let mut domain_len = 256u32;
        let mut usage = 0;
        // SAFETY: buffers with their stated sizes.
        let ok = unsafe {
            LookupAccountNameW(
                null(),
                name.as_ptr(),
                sid.as_mut_ptr().cast(),
                &mut sid_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut usage,
            )
        };
        if ok == 0 {
            return Err(failed("LookupAccountNameW(broker)"));
        }
        Ok(Self(sid))
    }

    pub(crate) fn from_sid_string(text: &str) -> Result<Self, ClientError> {
        let text = wide(text);
        let mut sid: PSID = null_mut();
        // SAFETY: NUL-terminated input, LocalAlloc'd output.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) } == 0 {
            return Err(failed("ConvertStringSidToSidW"));
        }
        let mut copy = vec![0u32; 17];
        // SAFETY: `sid` is valid; `copy` holds the largest possible SID.
        let ok = unsafe { CopySid(68, copy.as_mut_ptr().cast(), sid) };
        // SAFETY: freed once.
        unsafe { LocalFree(sid.cast()) };
        if ok == 0 {
            return Err(failed("CopySid"));
        }
        Ok(Self(copy))
    }
}

/// Open the pipe at identification level and verify its owner.
pub(crate) fn open(name: &str, server: &Server) -> Result<OwnedHandle, ClientError> {
    let name = wide(name);
    let mut attempts = 0;
    let handle = loop {
        // SAFETY: NUL-terminated name; no security attributes or template.
        // SECURITY_IDENTIFICATION stops a rogue server from acting as us.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                cfss_ipc::CLIENT_PIPE_ACCESS,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: a fresh handle that nothing else owns.
            break unsafe { OwnedHandle::from_raw_handle(handle) };
        }
        attempts += 1;
        // SAFETY: reads the last-error value; then waits on a valid name.
        unsafe {
            if GetLastError() != ERROR_PIPE_BUSY || attempts >= BUSY_ATTEMPTS {
                return Err(failed("CreateFileW(pipe)"));
            }
            WaitNamedPipeW(name.as_ptr(), BUSY_WAIT_MS);
        }
    };

    verify_owner(&handle, server)?;
    let mode = PIPE_READMODE_MESSAGE;
    // SAFETY: valid handle and mode pointer.
    if unsafe { SetNamedPipeHandleState(handle.as_raw_handle(), &mode, null(), null()) } == 0 {
        return Err(failed("SetNamedPipeHandleState"));
    }
    Ok(handle)
}

fn verify_owner(pipe: &OwnedHandle, server: &Server) -> Result<(), ClientError> {
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: out pointers; `owner` points into the LocalAlloc'd `sd`.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(ClientError::Connection(format!(
            "GetSecurityInfo(pipe) failed: {status}"
        )));
    }
    // SAFETY: both SIDs are valid; `sd` is freed after the comparison.
    let same = unsafe {
        let same = !owner.is_null() && EqualSid(owner, server.0.as_ptr().cast_mut().cast()) != 0;
        LocalFree(sd.cast());
        same
    };
    if !same {
        return Err(ClientError::Connection(
            "pipe is not owned by the broker".into(),
        ));
    }
    Ok(())
}

/// Why an operation was abandoned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Abandoned {
    Timeout,
    WaitFailed(u32),
}

/// What `CancelIoEx` and `GetOverlappedResult` reported for an abandoned
/// operation.
#[derive(Debug, Clone, Copy)]
struct Cancellation {
    cancel: Result<(), u32>,
    completion: Result<u32, u32>,
}

/// Block until the kernel has finished the operation described by `state`.
///
/// There is deliberately no timeout: returning early would let the caller
/// release memory that the kernel may still write to.
///
/// # Safety
/// `state` must have been used to start an operation on `handle`, and its
/// event must still be open.
unsafe fn complete(handle: HANDLE, state: *mut OVERLAPPED) -> Result<u32, u32> {
    let mut done = 0u32;
    loop {
        if GetOverlappedResult(handle, state, &mut done, 1) != 0 {
            return Ok(done);
        }
        let code = GetLastError();
        // A failure of the wait itself leaves the operation pending.
        if std::ptr::addr_of!((*state).Internal).read_volatile() != STATUS_PENDING as usize {
            return Err(code);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Cancel the operation described by `state` and wait until it has finished.
///
/// # Safety
/// As for [`complete`].
unsafe fn cancel_and_complete(handle: HANDLE, state: *mut OVERLAPPED) -> Cancellation {
    let cancel = if CancelIoEx(handle, state) != 0 {
        Ok(())
    } else {
        Err(GetLastError())
    };
    Cancellation {
        cancel,
        completion: complete(handle, state),
    }
}

/// Decide the outcome of an abandoned operation. One that finished before the
/// cancellation reached it has transferred its data, so after a timeout it
/// counts as a success. The original reason always leads the error message.
fn settle(api: &str, why: Abandoned, outcome: Cancellation) -> Result<u32, ClientError> {
    // ERROR_NOT_FOUND: there was nothing left to cancel.
    let cancel = outcome.cancel.err().filter(|&code| code != ERROR_NOT_FOUND);
    let completion = outcome
        .completion
        .err()
        .filter(|&code| code != ERROR_OPERATION_ABORTED);
    if let (Abandoned::Timeout, None, Ok(done)) = (why, cancel, outcome.completion) {
        return Ok(done);
    }
    let mut message = match why {
        Abandoned::Timeout => format!("{api} timed out"),
        Abandoned::WaitFailed(code) => format!("{api} wait failed: {code}"),
    };
    if let Some(code) = cancel {
        message.push_str(&format!("; CancelIoEx failed: {code}"));
    }
    if let Some(code) = completion {
        message.push_str(&format!("; operation ended with: {code}"));
    }
    Err(ClientError::Connection(message))
}

/// Complete one overlapped pipe operation, waiting up to `timeout` for it.
/// An operation that is abandoned is cancelled, and this function returns only
/// after the kernel has finished with the OVERLAPPED structure and the caller's
/// buffer. That cleanup wait is not covered by `timeout`.
fn pipe_io(
    pipe: HANDLE,
    api: &str,
    timeout: Duration,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> Result<u32, ClientError> {
    // SAFETY: unnamed, non-inheritable manual-reset event.
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        return Err(failed("CreateEventW"));
    }
    // SAFETY: fresh event handle returned by CreateEventW.
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    // SAFETY: OVERLAPPED is initialized to zero before use.
    let mut storage: OVERLAPPED = unsafe { std::mem::zeroed() };
    storage.hEvent = event.as_raw_handle();
    // The kernel writes to `storage`, so only this pointer is used from here.
    let state = std::ptr::addr_of_mut!(storage);

    if start(state) == 0 {
        // Capture immediately: no other Win32 call may overwrite this code.
        let code = unsafe { GetLastError() };
        if code != ERROR_IO_PENDING {
            return Err(ClientError::Connection(format!("{api} failed: {code}")));
        }
    }

    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
    // SAFETY: event is owned and valid for this wait.
    let waited = unsafe { WaitForSingleObject(event.as_raw_handle(), timeout_ms) };
    if waited != WAIT_OBJECT_0 {
        let why = match waited {
            WAIT_TIMEOUT => Abandoned::Timeout,
            // SAFETY: reads the last-error value of the failed wait.
            _ => Abandoned::WaitFailed(unsafe { GetLastError() }),
        };
        // SAFETY: `state` started the operation above; `event` is open.
        return settle(api, why, unsafe { cancel_and_complete(pipe, state) });
    }

    // SAFETY: as above.
    unsafe { complete(pipe, state) }
        .map_err(|code| ClientError::Connection(format!("{api} failed: {code}")))
}

/// Write one request message and read one response message. Each operation
/// waits up to five seconds before it is cancelled. Waiting for the kernel to
/// finish a cancelled operation is not bounded, so this is not a strict upper
/// bound on the duration of the call.
pub(crate) fn exchange(pipe: &OwnedHandle, frame: &[u8]) -> Result<Vec<u8>, ClientError> {
    if frame.is_empty() || frame.len() > cfss_ipc::MAX_MESSAGE_SIZE {
        return Err(ClientError::Connection("request size is invalid".into()));
    }
    let length = u32::try_from(frame.len())
        .map_err(|_| ClientError::Connection("request too large".into()))?;
    // SAFETY: `frame` remains alive until pipe_io has completed or cancelled
    // the kernel operation and returned.
    let written = pipe_io(
        pipe.as_raw_handle(),
        "WriteFile",
        CLIENT_IO_TIMEOUT,
        |state| unsafe {
            WriteFile(
                pipe.as_raw_handle(),
                frame.as_ptr(),
                length,
                null_mut(),
                state,
            )
        },
    )?;
    if written != length {
        return Err(ClientError::Connection(format!(
            "WriteFile completed partially ({written}/{length} bytes)"
        )));
    }

    let mut reply = vec![0u8; cfss_ipc::MAX_MESSAGE_SIZE];
    // SAFETY: `reply` remains alive until pipe_io has completed or cancelled
    // the kernel operation and returned.
    let read = pipe_io(
        pipe.as_raw_handle(),
        "ReadFile",
        CLIENT_IO_TIMEOUT,
        |state| unsafe {
            ReadFile(
                pipe.as_raw_handle(),
                reply.as_mut_ptr(),
                cfss_ipc::MAX_MESSAGE_SIZE as u32,
                null_mut(),
                state,
            )
        },
    )?;
    reply.truncate(read as usize);
    Ok(reply)
}

#[cfg(test)]
#[path = "pipe_tests.rs"]
mod tests;
