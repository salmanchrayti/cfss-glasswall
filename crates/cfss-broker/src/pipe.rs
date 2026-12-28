//! cfss-broker Named Pipe server (Windows only).
//!
//! One I/O design throughout: **overlapped**. Every connect, read and write
//! uses its own `OVERLAPPED` and manual-reset event, waits together with the
//! service stop event under a timeout. On stop, timeout or wait failure the
//! operation is cancelled, and the buffer is released only after the kernel
//! has finished with it. The timeout bounds the wait for the operation, not
//! the wait for a cancelled operation to finish.
//!
//! Per connection: connect, read one bounded message, authenticate the
//! client, parse, dispatch, respond, wait for the client to close, disconnect.

use crate::auth::{self, wide, Sid};
use crate::protocol::ProtocolDispatcher;
use crate::{security, BrokerError, BrokerResult};
use cfss_ipc::{IpcError, ResponseBody, ResponseEnvelope, MAX_MESSAGE_SIZE};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::System::IO::*;

pub use cfss_ipc::PIPE_NAME;

/// Maximum concurrent connections (pipe instances and worker threads).
pub const MAX_PIPE_INSTANCES: u32 = 4;

/// Limit for each read and write once a client has connected.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Consecutive connect failures after which a worker gives up.
const MAX_CONNECT_FAILURES: u32 = 8;

/// Manual-reset event that asks the server to stop.
pub struct StopEvent(OwnedHandle);

impl StopEvent {
    pub fn new() -> BrokerResult<Self> {
        new_event().map(Self)
    }

    pub fn set(&self) -> BrokerResult<()> {
        // SAFETY: a valid event handle owned by `self`.
        if unsafe { SetEvent(self.0.as_raw_handle()) } == 0 {
            return Err(os_error("SetEvent"));
        }
        Ok(())
    }

    pub(crate) fn is_set(&self) -> bool {
        // SAFETY: a valid event handle; zero timeout.
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) != WAIT_TIMEOUT }
    }
}

fn os_error(api: &str) -> BrokerError {
    // SAFETY: reads the last-error value.
    let code = unsafe { GetLastError() };
    BrokerError::Internal(format!("{api} failed: {code}"))
}

fn new_event() -> BrokerResult<OwnedHandle> {
    // SAFETY: unnamed, non-inheritable, manual-reset, initially unset.
    auth::owned(
        unsafe { CreateEventW(null(), 1, 0, null()) },
        "CreateEventW",
    )
}

#[derive(Debug, PartialEq, Eq)]
enum IoFailure {
    Stopped,
    Timeout,
    Os(u32),
    /// The operation was abandoned because of `cause`, and abandoning it
    /// reported an unexpected error as well.
    Cleanup {
        cause: Box<IoFailure>,
        cancel: Option<u32>,
        completion: Option<u32>,
    },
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

/// Decide the outcome of an operation that was abandoned because of `cause`.
///
/// An operation can finish before the cancellation reaches it. After a timeout
/// its result is then reported, because the data has been transferred. After a
/// stop request or a failed wait, `cause` is reported regardless.
fn settle(cause: IoFailure, outcome: Cancellation) -> Result<u32, IoFailure> {
    // ERROR_NOT_FOUND: there was nothing left to cancel.
    let cancel = outcome.cancel.err().filter(|&code| code != ERROR_NOT_FOUND);
    let completion = outcome
        .completion
        .err()
        .filter(|&code| code != ERROR_OPERATION_ABORTED && code != ERROR_MORE_DATA);
    if cancel.is_some() || completion.is_some() {
        return Err(IoFailure::Cleanup {
            cause: Box::new(cause),
            cancel,
            completion,
        });
    }
    match (cause, outcome.completion) {
        (IoFailure::Timeout, Ok(done)) => Ok(done),
        (IoFailure::Timeout, Err(ERROR_MORE_DATA)) => Err(IoFailure::Os(ERROR_MORE_DATA)),
        (cause, _) => Err(cause),
    }
}

/// Run one overlapped operation to completion.
///
/// `start` must issue exactly one operation on `handle` using the given
/// `OVERLAPPED`. Any buffer it passes must outlive this call; this function
/// never returns while the kernel may still touch the buffer.
fn overlapped(
    handle: HANDLE,
    stop: &StopEvent,
    timeout_ms: u32,
    accept_already_connected: bool,
    start: impl FnOnce(*mut OVERLAPPED) -> BOOL,
) -> Result<u32, IoFailure> {
    // SAFETY: reads the last-error value.
    let last = || unsafe { GetLastError() };
    // SAFETY: unnamed, non-inheritable, manual-reset, initially unset.
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        return Err(IoFailure::Os(last()));
    }
    // SAFETY: a fresh event handle that nothing else owns.
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    // SAFETY: OVERLAPPED is plain data; all-zero is its initial state.
    let mut storage: OVERLAPPED = unsafe { std::mem::zeroed() };
    storage.hEvent = event.as_raw_handle();
    // The kernel writes to `storage`, so only this pointer is used from here.
    let state = std::ptr::addr_of_mut!(storage);

    if start(state) == 0 {
        match last() {
            ERROR_IO_PENDING => {}
            // ConnectNamedPipe alone may report this when the client wins
            // the race between instance creation and ConnectNamedPipe.
            ERROR_PIPE_CONNECTED if accept_already_connected => return Ok(0),
            code => return Err(IoFailure::Os(code)),
        }
    }

    let events = [event.as_raw_handle(), stop.0.as_raw_handle()];
    // SAFETY: two valid event handles.
    let waited = unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, timeout_ms) };

    if waited != WAIT_OBJECT_0 {
        let cause = match waited {
            WAIT_TIMEOUT => IoFailure::Timeout,
            w if w == WAIT_OBJECT_0 + 1 => IoFailure::Stopped,
            _ => IoFailure::Os(last()),
        };
        // SAFETY: `state` started the operation above; `event` is open.
        return settle(cause, unsafe { cancel_and_complete(handle, state) });
    }

    // SAFETY: as above.
    unsafe { complete(handle, state) }.map_err(IoFailure::Os)
}

/// Read and discard what the client still sends, until it closes the pipe,
/// `limit` elapses or a stop is requested.
fn drain(pipe: HANDLE, stop: &StopEvent, limit: Duration) {
    let deadline = Instant::now() + limit;
    let mut rest = [0u8; 4096];
    // A read that completes at once wins over the stop event inside
    // `overlapped`, so a client that keeps sending needs the check here.
    while !stop.is_set() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let left = u32::try_from(left.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: `rest` outlives the operation.
        let drained = overlapped(pipe, stop, left, false, |state| unsafe {
            ReadFile(pipe, rest.as_mut_ptr(), 4096, null_mut(), state)
        });
        if !matches!(drained, Ok(_) | Err(IoFailure::Os(ERROR_MORE_DATA))) {
            break;
        }
    }
}

/// What the server needs to know to create and guard the pipe.
pub(crate) struct PipeConfig {
    pub name: String,
    pub sddl: String,
    pub authorized: Sid,
    pub instances: u32,
    pub io_timeout: Duration,
}

impl PipeConfig {
    /// Production configuration. Fails closed if the service identity or the
    /// client group cannot be established.
    pub(crate) fn production() -> BrokerResult<Self> {
        let service = security::verified_service_sid(crate::service::SERVICE_NAME)?;
        let group = security::client_group_sid()?;
        Ok(Self {
            name: PIPE_NAME.to_string(),
            sddl: security::pipe_sddl(&service, &group)?,
            authorized: group,
            instances: MAX_PIPE_INSTANCES,
            io_timeout: IO_TIMEOUT,
        })
    }
}

/// Reject malformed or unexpectedly broad listener configurations before
/// creating any kernel objects. Tests may use fewer instances than production,
/// but never more than the broker's fixed concurrency ceiling.
fn validate_config(config: &PipeConfig) -> BrokerResult<()> {
    let prefix = "\\\\.\\pipe\\";
    let suffix = config.name.strip_prefix(prefix).ok_or_else(|| {
        BrokerError::Internal("pipe name must use the local \\\\.\\pipe\\ namespace".into())
    })?;
    if suffix.is_empty()
        || suffix.len() > 240
        || suffix == "."
        || suffix == ".."
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(BrokerError::Internal("invalid local pipe name".into()));
    }
    if !(1..=MAX_PIPE_INSTANCES).contains(&config.instances) {
        return Err(BrokerError::Internal(format!(
            "pipe instance count must be between 1 and {MAX_PIPE_INSTANCES}"
        )));
    }
    if config.io_timeout < Duration::from_millis(1) || config.io_timeout > Duration::from_secs(300)
    {
        return Err(BrokerError::Internal(
            "pipe I/O timeout must be between 1 ms and 300 seconds".into(),
        ));
    }
    Ok(())
}

/// A `LocalAlloc`'d security descriptor.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn from_sddl(sddl: &str) -> BrokerResult<Self> {
        let text = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: NUL-terminated input and a valid out pointer.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(os_error(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        Ok(Self(sd))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion function, freed once.
        unsafe { LocalFree(self.0.cast()) };
    }
}

/// All pipe instances, created up front and reused. The name therefore never
/// disappears while the server lives, so it cannot be taken over.
pub(crate) struct PipeServer {
    instances: Vec<OwnedHandle>,
    authorized: Sid,
    io_timeout: Duration,
    dispatcher: ProtocolDispatcher,
}

impl PipeServer {
    pub(crate) fn bind(config: PipeConfig, dispatcher: ProtocolDispatcher) -> BrokerResult<Self> {
        validate_config(&config)?;
        let name = wide(&config.name);
        let descriptor = Descriptor::from_sddl(&config.sddl)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let mut instances = Vec::new();
        for index in 0..config.instances {
            // Fail if anyone else already owns the name.
            let first = if index == 0 {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
            // SAFETY: valid name and attributes for the duration of the call.
            let handle = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
                    PIPE_TYPE_MESSAGE
                        | PIPE_READMODE_MESSAGE
                        | PIPE_WAIT
                        | PIPE_REJECT_REMOTE_CLIENTS,
                    config.instances,
                    MAX_MESSAGE_SIZE as u32,
                    MAX_MESSAGE_SIZE as u32,
                    0,
                    &attributes,
                )
            };
            instances.push(auth::owned(handle, "CreateNamedPipeW")?);
        }
        if instances.is_empty() {
            return Err(BrokerError::Internal("no pipe instances configured".into()));
        }
        Ok(Self {
            instances,
            authorized: config.authorized,
            io_timeout: config.io_timeout,
            dispatcher,
        })
    }

    /// [`Self::serve_then`] without a readiness callback.
    #[cfg(test)]
    pub(crate) fn serve(&self, stop: &StopEvent) -> BrokerResult<()> {
        self.serve_then(stop, || Ok(true))
    }

    /// Serve until `stop` is set, calling `on_ready` once every worker has started.
    /// A fatal error in any worker stops them all. If the callback returns `false` or an error the server stops.
    pub(crate) fn serve_then(
        &self,
        stop: &StopEvent,
        on_ready: impl FnOnce() -> BrokerResult<bool>,
    ) -> BrokerResult<()> {
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            let mut result = Ok(());
            for instance in &self.instances {
                // Raw handles are not `Send`; pass the owner by reference.
                let spawned = std::thread::Builder::new().spawn_scoped(scope, move || {
                    let outcome = self.worker(instance, stop);
                    if outcome.is_err() {
                        let _ = stop.set();
                    }
                    outcome
                });
                match spawned {
                    Ok(worker) => workers.push(worker),
                    Err(e) => {
                        result = Err(BrokerError::Internal(format!("spawn failed: {e}")));
                        let _ = stop.set();
                        break;
                    }
                }
            }
            if result.is_ok() {
                match on_ready() {
                    Ok(true) => {}
                    other => {
                        result = other.map(|_| ());
                        let _ = stop.set();
                    }
                }
            }
            for worker in workers {
                let outcome = worker
                    .join()
                    .unwrap_or_else(|_| Err(BrokerError::Internal("pipe worker panicked".into())));
                result = result.and(outcome);
            }
            result
        })
    }

    fn worker(&self, instance: &OwnedHandle, stop: &StopEvent) -> BrokerResult<()> {
        let pipe: HANDLE = instance.as_raw_handle();
        let mut failures = 0;
        while !stop.is_set() {
            // SAFETY: `pipe` is a server instance opened for overlapped I/O.
            let connected = overlapped(pipe, stop, INFINITE, true, |state| unsafe {
                ConnectNamedPipe(pipe, state)
            });
            match connected {
                Ok(_) => {
                    failures = 0;
                    // A failed connection only affects its client, except
                    // when the service identity could not be restored.
                    if let Err(e @ BrokerError::RevertFailed(_)) =
                        self.handle_connection(pipe, stop)
                    {
                        return Err(e);
                    }
                }
                Err(IoFailure::Stopped) => break,
                // The client left before the server picked it up.
                Err(IoFailure::Os(ERROR_NO_DATA)) => {}
                Err(e) => {
                    failures += 1;
                    if failures >= MAX_CONNECT_FAILURES {
                        return Err(BrokerError::Internal(format!(
                            "ConnectNamedPipe keeps failing: {e:?}"
                        )));
                    }
                }
            }
            // SAFETY: valid server pipe handle.
            if unsafe { DisconnectNamedPipe(pipe) } == 0 {
                return Err(os_error("DisconnectNamedPipe"));
            }
        }
        Ok(())
    }

    fn handle_connection(&self, pipe: HANDLE, stop: &StopEvent) -> BrokerResult<()> {
        let timeout = u32::try_from(self.io_timeout.as_millis()).unwrap_or(u32::MAX - 1);
        let io_error = |e: IoFailure| BrokerError::Internal(format!("pipe I/O failed: {e:?}"));

        let mut message = vec![0u8; MAX_MESSAGE_SIZE];
        // SAFETY: the buffer outlives the operation (see `overlapped`).
        let read = overlapped(pipe, stop, timeout, false, |state| unsafe {
            ReadFile(
                pipe,
                message.as_mut_ptr(),
                MAX_MESSAGE_SIZE as u32,
                null_mut(),
                state,
            )
        });
        // ERROR_MORE_DATA means the message exceeds the limit.
        let length = match read {
            Ok(n) => Some(n as usize),
            Err(IoFailure::Os(ERROR_MORE_DATA)) => None,
            Err(e) => return Err(io_error(e)),
        };
        if stop.is_set() {
            return Ok(());
        }

        // Nothing is parsed, and nothing is sent back, before this succeeds.
        let identity = match auth::authenticate_pipe_client(pipe, &self.authorized) {
            Ok(identity) => identity,
            Err(e) => {
                self.dispatcher
                    .record_authentication_failure(auth::client_pid(pipe).ok());
                return Err(e);
            }
        };
        if stop.is_set() {
            return Ok(());
        }

        let request = match length {
            Some(n) => message
                .get(..n)
                .ok_or(IpcError::Internal)
                .and_then(cfss_ipc::decode_request_exact),
            None => Err(IpcError::FrameTooLarge(
                MAX_MESSAGE_SIZE + 1,
                MAX_MESSAGE_SIZE,
            )),
        };
        if stop.is_set() {
            return Ok(());
        }
        let response = match request {
            Ok(envelope) => self.dispatcher.dispatch(&identity, envelope),
            Err(e) => ResponseEnvelope {
                version: cfss_ipc::PROTOCOL_VERSION,
                request_id: 0,
                ok: false,
                error: Some(e.to_info()),
                body: ResponseBody::Empty,
            },
        };
        if stop.is_set() {
            return Ok(());
        }
        let frame = cfss_ipc::encode_response(&response)?;
        if frame.len() > MAX_MESSAGE_SIZE {
            return Err(BrokerError::Internal("response exceeds the limit".into()));
        }
        // SAFETY: `frame` outlives the operation.
        overlapped(pipe, stop, timeout, false, |state| unsafe {
            WriteFile(pipe, frame.as_ptr(), frame.len() as u32, null_mut(), state)
        })
        .map_err(io_error)?;

        // DisconnectNamedPipe discards unread data, so wait for the client to
        // close. Anything it still sends (e.g. the tail of an oversized
        // message) is drained and ignored, within one overall deadline.
        drain(pipe, stop, self.io_timeout);
        Ok(())
    }
}

#[cfg(test)]
#[path = "pipe_tests.rs"]
mod tests;
