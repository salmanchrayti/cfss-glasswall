//! Client overlapped I/O against real pipes. The peer is an in-process server
//! end, so no broker, account or DACL is involved.

use super::*;
use std::sync::{Mutex, MutexGuard};

const SHORT: Duration = Duration::from_millis(200);
const LONG: Duration = Duration::from_secs(30);

/// Serialize the tests so that handle counting is meaningful.
fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// A synchronous server end and an overlapped client end, with small buffers
/// so that a large write stays pending.
fn pair() -> (OwnedHandle, OwnedHandle) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = wide(&format!(
        r"\\.\pipe\cfss-client-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    // SAFETY: valid name, default security, one instance.
    let server = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            16,
            16,
            0,
            null(),
        )
    };
    assert_ne!(server, INVALID_HANDLE_VALUE);
    // SAFETY: fresh handle.
    let server = unsafe { OwnedHandle::from_raw_handle(server) };
    // SAFETY: NUL-terminated name, no attributes or template.
    let client = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    assert_ne!(client, INVALID_HANDLE_VALUE);
    // SAFETY: fresh handle.
    (server, unsafe { OwnedHandle::from_raw_handle(client) })
}

fn read(pipe: &OwnedHandle, buffer: &mut [u8], timeout: Duration) -> Result<u32, ClientError> {
    let handle = pipe.as_raw_handle();
    // SAFETY: `buffer` outlives the operation (see `pipe_io`).
    pipe_io(handle, "ReadFile", timeout, |state| unsafe {
        ReadFile(
            handle,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            null_mut(),
            state,
        )
    })
}

fn write(pipe: &OwnedHandle, bytes: &[u8], timeout: Duration) -> Result<u32, ClientError> {
    let handle = pipe.as_raw_handle();
    // SAFETY: `bytes` outlives the operation (see `pipe_io`).
    pipe_io(handle, "WriteFile", timeout, |state| unsafe {
        WriteFile(
            handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            null_mut(),
            state,
        )
    })
}

/// Write from the synchronous server end.
fn server_send(server: &OwnedHandle, bytes: &[u8]) {
    let mut written = 0;
    // SAFETY: synchronous handle, matching buffer and length.
    let ok = unsafe {
        WriteFile(
            server.as_raw_handle(),
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            null_mut(),
        )
    };
    assert_ne!(ok, 0);
}

fn message(result: Result<u32, ClientError>) -> String {
    result.unwrap_err().to_string()
}

#[test]
fn a_read_times_out_and_the_pipe_stays_usable() {
    let _lock = serial();
    let (server, client) = pair();
    let mut buffer = [0u8; 8];
    assert!(message(read(&client, &mut buffer, SHORT)).ends_with("ReadFile timed out"));
    server_send(&server, b"late");
    assert_eq!(read(&client, &mut buffer, LONG).unwrap(), 4);
    assert_eq!(&buffer[..4], b"late");
}

#[test]
fn a_write_to_a_peer_that_does_not_read_times_out() {
    let _lock = serial();
    let (_server, client) = pair();
    let bytes = vec![0u8; 64 * 1024];
    assert!(message(write(&client, &bytes, SHORT)).ends_with("WriteFile timed out"));
}

#[test]
fn a_disconnect_ends_a_pending_read() {
    let _lock = serial();
    let (server, client) = pair();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(SHORT);
            drop(server);
        });
        let error = message(read(&client, &mut [0u8; 8], LONG));
        assert!(error.contains(&ERROR_BROKEN_PIPE.to_string()), "{error}");
    });
}

#[test]
fn completion_before_cancellation_is_reported() {
    let _lock = serial();
    let (server, client) = pair();
    let handle = client.as_raw_handle();
    // SAFETY: unnamed manual-reset event.
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    assert!(!event.is_null());
    // SAFETY: fresh handle.
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    // SAFETY: all-zero is the initial state.
    let mut storage: OVERLAPPED = unsafe { std::mem::zeroed() };
    storage.hEvent = event.as_raw_handle();
    let state = std::ptr::addr_of_mut!(storage);
    let mut buffer = [0u8; 8];
    // SAFETY: `buffer` and `storage` live until the operation has completed.
    let started = unsafe { ReadFile(handle, buffer.as_mut_ptr(), 8, null_mut(), state) };
    assert_eq!(started, 0);
    // SAFETY: reads the last-error value.
    assert_eq!(unsafe { GetLastError() }, ERROR_IO_PENDING);
    server_send(&server, b"done");
    // SAFETY: valid event.
    let waited = unsafe { WaitForSingleObject(event.as_raw_handle(), 5000) };
    assert_eq!(waited, WAIT_OBJECT_0);

    // SAFETY: `state` started the read above.
    let outcome = unsafe { cancel_and_complete(handle, state) };
    assert_eq!(outcome.cancel, Err(ERROR_NOT_FOUND));
    assert_eq!(outcome.completion, Ok(4));
    assert_eq!(settle("ReadFile", Abandoned::Timeout, outcome).unwrap(), 4);
}

#[test]
fn cancellation_errors_keep_the_original_reason() {
    let aborted = Cancellation {
        cancel: Ok(()),
        completion: Err(ERROR_OPERATION_ABORTED),
    };
    assert!(
        message(settle("ReadFile", Abandoned::Timeout, aborted)).ends_with("ReadFile timed out")
    );

    let broken = Cancellation {
        cancel: Err(ERROR_ACCESS_DENIED),
        completion: Err(ERROR_BROKEN_PIPE),
    };
    assert!(message(settle("ReadFile", Abandoned::Timeout, broken))
        .ends_with("ReadFile timed out; CancelIoEx failed: 5; operation ended with: 109"));

    let finished = Cancellation {
        cancel: Err(ERROR_NOT_FOUND),
        completion: Ok(4),
    };
    assert!(
        message(settle("ReadFile", Abandoned::WaitFailed(6), finished))
            .ends_with("ReadFile wait failed: 6")
    );
}

#[test]
fn repeated_timeouts_do_not_leak_handles() {
    let _lock = serial();
    fn handle_count() -> u32 {
        let mut count = 0;
        // SAFETY: pseudo-handle and out pointer.
        assert_ne!(
            unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) },
            0
        );
        count
    }
    let (_server, client) = pair();
    let mut buffer = [0u8; 8];
    let short = Duration::from_millis(1);
    assert!(read(&client, &mut buffer, short).is_err());
    let before = handle_count();
    for _ in 0..100 {
        assert!(read(&client, &mut buffer, short).is_err());
    }
    let after = handle_count();
    assert!(after <= before + 8, "handles grew from {before} to {after}");
}
