//! Windows service implementation for the CFSS Broker.
//!
//! The broker runs as a Windows Service under the Virtual Service Account
//! `NT SERVICE\CFSSBroker` with `SERVICE_SID_TYPE_UNRESTRICTED`. It owns the
//! protected storage root and services Named Pipe client requests.

use crate::audit::{AuditLog, Event, Outcome};
use crate::lifecycle::{InitStep, Lifecycle};
use crate::pipe::{PipeConfig, PipeServer, StopEvent};
use crate::policy_store::PolicyStore;
use crate::protocol::ProtocolDispatcher;
use crate::{security, storage_secure, BrokerError, BrokerResult, StorageRoot};
use cfss_ipc::ServiceState;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Services::*;

/// Service name registered with the SCM.
pub const SERVICE_NAME: &str = "CFSSBroker";
/// Service display name.
pub const SERVICE_DISPLAY_NAME: &str = "CFSS Broker Service";
/// Service description.
pub const SERVICE_DESCRIPTION: &str =
    "CFSS (Custom File-Centric Strict Sandbox) Broker - privileged sandbox-state manager.";

/// Status handle returned by `RegisterServiceCtrlHandlerExW`.
static STATUS_HANDLE: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(null_mut());

/// Signalled by STOP/SHUTDOWN and observed by every pipe wait.
static STOP: OnceLock<StopEvent> = OnceLock::new();

/// Reported with `ERROR_SERVICE_SPECIFIC_ERROR`.
static SPECIFIC_EXIT: AtomicU32 = AtomicU32::new(0);

/// Readiness as published to clients.
static LIFECYCLE: OnceLock<Arc<Lifecycle>> = OnceLock::new();

/// Orders the status reports of the service thread and the control handler.
static STATUS: StatusGate = StatusGate::new();

#[derive(Debug, Clone, Copy)]
enum Phase {
    Starting,
    Running,
    Stopping,
    Stopped,
}

/// Lifecycle that only moves forward. The lock is held while a status is sent,
/// so a stop cannot slip between the decision to report RUNNING and the report.
struct StatusGate(Mutex<Phase>);

impl StatusGate {
    const fn new() -> Self {
        Self(Mutex::new(Phase::Starting))
    }

    /// Send `state` through `send` unless the lifecycle has moved past it.
    /// Returns whether it was sent.
    fn report(&self, state: u32, send: impl FnOnce() -> BrokerResult<()>) -> BrokerResult<bool> {
        let mut phase = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let next = match (*phase, state) {
            (Phase::Stopped, _) => return Ok(false),
            (Phase::Starting, SERVICE_START_PENDING) => Phase::Starting,
            (Phase::Starting, SERVICE_RUNNING) => Phase::Running,
            (_, SERVICE_STOP_PENDING) => Phase::Stopping,
            (_, SERVICE_STOPPED) => Phase::Stopped,
            _ => return Ok(false),
        };
        // A stop counts even if the SCM could not be told about it.
        if matches!(next, Phase::Stopping | Phase::Stopped) {
            *phase = next;
        }
        send()?;
        *phase = next;
        Ok(true)
    }
}

/// Broker service controller. Owns the service lifecycle and the named pipe
/// server loop.
pub struct BrokerService {
    /// Storage root path owned by the broker.
    storage_root: std::path::PathBuf,
}

impl BrokerService {
    pub fn new(storage_root: std::path::PathBuf) -> Self {
        Self { storage_root }
    }

    /// Entry point called by the Service Control Manager.
    ///
    /// Reports RUNNING only after every step in `lifecycle::INIT_STEPS` has
    /// succeeded. A failure reports STOPPED with a service-specific exit code
    /// equal to the failed step (100 if it failed after initialization).
    pub fn run(&mut self) -> BrokerResult<()> {
        let service_name_wide: Vec<u16> = OsStr::new(SERVICE_NAME)
            .encode_wide()
            .chain(Some(0))
            .collect();

        // The stop event must exist before the control handler can run.
        let event = StopEvent::new()?;
        let stop = STOP.get_or_init(|| event);

        // SAFETY: NUL-terminated name and a handler with the required ABI.
        let status_handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                service_name_wide.as_ptr(),
                Some(service_ctrl_handler_ex),
                null_mut(),
            )
        };
        if status_handle.is_null() {
            return Err(BrokerError::Storage(format!(
                "RegisterServiceCtrlHandlerExW failed: {}",
                // SAFETY: reads the last-error value.
                unsafe { GetLastError() }
            )));
        }
        STATUS_HANDLE.store(status_handle, Ordering::SeqCst);

        report_service_status(SERVICE_START_PENDING, 0, 10_000)?;

        let lifecycle = LIFECYCLE.get_or_init(|| Arc::new(Lifecycle::new()));
        let result = self.serve(stop, lifecycle);
        let (exit_code, specific) = if result.is_ok() {
            lifecycle.stopped();
            (NO_ERROR, 0)
        } else {
            let step = lifecycle.pending().map_or(100, |s| s as u32);
            lifecycle.fail();
            (ERROR_SERVICE_SPECIFIC_ERROR, step)
        };
        SPECIFIC_EXIT.store(specific, Ordering::SeqCst);
        report_service_status(SERVICE_STOPPED, exit_code, 0)?;
        result
    }

    fn serve(&self, stop: &StopEvent, lifecycle: &Arc<Lifecycle>) -> BrokerResult<()> {
        if stop.is_set() {
            return Ok(());
        }
        lifecycle.start()?;

        let service = security::verified_service_sid(SERVICE_NAME)?;
        lifecycle.complete(InitStep::ServiceIdentity)?;

        // Creation and ACL verification happen together, per directory. The
        // handles stay open for as long as the service runs.
        let storage = StorageRoot::layout(self.storage_root.clone());
        let _secured = storage_secure::secure(&storage, &service)?;
        lifecycle.complete(InitStep::Storage)?;
        lifecycle.complete(InitStep::StorageAcl)?;

        let policies = PolicyStore::load(&storage.policies_dir)?;
        if policies.is_empty() {
            lifecycle.degrade();
        }
        lifecycle.complete(InitStep::Policy)?;

        let audit = Arc::new(AuditLog::open(&storage.audit_dir)?);
        let service_event = |operation| Event {
            operation,
            user_sid: None,
            pid: None,
            box_id: None,
            outcome: Outcome::Success,
            code: None,
        };
        audit.record(&service_event("ServiceStart"))?;
        lifecycle.complete(InitStep::Audit)?;

        let dispatcher = ProtocolDispatcher::with_runtime(
            storage,
            lifecycle.clone(),
            policies,
            Some(audit.clone()),
        );
        let server = PipeServer::bind(PipeConfig::production()?, dispatcher)?;
        lifecycle.complete(InitStep::PipeSecurity)?;

        let result = server.serve_then(stop, || {
            lifecycle.complete(InitStep::Workers)?;
            // Refused if the control handler has begun to stop the service.
            if !report_service_status(SERVICE_RUNNING, 0, 0)? {
                return Ok(false);
            }
            match lifecycle.publish() {
                Ok(_) => Ok(true),
                // A stop that arrived just after RUNNING is not a failure.
                Err(_) if lifecycle.state() == ServiceState::Stopping => Ok(false),
                Err(e) => Err(e),
            }
        });
        // Best effort: the service is already on its way down.
        let _ = audit.record(&service_event("ServiceStop"));
        result
    }
}

/// Service control handler callback.
extern "system" fn service_ctrl_handler_ex(
    ctrl: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    match ctrl {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(lifecycle) = LIFECYCLE.get() {
                lifecycle.stopping();
            }
            let _ = report_service_status(SERVICE_STOP_PENDING, 0, 10_000);
            match STOP.get().map(StopEvent::set) {
                Some(Ok(())) => NO_ERROR,
                // Cannot stop cleanly: terminate rather than keep serving.
                _ => std::process::abort(),
            }
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// Report the service status to the SCM. Returns `false` if the report was
/// dropped because it would move the lifecycle backwards.
fn report_service_status(state: u32, exit_code: u32, wait_hint: u32) -> BrokerResult<bool> {
    STATUS.report(state, || set_service_status(state, exit_code, wait_hint))
}

fn set_service_status(state: u32, exit_code: u32, wait_hint: u32) -> BrokerResult<()> {
    // SAFETY: `status` is initialised and outlives the call; the handle is the
    // one returned by RegisterServiceCtrlHandlerExW.
    unsafe {
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
        status.dwCurrentState = state;
        status.dwControlsAccepted = if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        status.dwWin32ExitCode = exit_code;
        status.dwServiceSpecificExitCode = SPECIFIC_EXIT.load(Ordering::SeqCst);
        status.dwWaitHint = wait_hint;

        if SetServiceStatus(STATUS_HANDLE.load(Ordering::SeqCst), &status) == 0 {
            return Err(BrokerError::Storage(format!(
                "SetServiceStatus failed: {}",
                GetLastError()
            )));
        }
    }
    Ok(())
}

/// Main service entry point dispatched by `StartServiceCtrlDispatcher`.
///
/// This is the function the SCM calls when the service starts. It parses the
/// service argument (none expected), creates a `BrokerService`, and runs it.
///
/// # Safety
/// Only the Service Control Manager may call this; the arguments are unused.
pub unsafe extern "system" fn service_main(_arg_count: u32, _arg_vectors: *mut *mut u16) {
    // No fallback path: without ProgramData the service does not start.
    let Ok(root) = crate::service_storage_root() else {
        std::process::exit(1);
    };
    // The outcome reaches the SCM through the status reported by `run`.
    let _ = BrokerService::new(root).run();
}

/// Install/start the broker service. This is called by the installer or by
/// `sc create`/`sc start`. Registered here for documentation; the actual
/// installation is performed by the MSI (Gate 6), not by this crate.
pub fn install_service() -> BrokerResult<()> {
    // Service installation (SCM registration, DACL, recovery settings) is a
    // Gate 6 packaging concern. This function documents the intended
    // configuration:
    //
    // - Binary: %ProgramFiles%\CFSS\cfss-broker.exe
    // - Service account: NT SERVICE\CFSSBroker (Virtual Service Account)
    // - Service SID type: SERVICE_SID_TYPE_UNRESTRICTED
    // - Start type: SERVICE_AUTO_START
    // - Error control: SERVICE_ERROR_NORMAL
    // - Recovery: restart on failure
    // - Service DACL: restrictive, Administrators/SYSTEM full control,
    //   CFSSBroker service SID start/stop/query.
    //
    // Implemented in Gate 6. Report that nothing was installed.
    Err(BrokerError::Internal(
        "service installation is not implemented".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_constants_are_defined() {
        assert_eq!(SERVICE_NAME, "CFSSBroker");
        assert!(!SERVICE_DISPLAY_NAME.is_empty());
    }

    fn send(gate: &StatusGate, sent: &Mutex<Vec<u32>>, state: u32) -> bool {
        gate.report(state, || {
            sent.lock().unwrap().push(state);
            Ok(())
        })
        .unwrap()
    }

    #[test]
    fn running_is_refused_once_stop_has_begun() {
        let (gate, sent) = (StatusGate::new(), Mutex::new(Vec::new()));
        assert!(send(&gate, &sent, SERVICE_START_PENDING));
        assert!(send(&gate, &sent, SERVICE_STOP_PENDING));
        assert!(!send(&gate, &sent, SERVICE_RUNNING));
        assert!(send(&gate, &sent, SERVICE_STOPPED));
        for state in [SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED] {
            assert!(!send(&gate, &sent, state));
        }
        assert_eq!(
            *sent.lock().unwrap(),
            [SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED]
        );
    }

    #[test]
    fn a_stop_during_the_running_report_is_sent_after_it() {
        let (gate, sent) = (StatusGate::new(), Mutex::new(Vec::new()));
        std::thread::scope(|scope| {
            gate.report(SERVICE_RUNNING, || {
                scope.spawn(|| send(&gate, &sent, SERVICE_STOP_PENDING));
                // Give the stop every chance to overtake this report.
                std::thread::sleep(std::time::Duration::from_millis(200));
                sent.lock().unwrap().push(SERVICE_RUNNING);
                Ok(())
            })
            .unwrap();
        });
        assert_eq!(
            *sent.lock().unwrap(),
            [SERVICE_RUNNING, SERVICE_STOP_PENDING]
        );
    }

    #[test]
    fn a_failed_stop_report_still_blocks_running() {
        let gate = StatusGate::new();
        let failed = gate.report(SERVICE_STOP_PENDING, || {
            Err(BrokerError::Internal("SCM unavailable".into()))
        });
        assert!(failed.is_err());
        assert!(!gate.report(SERVICE_RUNNING, || Ok(())).unwrap());
    }
}
