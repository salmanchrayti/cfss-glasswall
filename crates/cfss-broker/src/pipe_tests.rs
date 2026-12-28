//! Windows tests against real pipes and real tokens. Nothing is mocked.
//!
//! The current user stands in for both the service SID and the authorized
//! principal; tests that need a refusal use a SID the user does not hold.

use super::*;
use crate::lifecycle::{Lifecycle, INIT_STEPS};
use crate::policy_store::PolicyStore;
use crate::StorageRoot;
use cfss_client::{BrokerClient, ClientError};
use cfss_ipc::{MessageType, RequestBody, RequestEnvelope};
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;
use windows_sys::Win32::System::SystemServices::{SECURITY_MANDATORY_LOW_RID, SE_GROUP_INTEGRITY};

/// A SID that no real account holds.
const FOREIGN_SID: &str = "S-1-5-21-111111111-222222222-333333333-4444";
const SQOS: u32 = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

/// Serialize the pipe tests so that handle counting is meaningful.
fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn me() -> Sid {
    security::process_user().unwrap()
}

fn my_sid() -> String {
    me().to_sddl_string().unwrap()
}

fn unique_name() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    format!(
        r"\\.\pipe\cfss-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    )
}

fn config() -> PipeConfig {
    PipeConfig {
        name: unique_name(),
        sddl: security::pipe_sddl(&me(), &me()).unwrap(),
        authorized: me(),
        instances: 1,
        io_timeout: Duration::from_secs(2),
    }
}

fn dispatcher() -> ProtocolDispatcher {
    let lifecycle = std::sync::Arc::new(Lifecycle::new());
    lifecycle.start().unwrap();
    for step in INIT_STEPS {
        lifecycle.complete(step).unwrap();
    }
    lifecycle.publish().unwrap();
    ProtocolDispatcher::with_runtime(
        StorageRoot::layout("unused".into()),
        lifecycle,
        PolicyStore::default(),
        None,
    )
}

struct StopOnDrop<'a>(&'a StopEvent);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        let _ = self.0.set();
    }
}

/// Run `body` against a live server and require a clean stop.
fn with_server(config: PipeConfig, body: impl FnOnce(&str)) {
    let name = config.name.clone();
    let server = PipeServer::bind(config, dispatcher()).unwrap();
    let stop = StopEvent::new().unwrap();
    std::thread::scope(|scope| {
        let serving = scope.spawn(|| server.serve(&stop));
        {
            let _guard = StopOnDrop(&stop);
            body(&name);
        }
        serving.join().unwrap().unwrap();
    });
}

fn status(name: &str) -> Result<(), ClientError> {
    BrokerClient::connect_to(name, &my_sid())?
        .get_broker_status()
        .map(|_| ())
}

fn open_raw(name: &str, access: u32, sqos: u32) -> Result<OwnedHandle, u32> {
    let name = wide(name);
    for _ in 0..50 {
        // SAFETY: NUL-terminated name, no attributes or template.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                0,
                null(),
                OPEN_EXISTING,
                sqos,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: fresh handle.
            return Ok(unsafe { OwnedHandle::from_raw_handle(handle) });
        }
        // SAFETY: reads the last-error value.
        let code = unsafe { GetLastError() };
        if code != ERROR_PIPE_BUSY {
            return Err(code);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(ERROR_PIPE_BUSY)
}

fn client(name: &str) -> OwnedHandle {
    open_raw(name, cfss_ipc::CLIENT_PIPE_ACCESS, SQOS).unwrap()
}

fn send(pipe: &OwnedHandle, bytes: &[u8]) -> bool {
    let mut written = 0;
    // SAFETY: synchronous handle, matching buffer and length.
    unsafe {
        WriteFile(
            pipe.as_raw_handle(),
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            null_mut(),
        ) != 0
    }
}

fn receive(pipe: &OwnedHandle) -> Option<ResponseEnvelope> {
    let mut reply = vec![0u8; MAX_MESSAGE_SIZE];
    let mut read = 0;
    // SAFETY: synchronous handle, matching buffer and length.
    let ok = unsafe {
        ReadFile(
            pipe.as_raw_handle(),
            reply.as_mut_ptr(),
            reply.len() as u32,
            &mut read,
            null_mut(),
        )
    };
    (ok != 0).then(|| cfss_ipc::decode_response_exact(&reply[..read as usize]).unwrap())
}

fn frame(msg_type: MessageType) -> Vec<u8> {
    cfss_ipc::encode_request(&RequestEnvelope {
        version: cfss_ipc::PROTOCOL_VERSION,
        msg_type: msg_type as u16,
        request_id: 1,
        body: RequestBody::None,
    })
    .unwrap()
}

/// Send raw bytes and return the error code of the reply.
fn refusal_code(name: &str, bytes: &[u8]) -> String {
    let pipe = client(name);
    assert!(send(&pipe, bytes));
    let reply = receive(&pipe).expect("broker sent no reply");
    assert!(!reply.ok);
    reply.error.unwrap().code
}

/// A connected server/client pair with one message already read, so that the
/// server side may impersonate.
fn pair_after_read(sqos: u32) -> (OwnedHandle, OwnedHandle) {
    let name = unique_name();
    let text = wide(&name);
    // SAFETY: default security, one synchronous message-mode instance.
    let server = unsafe {
        CreateNamedPipeW(
            text.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            4096,
            4096,
            0,
            null(),
        )
    };
    let server = auth::owned(server, "CreateNamedPipeW").unwrap();
    let peer = open_raw(&name, GENERIC_READ | GENERIC_WRITE, sqos).unwrap();
    assert!(send(&peer, b"x"));
    let mut byte = [0u8; 8];
    let mut read = 0;
    // SAFETY: the client is connected and has written one message.
    let ok = unsafe {
        ReadFile(
            server.as_raw_handle(),
            byte.as_mut_ptr(),
            8,
            &mut read,
            null_mut(),
        )
    };
    assert_ne!(ok, 0);
    (server, peer)
}

fn thread_has_no_token() -> bool {
    auth::open_thread_token().is_err()
}

/// An impersonation copy of the process token lowered to Low integrity.
fn low_integrity_token() -> OwnedHandle {
    let mut process: HANDLE = null_mut();
    let mut copy: HANDLE = null_mut();
    let low = Sid::from_sddl_string("S-1-16-4096").unwrap();
    assert_eq!(SECURITY_MANDATORY_LOW_RID, 4096);
    // SAFETY: valid pseudo-handle, out pointers and label structure.
    unsafe {
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &mut process),
            0
        );
        let process = OwnedHandle::from_raw_handle(process);
        assert_ne!(
            DuplicateTokenEx(
                process.as_raw_handle(),
                TOKEN_ALL_ACCESS,
                null(),
                SecurityImpersonation,
                TokenImpersonation,
                &mut copy,
            ),
            0
        );
        let copy = OwnedHandle::from_raw_handle(copy);
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: low.as_psid(),
                Attributes: SE_GROUP_INTEGRITY as u32,
            },
        };
        assert_ne!(
            SetTokenInformation(
                copy.as_raw_handle(),
                TokenIntegrityLevel,
                (&label as *const TOKEN_MANDATORY_LABEL).cast(),
                std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(low.as_psid()),
            ),
            0
        );
        copy
    }
}

/// Run `body` on a fresh thread that impersonates a Low integrity token.
fn as_low_integrity<T: Send>(body: impl FnOnce() -> T + Send) -> T {
    let token = low_integrity_token();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                // SAFETY: an impersonation token we own; null = this thread.
                assert_ne!(unsafe { SetThreadToken(null(), token.as_raw_handle()) }, 0);
                let result = body();
                // SAFETY: ends the impersonation started above.
                assert_ne!(unsafe { RevertToSelf() }, 0);
                result
            })
            .join()
            .unwrap()
    })
}

// --- authorization and identity -------------------------------------------

#[test]
fn authorized_client_is_served_and_can_reconnect() {
    let _lock = serial();
    with_server(config(), |name| {
        let mut client = BrokerClient::connect_to(name, &my_sid()).unwrap();
        for _ in 0..3 {
            assert!(client.get_broker_status().unwrap().service_ok);
        }
    });
}

#[test]
fn broker_refuses_a_client_outside_the_authorized_principal() {
    let _lock = serial();
    let mut config = config();
    // The DACL lets us in; authorization must still refuse.
    config.authorized = Sid::from_sddl_string(FOREIGN_SID).unwrap();
    with_server(config, |name| assert!(status(name).is_err()));
}

#[test]
fn dacl_refuses_a_user_without_an_entry() {
    let _lock = serial();
    let mut config = config();
    config.sddl = format!("D:P(A;;0x0012019b;;;{FOREIGN_SID})");
    let name = config.name.clone();
    let _server = PipeServer::bind(config, dispatcher()).unwrap();
    assert_eq!(
        open_raw(&name, cfss_ipc::CLIENT_PIPE_ACCESS, SQOS).unwrap_err(),
        ERROR_ACCESS_DENIED
    );
}

/// A pipe with the given DACL whose instance limit is not the obstacle, and
/// the result of asking for a second instance of it.
fn second_instance(sddl: &str) -> (String, OwnedHandle, Result<OwnedHandle, u32>) {
    let name = unique_name();
    let text = wide(&name);
    let descriptor = Descriptor::from_sddl(sddl).unwrap();
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let create = || {
        // SAFETY: valid name and attributes.
        let handle = unsafe {
            CreateNamedPipeW(
                text.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE,
                4,
                0,
                0,
                0,
                &attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: reads the last-error value.
            Err(unsafe { GetLastError() })
        } else {
            // SAFETY: fresh handle.
            Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
        }
    };
    let first = create().unwrap();
    let second = create();
    (name, first, second)
}

#[test]
fn client_can_connect_but_cannot_create_instances() {
    let _lock = serial();
    // Control: full access may add an instance.
    let (_, _first, second) = second_instance(&format!("D:P(A;;GA;;;{})", my_sid()));
    assert!(second.is_ok());

    let (name, _first, second) = second_instance(&format!("D:P(A;;0x0012019b;;;{})", my_sid()));
    assert_eq!(second.map(drop), Err(ERROR_ACCESS_DENIED));
    assert!(open_raw(&name, GENERIC_READ | GENERIC_WRITE, SQOS)
        .map(drop)
        .is_ok());
}

#[test]
fn a_taken_name_cannot_be_bound_again() {
    let _lock = serial();
    let first = config();
    let mut second = config();
    second.name = first.name.clone();
    let _server = PipeServer::bind(first, dispatcher()).unwrap();
    assert!(PipeServer::bind(second, dispatcher()).is_err());
}

#[test]
fn client_refuses_a_pipe_with_the_wrong_owner() {
    let _lock = serial();
    with_server(config(), |name| {
        assert!(BrokerClient::connect_to(name, FOREIGN_SID).is_err());
    });
}

#[test]
fn identity_reports_the_real_pid_sid_integrity_and_app_container() {
    let _lock = serial();
    let (server, _peer) = pair_after_read(SQOS);
    let identity = auth::authenticate_pipe_client(server.as_raw_handle(), &me()).unwrap();
    assert_eq!(identity.pid, std::process::id());
    assert_eq!(identity.user_sid, my_sid());
    assert!(["Medium", "MediumPlus", "High"].contains(&identity.integrity_level.as_str()));
    assert!(!identity.is_app_container);
    assert!(thread_has_no_token());
}

#[test]
fn identity_is_reverted_after_a_refusal() {
    let _lock = serial();
    let (server, _peer) = pair_after_read(SQOS);
    let foreign = Sid::from_sddl_string(FOREIGN_SID).unwrap();
    assert!(auth::authenticate_pipe_client(server.as_raw_handle(), &foreign).is_err());
    assert!(thread_has_no_token());
}

#[test]
fn anonymous_client_is_refused() {
    let _lock = serial();
    let (server, _peer) = pair_after_read(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS);
    assert!(auth::authenticate_pipe_client(server.as_raw_handle(), &me()).is_err());
    assert!(thread_has_no_token());
}

// --- integrity level -------------------------------------------------------

#[test]
fn low_integrity_token_is_read_and_refused() {
    let _lock = serial();
    let token = low_integrity_token();
    assert_eq!(
        auth::token_integrity_rid(token.as_raw_handle()).unwrap(),
        0x1000
    );
    assert!(auth::authorize_token(token.as_raw_handle(), 1, &me()).is_err());
}

#[test]
fn mandatory_label_blocks_a_low_integrity_open() {
    let _lock = serial();
    let config = config();
    let name = config.name.clone();
    let _server = PipeServer::bind(config, dispatcher()).unwrap();
    let opened = as_low_integrity(|| open_raw(&name, cfss_ipc::CLIENT_PIPE_ACCESS, SQOS).map(drop));
    assert_eq!(opened, Err(ERROR_ACCESS_DENIED));
}

#[test]
fn broker_refuses_low_integrity_even_if_the_pipe_admits_it() {
    let _lock = serial();
    let mut config = config();
    config.sddl = format!("D:P(A;;GA;;;{})S:(ML;;NW;;;LW)", my_sid());
    with_server(config, |name| {
        let reply = as_low_integrity(|| {
            let pipe = client(name);
            send(&pipe, &frame(MessageType::GetBrokerStatus));
            receive(&pipe).map(|r| r.ok)
        });
        assert_eq!(reply, None);
    });
}

// --- forced API failures ----------------------------------------------------

#[test]
fn impersonation_of_an_unconnected_pipe_fails() {
    let _lock = serial();
    let server = PipeServer::bind(config(), dispatcher()).unwrap();
    assert!(auth::client_token(server.instances[0].as_raw_handle()).is_err());
    assert!(thread_has_no_token());
}

#[test]
fn open_thread_token_fails_without_impersonation() {
    let _lock = serial();
    assert!(thread_has_no_token());
}

/// Diagnostic coverage for the distinction between a normal UAC-filtered
/// administrator token and tokens created with CreateRestrictedToken. This
/// test intentionally reports the native token flags; it does not change the
/// broker policy. Run once from a normal (non-elevated) administrator shell.
#[test]
fn report_uac_and_restricted_token_flags() {
    let _lock = serial();
    let mut process: HANDLE = null_mut();
    // SAFETY: current process pseudo-handle and valid output pointer.
    assert_ne!(
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY,
                &mut process,
            )
        },
        0
    );
    let process = auth::owned(process, "OpenProcessToken").unwrap();

    let query_dword = |token: HANDLE, class: TOKEN_INFORMATION_CLASS| {
        let mut value = 0u32;
        let mut returned = 0u32;
        // SAFETY: a DWORD output buffer and exact DWORD length.
        let ok = unsafe {
            GetTokenInformation(
                token,
                class,
                (&mut value as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
                &mut returned,
            )
        };
        (ok != 0).then_some((value, returned))
    };

    let elevation = query_dword(process.as_raw_handle(), TokenElevationType);
    let has_restrictions = query_dword(process.as_raw_handle(), TokenHasRestrictions);
    let is_restricted = query_dword(process.as_raw_handle(), TokenIsRestricted);
    let mut linked: TOKEN_LINKED_TOKEN = unsafe { std::mem::zeroed() };
    let mut linked_len = 0u32;
    // SAFETY: TOKEN_LINKED_TOKEN is the documented output structure.
    let linked_ok = unsafe {
        GetTokenInformation(
            process.as_raw_handle(),
            TokenLinkedToken,
            (&mut linked as *mut TOKEN_LINKED_TOKEN).cast(),
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut linked_len,
        )
    } != 0;
    let linked_token = if linked_ok {
        Some(auth::owned(linked.LinkedToken, "TokenLinkedToken").unwrap())
    } else {
        None
    };

    let mut privilege_filtered: HANDLE = null_mut();
    // SAFETY: source token has TOKEN_DUPLICATE; no optional arrays are used.
    assert_ne!(
        unsafe {
            CreateRestrictedToken(
                process.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &mut privilege_filtered,
            )
        },
        0
    );
    let privilege_filtered = auth::owned(
        privilege_filtered,
        "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)",
    )
    .unwrap();

    let world = Sid::from_sddl_string("S-1-1-0").unwrap();
    let restricting_sid = SID_AND_ATTRIBUTES {
        Sid: world.as_psid(),
        Attributes: 0,
    };
    let mut sid_restricted: HANDLE = null_mut();
    // SAFETY: `world` and the SID_AND_ATTRIBUTES remain alive for the call.
    assert_ne!(
        unsafe {
            CreateRestrictedToken(
                process.as_raw_handle(),
                0,
                0,
                null(),
                0,
                null(),
                1,
                &restricting_sid,
                &mut sid_restricted,
            )
        },
        0
    );
    let sid_restricted =
        auth::owned(sid_restricted, "CreateRestrictedToken(restricting SID)").unwrap();

    let report = |label: &str, token: HANDLE| {
        // SAFETY: `token` is a live token handle opened with TOKEN_QUERY.
        let narrow_is_restricted = unsafe { IsTokenRestricted(token) } != 0;
        println!(
            "{label}: elevation={:?}, has_restrictions={:?}, IsTokenRestricted={narrow_is_restricted}, TokenIsRestricted={:?}",
            query_dword(token, TokenElevationType),
            query_dword(token, TokenHasRestrictions),
            query_dword(token, TokenIsRestricted),
        );

        let mut linked: TOKEN_LINKED_TOKEN = unsafe { std::mem::zeroed() };
        let mut linked_len = 0u32;
        // SAFETY: TOKEN_LINKED_TOKEN is the documented output structure.
        let linked_ok = unsafe {
            GetTokenInformation(
                token,
                TokenLinkedToken,
                (&mut linked as *mut TOKEN_LINKED_TOKEN).cast(),
                std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
                &mut linked_len,
            )
        } != 0;

        if linked_ok {
            let linked = auth::owned(linked.LinkedToken, "TokenLinkedToken diagnostic")
                .expect("linked token handle must be valid");
            let linked_is_restricted = unsafe { IsTokenRestricted(linked.as_raw_handle()) } != 0;
            println!(
                "{label}: linked_available=true, linked_elevation={:?}, linked_has_restrictions={:?}, linked_IsTokenRestricted={linked_is_restricted}",
                query_dword(linked.as_raw_handle(), TokenElevationType),
                query_dword(linked.as_raw_handle(), TokenHasRestrictions),
            );
        } else {
            println!("{label}: linked_available=false, linked_length={linked_len}");
        }
        let query_bytes = |class| -> Option<Vec<u8>> {
            let mut needed = 0u32;
            // SAFETY: first call requests the required buffer size.
            unsafe {
                GetTokenInformation(token, class, null_mut(), 0, &mut needed);
            }
            if needed == 0 || needed > 1024 * 1024 {
                return None;
            }
            let mut bytes = vec![0u8; needed as usize];
            let mut returned = 0u32;
            // SAFETY: bytes is writable and sized to the requested length.
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    class,
                    bytes.as_mut_ptr().cast(),
                    needed,
                    &mut returned,
                )
            };
            if ok == 0 || returned as usize > bytes.len() {
                return None;
            }
            bytes.truncate(returned as usize);
            Some(bytes)
        };

        // TokenGroups contains process-local SID pointers. Report only the
        // group count and attributes, never pointer values.
        if let Some(groups) = query_bytes(TokenGroups) {
            if groups.len() >= 4 {
                let count = u32::from_ne_bytes(groups[0..4].try_into().unwrap()) as usize;
                let base = if cfg!(target_pointer_width = "64") {
                    8
                } else {
                    4
                };
                let stride = if cfg!(target_pointer_width = "64") {
                    16
                } else {
                    8
                };
                let mut attributes = Vec::new();
                for index in 0..count.min(4096) {
                    let offset = base + index * stride;
                    if offset + stride > groups.len() {
                        break;
                    }
                    let attr_offset = offset + std::mem::size_of::<usize>();
                    let value = u32::from_ne_bytes(
                        groups[attr_offset..attr_offset + 4].try_into().unwrap(),
                    );
                    attributes.push(format!("{value:#010x}"));
                }
                println!(
                    "{label}: group_count={count}, group_attributes=[{}]",
                    attributes.join(",")
                );
            } else {
                println!("{label}: TokenGroups malformed");
            }
        } else {
            println!("{label}: TokenGroups query failed");
        }

        if let Some(restricted) = query_bytes(TokenRestrictedSids) {
            if restricted.len() >= 4 {
                let count = u32::from_ne_bytes(restricted[0..4].try_into().unwrap());

                let hex = restricted
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();

                println!("{label}: TokenRestrictedSids count={count}, bytes={hex}");
            } else {
                println!("{label}: TokenRestrictedSids malformed");
            }
        } else {
            println!("{label}: TokenRestrictedSids query failed");
        }

        if let Some(privileges) = query_bytes(TokenPrivileges) {
            println!(
                "{label}: TokenPrivileges bytes={}",
                privileges
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        } else {
            println!("{label}: TokenPrivileges query failed");
        }

        if let Some(stats) = query_bytes(TokenStatistics) {
            println!(
                "{label}: TokenStatistics bytes={}",
                stats.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        } else {
            println!("{label}: TokenStatistics query failed");
        }
    };
    report("process", process.as_raw_handle());
    report("privilege_filtered", privilege_filtered.as_raw_handle());
    report("sid_restricted", sid_restricted.as_raw_handle());
    println!("linked_token_available={linked_ok}, linked_length={linked_len}");
    if let Some(token) = linked_token.as_ref() {
        report("linked_token", token.as_raw_handle());
    }
    assert!(elevation.is_some());
    assert!(has_restrictions.is_some());
    // TokenIsRestricted is marked reserved in the Win32 SDK documentation;
    // its result is diagnostic only and must not become an authorization gate.
    println!(
        "TokenIsRestricted query supported={}",
        is_restricted.is_some()
    );
}

/// An impersonation-level copy, which `CheckTokenMembership` requires.
fn impersonation_copy(token: HANDLE) -> OwnedHandle {
    let mut copy: HANDLE = null_mut();
    // SAFETY: source opened with TOKEN_DUPLICATE; valid out pointer.
    let ok = unsafe {
        DuplicateTokenEx(
            token,
            TOKEN_QUERY,
            null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut copy,
        )
    };
    assert_ne!(ok, 0);
    auth::owned(copy, "DuplicateTokenEx").unwrap()
}

fn process_token() -> OwnedHandle {
    let mut token: HANDLE = null_mut();
    // SAFETY: current process pseudo-handle and valid output pointer.
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY,
            &mut token,
        )
    };
    assert_ne!(ok, 0);
    auth::owned(token, "OpenProcessToken").unwrap()
}

/// `CreateRestrictedToken` on the process token.
fn restrict(flags: u32, disable: &[&Sid], restrict_to: &[&Sid]) -> OwnedHandle {
    let entries = |sids: &[&Sid]| -> Vec<SID_AND_ATTRIBUTES> {
        sids.iter()
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: sid.as_psid(),
                Attributes: 0,
            })
            .collect()
    };
    let (disabled, restricting) = (entries(disable), entries(restrict_to));
    let process = process_token();
    let mut token: HANDLE = null_mut();
    // SAFETY: both arrays and their SIDs outlive the call.
    let ok = unsafe {
        CreateRestrictedToken(
            process.as_raw_handle(),
            flags,
            disabled.len() as u32,
            disabled.as_ptr(),
            0,
            null(),
            restricting.len() as u32,
            restricting.as_ptr(),
            &mut token,
        )
    };
    assert_ne!(ok, 0);
    auth::owned(token, "CreateRestrictedToken").unwrap()
}

/// The broker's decision for `token`, with the current user as the principal.
fn decide(token: &OwnedHandle) -> crate::BrokerResult<crate::ClientIdentity> {
    let copy = impersonation_copy(token.as_raw_handle());
    auth::authorize_token(copy.as_raw_handle(), std::process::id(), &me())
}

fn refusal(token: &OwnedHandle) -> String {
    decide(token).unwrap_err().to_string()
}

/// Holds for a UAC-filtered, standard and elevated launch alike.
#[test]
fn the_launching_users_own_token_is_accepted() {
    let _lock = serial();
    let identity = decide(&process_token()).unwrap();
    assert_eq!(identity.user_sid, my_sid());
}

/// Accepted by decision: such a token is treated as the user.
#[test]
fn a_privilege_stripped_token_is_accepted_as_the_user() {
    let _lock = serial();
    let token = restrict(DISABLE_MAX_PRIVILEGE, &[], &[]);
    assert!(!auth::token_is_restricted(token.as_raw_handle()).unwrap());
    assert_eq!(decide(&token).unwrap().user_sid, my_sid());
}

#[test]
fn a_restricting_sid_token_is_refused() {
    let _lock = serial();
    let everyone = Sid::from_sddl_string("S-1-1-0").unwrap();
    let token = restrict(0, &[], &[&everyone]);
    assert!(auth::token_is_restricted(token.as_raw_handle()).unwrap());
    assert!(refusal(&token).contains("restricted tokens are not allowed"));
}

/// A deny-only principal grants nothing, although the token is not
/// "restricted".
#[test]
fn a_deny_only_principal_is_refused() {
    let _lock = serial();
    let token = restrict(0, &[&me()], &[]);
    assert!(refusal(&token).contains("not a member"));
}

#[test]
fn token_query_fails_without_query_access() {
    let _lock = serial();
    let mut token: HANDLE = null_mut();
    // SAFETY: deliberately omit TOKEN_QUERY.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &mut token) };
    assert_ne!(ok, 0);
    let token = auth::owned(token, "OpenProcessToken").unwrap();
    let raw = token.as_raw_handle();
    assert!(auth::token_user(raw).is_err());
    assert!(auth::token_integrity_rid(raw).is_err());
    assert!(auth::token_is_app_container(raw).is_err());
}

// --- readiness and audit ----------------------------------------------------

#[test]
fn a_refused_readiness_callback_stops_the_server() {
    let _lock = serial();
    let server = PipeServer::bind(config(), dispatcher()).unwrap();
    let stop = StopEvent::new().unwrap();
    server.serve_then(&stop, || Ok(false)).unwrap();
    assert!(stop.is_set());
}

#[test]
fn an_authentication_failure_is_audited() {
    let _lock = serial();
    let dir = tempfile::tempdir().unwrap();
    let audit = std::sync::Arc::new(crate::audit::AuditLog::open(dir.path()).unwrap());
    let dispatcher = ProtocolDispatcher::with_runtime(
        StorageRoot::layout("unused".into()),
        std::sync::Arc::new(Lifecycle::new()),
        PolicyStore::default(),
        Some(audit),
    );
    let mut config = config();
    config.authorized = Sid::from_sddl_string(FOREIGN_SID).unwrap();
    let name = config.name.clone();
    let server = PipeServer::bind(config, dispatcher).unwrap();
    let stop = StopEvent::new().unwrap();
    std::thread::scope(|scope| {
        let serving = scope.spawn(|| server.serve(&stop));
        {
            let _guard = StopOnDrop(&stop);
            assert!(status(&name).is_err());
        }
        serving.join().unwrap().unwrap();
    });
    let log = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(log.contains("AUTHENTICATION_REQUIRED"));
}

// --- protocol over the real pipe -------------------------------------------

#[test]
fn oversized_truncated_and_invalid_messages_are_refused() {
    let _lock = serial();
    with_server(config(), |name| {
        let good = frame(MessageType::GetBrokerStatus);
        assert_eq!(
            refusal_code(name, &vec![0u8; MAX_MESSAGE_SIZE + 1]),
            "FRAME_TOO_LARGE"
        );
        assert_eq!(
            refusal_code(name, &good[..good.len() - 1]),
            "INVALID_PAYLOAD"
        );
        assert_eq!(refusal_code(name, &good[..4]), "INVALID_PAYLOAD");

        let mut version = good.clone();
        version[2..4].copy_from_slice(&99u16.to_be_bytes());
        assert_eq!(refusal_code(name, &version), "UNSUPPORTED_VERSION");

        let mut unknown = good.clone();
        unknown[4..6].copy_from_slice(&999u16.to_be_bytes());
        assert_eq!(refusal_code(name, &unknown), "UNKNOWN_MESSAGE_TYPE");

        assert_eq!(
            refusal_code(name, &frame(MessageType::ListBoxes)),
            "SERVICE_UNAVAILABLE"
        );
        status(name).unwrap();
    });
}

#[test]
fn client_disconnects_do_not_break_the_server() {
    let _lock = serial();
    with_server(config(), |name| {
        drop(client(name));
        status(name).unwrap();
        let pipe = client(name);
        assert!(send(&pipe, &frame(MessageType::GetBrokerStatus)));
        drop(pipe);
        status(name).unwrap();
    });
}

#[test]
fn a_silent_client_is_dropped_after_the_timeout() {
    let _lock = serial();
    let mut config = config();
    config.io_timeout = Duration::from_millis(500);
    with_server(config, |name| {
        let silent = client(name);
        status(name).unwrap();
        assert!(receive(&silent).is_none());
    });
}

// --- shutdown and resources -------------------------------------------------

fn stops_promptly(connect_first: bool) {
    let mut config = config();
    config.instances = MAX_PIPE_INSTANCES;
    config.io_timeout = Duration::from_secs(60);
    let name = config.name.clone();
    let server = PipeServer::bind(config, dispatcher()).unwrap();
    let stop = StopEvent::new().unwrap();
    std::thread::scope(|scope| {
        let serving = scope.spawn(|| server.serve(&stop));
        let _idle = connect_first.then(|| client(&name));
        std::thread::sleep(Duration::from_millis(200));
        let asked = Instant::now();
        stop.set().unwrap();
        serving.join().unwrap().unwrap();
        assert!(asked.elapsed() < Duration::from_secs(5));
    });
}

#[test]
fn stop_cancels_a_pending_connect() {
    let _lock = serial();
    stops_promptly(false);
}

#[test]
fn stop_cancels_a_pending_read() {
    let _lock = serial();
    stops_promptly(true);
}

#[test]
fn serving_requests_does_not_leak_handles() {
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
    with_server(config(), |name| {
        status(name).unwrap();
        let before = handle_count();
        for _ in 0..100 {
            status(name).unwrap();
        }
        let after = handle_count();
        assert!(after <= before + 8, "handles grew from {before} to {after}");
    });
}

#[test]
fn listener_rejects_invalid_names_instance_counts_and_timeouts() {
    let mut invalid = config();
    invalid.name = r"\\attacker\pipe\CFSSBroker".into();
    assert!(PipeServer::bind(invalid, dispatcher()).is_err());

    let mut invalid = config();
    invalid.name = r"\\.\pipe\..\CFSSBroker".into();
    assert!(PipeServer::bind(invalid, dispatcher()).is_err());

    let mut invalid = config();
    invalid.instances = 0;
    assert!(PipeServer::bind(invalid, dispatcher()).is_err());

    let mut invalid = config();
    invalid.instances = MAX_PIPE_INSTANCES + 1;
    assert!(PipeServer::bind(invalid, dispatcher()).is_err());

    let mut invalid = config();
    invalid.io_timeout = Duration::ZERO;
    assert!(PipeServer::bind(invalid, dispatcher()).is_err());

    let mut invalid = config();
    invalid.io_timeout = Duration::from_secs(301);
    assert!(PipeServer::bind(invalid, dispatcher()).is_err());
}

#[test]
fn production_configuration_fails_closed_outside_the_service() {
    let _lock = serial();
    assert!(PipeConfig::production().is_err());
}

// --- remote access ----------------------------------------------------------

/// Needs the Windows Server (SMB) service. The control pipe proves that the
/// SMB path works, so that the refusal is meaningful.
#[test]
#[ignore = "requires SMB loopback; run explicitly on Windows"]
fn remote_connection_is_rejected() {
    let _lock = serial();
    let remote = |name: &str| name.replacen(r"\\.\", r"\\127.0.0.1\", 1);

    let control = unique_name();
    let text = wide(&control);
    // SAFETY: a plain pipe that accepts remote clients, default security.
    let handle = unsafe {
        CreateNamedPipeW(
            text.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE,
            1,
            0,
            0,
            0,
            null(),
        )
    };
    let _control = auth::owned(handle, "CreateNamedPipeW").unwrap();
    open_raw(&remote(&control), GENERIC_READ, SQOS)
        .expect("cannot test: SMB loopback is unavailable");

    with_server(config(), |name| {
        assert!(open_raw(&remote(name), cfss_ipc::CLIENT_PIPE_ACCESS, SQOS).is_err());
    });
}

// --- overlapped I/O ---------------------------------------------------------

const SHORT_MS: u32 = 200;
const LONG_MS: u32 = 30_000;

/// An overlapped server end with small or large buffers, and a connected
/// synchronous peer. Default security: these tests are about I/O only.
fn overlapped_pair(buffer: u32) -> (OwnedHandle, OwnedHandle) {
    let name = unique_name();
    let text = wide(&name);
    // SAFETY: valid name, default security, one instance.
    let server = unsafe {
        CreateNamedPipeW(
            text.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            buffer,
            buffer,
            0,
            null(),
        )
    };
    let server = auth::owned(server, "CreateNamedPipeW").unwrap();
    let peer = open_raw(&name, GENERIC_READ | GENERIC_WRITE, SQOS).unwrap();
    (server, peer)
}

fn read_once(
    pipe: &OwnedHandle,
    stop: &StopEvent,
    timeout_ms: u32,
    buffer: &mut [u8],
) -> Result<u32, IoFailure> {
    let handle = pipe.as_raw_handle();
    // SAFETY: `buffer` outlives the operation (see `overlapped`).
    overlapped(handle, stop, timeout_ms, false, |state| unsafe {
        ReadFile(
            handle,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            null_mut(),
            state,
        )
    })
}

fn write_once(
    pipe: &OwnedHandle,
    stop: &StopEvent,
    timeout_ms: u32,
    bytes: &[u8],
) -> Result<u32, IoFailure> {
    let handle = pipe.as_raw_handle();
    // SAFETY: `bytes` outlives the operation (see `overlapped`).
    overlapped(handle, stop, timeout_ms, false, |state| unsafe {
        WriteFile(
            handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            null_mut(),
            state,
        )
    })
}

/// Run `body` while another thread requests a stop shortly afterwards.
fn stopped_while<T>(body: impl FnOnce(&StopEvent) -> T) -> T {
    let stop = StopEvent::new().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(SHORT_MS.into()));
            stop.set().unwrap();
        });
        body(&stop)
    })
}

#[test]
fn a_read_times_out_and_the_pipe_stays_usable() {
    let _lock = serial();
    let (server, peer) = overlapped_pair(4096);
    let stop = StopEvent::new().unwrap();
    let mut buffer = [0u8; 8];
    assert_eq!(
        read_once(&server, &stop, SHORT_MS, &mut buffer),
        Err(IoFailure::Timeout)
    );
    assert!(send(&peer, b"late"));
    assert_eq!(read_once(&server, &stop, LONG_MS, &mut buffer), Ok(4));
    assert_eq!(&buffer[..4], b"late");
}

#[test]
fn a_write_to_a_peer_that_does_not_read_times_out() {
    let _lock = serial();
    let (server, _peer) = overlapped_pair(16);
    let stop = StopEvent::new().unwrap();
    assert_eq!(
        write_once(&server, &stop, SHORT_MS, &vec![0u8; 64 * 1024]),
        Err(IoFailure::Timeout)
    );
}

#[test]
fn stop_interrupts_a_pending_read_and_a_pending_write() {
    let _lock = serial();
    let (server, _peer) = overlapped_pair(16);
    let read = stopped_while(|stop| read_once(&server, stop, LONG_MS, &mut [0u8; 8]));
    assert_eq!(read, Err(IoFailure::Stopped));
    let bytes = vec![0u8; 64 * 1024];
    let written = stopped_while(|stop| write_once(&server, stop, LONG_MS, &bytes));
    assert_eq!(written, Err(IoFailure::Stopped));
}

#[test]
fn a_disconnect_ends_a_pending_read() {
    let _lock = serial();
    let (server, peer) = overlapped_pair(4096);
    let stop = StopEvent::new().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(SHORT_MS.into()));
            drop(peer);
        });
        assert_eq!(
            read_once(&server, &stop, LONG_MS, &mut [0u8; 8]),
            Err(IoFailure::Os(ERROR_BROKEN_PIPE))
        );
    });
}

#[test]
fn completion_before_cancellation_is_handled() {
    let _lock = serial();
    let (server, peer) = overlapped_pair(4096);
    let handle = server.as_raw_handle();
    let event = new_event().unwrap();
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
    assert!(send(&peer, b"done"));
    // SAFETY: valid event.
    let waited = unsafe { WaitForSingleObject(event.as_raw_handle(), 5000) };
    assert_eq!(waited, WAIT_OBJECT_0);

    // SAFETY: `state` started the read above.
    let outcome = unsafe { cancel_and_complete(handle, state) };
    assert_eq!(outcome.cancel, Err(ERROR_NOT_FOUND));
    assert_eq!(outcome.completion, Ok(4));
    assert_eq!(settle(IoFailure::Timeout, outcome), Ok(4));
    assert_eq!(settle(IoFailure::Stopped, outcome), Err(IoFailure::Stopped));
}

#[test]
fn cancellation_results_are_classified() {
    let outcome = |cancel, completion| Cancellation { cancel, completion };
    assert_eq!(
        settle(
            IoFailure::Timeout,
            outcome(Ok(()), Err(ERROR_OPERATION_ABORTED))
        ),
        Err(IoFailure::Timeout)
    );
    assert_eq!(
        settle(
            IoFailure::Timeout,
            outcome(Err(ERROR_NOT_FOUND), Err(ERROR_MORE_DATA))
        ),
        Err(IoFailure::Os(ERROR_MORE_DATA))
    );
    assert_eq!(
        settle(
            IoFailure::Stopped,
            outcome(Err(ERROR_ACCESS_DENIED), Err(ERROR_BROKEN_PIPE))
        ),
        Err(IoFailure::Cleanup {
            cause: Box::new(IoFailure::Stopped),
            cancel: Some(ERROR_ACCESS_DENIED),
            completion: Some(ERROR_BROKEN_PIPE),
        })
    );
}

#[test]
fn pipe_connected_is_success_for_connect_only() {
    let _lock = serial();
    let stop = StopEvent::new().unwrap();
    let (server, _peer) = overlapped_pair(4096);
    let run = |accept| {
        overlapped(server.as_raw_handle(), &stop, SHORT_MS, accept, |_| {
            // SAFETY: sets this thread's last-error value.
            unsafe { SetLastError(ERROR_PIPE_CONNECTED) };
            0
        })
    };
    assert_eq!(run(true), Ok(0));
    assert_eq!(run(false), Err(IoFailure::Os(ERROR_PIPE_CONNECTED)));
}

#[test]
fn drain_reads_nothing_once_stop_is_requested() {
    let _lock = serial();
    let (server, peer) = overlapped_pair(4096);
    for _ in 0..3 {
        assert!(send(&peer, b"more"));
    }
    let available = || {
        let mut total = 0;
        // SAFETY: valid handle; only the total is requested.
        let ok = unsafe {
            PeekNamedPipe(
                server.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut total,
                null_mut(),
            )
        };
        assert_ne!(ok, 0);
        total
    };
    let stop = StopEvent::new().unwrap();
    stop.set().unwrap();
    drain(server.as_raw_handle(), &stop, Duration::from_secs(30));
    assert_eq!(available(), 12);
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
    let (server, _peer) = overlapped_pair(4096);
    let stop = StopEvent::new().unwrap();
    let mut buffer = [0u8; 8];
    let timed_out = Err(IoFailure::Timeout);
    assert_eq!(read_once(&server, &stop, 1, &mut buffer), timed_out);
    let before = handle_count();
    for _ in 0..100 {
        assert_eq!(read_once(&server, &stop, 1, &mut buffer), timed_out);
    }
    let after = handle_count();
    assert!(after <= before + 8, "handles grew from {before} to {after}");
}

// --- listener configuration -------------------------------------------------

fn accepted(change: impl FnOnce(&mut PipeConfig)) -> bool {
    let mut config = config();
    change(&mut config);
    validate_config(&config).is_ok()
}

fn name_accepted(name: &str) -> bool {
    accepted(|c| c.name = name.to_string())
}

#[test]
fn pipe_names_are_validated() {
    let local = |suffix: &str| format!(r"\\.\pipe\{suffix}");
    for suffix in ["CFSSBroker", "a", "a-b_c.1", "..."] {
        assert!(name_accepted(&local(suffix)), "{suffix:?}");
    }
    assert!(name_accepted(&local(&"a".repeat(240))));
    assert!(!name_accepted(&local(&"a".repeat(241))));
    for suffix in [
        "", ".", "..", "a b", "a/b", r"a\b", r"..\a", "a:b", "a*", "a\0", "\u{e9}",
    ] {
        assert!(!name_accepted(&local(suffix)), "{suffix:?}");
    }
    for name in [
        "CFSSBroker",
        r"\\server\pipe\CFSSBroker",
        r"\\127.0.0.1\pipe\CFSSBroker",
        r"\\?\pipe\CFSSBroker",
        r"\\.\mailslot\CFSSBroker",
        "//./pipe/CFSSBroker",
    ] {
        assert!(!name_accepted(name), "{name:?}");
    }
    assert!(name_accepted(PIPE_NAME));
}

#[test]
fn instance_count_boundaries_are_validated() {
    assert_eq!(MAX_PIPE_INSTANCES, 4);
    for count in 1..=MAX_PIPE_INSTANCES {
        assert!(accepted(|c| c.instances = count), "{count}");
    }
    for count in [0, MAX_PIPE_INSTANCES + 1, u32::MAX] {
        assert!(!accepted(|c| c.instances = count), "{count}");
    }
}

#[test]
fn timeout_boundaries_are_validated() {
    let nano = Duration::from_nanos(1);
    let (min, max) = (Duration::from_millis(1), Duration::from_secs(300));
    for timeout in [min, IO_TIMEOUT, max] {
        assert!(accepted(|c| c.io_timeout = timeout), "{timeout:?}");
    }
    for timeout in [Duration::ZERO, min - nano, max + nano, Duration::MAX] {
        assert!(!accepted(|c| c.io_timeout = timeout), "{timeout:?}");
    }
}
