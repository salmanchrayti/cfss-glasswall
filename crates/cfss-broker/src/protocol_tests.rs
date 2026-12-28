//! Dispatcher gate and authorization tests. No Windows API is involved.

use super::*;
use crate::lifecycle::INIT_STEPS;

struct Fixture {
    dir: tempfile::TempDir,
    dispatcher: ProtocolDispatcher,
    lifecycle: Arc<Lifecycle>,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let storage = StorageRoot::layout(dir.path().to_path_buf());
    for d in [
        &storage.boxes_dir,
        &storage.meta_dir,
        &storage.audit_dir,
        &storage.policies_dir,
    ] {
        std::fs::create_dir(d).unwrap();
    }
    std::fs::write(
        storage.policies_dir.join("strict-exe-untrusted-v1.yaml"),
        include_str!("../../../policies/strict-exe.yaml"),
    )
    .unwrap();
    let lifecycle = Arc::new(Lifecycle::new());
    lifecycle.start().unwrap();
    for step in INIT_STEPS {
        lifecycle.complete(step).unwrap();
    }
    lifecycle.publish().unwrap();
    let policies = PolicyStore::load(&storage.policies_dir).unwrap();
    let audit = Arc::new(AuditLog::open(&storage.audit_dir).unwrap());
    let dispatcher =
        ProtocolDispatcher::with_runtime(storage, lifecycle.clone(), policies, Some(audit));
    Fixture {
        dir,
        dispatcher,
        lifecycle,
    }
}

fn user(rid: u32) -> ClientIdentity {
    ClientIdentity {
        pid: rid,
        user_sid: format!("S-1-5-21-1-1-1-{rid}"),
        integrity_level: "Medium".into(),
        is_app_container: false,
    }
}

fn send(d: &ProtocolDispatcher, msg_type: u16, body: RequestBody) -> cfss_ipc::ResponseEnvelope {
    d.dispatch(
        &user(1001),
        cfss_ipc::RequestEnvelope {
            version: cfss_ipc::PROTOCOL_VERSION,
            msg_type,
            request_id: 1,
            body,
        },
    )
}

fn code(response: cfss_ipc::ResponseEnvelope) -> String {
    response.error.map(|e| e.code).unwrap_or_default()
}

fn create() -> RequestBody {
    RequestBody::CreateBox(cfss_ipc::CreateBoxRequest {
        box_id: "n0123456789abcdef".into(),
        policy_id: "strict-exe-untrusted-v1".into(),
    })
}

fn details() -> RequestBody {
    RequestBody::GetBoxDetails(cfss_ipc::GetBoxDetailsRequest {
        box_id: "n0123456789abcdef".into(),
    })
}

#[test]
fn only_status_is_enabled() {
    let f = fixture();
    for op in ALL_OPERATIONS {
        let response = send(&f.dispatcher, op as u16, RequestBody::None);
        match availability(op) {
            Availability::Enabled => match op {
                MessageType::GetBrokerStatus | MessageType::ListBoxes => assert!(response.ok),
                _ => assert_eq!(code(response), "INVALID_PAYLOAD"),
            },
            Availability::Disabled => assert_eq!(code(response), "OPERATION_DISABLED"),
            Availability::NotImplemented => assert_eq!(code(response), "NOT_IMPLEMENTED"),
            Availability::TemporarilyUnavailable => unreachable!(),
        }
    }
    assert_eq!(
        code(send(&f.dispatcher, 999, RequestBody::None)),
        "UNKNOWN_MESSAGE_TYPE"
    );
    let created = send(&f.dispatcher, MessageType::CreateBox as u16, create());
    assert!(created.ok);
    assert_eq!(
        std::fs::read_dir(f.dir.path().join("Boxes"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn status_reports_the_real_state() {
    let new = ProtocolDispatcher::new(StorageRoot::layout("unused".into()));
    let f = fixture();
    for (dispatcher, state) in [
        (&new, ServiceState::Stopped),
        (&f.dispatcher, ServiceState::Ready),
    ] {
        let response = send(
            dispatcher,
            MessageType::GetBrokerStatus as u16,
            RequestBody::None,
        );
        let ResponseBody::BrokerStatus(status) = response.body else {
            panic!("no status");
        };
        assert_eq!(status.state, state);
        assert_eq!(status.service_ok, state == ServiceState::Ready);
        assert_eq!(status.operations.len(), ALL_OPERATIONS.len());
    }
}

/// The handlers behind the gate, so that enabling one is not a leap of faith.
#[test]
fn handlers_authorize_and_audit() {
    let f = fixture();
    let run = |rid, op, body| f.dispatcher.execute(&user(rid), op, body);
    run(1001, MessageType::CreateBox, create()).unwrap();
    assert!(run(1001, MessageType::GetBoxDetails, details()).is_ok());
    assert!(matches!(
        run(1002, MessageType::GetBoxDetails, details()),
        Err(BrokerError::Authorization(_))
    ));
    let log = std::fs::read_to_string(f.dir.path().join("Audit/audit.log")).unwrap();
    assert!(log.contains("\"outcome\":\"denied\",\"sid\":\"S-1-5-21-1-1-1-1002\""));
}

#[test]
fn handlers_refuse_unless_ready_and_audited() {
    let f = fixture();
    f.lifecycle.degrade();
    let result = f
        .dispatcher
        .execute(&user(1001), MessageType::CreateBox, create());
    assert!(matches!(
        result,
        Err(BrokerError::Ipci(IpcError::ServiceUnavailable))
    ));
    let bare = ProtocolDispatcher::new(StorageRoot::layout("unused".into()));
    assert!(bare
        .execute(&user(1001), MessageType::ListBoxes, RequestBody::None)
        .is_err());
}
