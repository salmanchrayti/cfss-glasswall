//! IPC dispatcher: the single availability gate, then per-operation handlers
//! that authorize against broker-held data.

use crate::audit::{AuditLog, Event, Outcome};
use crate::lifecycle::Lifecycle;
use crate::policy_store::PolicyStore;
use crate::{BoxManager, BrokerError, BrokerResult, ClientIdentity, StorageRoot};
use cfss_core::BoxId;
use cfss_ipc::{
    Availability, IpcError, MessageType, OperationStatus, RequestBody, ResponseBody, ServiceState,
};
use std::sync::Arc;

const ALL_OPERATIONS: [MessageType; 11] = [
    MessageType::GetBrokerStatus,
    MessageType::ListBoxes,
    MessageType::CreateBox,
    MessageType::GetBoxDetails,
    MessageType::ResetBox,
    MessageType::PurgeBox,
    MessageType::ValidatePolicy,
    MessageType::StageInput,
    MessageType::ExecuteApprovedRequest,
    MessageType::GetExecutionStatus,
    MessageType::ReadAuthorizedAuditEvents,
];

/// What the broker accepts. Changing an entry to `Enabled` is a security
/// decision; see `docs/GUI-INTEGRATION.md` for what must be verified first.
pub fn availability(operation: MessageType) -> Availability {
    use MessageType as M;
    match operation {
        M::GetBrokerStatus
        | M::ListBoxes
        | M::CreateBox
        | M::GetBoxDetails
        | M::ResetBox
        | M::PurgeBox => Availability::Enabled,
        M::ValidatePolicy => Availability::Disabled,
        M::StageInput
        | M::ExecuteApprovedRequest
        | M::GetExecutionStatus
        | M::ReadAuthorizedAuditEvents => Availability::NotImplemented,
    }
}

fn operation_name(operation: MessageType) -> String {
    format!("{operation:?}")
}

fn request_box_id(body: &RequestBody) -> Option<&str> {
    match body {
        RequestBody::CreateBox(r) => Some(&r.box_id),
        RequestBody::GetBoxDetails(r) => Some(&r.box_id),
        RequestBody::ResetBox(r) => Some(&r.box_id),
        RequestBody::PurgeBox(r) => Some(&r.box_id),
        _ => None,
    }
}

/// Protocol dispatcher. Holds the broker's shared state.
pub struct ProtocolDispatcher {
    box_manager: BoxManager,
    lifecycle: Arc<Lifecycle>,
    policies: PolicyStore,
    audit: Option<Arc<AuditLog>>,
}

impl ProtocolDispatcher {
    /// Not ready, no policies and no audit log.
    pub fn new(storage: StorageRoot) -> Self {
        Self::with_runtime(
            storage,
            Arc::new(Lifecycle::new()),
            PolicyStore::default(),
            None,
        )
    }

    pub fn with_runtime(
        storage: StorageRoot,
        lifecycle: Arc<Lifecycle>,
        policies: PolicyStore,
        audit: Option<Arc<AuditLog>>,
    ) -> Self {
        Self {
            box_manager: BoxManager::new(storage),
            lifecycle,
            policies,
            audit,
        }
    }

    /// Write an audit record; a failure degrades the service.
    fn audit(&self, event: &Event<'_>) -> bool {
        let written = self.audit.as_ref().map(|log| log.record(event));
        match written {
            Some(Ok(())) => true,
            Some(Err(_)) => {
                self.lifecycle.degrade();
                false
            }
            None => false,
        }
    }

    /// Record a connection that failed authentication.
    pub fn record_authentication_failure(&self, pid: Option<u32>) {
        self.audit(&Event {
            operation: "Authenticate",
            user_sid: None,
            pid,
            box_id: None,
            outcome: Outcome::Denied,
            code: Some("AUTHENTICATION_REQUIRED"),
        });
    }

    /// Dispatch a request from an authenticated client. Returns a response
    /// envelope. Never leaks internal errors to the client.
    pub fn dispatch(
        &self,
        identity: &ClientIdentity,
        env: cfss_ipc::RequestEnvelope,
    ) -> cfss_ipc::ResponseEnvelope {
        let request_id = env.request_id;
        let (error, body) = match self.dispatch_inner(identity, env) {
            Ok(body) => (None, body),
            Err(e) => (Some(IpcError::from(e).to_info()), ResponseBody::Empty),
        };
        cfss_ipc::ResponseEnvelope {
            version: cfss_ipc::PROTOCOL_VERSION,
            request_id,
            ok: error.is_none(),
            error,
            body,
        }
    }

    fn dispatch_inner(
        &self,
        identity: &ClientIdentity,
        env: cfss_ipc::RequestEnvelope,
    ) -> BrokerResult<ResponseBody> {
        let operation = MessageType::from_u16(env.msg_type)
            .ok_or(IpcError::UnknownMessageType(env.msg_type))?;
        let refusal = match availability(operation) {
            Availability::Enabled => None,
            Availability::Disabled => Some(IpcError::OperationDisabled),
            Availability::NotImplemented => Some(IpcError::NotImplemented),
            Availability::TemporarilyUnavailable => Some(IpcError::ServiceUnavailable),
        };
        if let Some(refusal) = refusal {
            self.audit(&Event {
                operation: &operation_name(operation),
                user_sid: Some(&identity.user_sid),
                pid: Some(identity.pid),
                box_id: request_box_id(&env.body),
                outcome: Outcome::Denied,
                code: Some(&refusal.to_info().code),
            });
            return Err(refusal.into());
        }
        self.execute(identity, operation, env.body)
    }

    /// Run a handler and audit it. Only `dispatch_inner` may call this in
    /// production, after the availability gate.
    fn execute(
        &self,
        identity: &ClientIdentity,
        operation: MessageType,
        body: RequestBody,
    ) -> BrokerResult<ResponseBody> {
        // Status is not audited, so that polling cannot rotate the log away.
        if operation == MessageType::GetBrokerStatus {
            return Ok(self.status());
        }
        let name = operation_name(operation);
        let box_id = request_box_id(&body).map(str::to_owned);
        let event = |outcome, code| Event {
            operation: &name,
            user_sid: Some(&identity.user_sid),
            pid: Some(identity.pid),
            box_id: box_id.as_deref(),
            outcome,
            code,
        };
        // No protected operation without a durable record of the attempt.
        if self.lifecycle.state() != ServiceState::Ready
            || !self.audit(&event(Outcome::Attempt, None))
        {
            return Err(IpcError::ServiceUnavailable.into());
        }
        let result = self.handle(identity, operation, body);
        match &result {
            Ok(_) => {
                self.audit(&event(Outcome::Success, None));
            }
            Err(e) => {
                let outcome = match e {
                    BrokerError::Authorization(_) => Outcome::Denied,
                    _ => Outcome::Failed,
                };
                self.audit(&event(outcome, Some(error_code(e))));
            }
        }
        result
    }

    fn handle(
        &self,
        identity: &ClientIdentity,
        operation: MessageType,
        body: RequestBody,
    ) -> BrokerResult<ResponseBody> {
        use MessageType as M;
        let caller = identity.user_sid.as_str();
        let parse = |id: &str| {
            BoxId::parse(id).ok_or_else(|| BrokerError::BoxNotFound("malformed id".into()))
        };
        let boxes = &self.box_manager;
        match (operation, body) {
            (M::ListBoxes, RequestBody::None) => {
                Ok(ResponseBody::ListBoxes(cfss_ipc::ListBoxesResponse {
                    boxes: boxes.list_boxes(caller)?,
                }))
            }
            (M::CreateBox, RequestBody::CreateBox(r)) => {
                let policy = self.policies.get(&r.policy_id)?;
                boxes.create_box(caller, &parse(&r.box_id)?, policy)?;
                Ok(ResponseBody::Empty)
            }
            (M::GetBoxDetails, RequestBody::GetBoxDetails(r)) => {
                let id = parse(&r.box_id)?;
                let (record, exists) = boxes.details(caller, &id)?;
                Ok(ResponseBody::BoxDetails(cfss_ipc::BoxDetailsResponse {
                    box_id: id.as_str().into(),
                    policy_hash: record.policy_hash,
                    exists,
                }))
            }
            (M::ResetBox, RequestBody::ResetBox(r)) => {
                let id = parse(&r.box_id)?;
                let policy = self.policies.get(&boxes.policy_id(caller, &id)?)?;
                boxes.reset_box(caller, &id, policy)?;
                Ok(ResponseBody::Empty)
            }
            (M::PurgeBox, RequestBody::PurgeBox(r)) => {
                boxes.purge_box(caller, &parse(&r.box_id)?)?;
                Ok(ResponseBody::Empty)
            }
            (M::ValidatePolicy, RequestBody::ValidatePolicy(r)) => {
                self.policies.get(&r.policy_id)?;
                Ok(ResponseBody::Empty)
            }
            (
                M::StageInput
                | M::ExecuteApprovedRequest
                | M::GetExecutionStatus
                | M::ReadAuthorizedAuditEvents,
                _,
            ) => Err(IpcError::NotImplemented.into()),
            _ => Err(IpcError::InvalidPayload("invalid request body".into()).into()),
        }
    }

    fn status(&self) -> ResponseBody {
        let state = self.lifecycle.state();
        ResponseBody::BrokerStatus(cfss_ipc::BrokerStatusResponse {
            broker_version: env!("CARGO_PKG_VERSION").into(),
            service_ok: state == ServiceState::Ready,
            protocol_version: cfss_ipc::PROTOCOL_VERSION,
            state,
            operations: ALL_OPERATIONS
                .iter()
                .map(|&op| OperationStatus {
                    msg_type: op as u16,
                    availability: match availability(op) {
                        Availability::Enabled
                            if op != MessageType::GetBrokerStatus
                                && state != ServiceState::Ready =>
                        {
                            Availability::TemporarilyUnavailable
                        }
                        other => other,
                    },
                })
                .collect(),
        })
    }
}

/// Fixed audit code for an error; never its message.
fn error_code(e: &BrokerError) -> &'static str {
    match e {
        BrokerError::Ipci(_) => "PROTOCOL",
        BrokerError::Storage(_) => "STORAGE",
        BrokerError::BoxNotFound(_) => "BOX_NOT_FOUND",
        BrokerError::BoxAlreadyExists(_) => "BOX_ALREADY_EXISTS",
        BrokerError::Authentication(_) => "AUTHENTICATION",
        BrokerError::Authorization(_) => "AUTHORIZATION",
        BrokerError::PolicyValidation(_) => "POLICY_INVALID",
        BrokerError::PolicyHashMismatch(_) => "POLICY_HASH_MISMATCH",
        BrokerError::Runner(_) => "RUNNER",
        BrokerError::Internal(_) | BrokerError::RevertFailed(_) => "INTERNAL",
    }
}

#[cfg(test)]
#[path = "protocol_tests.rs"]
mod tests;
