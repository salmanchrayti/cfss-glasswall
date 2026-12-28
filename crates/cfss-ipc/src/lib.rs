//! cfss-ipc: versioned, authenticated IPC protocol for the CFSS Broker.
//!
//! This crate defines the wire protocol, message framing, validation, and
//! error types used between CFSS clients (CLI, future Tray app) and the
//! Broker service over a Named Pipe. It is intentionally platform-independent
//! so it can be tested on Linux and Windows. All Windows-specific pipe
//! creation, impersonation, and authentication lives in `cfss-broker`.
//!
//! Security design:
//! - Length-prefixed framing; a whole frame is at most 64 KiB.
//! - Protocol version field; unknown/unsupported versions rejected.
//! - Strict message type allowlist; unknown message types rejected.
//! - Typed request/response bodies (no arbitrary JSON deserialization into
//!   privileged internal structures); unknown fields are rejected.
//! - Bounded parsing: no allocation beyond the declared size limit, and no
//!   trailing bytes after a frame or a payload.
//! - Structured error responses that never leak internal implementation
//!   details.
//!
//! Wire format (big-endian, fixed-size header):
//!   [0..2]    magic (0x43 0x46 = "CF")
//!   [2..4]    protocol version (u16)
//!   [4..6]    message type (u16)
//!   [6..10]   request id (u32)
//!   [10..14]  payload length (u32)
//!   [14..]    payload (typed binary fields, exactly `payload_length` bytes)
//!
//! Responses use message type 0 and the payload
//! `ok:u8, [if ok == 0: code, message], body`.
//!
//! Each message type has a fixed, typed payload layout. This is equivalent in
//! strictness to a `deny_unknown_fields` JSON schema: there is no free-form
//! object that could carry unexpected keys into privileged code.

use serde::{Deserialize, Serialize};

/// Maximum size of a whole IPC message, header included (64 KiB).
pub const MAX_MESSAGE_SIZE: usize = 64 * 1024;

/// The broker's pipe name, shared by server and client.
pub const PIPE_NAME: &str = r"\\.\pipe\CFSSBroker";

/// Access a client requests and is granted on the pipe: generic read and
/// write without `FILE_APPEND_DATA` (`FILE_CREATE_PIPE_INSTANCE` on pipes).
pub const CLIENT_PIPE_ACCESS: u32 = 0x0012_019B;

/// Current protocol version. Increment on any breaking change.
pub const PROTOCOL_VERSION: u16 = 3;

/// Minimum supported protocol version.
pub const PROTOCOL_MIN_VERSION: u16 = 3;

/// Magic bytes prefixing every frame for quick corruption detection.
const FRAME_MAGIC: [u8; 2] = [0x43, 0x46]; // "CF"

/// Length-prefixed frame header size in bytes.
const HEADER_SIZE: usize = 14;

/// Largest payload that still fits in one message.
const MAX_PAYLOAD_SIZE: usize = MAX_MESSAGE_SIZE - HEADER_SIZE;

/// Allowed IPC message types. This is a strict allowlist: anything not listed
/// here is rejected before any business logic runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum MessageType {
    GetBrokerStatus = 1,
    ListBoxes = 2,
    CreateBox = 3,
    GetBoxDetails = 4,
    ResetBox = 5,
    PurgeBox = 6,
    ValidatePolicy = 7,
    StageInput = 8,
    ExecuteApprovedRequest = 9,
    GetExecutionStatus = 10,
    ReadAuthorizedAuditEvents = 11,
}

impl MessageType {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(MessageType::GetBrokerStatus),
            2 => Some(MessageType::ListBoxes),
            3 => Some(MessageType::CreateBox),
            4 => Some(MessageType::GetBoxDetails),
            5 => Some(MessageType::ResetBox),
            6 => Some(MessageType::PurgeBox),
            7 => Some(MessageType::ValidatePolicy),
            8 => Some(MessageType::StageInput),
            9 => Some(MessageType::ExecuteApprovedRequest),
            10 => Some(MessageType::GetExecutionStatus),
            11 => Some(MessageType::ReadAuthorizedAuditEvents),
            _ => None,
        }
    }
}

/// Every IPC request carries this typed envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub version: u16,
    pub msg_type: u16,
    pub request_id: u64,
    pub body: RequestBody,
}

/// Typed request bodies. Each variant is a strict struct; there is no
/// free-form map, so unknown fields cannot reach business logic.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RequestBody {
    None,
    CreateBox(CreateBoxRequest),
    GetBoxDetails(GetBoxDetailsRequest),
    ResetBox(ResetBoxRequest),
    PurgeBox(PurgeBoxRequest),
    ValidatePolicy(ValidatePolicyRequest),
    StageInput(StageInputRequest),
    ExecuteApprovedRequest(ExecuteApprovedRequestRequest),
    GetExecutionStatus(GetExecutionStatusRequest),
    ReadAuthorizedAuditEvents(ReadAuthorizedAuditEventsRequest),
}

/// Every IPC response carries this typed envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub version: u16,
    pub request_id: u64,
    pub ok: bool,
    pub error: Option<IpcErrorInfo>,
    pub body: ResponseBody,
}

/// Typed response bodies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ResponseBody {
    None,
    BrokerStatus(BrokerStatusResponse),
    ListBoxes(ListBoxesResponse),
    BoxDetails(BoxDetailsResponse),
    Empty,
}

/// Structured error information returned to the client. Never leaks internal
/// stack traces, file system paths outside the box, or token details.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcErrorInfo {
    pub code: String,
    pub message: String,
}

/// All IPC errors. Converted to `IpcErrorInfo` before being sent to a client.
#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("frame too large: {0} bytes (max {1})")]
    FrameTooLarge(usize, usize),
    #[error("unsupported protocol version {0} (min {1}, current {2})")]
    UnsupportedVersion(u16, u16, u16),
    #[error("unknown message type {0}")]
    UnknownMessageType(u16),
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
    #[error("authentication required")]
    AuthenticationRequired,
    #[error("authorization failed")]
    AuthorizationFailed,
    #[error("request timeout")]
    RequestTimeout,
    #[error("service unavailable")]
    ServiceUnavailable,
    #[error("operation is disabled")]
    OperationDisabled,
    #[error("operation is not implemented")]
    NotImplemented,
    #[error("internal error")]
    Internal,
}

impl IpcError {
    pub fn to_info(&self) -> IpcErrorInfo {
        let (code, message) = match self {
            IpcError::Protocol(m) => ("PROTOCOL_ERROR", m.as_str()),
            IpcError::FrameTooLarge(_, _) => ("FRAME_TOO_LARGE", "message exceeds maximum size"),
            IpcError::UnsupportedVersion(_, _, _) => {
                ("UNSUPPORTED_VERSION", "protocol version not supported")
            }
            IpcError::UnknownMessageType(_) => ("UNKNOWN_MESSAGE_TYPE", "message type not allowed"),
            IpcError::InvalidPayload(m) => ("INVALID_PAYLOAD", m.as_str()),
            IpcError::AuthenticationRequired => {
                ("AUTHENTICATION_REQUIRED", "client authentication required")
            }
            IpcError::AuthorizationFailed => (
                "AUTHORIZATION_FAILED",
                "client not authorized for this operation",
            ),
            IpcError::RequestTimeout => ("REQUEST_TIMEOUT", "request timed out"),
            IpcError::ServiceUnavailable => ("SERVICE_UNAVAILABLE", "broker service unavailable"),
            IpcError::OperationDisabled => (
                "OPERATION_DISABLED",
                "operation is implemented but disabled",
            ),
            IpcError::NotImplemented => ("NOT_IMPLEMENTED", "operation is not implemented"),
            IpcError::Internal => ("INTERNAL_ERROR", "an internal error occurred"),
        };
        IpcErrorInfo {
            code: code.to_string(),
            message: message.to_string(),
        }
    }
}

/// Result type for IPC operations.
pub type IpcResult<T> = Result<T, IpcError>;

// ---------------------------------------------------------------------------
// Typed request body schemas (strict)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBoxRequest {
    pub box_id: String,
    pub policy_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetBoxDetailsRequest {
    pub box_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetBoxRequest {
    pub box_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeBoxRequest {
    pub box_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatePolicyRequest {
    pub policy_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageInputRequest {
    /// Staging token previously issued by the Broker; never a raw path.
    pub staging_token: String,
    /// Content hash (SHA-256 hex) for integrity verification.
    pub content_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteApprovedRequestRequest {
    pub box_id: String,
    pub policy_id: String,
    pub staging_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetExecutionStatusRequest {
    pub box_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadAuthorizedAuditEventsRequest {
    pub box_id: Option<String>,
    #[serde(default)]
    pub limit: u32,
}

// ---------------------------------------------------------------------------
// Typed response body schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerStatusResponse {
    pub broker_version: String,
    /// True only when `state` is [`ServiceState::Ready`].
    pub service_ok: bool,
    pub protocol_version: u16,
    pub state: ServiceState,
    /// One entry per known message type.
    pub operations: Vec<OperationStatus>,
}

/// Broker lifecycle state. A client can only receive `Starting`, `Degraded`,
/// `Ready` or `Stopping`; a stopped or failed broker does not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ServiceState {
    Stopped = 0,
    Starting = 1,
    Degraded = 2,
    Ready = 3,
    Stopping = 4,
    Failed = 5,
}

impl ServiceState {
    pub fn from_u8(v: u8) -> Option<Self> {
        [
            Self::Stopped,
            Self::Starting,
            Self::Degraded,
            Self::Ready,
            Self::Stopping,
            Self::Failed,
        ]
        .into_iter()
        .find(|s| *s as u8 == v)
    }
}

/// Whether the broker will accept an operation. "Unauthorized" is not listed
/// here: it is the per-request error `AUTHORIZATION_FAILED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Availability {
    Enabled = 1,
    Disabled = 2,
    NotImplemented = 3,
    TemporarilyUnavailable = 4,
}

impl Availability {
    pub fn from_u8(v: u8) -> Option<Self> {
        [
            Self::Enabled,
            Self::Disabled,
            Self::NotImplemented,
            Self::TemporarilyUnavailable,
        ]
        .into_iter()
        .find(|a| *a as u8 == v)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationStatus {
    /// Raw value, so a client can skip operations it does not know.
    pub msg_type: u16,
    pub availability: Availability,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListBoxesResponse {
    #[serde(default)]
    pub boxes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoxDetailsResponse {
    pub box_id: String,
    pub policy_hash: String,
    pub exists: bool,
}

// ---------------------------------------------------------------------------
// Frame encoding / decoding
// ---------------------------------------------------------------------------

/// Encode a request into a length-prefixed byte frame ready to write to the pipe.
pub fn encode_request(env: &RequestEnvelope) -> IpcResult<Vec<u8>> {
    if env.version < PROTOCOL_MIN_VERSION || env.version > PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(
            env.version,
            PROTOCOL_MIN_VERSION,
            PROTOCOL_VERSION,
        ));
    }

    if env.request_id > u64::from(u32::MAX) {
        return Err(IpcError::Protocol("request id out of range".into()));
    }

    let payload =
        serialize_request(&env.body).map_err(|e| IpcError::InvalidPayload(e.to_string()))?;
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(IpcError::FrameTooLarge(payload.len(), MAX_PAYLOAD_SIZE));
    }

    let mut frame = Vec::with_capacity(HEADER_SIZE + payload.len());
    frame.extend_from_slice(&FRAME_MAGIC);
    frame.extend_from_slice(&env.version.to_be_bytes());
    frame.extend_from_slice(&env.msg_type.to_be_bytes());
    frame.extend_from_slice(&(env.request_id as u32).to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);

    Ok(frame)
}

/// Encode a response into a length-prefixed byte frame.
pub fn encode_response(resp: &ResponseEnvelope) -> IpcResult<Vec<u8>> {
    if resp.version < PROTOCOL_MIN_VERSION || resp.version > PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(
            resp.version,
            PROTOCOL_MIN_VERSION,
            PROTOCOL_VERSION,
        ));
    }

    if resp.request_id > u64::from(u32::MAX) {
        return Err(IpcError::Protocol("request id out of range".into()));
    }

    let mut payload = vec![u8::from(resp.ok)];
    match (resp.ok, &resp.error) {
        (true, None) => {}
        (false, Some(e)) => {
            write_string(&mut payload, &e.code)?;
            write_string(&mut payload, &e.message)?;
        }
        _ => return Err(IpcError::Protocol("inconsistent response status".into())),
    }
    payload.extend(serialize_response(&resp.body)?);
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(IpcError::FrameTooLarge(payload.len(), MAX_PAYLOAD_SIZE));
    }

    let mut frame = Vec::with_capacity(HEADER_SIZE + payload.len());
    frame.extend_from_slice(&FRAME_MAGIC);
    frame.extend_from_slice(&resp.version.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // response frames: msg_type 0
    frame.extend_from_slice(&(resp.request_id as u32).to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);

    Ok(frame)
}

/// Decode a single length-prefixed request frame from a byte buffer.
///
/// Returns the decoded request envelope and the number of bytes consumed. If
/// `buf` contains a partial frame, returns `Ok(None)` and the caller should
/// read more bytes. The total frame (header + payload) is bounded by
/// `MAX_FRAME_TOTAL`.
pub fn decode_request(buf: &[u8]) -> IpcResult<Option<(RequestEnvelope, usize)>> {
    if buf.len() < HEADER_SIZE {
        return Ok(None);
    }

    if buf[0..2] != FRAME_MAGIC {
        return Err(IpcError::Protocol("invalid frame magic".into()));
    }

    let version = u16::from_be_bytes([buf[2], buf[3]]);
    let msg_type_raw = u16::from_be_bytes([buf[4], buf[5]]);
    let request_id = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]) as u64;
    let payload_len = u32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]) as usize;

    if payload_len > MAX_PAYLOAD_SIZE {
        return Err(IpcError::FrameTooLarge(payload_len, MAX_PAYLOAD_SIZE));
    }

    let total = HEADER_SIZE + payload_len;
    if buf.len() < total {
        return Ok(None);
    }

    if version < PROTOCOL_MIN_VERSION || version > PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(
            version,
            PROTOCOL_MIN_VERSION,
            PROTOCOL_VERSION,
        ));
    }

    let msg_type =
        MessageType::from_u16(msg_type_raw).ok_or(IpcError::UnknownMessageType(msg_type_raw))?;

    let payload = &buf[HEADER_SIZE..total];
    let body = deserialize_request(msg_type, payload)
        .map_err(|e| IpcError::InvalidPayload(e.to_string()))?;

    Ok(Some((
        RequestEnvelope {
            version,
            msg_type: msg_type_raw,
            request_id,
            body,
        },
        total,
    )))
}

/// Decode a response frame from a byte buffer.
pub fn decode_response(buf: &[u8]) -> IpcResult<Option<(ResponseEnvelope, usize)>> {
    if buf.len() < HEADER_SIZE {
        return Ok(None);
    }

    if buf[0..2] != FRAME_MAGIC {
        return Err(IpcError::Protocol("invalid frame magic".into()));
    }

    let version = u16::from_be_bytes([buf[2], buf[3]]);
    if !(PROTOCOL_MIN_VERSION..=PROTOCOL_VERSION).contains(&version) {
        return Err(IpcError::UnsupportedVersion(
            version,
            PROTOCOL_MIN_VERSION,
            PROTOCOL_VERSION,
        ));
    }
    if u16::from_be_bytes([buf[4], buf[5]]) != 0 {
        return Err(IpcError::Protocol("not a response frame".into()));
    }
    let payload_len = u32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]) as usize;

    if payload_len > MAX_PAYLOAD_SIZE {
        return Err(IpcError::FrameTooLarge(payload_len, MAX_PAYLOAD_SIZE));
    }

    let total = HEADER_SIZE + payload_len;
    if buf.len() < total {
        return Ok(None);
    }

    let (ok, mut rest) = read_bool(&buf[HEADER_SIZE..total])?;
    let error = if ok {
        None
    } else {
        let (code, r) = read_string(rest)?;
        let (message, r) = read_string(r)?;
        rest = r;
        Some(IpcErrorInfo {
            code: code.to_string(),
            message: message.to_string(),
        })
    };
    let body = deserialize_response(rest)?;

    Ok(Some((
        ResponseEnvelope {
            version,
            request_id: u64::from(u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]])),
            ok,
            error,
            body,
        },
        total,
    )))
}

/// Decode a message that must contain exactly one complete request frame.
pub fn decode_request_exact(buf: &[u8]) -> IpcResult<RequestEnvelope> {
    exact(decode_request(buf)?, buf.len())
}

/// Decode a message that must contain exactly one complete response frame.
pub fn decode_response_exact(buf: &[u8]) -> IpcResult<ResponseEnvelope> {
    exact(decode_response(buf)?, buf.len())
}

fn exact<T>(decoded: Option<(T, usize)>, len: usize) -> IpcResult<T> {
    match decoded {
        Some((value, consumed)) if consumed == len => Ok(value),
        Some(_) => Err(IpcError::InvalidPayload("trailing bytes".into())),
        None => Err(IpcError::InvalidPayload("truncated message".into())),
    }
}

fn read_bool(buf: &[u8]) -> IpcResult<(bool, &[u8])> {
    match buf.split_first() {
        Some((0, rest)) => Ok((false, rest)),
        Some((1, rest)) => Ok((true, rest)),
        _ => Err(IpcError::InvalidPayload("invalid boolean".into())),
    }
}

fn expect_end(rest: &[u8]) -> IpcResult<()> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(IpcError::InvalidPayload("unexpected extra fields".into()))
    }
}

// ---------------------------------------------------------------------------
// Payload serialization (hand-rolled, bounded, no external crate)
// ---------------------------------------------------------------------------

/// Serialize a typed request body into bytes.
fn serialize_request(body: &RequestBody) -> IpcResult<Vec<u8>> {
    let mut out = Vec::new();
    match body {
        RequestBody::None => {
            out.push(0); // tag
        }
        RequestBody::CreateBox(r) => {
            out.push(1);
            write_string(&mut out, &r.box_id)?;
            write_string(&mut out, &r.policy_id)?;
        }
        RequestBody::GetBoxDetails(r) => {
            out.push(2);
            write_string(&mut out, &r.box_id)?;
        }
        RequestBody::ResetBox(r) => {
            out.push(3);
            write_string(&mut out, &r.box_id)?;
        }
        RequestBody::PurgeBox(r) => {
            out.push(4);
            write_string(&mut out, &r.box_id)?;
        }
        RequestBody::ValidatePolicy(r) => {
            out.push(5);
            write_string(&mut out, &r.policy_id)?;
        }
        RequestBody::StageInput(r) => {
            out.push(6);
            write_string(&mut out, &r.staging_token)?;
            write_string(&mut out, &r.content_hash)?;
        }
        RequestBody::ExecuteApprovedRequest(r) => {
            out.push(7);
            write_string(&mut out, &r.box_id)?;
            write_string(&mut out, &r.policy_id)?;
            write_string(&mut out, &r.staging_token)?;
        }
        RequestBody::GetExecutionStatus(r) => {
            out.push(8);
            write_string(&mut out, &r.box_id)?;
        }
        RequestBody::ReadAuthorizedAuditEvents(r) => {
            out.push(9);
            write_option_string(&mut out, &r.box_id)?;
            out.extend_from_slice(&r.limit.to_be_bytes());
        }
    }
    Ok(out)
}

/// Serialize a typed response body into bytes.
fn serialize_response(body: &ResponseBody) -> IpcResult<Vec<u8>> {
    let mut out = Vec::new();
    match body {
        ResponseBody::None => {
            out.push(0);
        }
        ResponseBody::BrokerStatus(r) => {
            out.push(1);
            write_string(&mut out, &r.broker_version)?;
            out.push(r.service_ok as u8);
            out.extend_from_slice(&r.protocol_version.to_be_bytes());
            out.push(r.state as u8);
            let count = u8::try_from(r.operations.len())
                .map_err(|_| IpcError::InvalidPayload("too many operations".into()))?;
            out.push(count);
            for op in &r.operations {
                out.extend_from_slice(&op.msg_type.to_be_bytes());
                out.push(op.availability as u8);
            }
        }
        ResponseBody::ListBoxes(r) => {
            out.push(2);
            out.extend_from_slice(&(r.boxes.len() as u32).to_be_bytes());
            for b in &r.boxes {
                write_string(&mut out, b)?;
            }
        }
        ResponseBody::BoxDetails(r) => {
            out.push(3);
            write_string(&mut out, &r.box_id)?;
            write_string(&mut out, &r.policy_hash)?;
            out.push(r.exists as u8);
        }
        ResponseBody::Empty => {
            out.push(4);
        }
    }
    Ok(out)
}

/// Deserialize a typed request body from bytes.
fn deserialize_request(msg_type: MessageType, payload: &[u8]) -> IpcResult<RequestBody> {
    if payload.is_empty() {
        return Err(IpcError::InvalidPayload("empty payload".into()));
    }
    let tag = payload[0];
    let rest = &payload[1..];

    let expected_tag = match msg_type {
        MessageType::GetBrokerStatus => 0,
        MessageType::ListBoxes => 0,
        MessageType::CreateBox => 1,
        MessageType::GetBoxDetails => 2,
        MessageType::ResetBox => 3,
        MessageType::PurgeBox => 4,
        MessageType::ValidatePolicy => 5,
        MessageType::StageInput => 6,
        MessageType::ExecuteApprovedRequest => 7,
        MessageType::GetExecutionStatus => 8,
        MessageType::ReadAuthorizedAuditEvents => 9,
    };

    if tag != expected_tag {
        return Err(IpcError::InvalidPayload(format!(
            "payload tag {tag} does not match message type {msg_type:?}"
        )));
    }

    let body = match msg_type {
        MessageType::GetBrokerStatus | MessageType::ListBoxes => {
            expect_end(rest)?;
            RequestBody::None
        }
        MessageType::CreateBox => {
            let (box_id, rest) = read_string(rest)?;
            let (policy_id, rest) = read_string(rest)?;
            expect_end(rest)?;
            RequestBody::CreateBox(CreateBoxRequest {
                box_id: box_id.to_string(),
                policy_id: policy_id.to_string(),
            })
        }
        MessageType::GetBoxDetails => {
            let (box_id, rest) = read_string(rest)?;
            expect_end(rest)?;
            RequestBody::GetBoxDetails(GetBoxDetailsRequest {
                box_id: box_id.to_string(),
            })
        }
        MessageType::ResetBox => {
            let (box_id, rest) = read_string(rest)?;
            expect_end(rest)?;
            RequestBody::ResetBox(ResetBoxRequest {
                box_id: box_id.to_string(),
            })
        }
        MessageType::PurgeBox => {
            let (box_id, rest) = read_string(rest)?;
            expect_end(rest)?;
            RequestBody::PurgeBox(PurgeBoxRequest {
                box_id: box_id.to_string(),
            })
        }
        MessageType::ValidatePolicy => {
            let (policy_id, rest) = read_string(rest)?;
            expect_end(rest)?;
            RequestBody::ValidatePolicy(ValidatePolicyRequest {
                policy_id: policy_id.to_string(),
            })
        }
        MessageType::StageInput => {
            let (staging_token, rest) = read_string(rest)?;
            let (content_hash, rest) = read_string(rest)?;
            expect_end(rest)?;
            RequestBody::StageInput(StageInputRequest {
                staging_token: staging_token.to_string(),
                content_hash: content_hash.to_string(),
            })
        }
        MessageType::ExecuteApprovedRequest => {
            let (box_id, rest) = read_string(rest)?;
            let (policy_id, rest) = read_string(rest)?;
            let (staging_token, rest) = read_string(rest)?;
            expect_end(rest)?;
            RequestBody::ExecuteApprovedRequest(ExecuteApprovedRequestRequest {
                box_id: box_id.to_string(),
                policy_id: policy_id.to_string(),
                staging_token: staging_token.to_string(),
            })
        }
        MessageType::GetExecutionStatus => {
            let (box_id, rest) = read_string(rest)?;
            expect_end(rest)?;
            RequestBody::GetExecutionStatus(GetExecutionStatusRequest {
                box_id: box_id.to_string(),
            })
        }
        MessageType::ReadAuthorizedAuditEvents => {
            let (box_id, rest) = read_option_string(rest)?;
            let box_id = box_id.map(|s| s.to_string());
            if rest.len() != 4 {
                return Err(IpcError::InvalidPayload("invalid limit field".into()));
            }
            let limit = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            RequestBody::ReadAuthorizedAuditEvents(ReadAuthorizedAuditEventsRequest {
                box_id,
                limit,
            })
        }
    };

    Ok(body)
}

/// Deserialize a typed response body from bytes.
fn deserialize_response(payload: &[u8]) -> IpcResult<ResponseBody> {
    if payload.is_empty() {
        return Err(IpcError::InvalidPayload("empty payload".into()));
    }
    let tag = payload[0];
    let rest = &payload[1..];

    match tag {
        0 => {
            expect_end(rest)?;
            Ok(ResponseBody::None)
        }
        1 => {
            let (broker_version, rest) = read_string(rest)?;
            let (service_ok, rest) = read_bool(rest)?;
            let [hi, lo, state, count, entries @ ..] = rest else {
                return Err(IpcError::InvalidPayload("truncated status".into()));
            };
            let protocol_version = u16::from_be_bytes([*hi, *lo]);
            let state = ServiceState::from_u8(*state)
                .ok_or_else(|| IpcError::InvalidPayload("unknown service state".into()))?;
            let (entries, rest) = entries.as_chunks::<3>();
            if !rest.is_empty() || entries.len() != usize::from(*count) {
                return Err(IpcError::InvalidPayload("invalid operation list".into()));
            }
            let operations = entries
                .iter()
                .map(|e| {
                    Availability::from_u8(e[2])
                        .map(|availability| OperationStatus {
                            msg_type: u16::from_be_bytes([e[0], e[1]]),
                            availability,
                        })
                        .ok_or_else(|| IpcError::InvalidPayload("unknown availability".into()))
                })
                .collect::<IpcResult<Vec<_>>>()?;
            Ok(ResponseBody::BrokerStatus(BrokerStatusResponse {
                broker_version: broker_version.to_string(),
                service_ok,
                protocol_version,
                state,
                operations,
            }))
        }
        2 => {
            if rest.len() < 4 {
                return Err(IpcError::InvalidPayload("truncated box list length".into()));
            }
            let count = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            let mut rest = &rest[4..];
            // Each entry needs at least a 4-byte length, so bound the
            // allocation by what the payload can actually hold.
            if count > rest.len() / 4 {
                return Err(IpcError::InvalidPayload("box count too large".into()));
            }
            let mut boxes = Vec::with_capacity(count);
            for _ in 0..count {
                let (b, r) = read_string(rest)?;
                boxes.push(b.to_string());
                rest = r;
            }
            expect_end(rest)?;
            Ok(ResponseBody::ListBoxes(ListBoxesResponse { boxes }))
        }
        3 => {
            let (box_id, rest) = read_string(rest)?;
            let (policy_hash, rest) = read_string(rest)?;
            let (exists, rest) = read_bool(rest)?;
            expect_end(rest)?;
            Ok(ResponseBody::BoxDetails(BoxDetailsResponse {
                box_id: box_id.to_string(),
                policy_hash: policy_hash.to_string(),
                exists,
            }))
        }
        4 => {
            expect_end(rest)?;
            Ok(ResponseBody::Empty)
        }
        _ => Err(IpcError::InvalidPayload("unknown response tag".into())),
    }
}

/// Write a length-prefixed UTF-8 string.
fn write_string(out: &mut Vec<u8>, s: &str) -> IpcResult<()> {
    let bytes = s.as_bytes();
    if bytes.len() > u32::MAX as usize {
        return Err(IpcError::InvalidPayload("string too long".into()));
    }
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Write an optional length-prefixed UTF-8 string.
fn write_option_string(out: &mut Vec<u8>, opt: &Option<String>) -> IpcResult<()> {
    match opt {
        Some(s) => {
            out.push(1);
            write_string(out, s)?;
        }
        None => {
            out.push(0);
        }
    }
    Ok(())
}

/// Read a length-prefixed UTF-8 string, returning the string and the rest of the buffer.
fn read_string(buf: &[u8]) -> IpcResult<(&str, &[u8])> {
    if buf.len() < 4 {
        return Err(IpcError::InvalidPayload("truncated string length".into()));
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_MESSAGE_SIZE {
        return Err(IpcError::FrameTooLarge(len, MAX_MESSAGE_SIZE));
    }
    if buf.len() < 4 + len {
        return Err(IpcError::InvalidPayload("truncated string content".into()));
    }
    let s = std::str::from_utf8(&buf[4..4 + len])
        .map_err(|_| IpcError::InvalidPayload("invalid utf-8".into()))?;
    Ok((s, &buf[4 + len..]))
}

/// Read an optional length-prefixed UTF-8 string.
fn read_option_string(buf: &[u8]) -> IpcResult<(Option<&str>, &[u8])> {
    if buf.is_empty() {
        return Err(IpcError::InvalidPayload("truncated option tag".into()));
    }
    if buf[0] == 1 {
        let (s, rest) = read_string(&buf[1..])?;
        Ok((Some(s), rest))
    } else if buf[0] == 0 {
        Ok((None, &buf[1..]))
    } else {
        Err(IpcError::InvalidPayload("invalid option tag".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_env(msg_type: MessageType, body: RequestBody) -> RequestEnvelope {
        RequestEnvelope {
            version: PROTOCOL_VERSION,
            msg_type: msg_type as u16,
            request_id: 7,
            body,
        }
    }

    #[test]
    fn encode_decode_request_roundtrip() {
        let env = make_env(
            MessageType::CreateBox,
            RequestBody::CreateBox(CreateBoxRequest {
                box_id: "n0123456789abcdef".into(),
                policy_id: "strict-exe-untrusted-v1".into(),
            }),
        );
        let frame = encode_request(&env).unwrap();
        let (decoded, consumed) = decode_request(&frame).unwrap().unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(decoded.version, PROTOCOL_VERSION);
        assert_eq!(decoded.msg_type, MessageType::CreateBox as u16);
        assert_eq!(decoded.request_id, 7);
        match decoded.body {
            RequestBody::CreateBox(r) => {
                assert_eq!(r.box_id, "n0123456789abcdef");
                assert_eq!(r.policy_id, "strict-exe-untrusted-v1");
            }
            _ => panic!("wrong body variant"),
        }
    }

    #[test]
    fn rejects_unknown_message_type() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        frame.extend_from_slice(&999u16.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        let err = decode_request(&frame).unwrap_err();
        assert!(matches!(err, IpcError::UnknownMessageType(999)));
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.extend_from_slice(&9u16.to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        let err = decode_request(&frame).unwrap_err();
        assert!(matches!(err, IpcError::UnsupportedVersion(9, 3, 3)));
    }

    #[test]
    fn rejects_oversized_payload() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&((MAX_MESSAGE_SIZE + 1) as u32).to_be_bytes());
        let err = decode_request(&frame).unwrap_err();
        assert!(matches!(err, IpcError::FrameTooLarge(_, _)));
    }

    #[test]
    fn rejects_invalid_magic() {
        let mut buf = vec![0u8; HEADER_SIZE];
        buf[0] = 0x00;
        buf[1] = 0x00;
        let err = decode_request(&buf).unwrap_err();
        assert!(matches!(err, IpcError::Protocol(_)));
    }

    #[test]
    fn partial_frame_returns_none() {
        let env = make_env(MessageType::GetBrokerStatus, RequestBody::None);
        let frame = encode_request(&env).unwrap();
        let res = decode_request(&frame[..frame.len() - 1]).unwrap();
        assert!(res.is_none());
    }

    #[test]
    fn tag_mismatch_rejected() {
        let payload = vec![0u8]; // wrong tag for CreateBox (expected 1)
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        frame.extend_from_slice(&3u16.to_be_bytes()); // CreateBox
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        let err = decode_request(&frame).unwrap_err();
        assert!(matches!(err, IpcError::InvalidPayload(_)));
    }

    #[test]
    fn max_message_size_boundary() {
        let big = "x".repeat(MAX_MESSAGE_SIZE);
        let env = make_env(
            MessageType::StageInput,
            RequestBody::StageInput(StageInputRequest {
                staging_token: big.clone(),
                content_hash: "a".repeat(64),
            }),
        );
        let res = encode_request(&env);
        assert!(res.is_err());
    }

    #[test]
    fn response_roundtrip() {
        let resp = ResponseEnvelope {
            version: PROTOCOL_VERSION,
            request_id: 3,
            ok: true,
            error: None,
            body: ResponseBody::BrokerStatus(BrokerStatusResponse {
                broker_version: "0.1.0".into(),
                service_ok: true,
                protocol_version: PROTOCOL_VERSION,
                state: ServiceState::Ready,
                operations: vec![OperationStatus {
                    msg_type: MessageType::GetBrokerStatus as u16,
                    availability: Availability::Enabled,
                }],
            }),
        };
        let frame = encode_response(&resp).unwrap();
        let (decoded, consumed) = decode_response(&frame).unwrap().unwrap();
        assert_eq!(consumed, frame.len());
        assert_eq!(decoded.request_id, 3);
        assert!(decoded.ok);
        match decoded.body {
            ResponseBody::BrokerStatus(s) => {
                assert!(s.service_ok);
                assert_eq!(s.protocol_version, PROTOCOL_VERSION);
            }
            _ => panic!("wrong body variant"),
        }
    }

    #[test]
    fn status_rejects_unknown_state_availability_and_bad_length() {
        // tag, empty version, service_ok, protocol version, state, count, entry
        let good = [1u8, 0, 0, 0, 0, 1, 0, 3, 3, 1, 0, 1, 1];
        assert!(deserialize_response(&good).is_ok());
        for (index, value) in [(8, 9), (9, 2), (12, 0)] {
            let mut bad = good;
            bad[index] = value;
            assert!(deserialize_response(&bad).is_err(), "byte {index}");
        }
        assert!(deserialize_response(&good[..12]).is_err());
    }

    #[test]
    fn error_response_roundtrip() {
        let resp = ResponseEnvelope {
            version: PROTOCOL_VERSION,
            request_id: 9,
            ok: false,
            error: Some(IpcError::AuthorizationFailed.to_info()),
            body: ResponseBody::Empty,
        };
        let frame = encode_response(&resp).unwrap();
        let (decoded, _) = decode_response(&frame).unwrap().unwrap();
        assert!(!decoded.ok);
        match decoded.error {
            Some(e) => assert_eq!(e.code, "AUTHORIZATION_FAILED"),
            None => panic!("expected error info"),
        }
    }

    fn status_frame() -> Vec<u8> {
        encode_request(&make_env(MessageType::GetBrokerStatus, RequestBody::None)).unwrap()
    }

    #[test]
    fn exact_decoding_rejects_truncated_and_trailing_bytes() {
        let mut frame = status_frame();
        assert!(decode_request_exact(&frame).is_ok());
        assert!(decode_request_exact(&frame[..frame.len() - 1]).is_err());
        frame.push(0);
        assert!(decode_request_exact(&frame).is_err());
    }

    #[test]
    fn rejects_extra_payload_fields() {
        let mut frame = status_frame();
        frame.push(0);
        frame[13] = 2;
        assert!(matches!(
            decode_request_exact(&frame),
            Err(IpcError::InvalidPayload(_))
        ));
    }

    #[test]
    fn rejects_payload_that_would_exceed_the_message_limit() {
        let mut frame = status_frame();
        frame[10..14].copy_from_slice(&(MAX_PAYLOAD_SIZE as u32 + 1).to_be_bytes());
        assert!(matches!(
            decode_request(&frame),
            Err(IpcError::FrameTooLarge(_, _))
        ));
    }

    #[test]
    fn hostile_box_count_does_not_allocate() {
        let mut payload = vec![2u8];
        payload.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(deserialize_response(&payload).is_err());
    }

    #[test]
    fn rejects_request_id_that_does_not_fit_the_wire() {
        let mut env = make_env(MessageType::GetBrokerStatus, RequestBody::None);
        env.request_id = u64::from(u32::MAX) + 1;
        assert!(encode_request(&env).is_err());
    }
}
