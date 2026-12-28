//! cfss-broker: privileged CFSS Broker Windows service.
//!
//! This crate implements the CFSS Broker service: a least-privilege Windows
//! service that owns protected sandbox state, authenticates clients over a
//! Named Pipe, validates requests through a strict versioned IPC protocol,
//! and authorizes the Runner to execute only approved, staged content.
//!
//! # Security model
//!
//! - Service identity: `NT SERVICE\CFSSBroker` (Virtual Service Account) with
//!   `SERVICE_SID_TYPE_UNRESTRICTED` for a deterministic service SID.
//! - Storage root: `%ProgramData%\CFSS\` with protected subdirectories
//!   `Boxes`, `Meta`, `Locks`, `Audit`, `Staging`.
//! - IPC transport: Named Pipe `\\.\pipe\CFSSBroker` with a restrictive SDDL,
//!   `PIPE_REJECT_REMOTE_CLIENTS`, and `FILE_FLAG_FIRST_PIPE_INSTANCE`.
//! - Client authentication: `GetNamedPipeClientProcessId`,
//!   `ImpersonateNamedPipeClient`, `TokenUser`, `TokenIntegrityLevel`,
//!   `TokenIsAppContainer`, `RevertToSelf` on every path.
//! - Strict Default Deny: only the narrow operation allowlist is accepted.
//!   Arbitrary paths, arbitrary commands, and generic privileged filesystem
//!   APIs are rejected.
//!
//! The service, pipe, token and ACL code is Windows-only. Lifecycle,
//! authorization, policy, audit and dispatch logic is portable so that it can
//! be tested anywhere.

use cfss_core::BoxId;
use std::path::PathBuf;
use thiserror::Error;

pub mod audit;
#[cfg(windows)]
pub(crate) mod auth;
pub mod box_manager;
// Used by `auth` on Windows; elsewhere only by its tests.
#[cfg(any(windows, test))]
pub(crate) mod impersonation;
pub mod lifecycle;
#[cfg(windows)]
pub mod pipe;
pub mod policy_store;
pub mod protocol;
#[cfg(windows)]
pub(crate) mod security;
#[cfg(windows)]
pub mod service;
pub mod storage;
#[cfg(windows)]
pub(crate) mod storage_secure;

// Re-export key types for integration with cfss-runner and cfss-cli.
pub use box_manager::BoxManager;
#[cfg(windows)]
pub use service::BrokerService;
pub use storage::StorageRoot;

/// Top-level broker error type. Converted to `cfss_ipc::IpcErrorInfo` before
/// being sent to a client, so internal details never leak.
#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("IPC error: {0}")]
    Ipci(#[from] cfss_ipc::IpcError),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("box not found: {0}")]
    BoxNotFound(String),
    #[error("box already exists: {0}")]
    BoxAlreadyExists(String),
    #[error("authentication failed: {0}")]
    Authentication(String),
    #[error("authorization failed: {0}")]
    Authorization(String),
    #[error("policy validation failed: {0}")]
    PolicyValidation(String),
    #[error("policy hash mismatch for box {0}")]
    PolicyHashMismatch(String),
    #[error("runner error: {0}")]
    Runner(String),
    #[error("internal error: {0}")]
    Internal(String),
    /// Fatal: the service identity could not be restored. The broker stops.
    #[error("RevertToSelf failed: {0}")]
    RevertFailed(u32),
}

impl From<BrokerError> for cfss_ipc::IpcError {
    fn from(e: BrokerError) -> Self {
        match e {
            BrokerError::Ipci(e) => e,
            BrokerError::Storage(_) => cfss_ipc::IpcError::Internal,
            BrokerError::BoxNotFound(_) => {
                cfss_ipc::IpcError::InvalidPayload("box not found".into())
            }
            BrokerError::BoxAlreadyExists(_) => {
                cfss_ipc::IpcError::InvalidPayload("box already exists".into())
            }
            BrokerError::Authentication(_) => cfss_ipc::IpcError::AuthenticationRequired,
            BrokerError::Authorization(_) => cfss_ipc::IpcError::AuthorizationFailed,
            BrokerError::PolicyValidation(_) => {
                cfss_ipc::IpcError::InvalidPayload("policy validation failed".into())
            }
            BrokerError::PolicyHashMismatch(_) => {
                cfss_ipc::IpcError::InvalidPayload("policy hash mismatch".into())
            }
            BrokerError::Runner(_) => cfss_ipc::IpcError::Internal,
            BrokerError::Internal(_) => cfss_ipc::IpcError::Internal,
            BrokerError::RevertFailed(_) => cfss_ipc::IpcError::Internal,
        }
    }
}

/// Result type for broker operations.
pub type BrokerResult<T> = Result<T, BrokerError>;

/// Authorized client identity captured after pipe authentication.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub pid: u32,
    pub user_sid: String,
    pub integrity_level: String,
    pub is_app_container: bool,
}

/// Authorization decision for a requested operation on a box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorization {
    Allowed,
    Denied,
}

impl Authorization {
    pub fn is_allowed(self) -> bool {
        matches!(self, Authorization::Allowed)
    }
}

/// A symbolic link or, on Windows, any reparse point (junctions included).
pub(crate) fn is_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// Validate that a box ID string is well-formed before any storage operation.
pub fn validate_box_id(box_id: &str) -> BrokerResult<BoxId> {
    BoxId::parse(box_id).ok_or_else(|| BrokerError::BoxNotFound(box_id.to_string()))
}

/// Resolve the canonical service storage root from the environment.
pub fn service_storage_root() -> BrokerResult<PathBuf> {
    let program_data = std::env::var("ProgramData")
        .map_err(|e| BrokerError::Storage(format!("ProgramData not set: {e}")))?;
    Ok(PathBuf::from(program_data).join("CFSS"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_box_id_accepts_well_formed() {
        let id = validate_box_id("n0123456789abcdef").unwrap();
        assert_eq!(id.as_str(), "n0123456789abcdef");
    }

    #[test]
    fn validate_box_id_rejects_malformed() {
        assert!(validate_box_id("../etc").is_err());
        assert!(validate_box_id("nZZ").is_err());
        assert!(validate_box_id("").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn service_storage_root_uses_program_data() {
        let root = service_storage_root().unwrap();
        assert!(root.ends_with("CFSS"));
        assert!(root.to_string_lossy().contains("ProgramData"));
    }
}
