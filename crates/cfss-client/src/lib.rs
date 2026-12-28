//! cfss-client: CFSS client library for communicating with the Broker over IPC.
//!
//! This crate provides a thin client that connects to the CFSS Broker Named
//! Pipe, authenticates as the calling user, and sends versioned IPC requests.
//! It does not perform any privileged operation itself; the Broker is the
//! sole privileged component.
//!
//! This crate is platform-independent for the IPC layer; the Named Pipe
//! connection itself is Windows-specific and lives behind `cfg(windows)`.

use cfss_ipc::{self, MessageType, RequestBody, ResponseEnvelope};
use thiserror::Error;

#[cfg(windows)]
mod pipe;

/// Errors returned by the CFSS client.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("IPC error: {0}")]
    Ipci(#[from] cfss_ipc::IpcError),
    #[error("connection failed: {0}")]
    Connection(String),
    #[error("broker returned an error: {0}")]
    Broker(String),
    #[error("invalid box id: {0}")]
    InvalidBoxId(String),
    #[error("internal error: {0}")]
    Internal(String),
}

/// A broker client. The broker serves one request per connection, so each
/// request opens, verifies and closes its own connection.
pub struct BrokerClient {
    #[cfg(windows)]
    pipe_name: String,
    /// Account or SID string that must own the pipe.
    #[cfg(windows)]
    server: pipe::Server,
    /// Next request id to assign.
    next_request_id: u64,
}

impl BrokerClient {
    /// Check that the broker is reachable and that the pipe belongs to it.
    pub fn connect() -> Result<Self, ClientError> {
        #[cfg(windows)]
        {
            Self::open(cfss_ipc::PIPE_NAME, pipe::Server::broker()?)
        }
        #[cfg(not(windows))]
        {
            Err(ClientError::Internal(
                "cfss-client requires Windows for Named Pipe transport".into(),
            ))
        }
    }

    /// Connect to a pipe that must be owned by `owner_sid` (test harnesses).
    #[cfg(windows)]
    #[doc(hidden)]
    pub fn connect_to(pipe_name: &str, owner_sid: &str) -> Result<Self, ClientError> {
        Self::open(pipe_name, pipe::Server::from_sid_string(owner_sid)?)
    }

    #[cfg(windows)]
    fn open(pipe_name: &str, server: pipe::Server) -> Result<Self, ClientError> {
        // Probe only: an idle connection would hit the broker's read timeout.
        drop(pipe::open(pipe_name, &server)?);
        Ok(Self {
            pipe_name: pipe_name.to_string(),
            server,
            next_request_id: 1,
        })
    }

    /// Send a request and read the response. A refusal is an `Err`.
    pub fn request(
        &mut self,
        msg_type: MessageType,
        body: RequestBody,
    ) -> Result<ResponseEnvelope, ClientError> {
        let request_id = self.next_request_id;
        self.next_request_id += 1;

        let env = cfss_ipc::RequestEnvelope {
            version: cfss_ipc::PROTOCOL_VERSION,
            msg_type: msg_type as u16,
            request_id,
            body,
        };
        let frame = cfss_ipc::encode_request(&env)?;

        #[cfg(windows)]
        {
            let connection = pipe::open(&self.pipe_name, &self.server)?;
            let reply = pipe::exchange(&connection, &frame)?;
            let resp = cfss_ipc::decode_response_exact(&reply)?;
            if !resp.ok {
                let code = resp
                    .error
                    .as_ref()
                    .map_or("UNSPECIFIED", |e| e.code.as_str());
                return Err(ClientError::Broker(code.to_string()));
            }
            if resp.request_id != request_id {
                return Err(ClientError::Broker("response id mismatch".into()));
            }
            Ok(resp)
        }
        #[cfg(not(windows))]
        {
            let _ = frame;
            Err(ClientError::Internal(
                "cfss-client requires Windows for Named Pipe transport".into(),
            ))
        }
    }

    /// Request the broker's status.
    pub fn get_broker_status(&mut self) -> Result<cfss_ipc::BrokerStatusResponse, ClientError> {
        let resp = self.request(MessageType::GetBrokerStatus, RequestBody::None)?;
        match resp.body {
            cfss_ipc::ResponseBody::BrokerStatus(s) => Ok(s),
            _ => Err(ClientError::Broker("unexpected response body".into())),
        }
    }

    /// List boxes owned by the calling user.
    pub fn list_boxes(&mut self) -> Result<Vec<String>, ClientError> {
        let resp = self.request(MessageType::ListBoxes, RequestBody::None)?;
        match resp.body {
            cfss_ipc::ResponseBody::ListBoxes(s) => Ok(s.boxes),
            _ => Err(ClientError::Broker("unexpected response body".into())),
        }
    }

    /// Validate a policy without executing it.
    pub fn validate_policy(&mut self, policy_id: String) -> Result<(), ClientError> {
        let _ = self.request(
            MessageType::ValidatePolicy,
            RequestBody::ValidatePolicy(cfss_ipc::ValidatePolicyRequest { policy_id }),
        )?;
        Ok(())
    }

    /// Create a box owned by the calling user with the given policy id.
    pub fn create_box(&mut self, box_id: String, policy_id: String) -> Result<(), ClientError> {
        let resp = self.request(
            MessageType::CreateBox,
            RequestBody::CreateBox(cfss_ipc::CreateBoxRequest { box_id, policy_id }),
        )?;
        match resp.body {
            cfss_ipc::ResponseBody::Empty | cfss_ipc::ResponseBody::None => Ok(()),
            _ => Err(ClientError::Broker("unexpected response body".into())),
        }
    }

    /// Fetch details for a box owned by the calling user.
    pub fn get_box_details(
        &mut self,
        box_id: String,
    ) -> Result<cfss_ipc::BoxDetailsResponse, ClientError> {
        let resp = self.request(
            MessageType::GetBoxDetails,
            RequestBody::GetBoxDetails(cfss_ipc::GetBoxDetailsRequest { box_id }),
        )?;
        match resp.body {
            cfss_ipc::ResponseBody::BoxDetails(d) => Ok(d),
            _ => Err(ClientError::Broker("unexpected response body".into())),
        }
    }

    /// Reset state for a box owned by the calling user.
    pub fn reset_box(&mut self, box_id: String) -> Result<(), ClientError> {
        let resp = self.request(
            MessageType::ResetBox,
            RequestBody::ResetBox(cfss_ipc::ResetBoxRequest { box_id }),
        )?;
        match resp.body {
            cfss_ipc::ResponseBody::Empty | cfss_ipc::ResponseBody::None => Ok(()),
            _ => Err(ClientError::Broker("unexpected response body".into())),
        }
    }

    /// Purge a box owned by the calling user.
    pub fn purge_box(&mut self, box_id: String) -> Result<(), ClientError> {
        let resp = self.request(
            MessageType::PurgeBox,
            RequestBody::PurgeBox(cfss_ipc::PurgeBoxRequest { box_id }),
        )?;
        match resp.body {
            cfss_ipc::ResponseBody::Empty | cfss_ipc::ResponseBody::None => Ok(()),
            _ => Err(ClientError::Broker("unexpected response body".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_error_display() {
        let e = ClientError::InvalidBoxId("bad".into());
        assert!(e.to_string().contains("bad"));
    }
}
