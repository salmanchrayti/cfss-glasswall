# GUI integration guide (protocol 3)

**Status: NOT READY FOR GUI INTEGRATION.** Only `GetBrokerStatus` works. A GUI
shell (connection, status, disabled controls, error handling) can be built
against it; no box, staging, execution or audit feature can.

## Connecting

Use `cfss_client::BrokerClient`. Pipe: `\\.\pipe\CFSSBroker`. Do not open a
second channel or call the Runner.

```rust
use cfss_client::{BrokerClient, ClientError};
use cfss_ipc::ServiceState;

fn main() {
    match BrokerClient::connect().and_then(|mut c| c.get_broker_status()) {
        Ok(s) if s.state == ServiceState::Ready => println!("ready"),
        Ok(s) => println!("not ready: {:?}", s.state),
        Err(ClientError::Connection(why)) => println!("unreachable or refused: {why}"),
        Err(e) => println!("error: {e}"),
    }
}
```

`cargo run -p cfss-client --example status` also lists operations. It is the only
supported operation, so it is the only example.

## Authentication

Nothing to send. Windows identifies the caller. The user must be in the local
group `CFSS Users` (sign in again after being added). Run the GUI without
elevation. Tokens with restricting SIDs, AppContainers and Low integrity are
refused (see BACKEND-SECURITY.md).
An authentication failure closes the connection without a response, so it
surfaces as `ClientError::Connection`, the same as a broker that is down.

## Versioning

Protocol 3 only (minimum 3). Version 2 peers are rejected with
`UNSUPPORTED_VERSION`; client and broker must ship together. Any wire change
increments the version. Ignore unknown `msg_type` values in the status list.

## Status response

`broker_version`, `protocol_version`, `state`, `service_ok` (true only when
`Ready`), `operations: [(msg_type, availability)]`.

`Availability`: `Enabled`, `Disabled` (implemented, switched off),
`NotImplemented`, `TemporarilyUnavailable` (enabled but the broker is not
ready). Enable a control only for `Enabled`.

## Operations

| Id | Operation | Now | Request fields | Response |
|---|---|---|---|---|
| 1 | GetBrokerStatus | Enabled | none | status |
| 2 | ListBoxes | Disabled | none | box ids of the caller |
| 3 | CreateBox | Disabled | box_id, policy_id | empty |
| 4 | GetBoxDetails | Disabled | box_id | box_id, policy_hash, exists |
| 5 | ResetBox | Disabled | box_id | empty |
| 6 | PurgeBox | Disabled | box_id | empty |
| 7 | ValidatePolicy | Disabled | policy_id | empty |
| 8 | StageInput | Not implemented | staging_token, content_hash | - |
| 9 | ExecuteApprovedRequest | Not implemented | box_id, policy_id, staging_token | - |
| 10 | GetExecutionStatus | Not implemented | box_id | - |
| 11 | ReadAuthorizedAuditEvents | Not implemented | box_id?, limit | - |

Box ids are `n` or `f` followed by 16 lower-case hex digits. Policy ids match
`[a-z0-9._-]{1,64}` and do not start with a dot. No request carries a path,
owner, handle or descriptor. The wire shapes of 8-11 will probably change;
there is no way to upload staged content yet.

## Errors

`ClientError::Broker(code)`:

| Code | Meaning | GUI action |
|---|---|---|
| OPERATION_DISABLED | switched off | keep the control disabled |
| NOT_IMPLEMENTED | no implementation | hide or disable |
| SERVICE_UNAVAILABLE | not ready | re-read status |
| AUTHORIZATION_FAILED | not yours or not permitted | report; do not retry |
| INVALID_PAYLOAD | bad input, unknown box or policy, existing box | fix the request |
| UNSUPPORTED_VERSION, UNKNOWN_MESSAGE_TYPE, PROTOCOL_ERROR, FRAME_TOO_LARGE | client/broker mismatch | ask to update |
| INTERNAL_ERROR | broker failure | report |

`AUTHENTICATION_REQUIRED` and `REQUEST_TIMEOUT` exist in the protocol but the
broker does not currently send them to clients.

## Timeouts and cancellation

Each request opens its own connection. Busy pipe: up to three 5 s waits. Write
and read: 5 s each. The broker allows 5 s per read and write and has four
instances. Cancellation of a stuck I/O waits for the kernel, so these are not
hard upper bounds. There is no cancel request; a GUI should call the client off
its UI thread and discard late results. A timed-out mutation may still have been
applied. Poll status no more than every few seconds.

## Readiness and audit

Poll `GetBrokerStatus`. A failed connection means stopped, failed, or refused;
`sc query CFSSBroker` shows the service exit code. Audit records cannot be read
through the API.

## Development setup

Use a disposable VM. See [PHASE2-SERVICE.md](PHASE2-SERVICE.md). The scripts
have **not been run**. If `%ProgramData%\CFSS` already exists with other
permissions the service refuses to start (exit code 2).

## Before enabling any box operation

1. Verify the authentication rule on Windows, including a standard account.
2. All Windows tests pass, including `storage_secure` and `pipe_tests`.
3. A real service install reaches `Ready`; pre-created and junction roots fail.
4. Two real user accounts cannot touch each other's boxes.
5. Review box deletion against content written by a sandboxed process.
