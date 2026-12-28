# CFSS Broker: security design and threat model (protocol 3)

Describes the source as it is. The protocol 3 source was run on Windows by the
owner; **the later authentication change has not been run**. Status: **NOT READY FOR GUI INTEGRATION**.

## Architecture

    client --named pipe--> Broker service (NT SERVICE\CFSSBroker)
                             pipe -> authenticate -> parse -> availability gate
                                  -> handler -> owner check -> storage
    (no path from the Broker to the Runner; cfss-broker does not depend on it)

## Authentication

A client must pass the pipe DACL (service SID and the local group `CFSS Users`;
network logons denied; Medium mandatory label), then the thread impersonation
token is checked: not AppContainer, no restricting SIDs, not a
network logon, integrity Medium up to below System, member of `CFSS Users`.

| Concern | Handling |
|---|---|
| Identity source | The connection's token. The PID is diagnostic only, so PID reuse and process replacement do not change identity. |
| Replay | No session tokens exist. One request per connection, authenticated each time. |
| Handle inheritance | Server handles are non-inheritable. A client that passes its connected pipe handle to another process delegates that one connection; identity is what Windows returns for the impersonation. Not tested. |
| Logon session | Not recorded. Ownership is by user SID, so a user's sessions share boxes. |
| Rogue server | The client verifies the pipe owner is the service SID and connects at identification level. |

### Restricted and filtered tokens (owner decision A, 2026-12-28)

Only tokens with a restricting SID list (`IsTokenRestricted`) are refused for
being restricted. `TokenHasRestrictions` is no longer used: on the owner's
machine it was 1 for the normal UAC-filtered administrator token, so it refused
the legitimate user.

**Accepted as the user, by decision:** tokens that only had privileges removed
(`DISABLE_MAX_PRIVILEGE`) and tokens with some groups made deny-only, as long as
`CFSS Users` is still enabled. A deny-only group grants nothing to the
membership check. A process at the same user and integrity can generally
control that user's other processes, so the pipe is not treated as a boundary
between them. **Do not use these token types to sandbox anything that must be
kept away from the Broker.** Use AppContainer, Low integrity or restricting
SIDs, which are refused.

Checking the client's image path or signature was not adopted: same-user code
injection defeats it. Not yet observed: a standard (non-administrator) account.

### Impersonation

`impersonation::RevertGuard` stays armed until `RevertToSelf` succeeds. A failed
revert is retried once by `Drop`; a second failure aborts the process. After a
reported failure the pipe worker returns and the server stops. The failure paths
are tested with a fake; only the success path is exercised by Win32 tests.

## Service lifecycle

States: `Stopped -> Starting -> Ready | Degraded -> Stopping -> Stopped`, or
`Failed`. Mandatory steps, in order, with the service-specific exit code on
failure: identity (1), storage and ACL (2), policy (4), audit (5), pipe (6),
workers (7); 100 means a failure after startup. Exit code 3 is not used
separately because creation and ACL verification happen together.

`SERVICE_RUNNING` is reported only after all workers start. `Degraded` (no
policies installed, or an audit write failed) lasts until restart. A client can
observe `Starting`, `Ready`, `Degraded`, `Stopping`; a stopped or failed broker
does not answer.

## Storage

`%ProgramData%\CFSS` and `Boxes, Meta, Locks, Audit, Staging, Policies,
Executions, Temp`. `Staging`, `Executions`, `Temp`, `Locks` are unused.

New directories are created with
`O:<service>D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<service>)`.
Every directory, new or existing, must be a plain directory, owned by the
service, SYSTEM or Administrators, with a protected DACL granting only those
three and full inherited access to the service. Anything else stops the service;
nothing is repaired. This matters because ordinary users can create folders
under `%ProgramData%`. Handles are held without delete sharing while running.

Not covered: files inside the directories are not individually verified, the
ACL is checked at startup only, and administrators are trusted.

## Authorization (implemented, not reachable over IPC)

`Meta\<box>.box` holds owner SID, policy id and policy hash. It is published by
hard link, so it never overwrites a record. Only the owner may view, reset or
purge. A missing box and another user's box give the same error. Reset also
requires the installed policy to hash to the recorded value. One in-process lock
serializes changes. Creating a box whose id belongs to someone else is refused;
box ids are derived from names or file hashes, so ids can be squatted or probed.

## Policy and audit

Policies are read at startup from `Policies\<policy_id>.yaml`, schema version 1
only, with no default and no migration. One invalid entry stops the service.

`Audit\audit.log` is JSON lines, synced per record, rotated at 8 MiB with three
older files kept. Recorded: service start/stop, authentication failures, refused
operations, and attempt plus outcome of handled operations (none are reachable
today). Successful status calls are not recorded. A handled operation is refused
if its attempt record cannot be written. There is no hash chain: tamper
resistance is the ACL only, and an authorized or refused client that loops can
rotate older records away.

## Execution

Disabled three times over: the IPC gate reports `NOT_IMPLEMENTED`;
`ensure_broker_backed_acl()` refuses every Runner launch; and
`Policy::unsupported_by_current_runner()` always lists unenforced features
(registry isolation, persistence prevention, session lifecycle).

## Threats and residual risk

| Threat | State |
|---|---|
| Remote client | `PIPE_REJECT_REMOTE_CLIENTS` and deny ACE |
| Pipe name squatting | First-instance flag; client checks owner |
| Storage pre-creation or junction | Refused at startup (unit tests passed on Windows; no service test) |
| Cross-user box access | Owner check (not exposed) |
| Same-user malware, including privilege-stripped or deny-only tokens | **Not defended**: it is the authorized principal |
| Four connections held open by one member | **Open** denial of service |
| Administrator or kernel compromise | Out of scope |
