# CFSS Broker Service Design

**Status:** Design specification. The authentication boundary (section 8) is implemented but NOT verified on Windows; the rest is not implemented.  
**Owner:** Salman Chrayti / سلمان شرايطي  
**Applies to:** `docs/CFSS-foundation-v0.1.docx` (sections 2.4, 2.5, 7.1, 7.3).

> Until the Broker described here is implemented, audited, and verified with
> live Windows integration tests, `cfss-runner` MUST continue to fail closed at
> `ensure_broker_backed_acl()`.

---

## 1. Purpose and Threat Model

The foundation document requires persistent box state (`Boxes/<box_id>/{state,in,work,tmp}`)
to be inaccessible to ordinary processes running under the interactive user's
account. Without a separate security principal owning those directories, any
same-user program can read or tamper with box state directly.

### Assets Protected
- Persistent box state and working files (`state/`, `work/`).
- Staged input binaries (`in/`) and integrity of the box layout.
- External policy files, policy hashes, and box registry metadata.
- WFP filter state and session audit logs (when implemented).

### Threats Considered
- Malicious or curious **same-user desktop process** attempting direct access
  to `Boxes/<box_id>/...`.
- Compromised **sandboxed process** escaping its AppContainer or attacking a
  second box.
- Compromised or buggy **unprivileged client** (CLI / future Tray app) sending
  crafted RPC messages, path traversal inputs, or arbitrary deletion requests.
- **Symlink / NTFS junction / reparse-point** swaps during create, reset, purge,
  or re-assert.
- **Crash or abrupt reboot** leaving orphaned locks, partial boxes, or stale
  WFP filters.

### Threats Outside Scope
- Kernel-mode exploits or a compromised Windows Administrator/SYSTEM account.
- Physical access to unencrypted disks (unless optional encryption at rest is
  later enabled).

---

## 2. Broker Identity, Service Account, and Least Privilege

- **Component:** `cfss-broker.exe`, installed once as a Windows service.
- **Service account:** Dedicated **Virtual Service Account**
  (`NT SERVICE\CFSSBroker`) — NOT permanent `LocalSystem` unless a specific
  kernel/WFP operation requires elevation (and even then, drop unneeded
  privileges at startup).
- **Privileges enabled:** Only the minimum set required for ACL ownership,
  AppContainer profile lifecycle, and (when implemented) WFP sublayer
  management. Disable unused privileges (`SeDebugPrivilege`, `SeBackupPrivilege`
  unless explicitly justified, etc.).
- **Service hardening:**
  - `SERVICE_SID_TYPE_UNRESTRICTED` for deterministic service SID
    (`S-1-5-80-...`).
  - `ProcessMitigationPolicy`: strict handle checks, disable extension points,
    no remote/low-IL image loads, no dynamic code.
  - Binary installed under `%ProgramFiles%\CFSS` with write access restricted
    to `Administrators`/`SYSTEM`.

---

## 3. Box Ownership and ACL Model

- **Data root:** `%ProgramData%\CFSS\Boxes` (owned by `NT SERVICE\CFSSBroker`,
  protected DACL `D:PAI`).
- **Per-box layout:**
  ```text
  %ProgramData%\CFSS\
    meta\<box_id>.json        # authoritative box record + policy SHA-256
    locks\<box_id>.lock       # Broker-only concurrency locks
    audit\events.jsonl        # append-only structured security log
    Boxes\<box_id>\
      state\                  # Broker SID + Box AppContainer SID only
      work\                   # Broker SID + Box AppContainer SID only
      tmp\                    # Broker SID + Box AppContainer SID only
      in\                     # Broker SID (FA) + Box AppContainer SID (FRFX)
  ```
- **Interactive user access:** **NONE** directly on `state/`, `work/`, `tmp/`,
  or `in/`. Protected DACL (`D:PAI`) removes inherited ACEs; only the Broker
  service SID and the box's AppContainer SID appear in the DACL.
- **User access to files:** Strictly mediated by the Broker via an explicit
  Export Gate (and copy-in staging) so no arbitrary host paths are passed.
- **Re-assertion before every run:**
  1. Acquire exclusive Broker lock for `box_id`.
  2. Open every component handle with `FILE_FLAG_OPEN_REPARSE_POINT |
     FILE_FLAG_BACKUP_SEMANTICS`; reject any reparse point.
  3. Inspect and verify exact DACL (no unexpected ACEs, protected flag set).
  4. Verify stored policy SHA-256 against the policy object being applied.
  5. Re-apply Job Object, mitigations, and (later) WFP filters before launch.

---

## 4. IPC Channel and Authentication

- **Transport:** Local Named Pipe `\\.\pipe\CFSSBroker` created with
  `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`.
- **Pipe ACL (SDDL):**
  - Full control: `NT SERVICE\CFSSBroker` SID.
  - Read/Write (connect): authorized interactive user SID / dedicated local
    group (never `Everyone` or `Anonymous` or `ALL APPLICATION PACKAGES`).
  - Explicitly deny network clients and AppContainer SIDs.
- **Client verification on every connection:**
  1. Call `GetNamedPipeClientProcessId` and `ImpersonateNamedPipeClient`.
  2. Read client token SID, integrity level, and AppContainer status
     (`TokenIsAppContainer`). Immediately reject any AppContainer or Low-IL
     caller.
  3. Revert impersonation (`RevertToSelf`) immediately after capturing identity.
  4. Verify the client user SID owns (or is authorized for) the referenced box.

---

## 5. Narrow Request Protocol (No Arbitrary Paths / No Generic Exec)

- **Encoding:** Length-prefixed binary or strict schema JSON with hard limits:
  - Max message size (e.g., 64 KiB).
  - Read/write timeouts.
  - Unknown fields rejected.
- **Allowed verbs (strict allowlist):**
  - `ListBoxes` — returns box IDs and metadata owned by the calling user SID.
  - `GetBoxStatus(box_id)` — returns status, policy hash, last session summary.
  - `CreateOrRunBox(box_id, policy_id, staging_handle_or_token)` — policy is
    looked up from Broker-trusted policy storage or verified against signature
    and policy hash; executable is staged via a Broker-controlled handle.
  - `ResetBox(box_id)` — wipes `state`, `in`, `work`, `tmp` via handle-based
    non-reparse deletion while retaining box identity.
  - `PurgeBox(box_id)` — terminates active Job, deletes AppContainer profile,
    removes box tree via handle-based deletion, and deletes metadata.
  - `StopBox(box_id)` — terminates active Job Object owned by the caller.
- **Explicitly forbidden:**
  - Arbitrary filesystem paths from clients for delete, ACL, or read/write.
  - Arbitrary `SetNamedSecurityInfoW` / SDDL passthrough RPCs.
  - Generic command execution (`cmd.exe`, PowerShell, arbitrary arguments).
  - Disabling Default-Deny or bypassing `ensure_broker_backed_acl()`.

---

## 6. Audit Logging, Crash Handling, and Recovery

- **Audit log:** Append-only structured records (timestamp, request ID, client
  SID/PID, `box_id`, verb, policy hash, outcome, Win32 error code if any).
  Never log secrets or user document contents.
- **Broker crash / stop:**
  - Clients fail closed (refuse launch / box mutations when pipe unavailable).
  - Active sandbox Jobs carry `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so dying
    with the Broker terminates contained processes.
- **Windows reboot / restart recovery:**
  - On service start, scan `meta\` and `Boxes\` using handle-based non-reparse
    validation.
  - Reconcile orphaned locks (automatically released by the OS), mark
    interrupted sessions, and remove stale dynamic WFP filters (when added).
- **Policy updates and hash changes:**
  - If requested policy SHA-256 differs from `meta\<box_id>.json`, refuse
    execution unless the caller explicitly performs a policy re-bind / reset
    recorded in the audit log.

---

## 7. Implementation Acceptance Gate

Before removing `ensure_broker_backed_acl()` in `crates/cfss-runner/src/win.rs`:
1. `cfss-broker.exe` runs under `NT SERVICE\CFSSBroker` with least privileges.
2. Same-user non-Broker processes receive `ERROR_ACCESS_DENIED` on
   `Boxes\<box_id>\state`, `work`, `tmp`, and `in`.
3. A second AppContainer box receives `ERROR_ACCESS_DENIED` on the first box.
4. AppContainer clients are rejected at the Named Pipe.
5. Reparse-point/junction swaps fail closed during create, reset, and purge.
6. Crash/restart recovery leaves no running child processes or weakened ACLs.
7. Fuzzing and negative authorization tests pass on Windows 10/11 x64.

---

## 8. Authentication Boundary as Implemented (Gate 2.1)

### 8.1 Identities

| Identity | Value | Used for |
|---|---|---|
| Service logon account | `NT SERVICE\CFSSBroker` | Runs the service. |
| Service SID | SID of that name | Pipe owner and server ACE. Startup requires the process token user to equal it and the SID type to be `UNRESTRICTED`. |
| Process token | Service token | Creating the pipe; querying the client token handle after revert. |
| Thread impersonation token | The client's | The only source of client identity. |
| Client user SID | `TokenUser` of that token | Recorded in `ClientIdentity`. Not the authorization criterion by itself. |

### 8.2 Authorization criterion

The client token must have the local group `<computer>\CFSS Users` **enabled**
(`CheckTokenMembership`, so deny-only groups do not count). The installer or an
administrator creates the group; the broker refuses to start without it.
Administrators are not authorized implicitly. A new member must sign in again.

### 8.3 Integrity, AppContainer and other refusals

- Accepted integrity: `0x2000 <= RID < 0x4000` (Medium, Medium Plus, High).
- Refused: Untrusted, Low, System and above; every AppContainer; tokens
  with restricting SIDs (`IsTokenRestricted`); tokens carrying the NETWORK SID;
  anonymous tokens; any token on which any query fails. Privilege-stripped and
  deny-only-group tokens are treated as the user (owner decision 2026-12-28).
- High integrity is accepted. Process protection level (PPL/protected process)
  is not inspected by this Gate 2.1 policy.

### 8.4 Pipe

`O:<service>D:P(D;;GA;;;NU)(A;;GA;;;<service>)(A;;0x0012019b;;;<CFSS Users>)S:(ML;;NW;;;ME)`

`0x0012019b` is generic read/write **without** `FILE_CREATE_PIPE_INSTANCE`,
and grants no `WRITE_DAC`/`WRITE_OWNER`. Flags: `FILE_FLAG_FIRST_PIPE_INSTANCE`
(first instance), `FILE_FLAG_OVERLAPPED`, message type and read mode,
`PIPE_REJECT_REMOTE_CLIENTS`. Four instances, created at startup and reused.

The client opens with exactly `0x0012019b` at `SECURITY_IDENTIFICATION` level
and requires the pipe owner to be the service SID.

### 8.5 Connection sequence

connect, read one message (at most 64 KiB), read PID, impersonate, open thread
token, revert, inspect token, parse, dispatch, respond, drain until the client
closes, disconnect.

The read precedes authentication because Windows only allows
`ImpersonateNamedPipeClient` after data has been read from the pipe. The bytes
are not parsed, and nothing is sent back, until authentication succeeds.

Every wait includes the service stop event. Read, write and drain are limited
to 5 s each. The wait for a new client has no time limit and ends on STOP.
A failed `RevertToSelf` stops the whole server (process abort if it happens
while unwinding).

### 8.6 Protocol (version 2)

Version 2 puts the response status on the wire. Under version 1 every error
response decoded as success. A frame is one message of at most 65,536 bytes
including the 14-byte header; trailing bytes and extra fields are refused.
One request per connection.

Only `GetBrokerStatus` is enabled. All other operations return
`AUTHORIZATION_FAILED` until box ownership and protected storage exist.

### 8.7 Deployment prerequisites (instructions not yet tried on Windows)

```powershell
net localgroup "CFSS Users" /add
net localgroup "CFSS Users" <user> /add      # the user then signs in again
sc.exe create CFSSBroker binPath= "<path>\cfss-broker.exe" obj= "NT SERVICE\CFSSBroker" start= demand
sc.exe sidtype CFSSBroker unrestricted
sc.exe start CFSSBroker
```

## Implementation note (2026-12-28)

The implemented subset is described in [BACKEND-SECURITY.md](BACKEND-SECURITY.md);
where they differ, that file describes the code.
