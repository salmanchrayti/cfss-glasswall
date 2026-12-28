# CFSS Known Limitations and Feature Matrix

**Snapshot:** `v0.1.0-alpha` (experimental source release)  
**Maintainer:** Salman Chrayti / سلمان شرايطي

> CFSS `v0.1.0-alpha` is **not** a completed sandbox for untrusted files or
> malware. Execution via `cfss run` intentionally fails closed until the
> privileged Broker Service and private box-state ACLs are implemented and
> verified on Windows 10/11 x64.

---

## 1. Feature and Policy Classification

| Feature / Policy Field | Classification | Current Reality |
|---|---|---|
| YAML policy parsing (`deny_unknown_fields`) | Implemented and verified | Tested in `cfss-core` (20 integration tests). |
| Policy invariants & overflow checks | Implemented and verified | Blocks elevation, persistence toggle, default-allow, traversal, ADS `:`, prefix confusion, overflow, bad `box.*` values. |
| Policy SHA-256 & external hash check | Partially implemented | Hash computed in `cfss-core`; file-backed `verify_or_record_policy_hash` added in `win.rs` (unit-tested outside box), not yet exercised in live Broker runs. |
| Per-box concurrency lock (`BoxLock`) | Implemented and verified | Uses OS `File::try_lock()` stored under `.locks\`; automatically released on crash. |
| Handle-based path validation & deletion | Implemented (junction test ignored in sandbox) | `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT \| FILE_FLAG_BACKUP_SEMANTICS`, `GetFileInformationByHandle`, `GetFinalPathNameByHandleW`, and `SetFileInformationByHandle(FileDispositionInfo)` implemented in `win.rs`. Live `mklink /J` test is `#[ignore]` when environment denies junction creation. |
| Non-destructive `cfss-probe` | Implemented and verified | Uses exclusive `OpenOptions::create_new(true)` with ownership tracking and deterministic unit tests. Does not prove OS isolation. |
| AppContainer profile creation & SID derivation | Implemented but not verified on Windows | Code compiles on Windows 11 x64 (MSVC); live launch blocked by fail-closed Broker gate. |
| Job Object (process, memory, CPU, UI, timeout) | Implemented but not verified on Windows | Code compiles on Windows 11 x64 (MSVC); live enforcement not yet tested. |
| Process Mitigations | Implemented but not verified on Windows | Compiles on Windows 11 x64 (MSVC); live behavior/compatibility not yet tested. |
| `os.allow_child_processes: false` | Implemented but not verified on Windows | Wired to `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` (`PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`); still listed in `unsupported_by_current_runner()` until live-verified. |
| `filesystem.allow` dynamic ACL planning | Partially implemented | `plan_box_acls()` derives DACLs from `policy.filesystem.allow`, but still grants current owner SID until Broker exists and quotas are not enforced. |
| Broker Service & exclusive box ACLs | Partially implemented; NOT operational or security-verified | Token inspection, pipe authentication and `GetBrokerStatus` are written but never run on Windows. Box ownership, storage ACLs, staging, audit and Runner integration are missing. Launch must remain fail-closed. |
| WFP Allowlist (`network.mode: allowlist`) | Rejected as unsupported | No WFP provider/filter lifecycle exists. |
| Network Monitor (`network.mode: monitor`) | Rejected as unsupported | No ETW/WFP network monitor exists. |
| Registry Private Hive & filtering | Planned / Not enforced | Reported unsupported by `policy-check` and refused on launch. |
| Filesystem Quotas (`quota_mb`) | Rejected as unsupported | No NTFS/VHDX quota enforcement exists. |
| Snapshots (`persistent_snapshot`) | Planned | Not implemented; reported unsupported. |
| Box TTL cleanup (`ttl_days`) | Planned | Validated (`> 0`), not executed. |
| Export Gate (`export_gate`) | Planned | Validated, not executed. |
| Encryption at rest | Planned | Not implemented. |
| `isolation.backend: hard` (Hyper-V/VM) | Rejected as unsupported | Not implemented. |
| `isolation.ultra_strict_lpac: true` (LPAC) | Rejected as unsupported | Not implemented. |
| Vault, Download Watcher, Browser Extension | Planned | Not implemented. |
| System Tray / GUI | Planned (deferred) | Intentionally deferred until security core and Broker are implemented and verified. |

---

## 2. Dependency Note: `serde_yaml`

`Cargo.lock` currently resolves **`serde_yaml v0.9.34+deprecated`**. Upstream
archived the crate; no replacement was swapped in during this remediation pass
to avoid introducing unreviewed dependency churn or silently altering YAML
parsing semantics.

Recommended follow-up migration plan:
1. Evaluate maintained alternatives (`serde_yaml_ng` or a strict custom
   `yaml-rust2`-based loader) or consider a canonical JSON/TOML policy format.
2. Build a differential test harness comparing parse/error/unknown-field
   behavior across valid, malformed, Unicode, and adversarial YAML fixtures.
3. Verify `Cargo.lock` and CI on both Windows and Linux before switching.

---

## 3. Inherent Light-Backend Boundaries

Even after the Broker and Windows tests are completed, the Light backend shares
the Windows kernel and therefore does **not** protect against:
- Kernel-level vulnerabilities (LPE) or compromised OS.
- All Win32k / COM / driver escape vectors.
- Side channels (e.g., Spectre-class attacks).
- Complete screen-capture / keylogging isolation without dedicated Desktop/VM.
- Social engineering inside a sandboxed window.


## 4. Gate 2 implementation snapshot

Broker and IPC source files are present in the repository, but source presence must not be interpreted as a completed security boundary. The initial remediation pass replaces several false-success and placeholder paths with explicit refusal. Actual Windows token inspection, pipe dispatch, service lifecycle, storage ACLs, box authorization, and integration tests remain outstanding. Gate 2 is **NOT PASSED** until the evidence and acceptance criteria in `GATE2-TRACEABILITY.md` are satisfied.

## 5. Gate 2.1 limitations (supersedes the Broker statements in section 4)

- **Never executed on Windows.** Code was cross-compiled for
  `x86_64-pc-windows-gnu`; the MSVC toolchain was not used.
- No real AppContainer client test; remote rejection test remains ignored and was not run.
- The SCM path (virtual account check, `QueryServiceConfig2W` on its own
  service, `CFSS Users` lookup) has no automated success test.
- No audit record of refused or failed connections.
- A `CFSS Users` member can occupy all four instances for repeated 5 s periods
  (denial of service). There is no per-user quota.
- Client pipe reads and writes now use overlapped I/O with a five-second timeout.
  Connection establishment still has up to three bounded five-second busy waits.
- Elevated (High integrity) members are accepted. Process protection level (PPL/protected process) is not inspected by the current client-token policy.
- Any process of an authorized user is authorized; the PID and image path are
  deliberately not used as identity. The PID is diagnostic metadata only.
- The broker rejects tokens flagged by `TokenHasRestrictions`; this is broader
  than `IsTokenRestricted` and detects tokens that have ever been filtered. The
  query accepts a 4-byte SDK-documented result or a 1-byte BOOLEAN result
  confirmed by a Microsoft maintainer; other lengths fail closed.
- `StorageRoot::initialize()` is not called and its DACL still lacks the
  service SID (Protected Storage is a later gate).

## 6. After the Gate 2.1 targeted remediation (2026-12-27)

This section supersedes the statements in sections 1 and 5 that Broker code was
never executed on Windows and that the remote rejection test was not run. The
project owner ran the workspace and ignored tests on Windows (see `TESTING.md`)
on the source as it was **before** this remediation. The changed pipe and
service code has not run on Windows.

- Pipe timeouts bound the wait for an operation, **not** the wait for a cancelled
  operation to finish. If the kernel does not complete it, the thread stays
  blocked (also during STOP) instead of releasing memory still in use.
- An operation that completes just as its timeout expires is treated as
  successful, so a request can be served slightly after the deadline. It is
  authenticated and authorized like any other.
- The broker discards per-connection errors, including unexpected cancellation
  errors. There is no log or audit record of them.
- No successful SCM install/start/stop and no live AppContainer security test has
  been demonstrated.

Critical blockers, unchanged:

- Protected storage is not initialized and its DACL lacks the service SID.
- No per-box owner authorization.
- No policy loading or policy-hash lifecycle in the Broker.
- No staging and no audit persistence.
- No Broker-to-Runner privileged execution boundary. `ensure_broker_backed_acl()`
  stays and execution stays disabled.

Gate 2.1 is **NOT PASSED**.

## 7. After the 2026-12-28 backend pass (supersedes blockers in section 6)

Storage initialization, owner checks, policy loading and audit persistence are
now written but **not run on Windows**. Box operations stay disabled. Staging,
audit retrieval and Broker-to-Runner execution are not implemented. The
filtered-token question is open. See
[CFSS-GATE2.1-SECURITY-VERIFICATION-2026-12-28.md](CFSS-GATE2.1-SECURITY-VERIFICATION-2026-12-28.md).

## 8. Authentication change (2026-12-28, phase 1)

Supersedes the `TokenHasRestrictions` statements above. Only restricting-SID
tokens are refused as restricted. Privilege-stripped and deny-only-group tokens
of an authorized user are accepted. Not yet run on Windows.
