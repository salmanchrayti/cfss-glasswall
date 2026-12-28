# Changelog

## [0.1.0-alpha] - 2026-12-27

Experimental pre-release snapshot. Not ready for untrusted execution.

### Security & Hardening
- Kept the Windows Runner fail-closed until Broker-mediated box-state ACLs are
  implemented.
- Enforced `${SESSION}` / `${BOX}` path-prefix boundaries and rejected `:`,
  NUL, `.` / `..`, and Windows reserved device names / trailing dots or spaces
  in `cfss-core`.
- Added overflow checks for `resources.max_memory_mb` and
  `resources.max_runtime_minutes`, plus validation for `box.id_strategy`,
  `box.persistence`, `box.export_gate`, and `box.ttl_days`.
- Expanded `Policy::unsupported_by_current_runner()` to report `backend: hard`,
  `ultra_strict_lpac: true`, `allow_child_processes: false`, custom
  `filesystem.allow` entries, and clipboard `allow` modes.
- Checked `FILE_ATTRIBUTE_REPARSE_POINT` (NTFS junctions as well as symlinks)
  across `win.rs` and `cfss box reset`, and checked `DeleteAppContainerProfile`,
  `QueryInformationJobObject`, and `TerminateJobObject` return values.
- Aligned `GetTokenInformation` and `InitializeProcThreadAttributeList` buffers
  to 8 bytes and verified `ERROR_INSUFFICIENT_BUFFER` before allocation.
- Rejected empty/whitespace `--name` values in `cfss run` and clarified
  `cfss policy-check` output to state the Runner refuses execution without a
  Broker.

### Post-Audit Remediation
- Hardened `cfss-probe` with exclusive `OpenOptions::create_new(true)` creation,
  bounded collision retries, strict ownership tracking before cleanup, explicit
  `sync_all()` + close, and 9 deterministic unit tests (including Unicode paths,
  collision refusal, write-failure cleanup, and non-owned cleanup refusal).
- Replaced `std::fs::remove_dir_all` in `box reset` and `box purge` with Windows
  handle-based validation and deletion (`CreateFileW` with
  `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`,
  `GetFileInformationByHandle`, `GetFinalPathNameByHandleW`, and
  `SetFileInformationByHandle(FileDispositionInfo)` without `FILE_SHARE_DELETE`).
- Delegated `cfss box reset` to `cfss_runner::reset_box()` and filtered
  `list_boxes()` to valid, non-reparse box IDs only (excluding `.locks`/`.meta`).
- Added external per-box OS locking (`BoxLock` via `File::try_lock()`) and
  external policy-hash recording/mismatch refusal (`.meta/<box_id>.policy-hash`).
- Wired `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`
  (`PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`) when `allow_child_processes: false`
  and dynamic `plan_box_acls()` derived from `policy.filesystem.allow` (still
  gated behind `ensure_broker_backed_acl()` until the Broker is implemented).
- Added [`docs/BROKER-DESIGN.md`](docs/BROKER-DESIGN.md) and
  [`docs/KNOWN-LIMITATIONS.md`](docs/KNOWN-LIMITATIONS.md) documenting the
  Broker design, acceptance gates, feature matrix, and deferred `serde_yaml`
  migration.

### Quality & Tooling
- Reworked the Probe to avoid host registry, scheduled-task, user-profile, and
  external-network modifications.
- Fixed unused-import warnings on Windows in `cfss-runner` and formatted the
  workspace with `rustfmt`.
- Added regression tests for policy boundaries, overflow checks, box names,
  Unicode reports, Broker fail-closed refusal, and NTFS junction refusal in
  `purge_box`.
- Compiled and exercised the workspace on Windows 11 x64 (MSVC toolchain).
- Updated security, architecture, and testing documentation.

## [Unreleased] - 2026-12-28

- **Breaking:** IPC protocol 3; status reports state and operation availability.
- Added readiness state machine, secured storage initialization, per-box owner
  records, broker policy store, persistent audit, `OPERATION_DISABLED` and
  `NOT_IMPLEMENTED` errors.
- Removed unauthorized, path-based box handlers.
- Box operations and execution remain disabled. Not verified on Windows.

### Phase 1 - authentication (2026-12-28)

- **Security behaviour change:** `TokenHasRestrictions` replaced by
  `IsTokenRestricted`. A UAC-filtered administrator is now accepted, as are
  privilege-stripped and deny-only-group tokens of an authorized user.

### Phase 2 - service scripts (2026-12-28)

- Added install, uninstall, VM bundle and service lifecycle test scripts. Not run.
