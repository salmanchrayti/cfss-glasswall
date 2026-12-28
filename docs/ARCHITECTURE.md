# CFSS Architecture

## Workspace

- `cfss-core`: platform-independent policy parsing, validation, box identity,
  layout, hashing, and reports.
- `cfss-runner`: platform-specific process isolation and lifecycle management.
- `cfss` (`cfss-cli`): command-line controller for policy checks, execution, and
  box management.
- `cfss-probe`: deliberately non-destructive smoke-test executable.

## Intended Light execution sequence

1. Parse and validate policy.
2. Resolve the target file and derive a stable box identity.
3. Create or validate the box layout.
4. Establish a stable AppContainer profile/SID.
5. Apply restrictive filesystem ACLs.
6. Configure a Job Object and process mitigations.
7. Create the process suspended with AppContainer attributes.
8. Assign it to the Job before resuming.
9. Enforce runtime limits, collect a report, and clean up ephemeral state.

The current implementation does not yet satisfy every step's full security
requirements. In particular, a Broker is absent (specified in
[BROKER-DESIGN.md](BROKER-DESIGN.md)), box ACLs still grant broad
interactive-user access, and several policy controls are not enforced. See
[SECURITY-MODEL.md](SECURITY-MODEL.md) and [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md).

## Box lifecycle hardening

- `boxes_root/.locks/<box_id>.lock`: exclusive OS lock (`File::try_lock()`)
  held across `run`, `reset`, and `purge`, automatically released by the OS on
  process crash.
- `boxes_root/.meta/<box_id>.policy-hash`: external SHA-256 record bound to the
  box identity (never stored inside the box).
- Handle-based deletion in `cfss-runner`: opens paths with
  `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, checks
  `GetFileInformationByHandle` and `GetFinalPathNameByHandleW`, refuses any
  reparse point, and deletes validated open handles via
  `SetFileInformationByHandle(FileDispositionInfo)`.

## Broker (2026-12-28)

A Broker service now exists with only status enabled. Statements above that it
is absent are historical. See [BACKEND-SECURITY.md](BACKEND-SECURITY.md).
