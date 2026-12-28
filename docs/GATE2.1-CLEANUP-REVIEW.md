# CFSS Gate 2.1 — Cleanup and Security Review

**Source:** `CFSS-Gate2.1.zip`
**Branch retained:** `phase4/security-completion-product`
**Review date:** 2026-12-27
**Disposition:** Improved source; Gate 2.1 remains NOT PASSED.

## Changes in this cleanup pass

1. **Filtered-token detection corrected.** The prior implementation used
   `IsTokenRestricted`, which only detects a restricting-SID list. It can miss
   tokens filtered by disabling groups or removing privileges. The Broker now
   queries `TokenHasRestrictions` and denies filtered tokens. The output buffer
   is DWORD-aligned. The code accepts the SDK-documented 4-byte result and the
   1-byte BOOLEAN result confirmed by a Microsoft maintainer; any other length
   is rejected. A Windows integration test creates a token using
   `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` and verifies the filtered-token
   case even when `IsTokenRestricted` returns false.
2. **Shutdown race reduced.** The service does not announce `RUNNING` if STOP
   was signalled during listener initialization, and a connection handler
   checks the stop event after read/authentication and before dispatch/write.
3. **Overlapped I/O error handling narrowed.** `ERROR_PIPE_CONNECTED` is treated
   as a successful connect race only for `ConnectNamedPipe`; read and write
   operations no longer share that exception. The client also opens its pipe
   handle for overlapped I/O and bounds both writes and reads to five seconds.
4. **Listener configuration validated before creating handles.** Pipe names must
   use the local `\\.\pipe\` namespace and a single safe suffix; the number
   of instances is limited to 1–4; the timeout is limited to 1 ms–300 seconds.
5. **Diagnostics made accurate.** PID zero and unexpected token-information
   lengths now produce explicit authentication errors instead of reporting a
   stale `GetLastError` value. The documentation no longer claims that process
   protection levels are checked.
6. **Stale records labelled.** The original Gate 2 remediation log is explicitly
   marked historical, and the current limitations/testing records describe the
   Gate 2.1 implementation without presenting source presence as proof of a pass.

## What is still not complete

- No Windows 10/11 execution of the new or existing broker tests was possible
  during this cleanup.
- No live AppContainer client test; remote-client test remains ignored pending
  SMB loopback validation.
- No successful SCM installation/start/stop test under the actual virtual
  service account and configured service SID.
- No protected storage initialization, service-SID storage ACL, per-box owner
  authorization, policy-hash lifecycle, staging, audit persistence, or Broker to
  Runner execution integration.
- The four pipe instances can still be occupied by authorized clients; no
  per-user connection quota is implemented.
- Client connection establishment still has up to three bounded five-second
  waits when all pipe instances are busy.
- GUI/session history persistence is not present in this Gate 2.1 source.
  Persistence across closing Windows Sandbox requires an explicit durable
  storage/export design outside the disposable Sandbox; it is not achieved by
  merely saving on application close.

## Validation status

- Archive extracted and source reviewed.
- `git diff --check`: PASS.
- Rust formatting, compilation, tests, Clippy, and Windows runtime tests: NOT RUN
  in this environment (Rust toolchain and Windows host unavailable). The new
  client overlapped-I/O path therefore still requires Windows execution tests.
- No claim of a successful Windows security boundary is made.

**Gate decision: NOT PASSED.** Keep `ensure_broker_backed_acl()` in place and
keep privileged execution disabled until the remaining Broker/storage/Runner
work and Windows validation are complete.

## Later update: targeted remediation (2026-12-27)

The sections above record the cleanup pass, where no toolchain was available.
Since then the project owner ran the tests on Windows, and a targeted
remediation changed pipe cancellation, the drain loop and service status
ordering, and added tests. Change 2 above ("Shutdown race reduced") left a
check-then-report gap for `RUNNING`; a locked status gate now replaces it.

Owner results, agent results and tests not executed are in `TESTING.md`.
Remaining blockers are in `KNOWN-LIMITATIONS.md`, section 6.

**Gate decision: NOT PASSED.**
