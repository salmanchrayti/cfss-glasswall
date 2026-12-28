# Testing CFSS

## Portable checks

Run from the workspace root:

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
```

The Linux job tests platform-independent crates and the non-destructive Probe.
The Windows job compiles and tests the Windows-specific Runner.

Note: `win::tests::purge_box_refuses_reparse_point_junction` is marked
`#[ignore]` because restricted sandboxes deny `mklink /J`. On an unrestricted
Windows NTFS host, run:

```powershell
cargo test -p cfss-runner -- --ignored
```

## Windows security validation still required

A passing CI run is not a substitute for controlled Windows integration tests.
Before any security-readiness claim, test at least:

- AppContainer profile creation, reuse, and purge on Windows 10 and 11.
- Effective ACLs from both the interactive user and a separate same-user process.
- Access attempts to Documents, Desktop, Downloads, browser data, and protected
  application data.
- Job Object process-tree termination, process count, memory, CPU, and timeout.
- Mitigation policy behavior and compatibility failures.
- Network denial including loopback, IPv4, IPv6, DNS, and broker/service paths.
- Registry writes, services, scheduled tasks, and startup persistence.
- Crash/interruption recovery and safe reset/purge path handling.

Use disposable test accounts and non-sensitive test data. Do not use malware.

## Broker authentication tests (Gate 2.1)

```powershell
cargo test -p cfss-broker -p cfss-ipc
cargo test -p cfss-broker remote_connection_is_rejected -- --ignored   # needs SMB loopback
```

The tests in `crates/cfss-broker/src/pipe_tests.rs` are designed to use real
pipes and real tokens. The current user stands in for the service and the
authorized group. Their presence in source is not evidence that they passed.

### Results recorded by the previous Gate 2.1 implementation agent

These results are preserved from the submitted archive. They have **not** been
independently reproduced during the current cleanup pass.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu` | pass |
| `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings` | pass |
| `cargo build --workspace --release --target x86_64-pc-windows-gnu` | pass |
| `cargo test -p cfss-ipc` / `-p cfss-core` (Linux native) | pass |
| `cfss-broker` tests under Wine 9 | 21 pass, 12 fail, 1 ignored |

Wine does not implement several behaviours the tests depend on (for example
pipe DACL and mandatory label enforcement, lowering a token's integrity, and
Windows token-filtering semantics). A temporary, uncommitted change that skipped the
restricted-token check and used `Everyone` as the principal gave 25 pass,
8 fail. Neither run is Windows evidence.

`cfss-runner` (2 tests) and `cfss-probe` (1 test) also fail under Wine, both
before and after this change.

### NOT TESTED

Everything that requires Windows 10/11: all broker pipe and token tests, the
service lifecycle, the remote-client test, and a real AppContainer client.

### Current cleanup delta

The cleanup pass adds a Windows integration test for `TokenHasRestrictions`,
using a token filtered with `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`. The
query uses a DWORD-aligned buffer and accepts the SDK-documented four-byte
length or the one-byte BOOLEAN length confirmed by a Microsoft maintainer.
This test specifically guards against relying on `IsTokenRestricted`, which
only detects a restricting-SID list and can miss tokens filtered by disabling
groups or removing privileges. It is **not run** in this environment.

The listener now validates its local pipe namespace, instance count, and I/O
timeout before creating kernel objects. The overlapped-I/O helper accepts
`ERROR_PIPE_CONNECTED` only for `ConnectNamedPipe`, not for read/write calls.
The client now opens the pipe for overlapped I/O and applies a five-second
completion timeout to both request writes and response reads. This path still
requires execution on Windows; no client runtime result is claimed here.

## Windows results reported by the project owner (2026-12-27)

These were executed by the project owner, not by a cleanup or remediation agent.
They supersede the "NOT TESTED" and "not run" statements above **for the tests
they cover**, and only for the source as it was before the Gate 2.1 targeted
remediation below.

| Command (project owner, own Windows machine) | Result |
|---|---|
| `cargo fmt --all -- --check` | PASS |
| `cargo check --workspace --all-targets` | PASS |
| `cargo test --workspace` (initial workspace run) | 92 passed, 0 failed, 2 ignored |
| `cargo test -p cfss-broker remote_connection_is_rejected -- --ignored --nocapture` | PASS |
| `cargo test -p cfss-runner purge_box_refuses_reparse_point_junction -- --ignored --nocapture` | PASS |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| `git diff --check` | PASS (line-ending warnings only) |

They do not include an SCM install/start/stop test or a live AppContainer
security test.

## Gate 2.1 targeted remediation (2026-12-27)

The remediation changed pipe I/O and service status code after the owner's run,
so **the owner's results do not cover the changed code. Re-run them on Windows.**
The remediation added 21 tests; 113 passed and 2 ignored is the expected count,
not an observed one.

Executed by the remediation agent on Linux (Rust 1.100.1). None of this is
Windows runtime evidence.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo check` and `cargo clippy -D warnings`, `--workspace --all-targets`, targets `x86_64-pc-windows-msvc` and `-gnu` | pass (msvc: check and clippy only, nothing linked or run) |
| `cargo test --workspace --target x86_64-pc-windows-gnu` under Wine 9 | fails: 13 broker pipe/token tests, 1 probe test and the runner test binary, as on the unchanged source |
| New broker (15) and client (6) tests under Wine 9 | pass, 15 repeated runs without failure |
| `cargo test -p cfss-core -p cfss-probe` (Linux native) | pass |
| `cargo check --workspace --all-targets` (Linux native) | fails, as on the unchanged source: the `cfss-broker` binary has no `main` outside Windows |
| `git diff --check` (against a baseline of the received archive) | pass |

Wine does not enforce pipe DACLs, and the runner test binary aborts there on an
unimplemented `userenv.dll` function.

### Windows integration tests still required (NOT EXECUTED)

1. SCM lifecycle, in a disposable VM with the service registered under
   `NT SERVICE\\CFSSBroker` with an unrestricted service SID and the `CFSS Users`
   group present: start, query `RUNNING`, stop, and repeat many times. Issue
   `sc stop` immediately after `sc start`: it must either be refused while
   `START_PENDING` or end in `STOPPED`, with no `RUNNING` report after
   `STOP_PENDING`. Also shut the machine down with the service running.
2. STOP of the running service while clients are idle, sending continuously, and
   not reading their responses.
3. Unexpected `CancelIoEx` failure, and a failing `GetOverlappedResult` wait while
   the operation is still pending, cannot be produced safely in a unit test. Only
   the classification of their error codes is unit-tested. The wait-until-complete
   loop needs fault injection or review.
4. A write that times out through `exchange` or `handle_connection` end to end.
   Unit tests exercise the underlying overlapped helpers only.

## Test tiers (2026-12-28)

| Tier | How | State |
|---|---|---|
| Portable | `cargo test --workspace` on Linux | see the test report |
| Windows, unelevated | `cargo test --workspace` in a normal shell | not run for this source |
| Windows, elevated | CI job `windows-elevated` | not run for this source |
| UAC-filtered and standard user | `cargo test -p cfss-broker report_uac -- --nocapture` | not run for this source |
| Installed Windows service | manual, GUI-INTEGRATION.md | no automated tests |

Earlier owner results in this file do not cover the current source.

## Owner's Windows results, 2026-12-28 (before the authentication change)

| Shell | Result |
|---|---|
| Non-elevated administrator, workspace | 133 passed, 6 failed (`filtered tokens are not allowed`), 2 ignored |
| Elevated, `cfss-broker --lib` | the six passed, no failure shown; the final summary line was not received |

These do not cover the phase 1 source.

## Phase 1 Windows results (owner, 2026-12-28)

| Shell (integrity label) | Result for `cargo test --locked --workspace --no-fail-fast` |
|---|---|
| Normal (`S-1-16-8192`) | 140 passed, 0 failed, 2 ignored |
| Administrator (`S-1-16-12288` shown afterwards) | 140 passed, 0 failed, 2 ignored |
