# Test report, 2026-12-28

Host: Linux x86_64, rustc 1.100.1 (conda-forge packages). No Windows machine.
Run from a fresh copy of the source; .rs files were touched before each command.

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo check --workspace --all-targets` | pass |
| `cargo test --workspace` | 72 passed, 0 failed, 0 ignored (baseline: 46) |
| `cargo clippy --workspace --all-targets -- -D warnings` | pass (baseline: 1 error) |
| `cargo build --workspace --release` | pass |
| `cargo check --workspace --all-targets --target x86_64-pc-windows-msvc` | pass (type check only) |
| `cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` | pass |
| `cargo build --workspace --release --target x86_64-pc-windows-gnu` | pass (linked with MinGW) |
| `cargo test --workspace --no-run --target x86_64-pc-windows-gnu` | pass (linked, **not executed**) |

**Windows tests run: none.** Wine was not used.

Added Windows tests, not run: three in `storage_secure.rs` (protected creation,
pre-created directory, junction) and three in `pipe_tests.rs` (restricting-SID
token, refused readiness callback, audited authentication failure). Two existing
assertions in `pipe_tests.rs` were adapted to the new readiness state and error code.

Not covered by any test: installed service and service SID, UAC-filtered launch
as an assertion, AppContainer, Job Objects, mitigations, Runner launch, staging.

## To run on Windows

```powershell
cargo test --workspace
cargo test -p cfss-broker report_uac -- --nocapture   # non-elevated admin, then standard user
cargo test -p cfss-runner purge_box_refuses_reparse_point_junction -- --ignored
cargo test -p cfss-broker remote_connection_is_rejected -- --ignored   # needs SMB loopback
cargo clippy --workspace --all-targets -- -D warnings
```
