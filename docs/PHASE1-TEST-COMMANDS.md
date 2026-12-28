# Phase 1: Windows test commands

Run from the project folder, first in a **normal** PowerShell, then in an
**administrator** PowerShell. `whoami /groups | findstr "S-1-16"` shows which
(8192 normal, 12288 administrator).

```powershell
cargo test --locked --workspace --no-fail-fast 2>&1 | Tee-Object phase1.txt
```

Expected in both (not yet observed): 140 passed, 0 failed, 2 ignored.

Optional, the two ignored tests:

```powershell
cargo test --locked -p cfss-runner purge_box_refuses_reparse_point_junction -- --ignored
cargo test --locked -p cfss-broker remote_connection_is_rejected -- --ignored
```

If a standard Windows account is available, run the first command there too.

## Linux verification of this source

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo test --locked --workspace` | pass, 72 passed, 0 failed, 0 ignored |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | pass |
| `cargo clippy --locked --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` | pass |
| `cargo build --locked --workspace --release --target x86_64-pc-windows-gnu` | pass |
| `cargo test --locked --workspace --no-run --target x86_64-pc-windows-gnu` | pass |

The MSVC target is checked and linted only; the GNU target is linked, not run.
Windows-only tests do not run on Linux.
