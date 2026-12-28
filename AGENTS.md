# AGENTS.md — CFSS

Spec: `docs/CFSS-foundation-v0.1.docx` (Arabic). Section 7 overrides sections 2.3/4 where they conflict.

## Rules
- Never weaken isolation silently: if the runner cannot enforce a policy field, it must refuse with a clear message.
- Policy invariants live in `cfss-core/src/policy.rs::validate`; every new rule needs a test in `crates/cfss-core/tests`.
- All Win32 code stays in `crates/cfss-runner/src/win.rs`. Keep `cfss-core` platform-independent.
- Policy never lives inside a box; it is re-applied on every run.
- Do not add a Kernel driver or elevation paths (doc 2.2, OS-01).

## Status
`win.rs` compiles on Windows 11 x64 (MSVC toolchain) and unit tests verify fail-closed refusal and safe purge handling, while live AppContainer/Job/ACL integration tests remain unexecuted because the Runner refuses launch until Broker-mediated box ACLs are implemented.
## Commands
`cargo test -p cfss-core` · `cargo build --release` (Windows) · `cfss policy-check policies\strict-exe.yaml`
