# CFSS Gate 2.1 — Implementation and Verification Report

**Source:** `CFSS-Gate2.1-CURRENT-FULL(2).zip` (52 entries; 169,420 bytes)
**Working tree:** `CFSS-Gate2.1-CURRENT-FULL-WORK`
**Review date:** 2026-12-28
**Disposition:** NOT READY for GUI integration or production execution

## Change made in this pass

### `crates/cfss-broker/src/auth.rs`

Fixed the impersonation guard's reversion ordering. Previously `Impersonation::revert()` cleared `active` **before** calling `RevertToSelf()`. If the Win32 call failed, the guard was disarmed while the thread could still be impersonating the client; its destructor therefore would not retry or fail-stop.

The guard now remains armed until `RevertToSelf()` succeeds. On the first failure, the error is propagated and Rust drops the still-armed guard; `Drop` makes a final `RevertToSelf()` attempt and aborts the process if that also fails. This is fail-closed containment, not proof of runtime behavior.

## Critical blockers found in the supplied source

1. **UAC/token provenance is unresolved.** `auth.rs::token_has_ever_been_filtered()` uses `TokenHasRestrictions` as a trust discriminator and rejects any token reporting restrictions. This conflicts with the required normal UAC-filtered administrator scenario. The supplied evidence also establishes that `IsTokenRestricted`, elevation type, linked tokens, and privilege counts cannot prove provenance. No secure bootstrap alternative is implemented. Authentication must not be weakened by a heuristic.
2. **Storage is not safely initialized by service startup.** `service.rs::serve()` constructs `StorageRoot::layout()` and starts the pipe without calling `StorageRoot::initialize()`. The current initializer itself applies a DACL granting only Administrators and SYSTEM; it does not include the verified Broker service SID. Calling it as-is would not establish the intended service-owned storage boundary.
3. **Box operations are not authorized per owner.** `protocol.rs` has an outer allowlist that currently enables only `GetBrokerStatus`, but its dormant handlers ignore `ClientIdentity`. `box_manager.rs` uses path-based `exists`, `remove_dir_all`, and ordinary file writes, without handle-based race-resistant validation or per-box ownership.
4. **Broker readiness is overstated.** `handle_get_broker_status()` returns `service_ok: true` unconditionally. It does not represent successful protected-storage, policy, authorization, audit, or Runner initialization. The response must not be interpreted by a GUI as security readiness.
5. **Staging and execution are not implemented.** The handlers correctly refuse these operations. `ensure_broker_backed_acl()` remains a mandatory Runner barrier and must not be removed.
6. **Audit persistence/retrieval is not implemented.** The retrieval handler is refused; no complete append-only, tamper-resistant Broker audit path is present.
7. **Policy loading is intentionally unavailable.** `load_broker_trusted_policy()` always returns an error. This correctly prevents box creation from pretending to be policy-backed.
8. **Service installation is out of scope for this crate.** `install_service()` explicitly returns an error and documents Gate 6 packaging responsibility.

## Enabled surface

The dispatcher currently permits only `GetBrokerStatus`. All box, policy, staging, execution, and audit operations remain refused by the dispatcher or their handlers. This is safer than exposing partially implemented operations, but it is not the requested complete GUI-facing Backend API.

## Verification

- ZIP integrity: passed (`ZipFile.testzip()` returned no corrupt member).
- Source extraction: passed.
- Rust toolchain availability in this execution environment: `cargo`, `rustc`, and `rustfmt` are not installed.
- Rust formatting, compilation, unit tests, Clippy: **NOT RUN**.
- Windows 10/11 integration tests: **NOT RUN** (this environment is not Windows).
- SCM lifecycle, Named Pipe DACL enforcement, token scenarios, AppContainer launch, Job Object enforcement, reparse-point/TOCTOU tests: **NOT VERIFIED**.

No build, test, or Windows security result is claimed.

## Release gate

**NOT READY.** Do not begin GUI integration against the current status response as though the security backend were ready. The immediate blockers are the UAC trust-bootstrap design, Broker-owned storage ACL model and initialization, per-box ownership/authorization, race-resistant staging, audit persistence, and verified Broker-to-Runner execution boundary. Keep execution disabled and retain `ensure_broker_backed_acl()`.
