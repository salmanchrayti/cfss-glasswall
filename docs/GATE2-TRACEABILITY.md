# CFSS Gate 2 — Finding-to-Implementation Traceability Table

**Branch:** `phase4/security-completion-product`  
**Base:** Gate 0 (`SOURCE-INVENTORY.md`) + Gate 1 (`SECURITY-AUDIT.md`)  
**Purpose:** Connect every Critical and High finding from Gate 1 to its source location, the Broker design component responsible for remediation, the planned fix, the required test, and the acceptance criterion. This table must be reviewed and signed off before any Gate 2 implementation code is written.

---

## Legend

| Column | Meaning |
|---|---|
| Finding ID | Gate 1 finding identifier (C1 = Critical, H1–H7 = High) |
| Severity | Critical / High |
| Source location | File and function where the finding lives in the current source |
| Broker component | Which Gate 2 crate/component owns the remediation |
| Planned remediation | What must be implemented to close the finding |
| Required test | The test that proves the remediation works |
| Acceptance criterion | Objective pass/fail condition before `ensure_broker_backed_acl()` may be removed |

---

## 1. Critical Findings

### C1 — No Broker exists; box ACLs grant interactive-user access to box state

| Field | Value |
|---|---|
| **Source location** | `crates/cfss-runner/src/win.rs` — `ensure_broker_backed_acl()` (line 672), `apply_acls()` (line 656), `plan_box_acls()` (line 627) |
| **Broker component** | `cfss-broker` (service identity, storage root, ACL initialization), `cfss-ipc` (authenticated channel), `cfss-runner` (ACL application via Broker-authorized calls) |
| **Planned remediation** | Implement `cfss-broker.exe` as a Windows Service under `NT SERVICE\CFSSBroker` with `SERVICE_SID_TYPE_UNRESTRICTED`. Broker owns `%ProgramData%\CFSS\` with subdirectories `Boxes`, `Meta`, `Locks`, `Audit`, `Staging`. Root DACL `D:PAI` allows only Broker service SID and SYSTEM/Administrators for installation. Box directories get DACLs containing only Broker SID + per-box AppContainer SID. Interactive user gets `ERROR_ACCESS_DENIED` on `state`, `work`, `tmp`, `in`. `plan_box_acls()` is changed to accept Broker SID instead of `owner_sid` (interactive user). |
| **Required test** | Windows integration test: same-user non-Broker process attempts `CreateFileW` on `Boxes/<box_id>/state`, `work`, `tmp`, `in` and receives `ERROR_ACCESS_DENIED`. A second AppContainer box also receives `ERROR_ACCESS_DENIED` on the first box's directories. |
| **Acceptance criterion** | `ensure_broker_backed_acl()` may only be removed after: (1) Broker runs under `NT SERVICE\CFSSBroker` with least privileges; (2) same-user non-Broker processes get `ERROR_ACCESS_DENIED` on protected box dirs; (3) cross-box AppContainer access denied; (4) AppContainer clients rejected at the Named Pipe (per BROKER-DESIGN.md Section 7 gates 1–4). |

---

## 2. High Findings

### H1 — `serde_yaml` is a deprecated/archived crate

| Field | Value |
|---|---|
| **Source location** | `Cargo.lock` (resolves `serde_yaml v0.9.34+deprecated`), `crates/cfss-core/Cargo.toml`, policy parsing via `serde_yaml::from_str` / `to_string` |
| **Broker component** | `cfss-broker` (policy validation path), `cfss-core` (schema parsing) |
| **Planned remediation** | **Deferred post-alpha per `KNOWN-LIMITATIONS.md` Section 2.** Do NOT swap in an unreviewed replacement during Gate 2. The Broker will continue to use `serde_yaml` but must treat all parsed policy as untrusted until `Policy::validate()` passes. Document the residual risk. |
| **Required test** | None new in Gate 2 (existing `cfss-core` tests cover schema validation). Differential parse test harness is a post-alpha task. |
| **Acceptance criterion** | `serde_yaml` remains in `Cargo.lock` unchanged during Gate 2. All policy accepted by Broker passes `Policy::validate()` before any enforcement. Residual risk documented in `docs/KNOWN-LIMITATIONS.md`. |

---

### H2 — AppContainer / Job Object / ACL enforcement is not live-tested on Windows

| Field | Value |
|---|---|
| **Source location** | `crates/cfss-runner/src/win.rs` — `run()` (line 769), `make_job()` (line 678), `apply_acls()` (line 656), `profile_sid()` (line 546) |
| **Broker component** | `cfss-runner` (invoked only by Broker after authorization), Gate 3 test suite |
| **Planned remediation** | Broker-to-Runner interface passes only approved, validated execution requests. Runner retains its existing AppContainer + Job Object + mitigation code (already implemented, fail-closed). Gate 3 adds live Windows integration tests. |
| **Required test** | Windows integration tests on Windows 10/11 x64: AppContainer profile creation and reuse; sandboxed process execution; filesystem isolation (writes outside box denied); interactive user denied access to box state; Job Object process/memory/CPU/timeout limits; process mitigations; cross-box isolation; reset/purge safety; reparse-point rejection. |
| **Acceptance criterion** | Each test reports `BLOCKED`, `ALLOWED`, or `ERROR` based on an observed result. A crash is never counted as proof of blocking. Tests that cannot run in the environment are reported `NOT TESTED — reason`. Gate 2 does not require Gate 3 tests to pass, but the Broker architecture must not prevent them. |

---

### H3 — `plan_box_acls()` grants owner SID full access (prototyping placeholder)

| Field | Value |
|---|---|
| **Source location** | `crates/cfss-runner/src/win.rs` — `plan_box_acls()` (line 627), line 633 `let owner = format!("(A;OICI;FA;;;{owner_sid})");` |
| **Broker component** | `cfss-broker` (provides Broker SID), `cfss-runner` (applies ACLs using Broker-authorized identity) |
| **Planned remediation** | Change `apply_acls()` / `plan_box_acls()` signature to accept `broker_sid` instead of `owner_sid`. The DACL for box root and `state`/`work`/`tmp`/`in` contains only: Broker service SID (Full Control) and per-box AppContainer SID (appropriate rights per `filesystem.allow`). Interactive user receives no ACE. `WRITE_DAC` and `WRITE_OWNER` denied to non-Broker identities. |
| **Required test** | Unit test in `cfss-runner` verifying `plan_box_acls()` output contains Broker SID (not interactive user SID) and that no `FA` ACE exists for the owner SID. Windows integration test verifying `ERROR_ACCESS_DENIED` for same-user process on box dirs. |
| **Acceptance criterion** | `ensure_broker_backed_acl()` not removed until this is verified. `plan_box_acls()` must never produce an ACE granting the interactive user Full Access to protected box state. |

---

### H4 — Policy hash is recorded but not re-asserted before every run in the Broker model

| Field | Value |
|---|---|
| **Source location** | `crates/cfss-runner/src/win.rs` — `verify_or_record_policy_hash()` (line 162), `remove_policy_hash()` (line 197), `run()` (line 816) |
| **Broker component** | `cfss-broker` (owns `meta\<box_id>.json` authoritative record), `cfss-core` (`Policy::hash()`) |
| **Planned remediation** | Implement Broker-owned box metadata record `meta\<box_id>.json` containing: box ID, policy SHA-256, creation timestamp, last-asserted timestamp, owning user SID. Before every `CreateOrRunBox`, Broker verifies requested policy hash matches `meta\<box_id>.json`. On mismatch, refuse execution and record audit event. Unexpected policy changes fail closed and produce auditable error. Never silently update a policy hash after detecting an unexpected change. |
| **Required test** | Unit test: Broker re-assertion refuses when requested hash differs from stored metadata. Integration test: running with a changed policy on an existing box returns an error and logs an audit event. |
| **Acceptance criterion** | Policy hash mismatch → execution refused, audit event recorded, no silent hash update. Box metadata stored outside the box directory (in `Meta\`). |

---

### H5 — `cfss run` copies target executable without integrity/authenticity validation

| Field | Value |
|---|---|
| **Source location** | `crates/cfss-cli/src/main.rs` — `Cmd::Run` arm (line 84); `crates/cfss-runner/src/win.rs` — `run()` copy (line 827) |
| **Broker component** | `cfss-broker` (secure input staging), `cfss-ipc` (staging protocol), `cfss-client` (staging client) |
| **Planned remediation** | Replace client-supplied arbitrary path execution with Broker-controlled staging: `StageInput` operation streams file content into a Broker-owned `Staging\` location using exclusive creation (`create_new(true)`), reparse-point validation, and content hashing. Execution request references a Broker-owned staging handle/token, not an arbitrary client path. Runner receives only a validated, Broker-staged file. |
| **Required test** | Unit test: `StageInput` rejects a path containing `..`, `:`, NUL, or reparse points. Integration test: client cannot cause execution of an arbitrary host path; only Broker-staged content executes. |
| **Acceptance criterion** | No arbitrary client filesystem path ever reaches a privileged filesystem operation. Staging uses exclusive creation and handle-based validation. Execution request references Broker-owned object only. |

---

### H6 — No maximum IPC message size, timeouts, or message validation

| Field | Value |
|---|---|
| **Source location** | `docs/BROKER-DESIGN.md` Section 5 (design only; no code) |
| **Broker component** | `cfss-ipc` (protocol framing, validation, limits) |
| **Planned remediation** | Implement `cfss-ipc` crate with: length-prefixed framing, protocol version field, message type, request ID, strict schema (unknown fields rejected), maximum message size 64 KiB, bounded parsing, request timeouts, invalid UTF-8/malformed payload rejection, unknown message rejection, structured error responses. No deserialization of arbitrary untrusted input into privileged internal structures. |
| **Required test** | Unit tests: oversized message (>64 KiB) rejected; invalid version rejected; unknown field rejected; malformed JSON/binary rejected; invalid UTF-8 rejected; timeout enforced. |
| **Acceptance criterion** | Every message is framed, versioned, size-bounded, and schema-validated before any business logic runs. No unchecked deserialization. |

---

### H7 — No client identity verification, impersonation reversion, or AppContainer rejection at the pipe

| Field | Value |
|---|---|
| **Source location** | `docs/BROKER-DESIGN.md` Section 4 (design only; no code) |
| **Broker component** | `cfss-broker` (Named Pipe server, client authentication) |
| **Planned remediation** | Implement Named Pipe `\\.\pipe\CFSSBroker` with restrictive SDDL (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`). On every connection: `GetNamedPipeClientProcessId`, `ImpersonateNamedPipeClient`, read `TokenUser`, `TokenIntegrityLevel`, `TokenIsAppContainer`; immediately reject AppContainer or Low-IL callers; `RevertToSelf` on every success and error path. Verify client user SID owns/authorizes the referenced box. No impersonation state leaks across requests. |
| **Required test** | Unit test: impersonation reverted after successful authentication. Unit test: AppContainer client rejected at pipe. Unit test: Low-IL client rejected at pipe. Integration test: remote client rejected (`PIPE_REJECT_REMOTE_CLIENTS`). |
| **Acceptance criterion** | `RevertToSelf` called on every path (success and error). AppContainer and Low-IL clients cannot connect or perform operations. Remote clients rejected at pipe creation. |

---

## 3. Medium Findings Referenced for Context

The following Medium findings (M1–M7 from Gate 1) are **not** blocking for Gate 2 implementation but are tracked for future remediation:

| Finding | Source | Gate 2 relevance |
|---|---|---|
| M1 | `win.rs::safe_remove_tree_no_reparse()` — `read_dir` TOCTOU window | Broker should use handle-based directory enumeration where security-sensitive; tracked for `cfss-runner` hardening post-Gate 2 |
| M2 | `win.rs::current_user_sid_string()` — buffer handling | Not directly Broker-related; tracked for `cfss-runner` hardening |
| M3 | `win.rs::env_block()` — full env inheritance | Tracked for Runner sandbox hardening; not in Gate 2 scope |
| M4 | `win.rs::run()` — source `.exe` not reparse-checked | Addressed indirectly by Broker secure staging (H5) |
| M5 | `win.rs::apply_acls()` — `create_dir_all` before DACL | Addressed by Broker-owned storage initialization with explicit security descriptors |
| M6 | `win.rs::set_dacl()` — path-based `SetNamedSecurityInfoW` | Broker initializes storage with handle-based ACLs; tracked for Runner hardening |
| M7 | `boxes.rs::BoxId::parse()` — no registry check | Addressed by Broker-owned `meta\<box_id>.json` registry validation (H4) |

---

## 4. Architectural Conflicts and Decisions

### Conflict 1: Storage root discrepancy

**Issue:** Existing CLI uses `%LOCALAPPDATA%\CFSS\Boxes` (user-writable). BROKER-DESIGN.md specifies `%ProgramData%\CFSS\Boxes` (Broker-owned, system-wide).

**Decision:** Gate 2 adopts `%ProgramData%\CFSS\` as the canonical Broker-owned root, with subdirectories `Boxes`, `Meta`, `Locks`, `Audit`, `Staging`. This resolves the discrepancy in favor of the Broker design. The CLI (`cfss`) is updated to point to the Broker-managed root via IPC, not to manage storage directly. Migration from a `%LOCALAPPDATA%` layout is explicit and safe (never automatic import without validation).

### Conflict 2: `owner_sid` vs Broker SID in ACLs

**Issue:** `plan_box_acls()` currently grants the interactive user Full Access.

**Decision:** Gate 2 changes `apply_acls()` / `plan_box_acls()` to accept the Broker service SID. The interactive user receives no ACE on protected box directories. This is required before `ensure_broker_backed_acl()` can be removed.

### Conflict 3: Named Pipe name

**Issue:** BROKER-DESIGN.md specifies `\\.\pipe\cfss-broker-v1`. Gate 2 requirements suggest `\\.\pipe\CFSSBroker`.

**Decision:** Use `\\.\pipe\CFSSBroker` (narrow, service-aligned). Documented in `docs/BROKER-IPC-PROTOCOL.md`. Pipe name is a constant, never client-supplied.

---

## 5. Sign-Off

This traceability table connects all Critical (C1) and High (H1–H7) findings from Gate 1 to planned Gate 2 remediation. No implementation code shall be written for a finding until its row above is reviewed.

**Reviewer:** Lead (senior Windows security engineer)  
**Status:** Ready for implementation  
**Next step:** Commit 1 — Final Broker architecture and threat-model decisions (this table), then proceed to `cfss-ipc` implementation.

---

## 6. Gate 2.1 Evidence (2026-12-27)

"Wine" results are **not** Windows evidence. No test has run on Windows.

| Finding / item | Fix (commit subject) | Test(s) | Windows |
|---|---|---|---|
| Build: workspace did not compile for Windows | `#G2.1-00` | cross `cargo check` | NOT TESTED |
| H7: real token inspection | `#G2.1-01` | `identity_reports_the_real_pid_sid_integrity_and_app_container`, `low_integrity_token_is_read_and_refused`, `token_query_fails_without_query_access` | NOT TESTED |
| H7: authorization | `#G2.1-02` | `broker_refuses_a_client_outside_the_authorized_principal`, `policy_tests::*`, `anonymous_client_is_refused` | NOT TESTED |
| H7: AppContainer rejection | `#G2.1-02` | unit policy test only; no real AppContainer client | NOT TESTED |
| H7: revert on all paths | `#G2.1-01` | `identity_is_reverted_after_a_refusal`, `impersonation_of_an_unconnected_pipe_fails`, `open_thread_token_fails_without_impersonation` | NOT TESTED |
| Pipe DACL, squatting | `#G2.1-03`, `#G2.1-04` | `descriptor_denies_network_and_limits_the_client`, `dacl_refuses_a_user_without_an_entry`, `client_access_cannot_create_instances_or_use_generic_write`, `a_taken_name_cannot_be_bound_again`, `client_refuses_a_pipe_with_the_wrong_owner`, `mandatory_label_blocks_a_low_integrity_open`, `broker_refuses_low_integrity_even_if_the_pipe_admits_it` | NOT TESTED |
| H7: remote rejection | `#G2.1-03` | `remote_connection_is_rejected` (`#[ignore]`) | NOT TESTED |
| H6: limits and validation | `#G2.1-05` | `cfss-ipc` tests; `oversized_truncated_and_invalid_messages_are_refused` | NOT TESTED |
| H6: timeouts, STOP, disconnect, handles | `#G2.1-04` | `a_silent_client_is_dropped_after_the_timeout`, `stop_cancels_a_pending_connect`, `stop_cancels_a_pending_read`, `client_disconnects_do_not_break_the_server`, `serving_requests_does_not_leak_handles` | NOT TESTED |
| Service identity, group lookup, SCM lifecycle | `#G2.1-03`, `#G2.1-04` | only `production_configuration_fails_closed_outside_the_service` | NOT TESTED |

C1 and H2-H5 are unchanged. `ensure_broker_backed_acl()` is untouched.


## 7. Gate 2.1 cleanup review (2026-12-27)

The follow-up cleanup found an additional authentication edge case: `IsTokenRestricted`
only reports a token with a restricting-SID list. It does not reliably represent
all filtered tokens (for example, tokens with disabled privileges/groups). The
Broker now queries `TokenHasRestrictions` and rejects any token for which Windows
reports that it has ever been filtered. A Windows test creates a token with
`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` and verifies that this case is
rejected even when `IsTokenRestricted` is false.

The listener configuration is validated before kernel objects are created: it
must use the local `\\.\pipe\` namespace, contain a safe single pipe name,
use 1–4 instances, and specify an I/O timeout between 1 ms and 300 seconds.
The generic overlapped-I/O helper only treats `ERROR_PIPE_CONNECTED` as success
for `ConnectNamedPipe`. The client pipe is also opened with `FILE_FLAG_OVERLAPPED`
and uses five-second bounded write/read operations; this new client path still
requires Windows runtime validation.

These are source-level changes plus added tests. The current environment has no
Rust toolchain or Windows host; no Cargo, Windows integration, SCM, or runtime
security test is claimed for this cleanup pass. Gate 2.1 remains **NOT PASSED**
until the Windows validation matrix is executed and reviewed.

## 8. Owner Windows run and targeted remediation (2026-12-27)

Executed by the project owner on their Windows machine, on the source **before**
the changes in the second table. For the non-ignored tests listed in section 6
that exist in that source, and for the two ignored tests, this supersedes
"NOT TESTED". It is not evidence for SCM lifecycle or a real AppContainer client.

| Command (project owner, own Windows machine) | Result |
|---|---|
| `cargo fmt --all -- --check` | PASS |
| `cargo check --workspace --all-targets` | PASS |
| `cargo test --workspace` (initial workspace run) | 92 passed, 0 failed, 2 ignored |
| `cargo test -p cfss-broker remote_connection_is_rejected -- --ignored --nocapture` | PASS |
| `cargo test -p cfss-runner purge_box_refuses_reparse_point_junction -- --ignored --nocapture` | PASS |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| `git diff --check` | PASS (line-ending warnings only) |

| Remediation item | Tests added | Windows |
|---|---|---|
| Cancellation results checked; buffers held until completion (broker) | `a_read_times_out_and_the_pipe_stays_usable`, `a_write_to_a_peer_that_does_not_read_times_out`, `stop_interrupts_a_pending_read_and_a_pending_write`, `a_disconnect_ends_a_pending_read`, `completion_before_cancellation_is_handled`, `cancellation_results_are_classified`, `repeated_timeouts_do_not_leak_handles` | NOT TESTED |
| Same (client) | `a_read_times_out_and_the_pipe_stays_usable`, `a_write_to_a_peer_that_does_not_read_times_out`, `a_disconnect_ends_a_pending_read`, `completion_before_cancellation_is_reported`, `cancellation_errors_keep_the_original_reason`, `repeated_timeouts_do_not_leak_handles` | NOT TESTED |
| Post-response drain ignored STOP while data kept arriving | `drain_reads_nothing_once_stop_is_requested` | NOT TESTED |
| RUNNING could be reported after STOP_PENDING | `running_is_refused_once_stop_has_begun`, `a_stop_during_the_running_report_is_sent_after_it`, `a_failed_stop_report_still_blocks_running` | NOT TESTED (SCM) |
| Listener configuration | `pipe_names_are_validated`, `instance_count_boundaries_are_validated`, `timeout_boundaries_are_validated`, `pipe_connected_is_success_for_connect_only` | NOT TESTED |

C1 and H2-H5 are unchanged. H6 and H7 are not closed. Gate 2.1 is **NOT PASSED**.
