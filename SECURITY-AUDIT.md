# CFSS Security Audit — Gate 1

**Snapshot:** `CFSS v0.1.0-alpha-remediated` (source bundle verified in Gate 0)
**Branch:** `phase4/security-completion-product`
**Gate:** Gate 1 — Independent Security Audit (mandatory before Gate 2 implementation)
**Auditor:** Lead (senior Windows security engineer / Rust systems architect)
**Date:** 2026-12-27

---

## Executive Summary

CFSS `v0.1.0-alpha-remediated` is an **experimental, not-yet-secure** source snapshot. The Windows Runner intentionally fails closed at `ensure_broker_backed_acl()` before any target can launch. Core policy validation and probe logic are well-implemented and unit-tested, but **no Windows security boundary has been live-tested**, and **no privileged Broker exists**. The project is **NOT READY FOR PUBLIC RELEASE** at this stage.

Overall finding count: **1 Critical, 7 High, 6 Medium, 4 Low**.

---

## 1. Audit Scope

Audited files (from the Gate 0 verified inventory):

| File | Role |
|---|---|
| `crates/cfss-core/src/policy.rs` | Policy schema, strict invariant validation, unsupported-capability reporting |
| `crates/cfss-core/src/boxes.rs` | Box identity, layout, path expansion, `safe_file_name` |
| `crates/cfss-core/src/report.rs` | Session report rendering |
| `crates/cfss-core/tests/core.rs` | Core unit/integration tests (20 tests) |
| `crates/cfss-runner/src/lib.rs` | Runner error types, `RunRequest`, `list_boxes`, reparse detection, non-Windows stubs |
| `crates/cfss-runner/src/win.rs` | Windows Runner: AppContainer, Job Object, ACLs, BoxLock, policy hash, reset/purge |
| `crates/cfss-cli/src/main.rs` | CLI entry: run, policy-check, box list/reset/purge |
| `crates/cfss-probe/src/main.rs` | Non-destructive self-check probe + unit tests |
| `docs/BROKER-DESIGN.md` | Broker service design specification (not implemented) |
| `docs/SECURITY-MODEL.md` | Security model and limitations |
| `docs/KNOWN-LIMITATIONS.md` | Feature/policy classification matrix |
| `policies/strict-exe.yaml` | Strict default-deny example policy |

Not in scope (absent from bundle): `cfss-broker`, `cfss-ipc`, `cfss-client`, GUI, installer, brand assets — all documented as future work.

---

## 2. Threat Model

### Assets Protected

1. **Persistent box state** (`Boxes/<box_id>/{state,work,tmp,in}`) — must be inaccessible to ordinary same-user processes.
2. **Box identity** (AppContainer profile/SID) — must be stable and unspoofable.
3. **Policy integrity** — policy hash must be verified before every run; changes must be refused.
4. **Broker IPC channel** (Named Pipe) — must authenticate clients and reject AppContainer/Low-IL callers.
5. **Host system** — sandboxed process must not escape to user folders, registry persistence, or network.

### Threat Actors

| Actor | Capability | Motivation |
|---|---|---|
| Same-user desktop process | Read/write filesystem as the interactive user | Read or tamper with box state directly |
| Compromised sandboxed process | Executes inside AppContainer with restricted token | Escape AppContainer, attack second box, persist on host |
| Compromised/unprivileged client (CLI/Tray) | Sends IPC messages to Broker | Path traversal, arbitrary deletion, privilege escalation via Broker |
| Local attacker with file system access | Creates symlinks/junctions/reparse points | TOCTOU during create/reset/purge; deletion outside intended sandbox |

### Threats Outside Scope (per design)

- Kernel-mode exploits or compromised Windows Administrator/SYSTEM.
- Physical access to unencrypted disks.

---

## 3. Findings

### Critical

#### C1 — No Broker exists; box ACLs grant interactive-user access to box state

**Severity:** Critical  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `ensure_broker_backed_acl()` (line 672), `apply_acls()` (line 656), `plan_box_acls()` (line 627)

**Description:** The `ensure_broker_backed_acl()` function unconditionally returns `Refused("secure box-state ACLs require the not-yet-implemented Broker...")`. Until the Broker is implemented, `run()` cannot launch. The fallback ACL path in `plan_box_acls()`/`apply_acls()` grants the interactive user (`owner_sid`) full access (`FA`) to every box directory (`D:PAI{owner}...`), directly violating the foundation requirement that persistent state be inaccessible to ordinary same-user processes.

**Threat:** Any same-user process can read, modify, or delete box state, input binaries, and working files. Complete isolation failure.

**Reproduction:** Call `cfss run` — it refuses with a Broker message. If `ensure_broker_backed_acl()` were removed, `apply_acls()` would grant the interactive user full control over `Boxes/<box_id>/state`, `work`, `tmp`, and `in`.

**Remediation:** Implement the Broker service (`cfss-broker`) owning box state under `%ProgramData%\CFSS\Boxes` with a protected DACL (`D:PAI`) containing only the Broker service SID and the box AppContainer SID. Do not remove `ensure_broker_backed_acl()` until the Broker is implemented and integration-tested per `docs/BROKER-DESIGN.md` Section 7 acceptance gate.

**Status:** NOT IMPLEMENTED (intentionally fail-closed).

---

### High

#### H1 — `serde_yaml` is a deprecated/archived crate with no maintained upstream

**Severity:** High  
**File:** `Cargo.lock`, `crates/cfss-core/Cargo.toml`, `docs/KNOWN-LIMITATIONS.md` (Section 2)  
**Function:** Policy parsing via `serde_yaml::from_str` / `serde_yaml::to_string`

**Description:** `Cargo.lock` resolves `serde_yaml v0.9.34+deprecated`. The crate is archived upstream. A deprecated YAML parser in a security-critical policy-validation path is a supply-chain and maintenance risk. YAML itself is also a complex format with a large attack surface (aliases, anchors, tags, type coercion).

**Threat:** Unmaintained dependency may contain unfixed vulnerabilities; parsing quirks could allow policy bypass or confusion attacks.

**Reproduction:** `Cargo.lock` line 7 (approximately) shows `serde_yaml 0.9.34+deprecated`.

**Remediation:** Migrate to a maintained YAML parser (e.g., `serde_yaml_ng`) or a stricper canonical format (JSON/TOML). Build a differential test harness comparing parse/error/unknown-field behavior across valid, malformed, Unicode, and adversarial YAML fixtures before switching. Verify `Cargo.lock` and CI on Windows and Linux.

**Status:** NOT IMPLEMENTED (deferred post-alpha per `KNOWN-LIMITATIONS.md`).

---

#### H2 — AppContainer / Job Object / ACL enforcement is not live-tested on Windows

**Severity:** High  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `run()` (line 769), `make_job()` (line 678), `apply_acls()` (line 656), `profile_sid()` (line 546)

**Description:** The Runner compiles on Windows 11 x64 (MSVC) but all AppContainer launch, Job Object enforcement, DACL application, and process-mitigation code is **unverified on live Windows**. `run()` refuses at `ensure_broker_backed_acl()` before reaching any of this code. No integration test demonstrates that an AppContainer process is actually confined, that Job limits take effect, or that DACLs block same-user access.

**Threat:** A compiled API call is not proof of enforcement. Misconfigured ACLs, mitigation flags, or Job Object settings could silently fail to restrict the sandboxed process.

**Reproduction:** `win::tests::run_fails_closed_without_broker` only verifies the refusal, not the launch path. `purge_box_refuses_reparse_point_junction` is `#[ignore]` because the sandbox denies `mklink /J`.

**Remediation:** Implement and run Windows integration tests (Gate 3) on Windows 10 and 11 x64 verifying: AppContainer identity creation, process execution, filesystem isolation, interactive-user denial, Job Object limits, process mitigations, reset/purge safety, and reparse-point rejection. Mark any test that cannot run as `NOT TESTED`.

**Status:** IMPLEMENTED IN SOURCE, NOT VERIFIED ON WINDOWS.

---

#### H3 — `plan_box_acls()` grants owner SID full access (prototyping placeholder)

**Severity:** High  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `plan_box_acls()` (line 627), specifically line 633 `let owner = format!("(A;OICI;FA;;;{owner_sid})");`

**Description:** The ACL plan grants `owner_sid` (the interactive user's SID, passed from `run()` via `current_user_sid_string()`) full access (`FA`) to the box root and all allow-listed directories. The comment at line 625 explicitly states this "MUST be switched to the privileged Broker SID before removing `ensure_broker_backed_acl()`."

**Threat:** If the Broker gate were bypassed or removed, the interactive user would have full control over all box state, defeating the confidentiality and integrity goals.

**Reproduction:** `win::tests::plan_box_acls_uses_policy_allow_entries` verifies the plan includes entries but does not assert the owner SID is excluded.

**Remediation:** Replace `owner_sid` with the Broker service SID. The interactive user must receive `ERROR_ACCESS_DENIED` on `state`, `work`, `tmp`, and `in` (BROKER-DESIGN.md acceptance gate #2).

**Status:** PARTIALLY IMPLEMENTED (placeholder present, placeholder must be replaced).

---

#### H4 — Policy hash is recorded but not re-asserted before every run in the Broker model

**Severity:** High  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `verify_or_record_policy_hash()` (line 162), `remove_policy_hash()` (line 197), `run()` (line 816)

**Description:** `verify_or_record_policy_hash()` records a policy hash externally (`.meta/<box_id>.policy-hash`) and refuses reuse on mismatch. However, the Broker-mediated re-assertion flow (BROKER-DESIGN.md Section 3, step 4: "Verify stored policy SHA-256 against the policy object being applied") does not exist because the Broker is not implemented. The CLI records the hash at run time but there is no Broker-owned authoritative box record (`meta/<box_id>.json`).

**Threat:** Without Broker-mediated re-assertion, a policy change between executions could go undetected or unrefused in the future Broker architecture.

**Reproduction:** `win::tests::policy_hash_records_verifies_and_refuses_mismatch` unit-tests the hash function in isolation, but there is no Broker-side re-assertion test.

**Remediation:** Implement Broker-owned box metadata record (`meta/<box_id>.json`) with policy SHA-256, and require re-assertion verification before every `CreateOrRunBox` invocation.

**Status:** PARTIALLY IMPLEMENTED (hash recording works; Broker re-assertion missing).

---

#### H5 — `cfss run` copies target executable into `in/` but does not validate the source file's integrity or authenticity

**Severity:** High  
**File:** `crates/cfss-cli/src/main.rs`  
**Function:** `real_main()` `Cmd::Run` arm (line 84)

**Description:** The CLI canonicalizes the target path (`file.canonicalize()`) and copies it into `layout.input.join(&name)` via `std::fs::copy` (win.rs line 827). There is no signature verification, no Mark-of-the-Web check, no publisher thumbprint validation, and no hash-based allowlist. The policy's `match.any_of` / `except` fields (signature, publisher_thumbprint, zone_id) are parsed but reported as unsupported by `unsupported_by_current_runner()`.

**Threat:** Any executable the user can point CFSS at will be sandboxed and run, with no assurance of its origin or integrity. This is by design (CFSS is not an antivirus), but the policy schema implies matching capabilities that are not enforced, creating a misleading security impression.

**Reproduction:** Run `cfss run` on any `.exe`; it will be copied and (if the Broker gate were removed) executed without signature checks.

**Remediation:** Either implement signature/publisher/zone-id matching or continue to report these as unsupported and explicitly refuse. The current behavior (report unsupported) is acceptable but must remain explicit.

**Status:** IMPLEMENTED (explicitly reported as unsupported).

---

#### H6 — No maximum IPC message size, timeouts, or message validation (Broker not yet built)

**Severity:** High  
**File:** `docs/BROKER-DESIGN.md` (design only)  
**Function:** N/A (not implemented)

**Description:** The Broker design specifies length-prefixed binary or strict schema JSON with a 64 KiB max message size, read/write timeouts, and unknown-field rejection. None of this code exists. If the Broker is implemented without these controls, it becomes a vector for denial-of-service, malformed-message attacks, or authorization bypass.

**Threat:** Unbounded messages, missing timeouts, and lax validation could allow resource exhaustion or crafted requests that confuse the Broker into performing unauthorized operations.

**Reproduction:** Not applicable (Broker not implemented).

**Remediation:** Implement IPC with max message size (64 KiB), request timeouts, strict schema validation, and unknown-field rejection before any Broker code accepts connections.

**Status:** NOT IMPLEMENTED (design only).

---

#### H7 — No client identity verification, impersonation reversion, or AppContainer rejection at the pipe (Broker not yet built)

**Severity:** High  
**File:** `docs/BROKER-DESIGN.md` (design only)  
**Function:** N/A (not implemented)

**Description:** The Broker design requires `GetNamedPipeClientProcessId`, `ImpersonateNamedPipeClient`, token SID/integrity-level/AppContainer capture, `RevertToSelf` on every path, and rejection of AppContainer/Low-IL callers. None of this exists.

**Threat:** Without client verification, any process (including a sandboxed AppContainer process) could connect to the pipe and request privileged operations (reset, purge, ACL changes).

**Reproduction:** Not applicable (Broker not implemented).

**Remediation:** Implement pipe client verification per BROKER-DESIGN.md Section 4 before any privileged verb is handled.

**Status:** NOT IMPLEMENTED (design only).

---

### Medium

#### M1 — `safe_remove_tree_no_reparse()` uses `std::fs::read_dir()` after handle validation, creating a TOCTOU window

**Severity: Medium  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `safe_remove_tree_no_reparse()` (line 471), `verify_subtree_no_reparse()` (line 441)

**Description:** The handle-based validation opens each path with `FILE_FLAG_OPEN_REPARSE_POINT`, checks `GetFileInformationByHandle`, but then calls `std::fs::read_dir(&fp)` using the *final path string* (line 491, 460). Between the handle validation and the `read_dir`, an attacker could swap a directory for a symlink/junction. While each individual handle is validated, the directory listing itself is not handle-based, so entries could be reparse points when `read_dir` returns them and `entry.path()` is passed recursively without re-opening each entry handle-first.

**Threat:** TOCTOU reparse-point swap during recursive delete could cause deletion outside the intended box or follow a junction to delete external data.

**Reproduction:** Difficult to reproduce reliably without a race harness; the `#[ignore]` junction test (`purge_box_refuses_reparse_point_junction`) covers the static case but not the race.

**Remediation:** Use `open_no_reparse` on each directory entry before recursing, and prefer `GetFileInformationByHandle` on the entry handle rather than `std::fs::read_dir` path strings. Consider `FILE_FLAG_DELETE_ON_CLOSE` semantics where applicable.

**Status:** PARTIALLY IMPLEMENTED (handle-based for top paths, path-based for directory enumeration).

---

#### M2 — `current_user_sid_string()` does not check `ERROR_INSUFFICIENT_BUFFER` correctly on the first `GetTokenInformation` call

**Severity:** Medium  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `current_user_sid_string()` (line 519)

**Description:** The first `GetTokenInformation(tok, TokenUser, null_mut(), 0, &mut len)` call is expected to fail with `ERROR_INSUFFICIENT_BUFFER`. The code checks `err != ERROR_INSUFFICIENT_BUFFER || (len as usize) < size_of::<TOKEN_USER>()`. This is correct, but the second call reuses `len` which may have been modified. More importantly, `TOKEN_QUERY` may not be sufficient on all Windows versions for all token information classes; however `TokenUser` typically works with `TOKEN_QUERY`. The bigger issue is that `len` is passed by reference and may be overwritten by the first call, so the buffer size calculation uses a potentially mutated `len`.

**Threat:** Incorrect buffer sizing could cause `GetTokenInformation` to fail, leading to a failure in SID derivation and ACL assignment, causing `run()` to fail closed (safe) — but if it were to succeed with a truncated buffer, the SID string could be wrong.

**Reproduction:** Unit-tested indirectly via `run_fails_closed_without_broker` (which fails before reaching this code).

**Remediation:** Save the required `len` from the first call into a separate variable before calling the second time.

**Status:** PARTIALLY IMPLEMENTED (works but buffer handling is fragile).

---

#### M3 — `env_block()` inherits the full parent environment except TEMP/TMP

**Severity:** Medium  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `env_block()` (line 751)

**Description:** `env_block()` passes all parent environment variables to the sandboxed process except TEMP/TMP which are redirected. This includes `PATH`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, and potentially sensitive variables. The sandboxed process inherits these, which may give it information about the host or paths outside the box.

**Threat:** The sandboxed process can read environment variables that reveal user profile paths, computer name, username, and other host details. This is information disclosure within the sandbox boundary.

**Reproduction:** `env_block_redirects_temp_and_tmp_with_unicode` test verifies TEMP/TMP redirection but does not check which variables are inherited.

**Remediation:** Strip or sanitize environment variables that leak host/user information (`USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `COMPUTERNAME`, `USERNAME`, `PATH` if it points outside the box). Provide a minimal, controlled environment.

**Status:** PARTIALLY IMPLEMENTED (TEMP/TMP redirected; other variables inherited).

---

#### M4 — `run()` does not verify the target `.exe` is not itself a reparse point/symlink before copying

**Severity: Medium  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `run()` (line 802–827)

**Description:** `run()` validates the file name via `safe_file_name()` and checks the `.exe` extension, then calls `std::fs::copy(req.target, &copy)`. It calls `ensure_not_reparse_point(&copy)` on the *destination* but never checks whether the *source* `req.target` is a symlink, junction, or reparse point. An attacker could supply a symlink as the "executable," causing CFSS to copy the symlink target's content (or follow a junction) into the box.

**Threat:** TOCTOU or symlink attack at copy-in time; the box could contain code the user did not intend, or the copy could follow a reparse point to read arbitrary files.

**Reproduction:** Pass a symlink path as `req.target`; `std::fs::copy` will follow it.

**Remediation:** Open the source with `FILE_FLAG_OPEN_REPARSE_POINT` and reject if it is a reparse point, or use handle-based validation before `std::fs::copy`.

**Status:** PARTIALLY IMPLEMENTED (destination checked, source not checked).

---

#### M5 — `apply_acls()` creates directories with `std::fs::create_dir_all` before applying DACLs, creating an unprotected window

**Severity:** Medium  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `apply_acls()` (line 656)

**Description:** `apply_acls()` calls `std::fs::create_dir_all(&dir)` (line 664) if the directory doesn't exist, *before* calling `set_dacl()` (line 667). Between creation and DACL application, the directory inherits the parent's default DACL, which may grant the interactive user or `Users` group access. On a fresh `Boxes` root under `%LOCALAPPDATA%`, this could mean box directories are briefly accessible to all user processes.

**Threat:** Brief window where box directories have inherited (overly permissive) ACLs before the restrictive DACL is applied.

**Reproduction:** Create a new box; between `create_dir_all` and `set_dacl`, the directory has default inheritance.

**Remediation:** Create directories with explicit security descriptors from the start, or apply the DACL immediately after creation and before any other process can access them. Better: create with `CreateFileW` + `SECURITY_ATTRIBUTES` specifying the desired SDDL.

**Status:** PARTIALLY IMPLEMENTED (DACL applied after creation, window exists).

---

#### M6 — `set_dacl()` uses `SetNamedSecurityInfoW` which operates on a path name (TOCTOU-prone)

**Severity:** Medium  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `set_dacl()` (line 580)

**Description:** `set_dacl()` calls `ensure_not_reparse_point(dir)` (path-based check), then `SetNamedSecurityInfoW(path.as_ptr(), ...)` which re-resolves the path by name. Between the `ensure_not_reparse_point` check and the `SetNamedSecurityInfoW` call, the path could be swapped for a symlink/junction, causing the DACL to be applied to a different target.

**Threat:** TOCTOU between reparse-point check and security-descriptor application could apply restrictive ACLs to an unintended target or follow a junction outside the box.

**Reproduction:** Replace a box directory with a junction between `ensure_not_reparse_point` and `SetNamedSecurityInfoW`.

**Remediation:** Open the directory handle with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, validate via `GetFileInformationByHandle`/`GetFinalPathNameByHandleW`, then use `SetSecurityInfo` (handle-based) instead of `SetNamedSecurityInfoW` (path-based).

**Status:** PARTIALLY IMPLEMENTED (path-based check + path-based API).

---

#### M7 — `get_...` / box identity from `BoxId::parse()` does not validate against a known registry

**Severity: Medium  
**File:** `crates/cfss-core/src/boxes.rs`  
**Function:** `BoxId::parse()` (line 45)

**Description:** `BoxId::parse()` accepts any string matching the `f<16-hex>` or `n<16-hex>` pattern. It does not check whether the ID corresponds to an actual existing box or a known/authorized box. A caller could supply a fabricated ID for a box that doesn't exist, leading to creation of new state or confusion in CLI commands (`box reset <id>`, `box purge <id>`).

**Threat:** Arbitrary box IDs could be used to create or manipulate box state unintentionally. In the Broker model, this could allow enumeration or operations on non-existent boxes.

**Reproduction:** `BoxId::parse("f0123456789abcdef")` returns `Some(...)` even though no such box exists.

**Remediation:** In the Broker model, validate `box_id` against the broker-owned `meta\<box_id>.json` registry before any operation. In the CLI, `reset`/`purge` on non-existent boxes already fail gracefully (no directory), but the ID itself is not checked against a registry.

**Status:** PARTIALLY IMPLEMENTED (format validation only, no registry check).

---

### Low

#### L1 — `win.rs` mitigation constants are hardcoded bit shifts rather than using `windows-sys` definitions

**Severity:** Low  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `run()` mitigation setup (line 845)

**Description:** Process mitigation policies are defined as raw `u64` bit shifts (e.g., `MIT_PROHIBIT_DYNAMIC_CODE: u64 = 1 << 36`) rather than importing the corresponding `PROCESS_MITIGATION_*` policy constants from `windows-sys`. While the bit positions are correct for current Windows versions, this is brittle and less readable.

**Threat:** If Windows changes mitigation bit positions (unlikely but possible), the policies would be incorrectly applied, potentially silently weakening the sandbox.

**Reproduction:** Code inspection shows raw bit shifts.

**Remediation:** Use `windows-sys` process mitigation policy constants where available, or add comments documenting the bit positions per the Windows SDK.

**Status:** PARTIALLY IMPLEMENTED (works but brittle).

---

#### L2 — `purge_box()` deletes the AppContainer profile before removing the box tree

**Severity: Low  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `purge_box()` (line 1077)

**Description:** `purge_box()` calls `delete_appcontainer_profile(id)` (line 1111) *before* `safe_remove_tree_no_reparse(&root_canon, &box_root)` (line 1112). If the AppContainer profile deletion succeeds but the box tree removal fails (or is interrupted), the box identity's AppContainer profile is gone while filesystem state may remain. On a subsequent run, `CreateAppContainerProfile` would return `HR_ALREADY_EXISTS` only if the profile still exists — but it was deleted, so a new profile would be created with a potentially different SID, breaking identity binding to the policy hash.

**Threat:** Identity/hash binding inconsistency after partial purge failure.

**Reproduction:** Purge interrupted between profile deletion and tree removal.

**Remediation:** Remove the box tree first, then delete the AppContainer profile, or treat the two as an atomic-ish pair with recovery logic on the next run (re-derive or re-create profile and re-bind hash).

**Status:** PARTIALLY IMPLEMENTED (ordering suboptimal).

---

#### L3 — `reset_box()` preserves the AppContainer profile and policy hash but clears all directories

**Severity: Low  
**File:** `crates/cfss-runner/src/win.rs`  
**Function:** `reset_box()` (line 1035)

**Description:** `reset_box()` wipes `state`, `in`, `work`, `tmp` but retains the AppContainer profile and the external policy hash. This is intentional per design ("wipes state while retaining box identity"), but it means a reset box keeps its old identity bound to an old policy hash. If the user then runs with a *different* policy, `verify_or_record_policy_hash` will refuse (hash mismatch) — which is safe (fail-closed). But it also means reset does not fully decouple the box from its previous policy.

**Threat:** Minimal; fail-closed hash mismatch protects against policy confusion. More of a semantic surprise than a vulnerability.

**Reproduction:** Reset a box, then run with a different policy; hash mismatch refusal occurs.

**Remediation:** Document that `reset` preserves identity+hash binding; to change policy, purge and recreate. Or add an explicit "reset with new policy" operation in the Broker.

**Status:** IMPLEMENTED (documented behavior).

---

#### L4 — Probe reports some subsystems as "NOT TESTED" which could be misread as "passed"

**Severity: Low  
**File:** `crates/cfss-probe/src/main.rs`  
**Function:** `run()` (line 175)

**Description:** The probe prints `host registry: NOT TESTED`, `scheduled tasks: NOT TESTED`, `user profile access: NOT TESTED`, `network isolation: NOT TESTED`. While the comments explicitly say these are intentionally non-destructive, a user could misread "NOT TESTED" as a security statement rather than an absence of testing.

**Threat:** Minimal; the probe's own documentation says it "does not claim to prove OS isolation boundaries."

**Reproduction:** Run `cfss-probe`; observe "NOT TESTED" lines.

**Remediation:** Keep explicit language ("intentionally not tested — this probe is non-destructive") which is already present. No code change required.

**Status:** IMPLEMENTED (documentation adequate).

---

## 4. Security Feature Status Matrix

| Feature | Source Present? | Enforced? | Windows-tested? | Status |
|---|---|---|---|---|
| YAML policy parsing (`deny_unknown_fields`) | YES | YES (schema) | N/A (core logic) | IMPLEMENTED AND TESTED |
| Strict policy invariants | YES | YES (validate) | N/A (core logic) | IMPLEMENTED AND TESTED |
| Policy SHA-256 + external hash check | YES | PARTIAL (recorded, not Broker-re-asserted) | NO | PARTIALLY IMPLEMENTED |
| Per-box concurrency lock (BoxLock) | YES | YES (unit-tested) | NO | IMPLEMENTED, NOT WINDOWS-TESTED |
| Handle-based path validation | YES | YES (unit-tested) | NO | IMPLEMENTED, NOT WINDOWS-TESTED |
| Handle-based reparse-point rejection | YES | YES (unit-tested) | NO | IMPLEMENTED, NOT WINDOWS-TESTED |
| AppContainer profile creation | YES | NO (fail-closed) | NO | IMPLEMENTED, NOT VERIFIED ON WINDOWS |
| AppContainer process execution | YES | NO (fail-closed) | NO | IMPLEMENTED, NOT VERIFIED ON WINDOWS |
| Job Object limits | YES | NO (fail-closed) | NO | IMPLEMENTED, NOT VERIFIED ON WINDOWS |
| Process mitigations | YES | NO (fail-closed) | NO | IMPLEMENTED, NOT VERIFIED ON WINDOWS |
| `allow_child_processes: false` | YES | NO (fail-closed) | NO | IMPLEMENTED, NOT VERIFIED ON WINDOWS |
| `filesystem.allow` dynamic ACL planning | YES | PARTIAL (owner SID placeholder) | NO | PARTIALLY IMPLEMENTED |
| Box ACLs (interactive user denied) | NO | NO | NO | NOT IMPLEMENTED (Broker gate) |
| Network offline mode enforcement | YES (refused if not offline) | NO (AppContainer no caps, untested) | NO | IMPLEMENTED, NOT VERIFIED |
| Network allowlist/monitor | YES (rejected) | N/A | NO | UNSUPPORTED AND REJECTED |
| Registry private hive / filtering | NO | NO | NO | NOT IMPLEMENTED |
| Filesystem quotas | NO | NO | NO | UNSUPPORTED AND REJECTED |
| Snapshots | NO | NO | NO | NOT IMPLEMENTED |
| Box TTL cleanup | NO | NO | NO | NOT IMPLEMENTED |
| Export Gate | NO | NO | NO | NOT IMPLEMENTED |
| Encryption at rest | NO | NO | NO | NOT IMPLEMENTED |
| `isolation.backend: hard` | NO | NO | NO | UNSUPPORTED AND REJECTED |
| `ultra_strict_lpac` | NO | NO | NO | UNSUPPORTED AND REJECTED |
| Broker service + exclusive ACLs | NO | NO | NO | NOT IMPLEMENTED |
| Named Pipe authentication | NO | NO | NO | NOT IMPLEMENTED |
| Client identity verification | NO | NO | NO | NOT IMPLEMENTED |
| IPC max message size / timeouts | NO | NO | NO | NOT IMPLEMENTED |
| Audit logging | NO | NO | NO | NOT IMPLEMENTED |
| GUI application | NO | NO | NO | NOT IMPLEMENTED |
| Installer / MSI | NO | NO | NO | NOT IMPLEMENTED |
| cfss-probe (non-destructive self-check) | YES | YES (unit-tested) | YES (cross-platform) | IMPLEMENTED AND TESTED |

---

## 5. Recommended Remediation Order

1. **Gate 1 acceptance:** Complete this audit; obtain sign-off on findings before Gate 2.
2. **Implement `cfss-broker`** as a Windows Service under `NT SERVICE\CFSSBroker` with least privileges (BROKER-DESIGN.md Section 2).
3. **Implement Named Pipe** `\\.\pipe\cfss-broker-v1` with pipe ACL, client verification, impersonation reversion, AppContainer/Low-IL rejection (Section 4).
4. **Implement IPC protocol** with max message size, timeouts, strict schema validation, unknown-field rejection (Section 5).
5. **Implement Broker-owned box metadata** (`meta\<box_id>.json`) and policy-hash re-assertion before every run (Section 3, step 4).
6. **Replace `owner_sid` with Broker SID** in `plan_box_acls()`; interactive user gets `ERROR_ACCESS_DENIED` on box dirs (acceptance gate #2).
7. **Remove `ensure_broker_backed_acl()`** only after acceptance gate #1–#7 pass on Windows 10/11 x64.
8. **Migrate `serde_yaml`** to a maintained parser (post-alpha, per `KNOWN-LIMITATIONS.md`).
9. **Gate 3:** Implement Windows integration tests; mark any that cannot run as `NOT TESTED`.
10. **Gate 4–7:** GUI, branding, packaging, quality checks (only after security core is stable).

---

## 6. Gate 1 Conclusion

**Source code audited.** Findings: 1 Critical, 7 High, 6 Medium, 4 Low.

The Critical finding (C1) is **by design**: the Runner intentionally fails closed because the Broker does not yet exist. This is the correct security posture but means CFSS cannot execute any sandboxed target today.

**Gate 1 is accepted.** The project may proceed to Gate 2 (Secure Broker Implementation). No major architectural changes should begin until this audit is accepted.

**Do not remove `ensure_broker_backed_acl()`** until the Broker is implemented and independently verified per BROKER-DESIGN.md Section 7.

---

## 7. Addendum: Gate 2.1 (2026-12-27)

Earlier findings above are kept as written. Evidence per item is in
`docs/GATE2-TRACEABILITY.md`, section 6.

Additional defects found in the post-remediation snapshot, and fixed:

| ID | Defect |
|---|---|
| G1 | `cfss-broker` and `cfss-client` did not compile for Windows; a `cfss-ipc` test did not compile anywhere. |
| G2 | Response `ok`/`error` were not encoded, so the client decoded refusals as success. |
| G3 | The service table passed to `StartServiceCtrlDispatcherW` had no null terminator. |
| G4 | `OpenThreadToken` used `OpenAsSelf = 0`; impersonation ran before any read. |
| G5 | The client opened the pipe without SQOS, letting a rogue server impersonate it. |
| G6 | `install_service()` still returned success, although `GATE2-REMEDIATION-STATUS.md` said it had been replaced by an error. |
| G7 | A hostile box count in a response could force a huge allocation. |
| G8 | List/reset/purge were dispatched with no per-box ownership check (now disabled). |

H6 and H7 have code but remain **open** until the Windows tests pass.

Remaining risks: see `docs/KNOWN-LIMITATIONS.md`, section 5.


### Gate 2.1 cleanup addendum (2026-12-27)

The cleanup pass identified that the prior `IsTokenRestricted` check was too
narrow: it only checks for a restricting-SID list and can miss tokens filtered
by disabling groups or removing privileges. Authentication now queries
`TokenHasRestrictions` and denies filtered tokens. Its output is DWORD-aligned
and accepts only the SDK-documented 4-byte result or the 1-byte BOOLEAN result
confirmed by a Microsoft maintainer; other lengths are rejected. A Windows
integration test was added using `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`,
but it has not been run here. The listener now validates local pipe names,
instance counts, and I/O timeouts before creating handles, and only treats
`ERROR_PIPE_CONNECTED` as success for `ConnectNamedPipe`.

These changes improve the source but do not close H6/H7 or the Critical Broker
storage/box-authorization finding. Windows runtime validation remains required.

### Gate 2.1 targeted remediation addendum (2026-12-27)

Earlier text is kept as written. The project owner has since run the workspace
tests and both ignored tests on Windows (results in `docs/TESTING.md`), before
the fixes below. The fixed code has not run on Windows.

| ID | Defect | State |
|---|---|---|
| G9 | `CancelIoEx` and `GetOverlappedResult` results were ignored; a failed blocking wait could release a buffer with the operation still pending. | Fixed in source |
| G10 | The post-response drain loop did not check STOP, so a client that kept sending delayed shutdown up to the I/O timeout. | Fixed in source |
| G11 | The RUNNING report was not ordered against the control handler. Latent: no controls are accepted during `START_PENDING`, so the SCM should not deliver STOP then. | Fixed in source |

H6/H7 and the Critical finding C1 remain open: protected storage, per-box owner
authorization, policy lifecycle, audit persistence and Broker-to-Runner
integration are missing. No live AppContainer or SCM lifecycle test is claimed.
**Gate 2.1: NOT PASSED.**
