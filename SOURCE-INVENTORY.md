# CFSS Source Inventory — Gate 0

**Snapshot:** `CFSS v0.1.0-alpha-remediated` (extracted from `CFSS-v0.1.0-alpha-remediated-source.zip`)
**Workspace:** `CFSS-v0.1.0-alpha-stage2-working/CFSS-v0.1.0-alpha-remediated-source/cfss/`
**Branch:** `phase4/security-completion-product`
**Gate:** Gate 0 — Source Intake and Verification (mandatory, complete)

---

## 1. Complete File Inventory

All 30 files were reconstructed from the `.txt`-style source bundle markers into the directory structure below. No files were invented, no modules recreated from documentation, and no implementations silently substituted.

### Root of the Rust workspace (`cfss/`)

| # | Relative path | Type | Purpose |
|---|---|---|---|
| 1 | `.github/workflows/ci.yml` | CI workflow | GitHub Actions: Windows + Linux CI (fmt, test, clippy, release build) |
| 2 | `.gitignore` | Config | Git ignore: `target/`, `Boxes/`, `*.log`, `.idea/`, `.vscode/` |
| 3 | `AGENTS.md` | Developer guidance | Project rules: fail-closed isolation, policy invariants, Win32 code location |
| 4 | `ARCHIVE` (none) | — | No archive directory present |
| 5 | `Cargo.lock` | Manifest lock | Workspace dependency lock (resolves `serde_yaml v0.9.34+deprecated`) |
| 6 | `Cargo.toml` | Workspace manifest | Workspace root; members: cfss-core, cfss-runner, cfss-cli, cfss-probe |
| 7 | `CHANGELOG.md` | Changelog | v0.1.0-alpha changelog including post-audit remediation notes |
| 8 | `CONTRIBUTING.md` | Contributor guide | Contribution rules and CI checks |
| 9 | `LICENSE` | License | MIT License (Copyright 2026 Salman Chrayti and CFSS contributors) |
| 10 | `README.md` | User documentation | Project README with security readiness notice and status table |
| 11 | `SECURITY.md` | Security policy | Vulnerability reporting guidance and security claims disclaimer |
| 12 | `SOURCE-INVENTORY.md` | **This file** | Gate 0 source inventory and verification deliverable |

### Policies (`cfss/policies/`)

| # | Relative path | Type | Purpose |
|---|---|---|---|
| 13 | `policies/strict-exe.yaml` | Policy file | Strict default-deny policy for untrusted executables |

### Documentation (`cfss/docs/`)

| # | Relative path | Type | Purpose |
|---|---|---|---|
| 14 | `docs/ARCHITECTURE.md` | Architecture doc | Workspace layout, Light execution sequence, box lifecycle hardening |
| 15 | `docs/BROKER-DESIGN.md` | Broker design spec | Broker service design (not implemented; acceptance gates listed) |
| 16 | `docs/CFSS-foundation-v0.1.docx` | Foundation spec | Authoritative foundation specification (Arabic) |
| 17 | `docs/KNOWN-LIMITATIONS.md` | Known limitations | Feature/policy classification matrix and serde_yaml dependency note |
| 18 | `docs/SECURITY-MODEL.md` | Security model | Intended boundary, verified limitations, fail-closed rule |
| 19 | `docs/TESTING.md` | Testing guide | Portable checks and Windows security validation requirements |

### Crate: cfss-core (`cfss/crates/cfss-core/`)

| # | Relative path | Type | Purpose |
|---|---|---|---|
| 20 | `crates/cfss-core/Cargo.toml` | Crate manifest | Dependencies: serde, serde_yaml, sha2, thiserror; dev-dep: tempfile |
| 21 | `crates/cfss-core/src/lib.rs` | Library root | Declares `boxes`, `policy`, `report` modules; public re-exports |
| 22 | `crates/cfss-core/src/boxes.rs` | Box identity/layout | `BoxId`, `BoxLayout`, `sha256_file`, `safe_file_name`, path expansion |
| 23 | `crates/cfss-core/src/policy.rs` | Policy schema+validation | `Policy`, strict invariants, `unsupported_by_current_runner()` |
| 24 | `crates/cfss-core/src/report.rs` | Session report | `SessionReport`, `list_files`, report rendering |
| 25 | `crates/cfss-core/tests/core.rs` | Core integration tests | 20 tests covering policy, box IDs, layout, filenames, reports |

### Crate: cfss-runner (`cfss/crates/cfss-runner/`)

| # | Relative path | Type | Purpose |
|---|---|---|---|
| 26 | `crates/cfss-runner/Cargo.toml` | Crate manifest | Depends on cfss-core, thiserror; windows-sys only on `cfg(windows)` |
| 27 | `crates/cfss-runner/src/lib.rs` | Runner library root | `RunRequest`, `RunnerError`, `list_boxes`, reparse detection, non-Windows stubs |
| 28 | `crates/cfss-runner/src/win.rs` | Windows Runner | AppContainer, Job Object, ACLs, BoxLock, policy hash, reset/purge, fail-closed gate |

### Crate: cfss-cli (`cfss/crates/cfss-cli/`)

| # | Relative path | Type | Purpose |
|---|---|---|---|
| 29 | `crates/cfss-cli/Cargo.toml` | Crate manifest | Depends on cfss-core, cfss-runner, clap |
| 30 | `crates/cfss-cli/src/main.rs` | CLI entry point | `run`, `policy-check`, `box list/reset/purge` subcommands |

### Crate: cfss-probe (`cfss/crates/cfss-probe/`)

| # | Relative path | Type | Purpose |
|---|---|---|---|
| 31 | `crates/cfss-probe/Cargo.toml` | Crate manifest | `publish = false`; no dependencies |
| 32 | `crates/cfss-probe/src/main.rs` | Probe executable | Non-destructive self-check; exclusive file creation tests |

**Total: 30 source + documentation files** (excluding `SOURCE-INVENTORY.md` itself which is a Gate 0 deliverable).

---

## 2. Missing-File Report

The following files/areas referenced by the Gate 0 checklist are **absent** from the supplied bundle. This is factual: they were never present, not accidentally omitted.

| Area | Expected path | Status | Notes |
|---|---|---|---|
| Broker crate | `crates/cfss-broker/` | **MISSING** | Not implemented; specified in `docs/BROKER-DESIGN.md` only |
| Broker IPC crate | `crates/cfss-ipc/` | **MISSING** | Not implemented; specified in `docs/BROKER-DESIGN.md` only |
| Broker client crate | `crates/cfss-client/` | **MISSING** | Not implemented; specified in `docs/BROKER-DESIGN.md` only |
| GUI application | `crates/cfss-gui/` (or equivalent) | **MISSING** | Intentionally deferred per `KNOWN-LIMITATIONS.md` |
| Windows service code | Any service implementation | **MISSING** | Not implemented; Broker not yet built |
| Named Pipe code | Any IPC/Named Pipe implementation | **MISSING** | Not implemented |
| Installer/packaging | Any MSI/Wix/Installer project | **MISSING** | Gate 6, not yet started |
| Brand assets | Any `.ico`, `.svg`, PNG branding | **MISSING** | Gate 5, not yet started |
| Security audit report | `SECURITY-AUDIT.md` | **MISSING** | To be produced as Gate 1 deliverable |
| Threat model document | `THREAT-MODEL.md` | **MISSING** | To be produced as Gate 1 deliverable |
| Security feature status matrix | Standalone matrix file | **MISSING** | Embedded in `KNOWN-LIMITATIONS.md` and `README.md` |

### Rust modules and tests — presence check

| Expected | Present? | File |
|---|---|---|
| `crates/cfss-core/src/` | YES | All submodules present: `boxes.rs`, `policy.rs`, `report.rs`, `lib.rs` |
| `crates/cfss-core/tests/` | YES | `core.rs` with 20 tests |
| `crates/cfss-runner/src/` | YES | `lib.rs`, `win.rs` (Windows-specific code present) |
| `crates/cfss-cli/src/` | YES | `main.rs` |
| `crates/cfss-probe/src/` | YES | `main.rs` |
| Root `Cargo.toml` | YES | Workspace manifest present |
| Root `Cargo.lock` | YES | Workspace lock present |
| `.github/workflows/` | YES | `ci.yml` present |
| Policies | YES | `policies/strict-exe.yaml` present |
| Security documentation | YES | `SECURITY.md`, `SECURITY-MODEL.md`, `KNOWN-LIMITATIONS.md` |

---

## 3. Source Integrity Report

### 3.1 Truncation / malformation check

Every file was read in full. No file section was found truncated, malformed, or empty. All Rust source files compile syntactically (verified by inspection; compilation requires Windows/MSVC for `cfss-runner`).

Key structural observations:
- `crates/cfss-core/src/lib.rs` — complete module declarations and re-exports (11 lines).
- `crates/cfss-core/src/boxes.rs` — complete `BoxId`, `BoxLayout`, `safe_file_name`, `sha256_file` (195 lines).
- `crates/cfss-core/src/policy.rs` — complete `Policy` schema with `deny_unknown_fields`, invariants, and `unsupported_by_current_runner()` (433 lines).
- `crates/cfss-core/src/report.rs` — complete `SessionReport` and `list_files` (61 lines).
- `crates/cfss-core/tests/core.rs` — complete with 20 tests (237 lines).
- `crates/cfss-runner/src/lib.rs` — complete non-Windows stubs and `list_boxes` (85 lines).
- `crates/cfss-runner/src/win.rs` — complete Windows implementation (1316 lines).
- `crates/cfss-cli/src/main.rs` — complete CLI (142 lines).
- `crates/cfss-probe/src/main.rs` — complete probe with unit tests (354 lines).
- `Cargo.lock` — complete lockfile (490 lines).

No empty source sections, no truncated function bodies, no missing closing braces, and no placeholder `todo!()`/`unimplemented!()` in security-critical paths were found.

### 3.2 Cargo manifest correspondence

| Crate | Manifest matches source tree? | Notes |
|---|---|---|
| `cfss` (workspace root) | YES | Members match the four crate directories present |
| `cfss-core` | YES | Declares `src/lib.rs`, `src/boxes.rs`, `src/policy.rs`, `src/report.rs`; tests dir present |
| `cfss-runner` | YES | Declares `src/lib.rs`, `src/win.rs` behind `cfg(windows)` |
| `cfss-cli` | YES | Declares `src/main.rs` |
| `cfss-probe` | YES | Declares `src/main.rs`; `publish = false` |

All `path =` dependencies in crate manifests resolve to the directories listed above. No manifest references a missing crate or path.

### 3.3 CI workflows and build scripts

| Item | Path | Status |
|---|---|---|
| CI workflow | `.github/workflows/ci.yml` | Present: Windows job (fmt, test, clippy, release) + Linux core job |
| Build scripts | None | No `build.rs` files present in any crate |
| Format config | None | No `rustfmt.toml` present |

### 3.4 Policies and security documentation

| Item | Path | Status |
|---|---|---|
| Strict policy | `policies/strict-exe.yaml` | Present; schema_version 1, default-deny, offline network |
| Security model | `docs/SECURITY-MODEL.md` | Present |
| Known limitations | `docs/KNOWN-LIMITATIONS.md` | Present with feature matrix |
| Broker design | `docs/BROKER-DESIGN.md` | Present (design only, not implemented) |
| Architecture | `docs/ARCHITECTURE.md` | Present |
| Testing guide | `docs/TESTING.md` | Present |
| Security policy | `SECURITY.md` | Present |

---

## 4. Duplicated-Path Check

No duplicated file paths were found in the reconstructed tree. Every marker path maps to exactly one physical file. The `.zip` archive is a redundant copy of the same extracted tree (not an additional distinct source).

---

## 5. Comparison Against Previous Remediation Report

The `CHANGELOG.md` documents the "Post-Audit Remediation" performed for `v0.1.0-alpha`. Comparing the changelog claims against the actual source:

| Changelog claim | Source evidence | Verified? |
|---|---|---|
| Runner fail-closed until Broker-mediated ACLs | `win.rs::ensure_broker_backed_acl()` returns `Refused` | YES |
| `${SESSION}`/`${BOX}` boundary enforcement | `boxes.rs::expand()` rejects traversal/ADS | YES |
| Overflow checks for memory/runtime | `policy.rs::validate()` RES-01 checks | YES |
| `box.id_strategy`/`persistence`/`export_gate`/`ttl_days` validation | `policy.rs::validate()` BoxCfg checks | YES |
| `unsupported_by_current_runner()` expanded | `policy.rs` lines 369–432 | YES |
| `FILE_ATTRIBUTE_REPARSE_POINT` checks across win.rs | `open_no_reparse`, `ensure_not_reparse_point`, `safe_remove_tree_no_reparse` | YES |
| `DeleteAppContainerProfile`, `QueryInformationJobObject`, `TerminateJobObject` return checks | `win.rs` lines 1117–1127, 997–1008 | YES |
| `GetTokenInformation` / `InitializeProcThreadAttributeList` buffer alignment | `win.rs` lines 527–539, 857–871 | YES |
| Empty/whitespace `--name` rejection | `cli/src/main.rs` lines 91–94 | YES |
| `cfss policy-check` Broker refusal notice | `cli/src/main.rs` lines 66–83 | YES |
| Probe hardened with `create_new(true)` | `probe/src/main.rs` `OpenOptions::create_new(true)` | YES |
| Probe bounded collision retries + ownership tracking | `probe/src/main.rs` `create_unique_probe_in`, `OwnedProbeFile` | YES |
| `std::fs::remove_dir_all` replaced with handle-based deletion | `win.rs::safe_remove_tree_no_reparse`, `dispose_open_handle` | YES |
| `list_boxes()` filters non-reparse valid IDs | `lib.rs::list_boxes` lines 64–85 | YES |
| External `BoxLock` + policy-hash recording | `win.rs` `BoxLock`, `verify_or_record_policy_hash` | YES |
| `CHILD_PROCESS_POLICY` wired when `allow_child_processes: false` | `win.rs` lines 897–909 | YES |
| `plan_box_acls()` from `policy.filesystem.allow` | `win.rs` lines 627–654 | YES |
| BROKER-DESIGN.md and KNOWN-LIMITATIONS.md added | Both docs present | YES |

All remediation claims are corroborated by the actual source. No claimed remediation is missing from the code.

---

## 6. Files Requiring Special Security Review

The following files contain security-critical logic and require focused review before any implementation work proceeds:

| File | Security-critical content | Review priority |
|---|---|---|
| `crates/cfss-runner/src/win.rs` | AppContainer profile creation, DACL application, BoxLock, policy-hash binding, handle-based deletion, Job Object, process mitigations, `ensure_broker_backed_acl()` fail-closed gate | **CRITICAL** |
| `crates/cfss-core/src/policy.rs` | Strict invariant validation, `unsupported_by_current_runner()`, policy hash computation | **CRITICAL** |
| `crates/cfss-core/src/boxes.rs` | Box identity derivation, path expansion, `safe_file_name`, traversal rejection | **HIGH** |
| `crates/cfss-core/tests/core.rs` | Core security tests; every new policy rule needs a test here | **HIGH** |
| `crates/cfss-probe/src/main.rs` | Exclusive file creation, ownership tracking, cleanup safety | **HIGH** |
| `crates/cfss-runner/src/lib.rs` | `list_boxes` reparse filtering, non-Windows stubs | **HIGH** |
| `crates/cfss-cli/src/main.rs` | CLI entry, policy loading, `--name` validation, fail-closed messaging | **MEDIUM** |
| `docs/BROKER-DESIGN.md` | Broker architecture to be implemented; must be reviewed before Gate 2 | **CRITICAL** |
| `docs/SECURITY-MODEL.md` | Security claims and limitations | **MEDIUM** |

---

## 7. Gate 0 Conclusion

**Source completeness: ESTABLISHED.**

All expected Rust modules, tests, Cargo manifests, Cargo.lock, CI workflows, policies, and security documentation are present. No files are truncated or malformed. No missing files were silently substituted. The Broker, IPC, GUI, installer, and brand assets are documented as future work (not implemented) and are not falsely claimed as present.

**Gate 0 is accepted.** The project may proceed to Gate 1 (Independent Security Audit). No implementation should begin until Gate 1 deliverables (`SECURITY-AUDIT.md`, threat model, findings, feature status matrix) are complete.


## Current Gate 2 source-state note

The Broker, IPC, and Client source files are now present in this source snapshot. Their presence does not mean the Broker is operational: see `GATE2-REMEDIATION-STATUS.md` for the inspected implementation gaps and the initial fail-closed changes. Gate 2 remains NOT PASSED.

## Note (2026-12-28)

This inventory is historical (Gate 0) and does not list later files.
