# Security readiness notice

> **Not ready for untrusted execution.** This source snapshot is experimental.
> The Windows Runner currently grants the interactive user access to box
> directories and has no privileged Broker to mediate persistent-state access.
> The Runner therefore fails closed before launching a target. Several policy
> controls (including registry isolation, WFP, quotas, persistence prevention,
> and file tagging) are not implemented. A green build is not proof of sandbox
> security. See [the security model](docs/SECURITY-MODEL.md), [Broker design](docs/BROKER-DESIGN.md),
> and [known limitations](docs/KNOWN-LIMITATIONS.md).

<div align="center">

# CFSS
### Custom File-Centric Strict Sandbox

**Treat untrusted executables as isolated workloads — not as ordinary files to open.**

[![Rust](https://img.shields.io/badge/language-Rust-orange?logo=rust)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4?logo=windows)](https://www.microsoft.com/windows)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Target release](https://img.shields.io/badge/target%20release-v0.1.0--alpha-yellow)
[![Security model](https://img.shields.io/badge/model-AppContainer%20%2B%20Job%20Object-blue)](#security-model-and-limitations)

**Created by [Salman Chrayti](https://github.com/salmanchrayti) · [@salmanchrayti](https://github.com/salmanchrayti)**

</div>

---

> **Experimental software — not yet security-validated.**
>
> The Windows isolation runner compiles on Windows 11 x64 (MSVC), but currently
> fails closed before launching any target because Broker-mediated box ACLs are
> not implemented. Some policy fields are validated by the core but are not
> independently enforced by the runner. Do not use this build to protect
> sensitive data or to execute malware. Read
> [Security Model and Limitations](#security-model-and-limitations) before use.

## What is CFSS?

CFSS (Custom File-Centric Strict Sandbox) is an experimental Windows security project built around one central idea:

> **Isolation should follow the file and the box in which it runs — not merely the folder into which the file was copied.**

CFSS is intended to provide a controlled execution boundary for untrusted Windows executables. Instead of treating a downloaded program as an ordinary application, CFSS aims to launch it through a dedicated Runner that applies a restrictive execution policy, assigns it a stable sandbox identity, constrains its process lifetime and resources, and records a post-run summary.

The project is designed for users who sometimes need to inspect or run unfamiliar portable tools, utilities, and installers without giving those programs the same access as an ordinary desktop application.

CFSS is **not an antivirus**. It does not decide whether a file is malicious or benign. Its purpose is to restrict what a process can access and do, according to an explicit policy.

## Design principles

- **Default deny:** access should be denied unless it is explicitly granted by the applicable policy and the enforcement mechanism can actually apply that grant.
- **Isolation by design:** each box has a stable identity and a dedicated on-disk layout.
- **No silent downgrade:** unsupported security settings must be rejected rather than quietly ignored.
- **Short-lived execution:** a Job Object is intended to keep process lifetime and resource use within configured limits.
- **Honest security boundaries:** documented limitations are part of the product, not footnotes.
- **No kernel driver:** the current design uses supported Windows user-mode security mechanisms. It does not install a custom kernel driver.

## How the intended execution model works

At a high level, the intended workflow is:

1. The user selects an executable and a policy.
2. CFSS validates the policy and derives a stable box identity.
3. CFSS prepares the box directories (`state`, `in`, `work`, and `tmp`).
4. The executable is copied into the box's input area.
5. The Windows Runner creates or reuses an AppContainer profile for the box and applies filesystem ACLs.
6. The Runner creates a Job Object, configures process and resource restrictions, and starts the target in the AppContainer.
7. When execution ends, CFSS gathers a session summary and either retains or purges the box according to the selected run mode.

This describes the intended and partially implemented flow. It must not be interpreted as proof that every boundary listed above is already effective. See the implementation status below.

## Isolation architecture

### AppContainer identity

The Windows Runner uses an AppContainer profile name derived from the box identifier. The core derives identifiers in two ways:

- **Per-file identity:** based on a SHA-256 digest of the executable.
- **Named identity:** based on a normalized user-provided box name.

The stable identifier is used to derive a stable AppContainer profile name. This is the foundation for retaining a box identity across runs.

### Filesystem layout

A box is represented by the following directory structure:

```text
Boxes/
└── <box-id>/
    ├── state/    # reserved for persistent application state
    ├── in/       # executable input copied into the box
    ├── work/     # working directory for the sandboxed process
    └── tmp/      # redirected TEMP and TMP
```

The current implementation creates these directories and applies DACLs to the box paths. The current ACL helper also grants the interactive user full access to the box directories. Consequently, the current source does **not** meet the stronger design-document goal that ordinary processes running as the same user must be unable to read the box state. That gap must be resolved and tested before making that security claim.

### Job Object

The Runner configures a Windows Job Object with process-lifetime and resource controls, including:

- Kill processes when the Job Object is closed.
- Limit the number of active processes.
- Apply a job memory limit.
- Apply a CPU hard cap.
- Apply selected Job Object UI restrictions.

These settings are present in the current Windows implementation, but their behavior and compatibility still require validation on supported Windows versions. A configured limit is not considered verified until a Windows test demonstrates its effect.

### Process mitigations

The Runner attempts to apply selected process mitigations through process-creation attributes. These include restrictions for remote and low-label image loading, extension points, strict handle checks, and optional dynamic-code prohibition.

The exact availability and effect of each mitigation must be confirmed on the target Windows versions. CFSS must fail closed when a required mitigation cannot be applied.

### Network isolation

The current policy schema includes `offline`, `allowlist`, and `monitor` network modes. The current Runner accepts only `offline` mode and rejects the other modes. WFP-based allowlisting and network monitoring are not implemented in this source snapshot.

The AppContainer is launched without network capabilities. This is part of the intended offline posture, but it is not a substitute for a completed and independently verified network-isolation test suite.

## Persistent boxes

CFSS uses a stable box identity so that a named or per-file box can be reused. The CLI exposes box listing, reset, and purge operations.

The current implementation provides a directory-based layout and AppContainer profile reuse. However, several requirements in the design document remain incomplete or unverified, including:

- Reasserting and auditing the complete expected ACL state before every run.
- Verifying the policy hash against the persisted box configuration before every run.
- Restricting state access from the interactive user and unrelated processes.
- A broker-mediated access model.
- Snapshots, state-diff reporting, quotas, TTL cleanup, and encryption at rest.
- A graphical System Tray controller and download prompt.

Persistent data can preserve unwanted or malicious changes inside a box. Persistence is therefore a convenience feature, not a guarantee that the box remains clean. Use reset or purge when a box may have become contaminated.

## Policy model

Policies are YAML files. The included example is:

[`policies/strict-exe.yaml`](policies/strict-exe.yaml)

The schema describes:

- Isolation backend and integrity settings.
- Filesystem defaults and explicit path grants.
- Registry defaults and deny rules.
- Network mode.
- Elevation and persistence preferences.
- Child-process preferences.
- Resource limits.
- Clipboard preferences.
- Session reporting and tagging.
- Optional box persistence settings.

The core rejects unknown YAML fields and validates several non-negotiable invariants, including filesystem and registry default-deny settings, disabled elevation, enabled persistence blocking, resource bounds, restricted grant paths, and network-mode consistency.

**Important:** schema acceptance is not the same as runtime enforcement. The current Windows Runner does not implement every field in the schema. For example, filesystem quotas, full registry policy enforcement, all clipboard semantics, and child-process policy controls are not fully implemented. The Runner currently refuses unsupported backend, LPAC, network, and target-file configurations rather than claiming they are supported.

Do not add a policy grant on the assumption that the Runner enforces it unless that behavior is covered by a Windows integration test.

## Current implementation status

This repository is an early, experimental implementation. The following table distinguishes source code that exists from behavior that has been verified.

| Area | Current source status | Verification status |
|---|---|---|
| Rust workspace and crate separation | Implemented | Inspectable in source |
| YAML policy parsing | Implemented | Core unit tests included |
| Strict invariant validation | Partially implemented | Core unit tests included |
| Stable per-file and named box IDs | Implemented | Core unit tests included |
| Box directory layout | Implemented | Core unit tests included |
| Windows AppContainer Runner | Compiles on Windows 11 x64 (MSVC); fails closed without Broker | Unit-tested for refusal/purge; live launch not yet integration-tested |
| Filesystem ACL application | Source implementation exists | Not security-validated |
| Job Object limits | Source implementation exists | Not integration-tested |
| Process mitigation attributes | Source implementation exists | Not integration-tested |
| Offline network posture | Attempted through AppContainer configuration | Not independently verified |
| Policy hash generation | Implemented in core | Reassertion against persisted box state is not implemented |
| Box list / reset / purge CLI | Implemented in source | Windows behavior needs testing |
| WFP allowlisting and monitoring | Not implemented | Not available |
| Registry policy enforcement | Incomplete | Not available as a verified guarantee |
| Vault and download watcher | Not implemented | Not available |
| Browser extension and download prompt | Not implemented | Not available |
| System Tray application | Not implemented | Not available |
| Broker service and privileged operations | Not implemented | Not available |
| Snapshots, state encryption, export gate | Not implemented | Not available |
| Hard / Hyper-V backend | Not implemented | Not available |

This is a single evolving product and release line. Features are tracked by implementation and verification status, not by separate numbered development phases.

## Requirements

The intended runtime platform is:

- Windows 10 or Windows 11, 64-bit.
- Rust stable toolchain for building from source.
- A Windows environment for compiling and testing the Windows Runner.

The core policy and box-identity logic is platform-independent. The actual sandbox Runner is Windows-only; non-Windows builds return an unsupported-platform error for execution.

## Build from source

Install the stable Rust toolchain using [rustup](https://rustup.rs/).

From the repository root:

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets
cargo build --release
```

The Windows Runner compiles on Windows 11 x64 (MSVC), and unit tests verify fail-closed refusal and safe purge handling; live sandbox launch remains blocked until Broker-mediated ACLs are implemented. A successful build is a prerequisite, not proof of isolation.

## CLI

The CLI binary is named `cfss`.

### Validate a policy

```powershell
cargo run -p cfss -- policy-check policies/strict-exe.yaml
```

### Run an executable

```powershell
cargo run -p cfss -- run "C:\Path\To\tool.exe" --policy policies/strict-exe.yaml
```

### Keep a named box

```powershell
cargo run -p cfss -- run "C:\Path\To\tool.exe" --name "tool-box" --persist
```

### List boxes

```powershell
cargo run -p cfss -- box list
```

### Reset a box

```powershell
cargo run -p cfss -- box reset <box-id>
```

### Purge a box

```powershell
cargo run -p cfss -- box purge <box-id>
```

The default box root is `%LOCALAPPDATA%\CFSS\Boxes`, falling back to `.\Boxes` if `LOCALAPPDATA` is unavailable. The root can be overridden with `--boxes-root`.

> **Do not run untrusted executables with this snapshot.** The commands above document the CLI interface; use `policy-check` and the non-destructive core tests until the Windows Runner has been compiled, audited, and validated.

## Testing and validation

The current core integration tests cover:

- Parsing the included strict policy.
- Stable policy hashing.
- Rejection of selected policy weakenings.
- Rejection of unsafe filesystem grants.
- Rejection of unknown policy fields and invalid network combinations.
- Stable and sanitized box identifiers.
- Known-variable expansion.
- Unsafe filename handling.

These tests validate core logic. They do not validate Windows security boundaries.

Before treating the Runner as usable, the project needs Windows integration tests that independently verify, at minimum:

- Access to protected user folders is denied.
- Writes outside the box are denied.
- Writes to the permitted work directory succeed.
- Network and loopback attempts are blocked.
- Registry persistence attempts are blocked.
- Child-process behavior matches policy.
- Job process, memory, CPU, and runtime limits take effect.
- Closing the box terminates all contained processes.
- Reset and purge correctly handle both filesystem state and AppContainer profiles.
- A second box cannot access another box's data.

A test must report `BLOCKED`, `ALLOWED`, or `ERROR` based on an observed result. A process crash or generic failure must never be counted as proof that an operation was blocked.

A dedicated testing guide is available in [`docs/TESTING.md`](docs/TESTING.md).

## Security model and limitations

CFSS's intended Light isolation model combines Windows user-mode mechanisms such as AppContainer, filesystem ACLs, Job Objects, and process mitigations. It does not use a custom kernel driver.

The model has important limits:

- It shares the Windows kernel with the host. It does not protect against kernel vulnerabilities or a compromised kernel.
- It is not a replacement for Hyper-V or a virtual machine when analyzing high-risk samples or threats targeting the kernel.
- Windows system locations may remain readable to sandboxed processes where the operating system grants access.
- GUI input, screen capture, clipboard behavior, and cross-process interaction require dedicated proof-of-concept testing; do not assume complete isolation.
- The current source does not include a privileged Broker service.
- The current source does not provide verified WFP enforcement, registry isolation, state encryption, or complete policy enforcement.
- The current ACL implementation grants the interactive user full access to box directories; this does not satisfy the stronger state-confidentiality goal in the design document.
- A persistent box may retain malicious files, configuration changes, or other unwanted state.
- No security product can guarantee protection from social engineering, such as a user voluntarily entering credentials into a deceptive window.

**Until the Windows Runner and its integration tests have passed independent review, CFSS must be treated as experimental software and not as a security boundary for sensitive workloads.**

## Non-goals

CFSS is not intended to be:

- An antivirus or malware classifier.
- A malware-analysis laboratory.
- A replacement for a virtual machine against kernel-level threats.
- A general-purpose environment for daily browsers, IDEs, or heavyweight applications.
- A tool for elevating installers or bypassing Windows security prompts.
- A cross-platform sandbox for macOS or Linux.

## Development direction

The project will evolve as one coherent product. Work is prioritized by security and user value:

1. Complete and validate the Windows Runner and its security-critical behavior.
2. Enforce or explicitly reject every security-relevant policy field.
3. Complete persistent-box integrity, access control, and reassertion.
4. Add reproducible Windows integration tests and security regression tests.
5. Improve reporting, usability, and the System Tray controller.
6. Add download intake, tagging, and policy automation.
7. Evaluate stronger isolation options for workloads that need a virtual-machine boundary.

Items above are development priorities, not claims that the features already exist.

## Contributing

Contributions are welcome, especially reproducible Windows test cases, security reviews, documentation improvements, and fixes that preserve fail-closed behavior.

Before opening a pull request:

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets
```

Please do not submit changes that silently weaken policy enforcement or describe unverified behavior as secure. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for guidelines.

## Security reports

Please do not disclose suspected vulnerabilities in public issues. See [`SECURITY.md`](SECURITY.md) for reporting guidance.

## License

CFSS is distributed under the [MIT License](LICENSE).

---

<div align="center">

**CFSS — Security by Default · Isolation by Design · Honest Security Boundaries**

Maintained by **[Salman Chrayti](https://github.com/salmanchrayti)**

</div>
