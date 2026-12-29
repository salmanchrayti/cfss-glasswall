# CFSS Glasswall

<p align="center"><img src="assets/cfss-github-logo.svg" alt="CFSS Glasswall Logo" width="720" /></p>

[![Rust](https://img.shields.io/badge/Language-Rust-DEA584?style=for-the-badge&logo=rust&logoColor=111111)](Cargo.toml) [![Windows](https://img.shields.io/badge/OS-Windows%2010%20%2F%2011-0078D6?style=for-the-badge&logo=windows&logoColor=white)](docs/PHASE2-SERVICE.md) [![Win32 GDI](https://img.shields.io/badge/UI-Win32%20GDI%20Native-58A6FF?style=for-the-badge&logo=windows&logoColor=white)](crates/cfss-gui/src/main.rs) [![Named Pipe](https://img.shields.io/badge/IPC-Named%20Pipe-1F6FEB?style=for-the-badge&logo=githubactions&logoColor=white)](crates/cfss-client/src/lib.rs) [![YAML](https://img.shields.io/badge/Policy-YAML%20%2B%20SHA--256-CB171E?style=for-the-badge&logo=yaml&logoColor=white)](policies/strict-exe.yaml) [![PowerShell](https://img.shields.io/badge/Build%20Shell-PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](README.md) [![Git](https://img.shields.io/badge/VCS-Git-F05032?style=for-the-badge&logo=git&logoColor=white)](https://github.com/salmanchrayti/cfss-glasswall) [![GitHub](https://img.shields.io/badge/Host-GitHub%20%40salmanchrayti-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/salmanchrayti/cfss-glasswall) [![Security](https://img.shields.io/badge/Guard-Fail--Closed%20ACLs-238636?style=for-the-badge&logo=shields&logoColor=white)](docs/SECURITY-MODEL.md) [![License](https://img.shields.io/badge/License-MIT-30363D?style=for-the-badge)](LICENSE)


## Overview & Core Idea

**CFSS Glasswall** (Custom File-Centric Strict Sandbox) is a Windows 10/11 (x64) security platform built around **Default-Deny** enforcement and a simple core principle: **isolation is a property attached to the file and box context, not a heavy environment you manually copy files into and wait on.** When a file is downloaded, tagged, or launched via `Run Sandboxed` or the runner, CFSS constrains what the process can actually touch at runtime while targeting fast startup (`1–3s` in the default user-mode tier, with `p50 < 1.5s` and `p95 < 3s` for files under 200 MB).

Rather than acting as an antivirus scanner that decides whether a file is clean or malicious, CFSS enforces strict boundaries by default—keeping network access `offline` unless explicitly allowlisted, rejecting elevation (`No Elevation`), confining filesystem writes to session/box directories and quotas, and producing post-session reports with `Purge` and persistent box management.

### What Sets CFSS Apart
* **Tiered Isolation (`Backend Light` + `Backend Hard`):** Starts with a fast user-mode `Backend Light` (`AppContainer` / optional `LPAC`, `Job Object`, process mitigations, and `WFP`) managed through a ready `Broker`, with an escalation path (`Backend Hard`) for higher-risk files or on-demand isolation.
* **Dual Tagging & Early Interception:** Combines download/Vault interception, Mark-of-the-Web checks, and dual tagging (`Alternate Data Stream` + `SQLite` keyed by `File ID` and `SHA-256`) so file context survives normal moves and inspection.
* **Persistent Boxes Separated from Policy:** Boxes can retain state (`ephemeral`, `persistent`, `persistent_snapshot`) across runs while external policies are re-enforced and hash-checked on every launch, backed by protected ACLs and an explicit `Export Gate`.
* **Honest Security Boundaries:** Explicitly states what lightweight user-mode isolation mitigates (infostealers, ransomware blast radius, persistence/elevation, second-stage downloads) and what requires stronger boundaries or `Backend Hard` (shared kernel LPE risks, cross-process screen/input capture limits, and in-window social engineering).

### How It Differs from Traditional Sandboxes
* **Vs. Kernel Filter-Driver Sandboxes (e.g., Sandboxie-style hooks):** Avoids shipping a kernel filter driver in the default tier—reducing driver signing overhead, kernel `BSOD` risk, and kernel attack surface—in favor of native Windows `AppContainer`, `Job Objects`, ACLs, and `WFP`.
* **Vs. Full VMs & Heavy Virtual Desktops:** Avoids booting a full OS or copying workflows into a heavy VM for everyday file runs, keeping startup fast and file-centric while reserving heavier `Backend Hard` isolation for higher-risk cases.
* **Vs. Antivirus / Static Scanners:** Does not rely on guessing whether an unknown binary is benign or malicious; instead it enforces hard runtime constraints and records activity for post-run review.

### Upcoming Developing Schedule
* **Developing Schedule — Track 1 (MVP):** Single-file execution (`strict-exe`), `Run Sandboxed` context menu entry, per-session `AppContainer` + `Job Object` isolation, persistent box identity (`--persist` and `cfss box list | reset | purge`), default network block, elevation rejection, basic text reporting, and `Purge`.
* **Developing Schedule — Track 2:** `Vault` download monitoring, dual tagging (`ADS` + `SQLite`), rules engine, browser extension with `Native Messaging`, `Broker` service with `WFP` allowlisting, `System Tray` flyout, and `Download Prompt`.
* **Developing Schedule — Track 3:** `ETW` and `State Diff` post-session reports, snapshots and `Reset`, `VHDX` and state encryption, `Export Gate`, `LPAC` mode, and `Backend Hard` escalation.
## Architecture & Flow Diagram

```text
[cfss-gui.exe / cfss.exe] ===(Named Pipe \\\\.\\pipe\\CFSSBroker)===> [CFSSBroker Service]
           |                                                               |
   Policy Check & SHA-256                                        Box Registry & ACLs
           v                                                               v
[policies/strict-exe.yaml]                                    [Protected Box Store]
                                                                           |
                                                                   Fail-Closed Guard
                                                                           v
                                                               [cfss-runner (Win32)]
```

## Build & Run

```powershell
cargo build --workspace
.\target\debug\cfss.exe policy-check policies\strict-exe.yaml
.\target\debug\cfss.exe box list
.\target\debug\cfss-gui.exe
```

## Author & Credits

- **Idea & Development:** [@salmanchrayti](https://github.com/salmanchrayti)
- **Repository:** [salmanchrayti/cfss-glasswall](https://github.com/salmanchrayti/cfss-glasswall)

---

## GUI Preview

![cfss-gui](docs/screenshots/cfss-gui-release.png)

- Build: `cargo build --release -p cfss-gui` (`target/release/cfss-gui.exe`)
- Icon asset: `crates/cfss-gui/assets/cfss.ico`
