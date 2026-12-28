# CFSS (Custom File-Centric Strict Sandbox)

[![Rust](https://img.shields.io/badge/Rust-Workspace%20v0.1.0-DEA584?style=for-the-badge&logo=rust&logoColor=111111)](Cargo.toml)
[![GitHub Dark UI](https://img.shields.io/badge/UI-GitHub%20Dark%20Native%20EXE-0D1117?style=for-the-badge&logo=github&logoColor=58A6FF)](crates/cfss-gui/src/main.rs)
[![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?style=for-the-badge&logo=windows&logoColor=white)](docs/PHASE2-SERVICE.md)
[![IPC](https://img.shields.io/badge/IPC-%5C%5C.%5Cpipe%5CCFSSBroker-1F6FEB?style=for-the-badge&logo=githubactions&logoColor=white)](crates/cfss-client/src/lib.rs)
[![Security](https://img.shields.io/badge/Security-Fail--Closed-238636?style=for-the-badge&logo=shields&logoColor=white)](docs/SECURITY-MODEL.md)
[![License](https://img.shields.io/badge/License-MIT-30363D?style=for-the-badge)](LICENSE)

![CFSS GitHub Dark Identity](assets/cfss-github-logo.svg)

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
