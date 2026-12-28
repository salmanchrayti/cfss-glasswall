# CFSS Glasswall

<p align="center"><img src="assets/cfss-github-logo.svg" alt="CFSS Glasswall Logo" width="720" /></p>

[![Rust](https://img.shields.io/badge/Language-Rust-DEA584?style=for-the-badge&logo=rust&logoColor=111111)](Cargo.toml) [![Windows](https://img.shields.io/badge/OS-Windows%2010%20%2F%2011-0078D6?style=for-the-badge&logo=windows&logoColor=white)](docs/PHASE2-SERVICE.md) [![Win32 GDI](https://img.shields.io/badge/UI-Win32%20GDI%20Native-58A6FF?style=for-the-badge&logo=windows&logoColor=white)](crates/cfss-gui/src/main.rs) [![Named Pipe](https://img.shields.io/badge/IPC-Named%20Pipe-1F6FEB?style=for-the-badge&logo=githubactions&logoColor=white)](crates/cfss-client/src/lib.rs) [![YAML](https://img.shields.io/badge/Policy-YAML%20%2B%20SHA--256-CB171E?style=for-the-badge&logo=yaml&logoColor=white)](policies/strict-exe.yaml) [![PowerShell](https://img.shields.io/badge/Build%20Shell-PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](README.md) [![Git](https://img.shields.io/badge/VCS-Git-F05032?style=for-the-badge&logo=git&logoColor=white)](https://github.com/salmanchrayti/cfss-glasswall) [![GitHub](https://img.shields.io/badge/Host-GitHub%20%40salmanchrayti-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/salmanchrayti/cfss-glasswall) [![Security](https://img.shields.io/badge/Guard-Fail--Closed%20ACLs-238636?style=for-the-badge&logo=shields&logoColor=white)](docs/SECURITY-MODEL.md) [![License](https://img.shields.io/badge/License-MIT-30363D?style=for-the-badge)](LICENSE)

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
