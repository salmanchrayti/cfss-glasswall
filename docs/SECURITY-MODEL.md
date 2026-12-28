# CFSS Security Model

## Security posture

CFSS is an experimental Windows application-isolation project. The current source
snapshot is **not yet suitable for running untrusted executables**. A successful
Rust build or AppContainer process creation does not establish that every policy
control is enforced.

## Intended boundary

The intended Light design combines a per-box AppContainer identity, filesystem
ACLs, a Windows Job Object, and process mitigations. Persistent state is intended
to be private to the box SID and a privileged, narrowly scoped Broker. The current
repository does not yet contain that Broker.

## Verified limitations in this source snapshot

- The Runner grants the interactive user broad access to box directories. This
  does not meet the foundation document's requirement that only the box SID and
  Broker access persistent state.
- There is no WFP provider or filter lifecycle. `allowlist` and `monitor` network
  modes must not be treated as enforced.
- There is no private registry hive manager or registry filtering component.
- Registry persistence, services, scheduled tasks, and startup locations are not
  comprehensively blocked.
- Filesystem quotas, snapshots, TTL, export mediation, and persistent tagging are
  not implemented.
- The current Probe deliberately avoids host registry, scheduled-task, profile,
  and external-network mutations. It is a safe smoke test, not an isolation proof.
- The Windows Runner compiles on Windows 11 x64 (MSVC toolchain), but live
  AppContainer, ACL, Job Object, and process-mitigation enforcement has not been
  integration-tested because launch currently fails closed without a Broker.
- `Cargo.lock` currently resolves `serde_yaml v0.9.34+deprecated` (upstream
  deprecated crate); migration to a maintained YAML parser is documented in
  [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md) and deferred post-alpha.
- Broker architecture and acceptance gates are documented in
  [BROKER-DESIGN.md](BROKER-DESIGN.md).

## Fail-closed rule

A capability absent from the Runner must be reported as unsupported and must not
be described as enforced. Do not use this source snapshot as a security boundary
for malware or other untrusted code until the Windows-specific controls have
been implemented, independently reviewed, and tested on supported Windows builds.

## Threats outside the Light boundary

The Light backend shares the Windows kernel. It does not protect against kernel
compromise, all Win32k/COM escape paths, side channels, or all forms of screen and
input capture. A VM-backed backend would have a different and stronger boundary,
with its own operational and compatibility trade-offs.

## Update 2026-12-28

The repository now contains a Broker (statements above that it does not are
historical). Execution remains disabled. Current design and threat model:
[BACKEND-SECURITY.md](BACKEND-SECURITY.md).
