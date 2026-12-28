# Security verification report, 2026-12-28

**Verdict: NOT READY FOR GUI INTEGRATION.**

No Windows code was executed. "Reviewed" means read and type-checked, not proven.

| Requirement | Result | Evidence |
|---|---|---|
| Authentication defensible and verified | **Not met** | Fail-closed rule unchanged; normal UAC administrator expected to be refused; decision open |
| Impersonation lifecycle | Reviewed; portable failure paths tested | `impersonation.rs` tests (fake reverter); Win32 path not run |
| Readiness reflects initialization | Implemented; portable state tests | `lifecycle.rs`; service wiring not run |
| Named Pipe security | Unchanged design | Existing Windows tests not run for this source |
| Storage and ACLs | Implemented, **unverified** | `storage_secure.rs` tests compiled, not run |
| Per-box authorization | Implemented, portable negative tests, not exposed | `box_manager.rs`, `protocol_tests.rs` |
| Secure staging | **Not implemented** | refused with `NOT_IMPLEMENTED` |
| Runner cannot bypass Broker | Execution disabled | barrier retained; Broker has no Runner dependency. The separate `cfss` CLI calls the Runner directly, where launch is refused |
| Audit and policy persistence | Implemented, portable tests | `audit.rs`, `policy_store.rs` |
| Stable documented API | Protocol 3 documented; one operation enabled | `GUI-INTEGRATION.md` |

## Findings on the previous source

- The previous `auth.rs` reversion fix is correct by inspection and is preserved
  in `RevertGuard`.
- `StorageRoot::initialize()` omitted the service SID, so calling it would have
  locked out the service.
- Nothing checked who owned a pre-existing `%ProgramData%\CFSS`.
- Disabled handlers ignored the caller identity; removing one gate line would
  have exposed every user's boxes. They are replaced.
- `GetBrokerStatus` returned `service_ok: true` unconditionally.
- The Runner capability check refuses every policy, independently of the ACL barrier.

## Remaining blockers

1. Filtered-token / UAC decision (BACKEND-SECURITY.md) and its Windows proof.
2. Windows test run of this source.
3. Installed-service start, stop and failure tests; no installer and no automated test.
4. Secure staging, including a protocol to upload content.
5. Broker-to-Runner execution boundary; AppContainer ACLs for Broker-owned boxes;
   unenforced policy features (registry, persistence, session lifecycle).
6. Authorized audit retrieval.
7. Connection exhaustion by one group member (four instances, no per-user quota).
8. Review of box deletion against sandbox-written content.
