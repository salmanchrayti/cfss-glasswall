# Phase 1 report: authentication (2026-12-28)

Overall status stays **NOT READY FOR GUI INTEGRATION**.

## Change

`auth.rs`: `token_has_ever_been_filtered` (`TokenHasRestrictions`) replaced by
`token_is_restricted` (`IsTokenRestricted`, failing closed if the call sets an
error). All other conditions are unchanged.

Effect beyond the request: besides `DISABLE_MAX_PRIVILEGE` tokens, tokens with
deny-only groups are now accepted while `CFSS Users` stays enabled.

## Changed test expectations

| Before | After | Why |
|---|---|---|
| `token_has_restrictions_detects_filtered_tokens_without_restricting_sids`: a `DISABLE_MAX_PRIVILEGE` token is flagged | `a_privilege_stripped_token_is_accepted_as_the_user`: it is accepted | **Reversed by decision** |
| `restricting_sid_token_is_flagged_as_filtered` | `a_restricting_sid_token_is_refused`: now checks the whole decision | still refused |
| `token_has_restrictions_accepts_documented_dword_and_observed_boolean` | removed | the decoder no longer exists |
| - | `the_launching_users_own_token_is_accepted` | covers the case that failed |
| - | `a_deny_only_principal_is_refused` | membership must still be enabled |

## Verification (Linux host)

See the command results in `PHASE1-TEST-COMMANDS.md`. Windows code was type
checked, linted and linked, **not executed**.

## Gate

Phase 2 does not start until the Windows results for this source pass.
