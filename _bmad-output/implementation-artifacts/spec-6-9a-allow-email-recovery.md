---
title: 'Story 6.9a: Let a Tenant allow email recovery for Passkey-only Users'
type: 'feature'
created: '2026-12-10'
baseline_revision: 'da3383bb36da04299f391c9527703e7f62ec1daf'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-4-set-mfa-policy.md'
warnings: []
deferred: []
---

<intent-contract>

## Intent

**Problem:** FR-27 lets a Tenant under MFA policy Never allow a delayed email recovery for Passkey-only Users (Story 6.9). No such setting exists. Spec 6.4 deferred it, and `MfaPolicyApiTests` rejects `emailRecovery` as an unknown field.

Story 6.9 is split:
- **6.9a (this half):** the setting.
- **6.9b:** the recovery flow that reads it.

**Approach:** add `tenant_settings.email_recovery_allowed` (default false) to the MFA settings. Expose it on the existing MFA settings API and on the Multi-factor auth screen. Show it only under Never. Allowing it counts as lowering security.

## Boundaries & Constraints

**Always:**
- **Migration** `Migration20261228000000AddEmailRecoverySetting`:
  - adds `tenant_settings.email_recovery_allowed boolean NOT NULL DEFAULT false`;
  - grants follow `mfa_policy`'s pattern (the Admin role writes; Hosted and Worker read as they read `mfa_policy`);
  - updates every pin that lists `tenant_settings` columns;
  - sets MigrateCommandTests to 66.
- **`TenantMfaSettings`:**
  - gains `EmailRecoveryAllowed`;
  - `ReadMfa`/`SaveMfa`/`GetMfaSettingsAsync`/`SaveMfaSettingsAsync` carry it.
- **Effective value:** `EmailRecoveryEffective => Policy == Never && EmailRecoveryAllowed`. Readers (6.9b) use this, so under Always email recovery is never offered, whatever is stored.
- **Lowering:** `Lowers(previous)` also returns true when the effective value goes from false to true. That covers switching it on under Never, and moving Always → Never with it stored on. A lowering:
  - needs the same fresh re-authentication as 6.4's other lowerings;
  - writes `tenancy.tenant.mfa_policy_lowered` and raises the Security Alert;
  - otherwise writes `tenancy.tenant.mfa_policy_updated`.

  Turning it off is not a lowering.
- **Admin API:** `PUT /api/v1/tenants/{tenantId}/settings/mfa`.
  - **Request:** gains an optional `emailRecovery` boolean. When absent, the stored value is kept (existing clients are unaffected). Unknown fields are still rejected.
  - **Response:** the GET and PUT responses include `emailRecovery`.
  - **Under Always:** saving `emailRecovery: true` is accepted and stored, but has no effect while Always holds. Saving changes nothing else.
- **Admin dashboard:** on `MfaPolicyPage.tsx`, under Never only, a switch labelled "Email recovery for Passkey-only Users", with helper text: "Users with only a Passkey can recover by email after a 24-hour delay." Under Always the switch is hidden (the stored value is kept). Saving follows 6.4 exactly: re-authentication for a lowering, then the `toast`. All copy goes in `messages.tsx`.
- **Pins:**
  - Flip `MfaPolicyApiTests.cs:271`, which asserts `"emailRecovery":true` → 400. It is now accepted.
  - Any OpenAPI or contract snapshot of the MFA settings shape.
  - The audit catalogue, if the event text changes.
  - The admin dashboard tests and stubs for the MFA page.
- **Tests:**
  - Isolation: GET/PUT round-trip.
  - Isolation: absent means kept.
  - Isolation: enabling under Never is a lowering (re-authentication required, `mfa_policy_lowered`, alert).
  - Isolation: disabling is not a lowering.
  - Isolation: Always with true stored gives an effective false; switching to Never with true stored is a lowering.
  - Isolation: cross-Tenant (one Tenant's setting is invisible to and unchanged by another).
  - Isolation: capability (read-only roles can't write).
  - Browser or component: the switch is hidden under Always and shown under Never.

**Never:**
- The recovery flow, emails, the `email_recovery` table, or any Hosted Login change (6.9b).
- A separate settings route or capability.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Default | New Tenant | `emailRecovery: false` | — |
| Enable under Never | PUT `{policy: never, emailRecovery: true}` with fresh re-auth | Stored; `mfa_policy_lowered`; alert | — |
| Enable without re-auth | Same, stale | Refused as 6.4's lowering without re-auth | 6.4's error |
| Disable | PUT `emailRecovery: false` | Stored; `mfa_policy_updated`; no re-auth needed | — |
| Absent field | PUT without `emailRecovery` | Stored value kept | — |
| Under Always | Policy Always, stored true | Effective false; switch hidden | — |
| Always → Never with true | PUT `{policy: never}` | Lowering | — |
| Wrong type | `emailRecovery: "yes"` | 400 as 6.4's invalid body | — |
| Cross-Tenant | Tenant B's Admin on A's settings | Refused as today | — |

</intent-contract>

## Code Map

- **Storage:** `Migration20261216000000AddMfaPolicy.cs:23` is the pattern for the column and its grants; `TableRegistry.cs` holds the `tenant_settings` entry.
- **Model and storage code:** `src/Modules/Tenancy/Contracts/TenantSettings.cs:79,86` (`TenantMfaSettings`, `Lowers`); `src/Modules/Tenancy/Core/Tenants.cs:146,155,560,563,593`; `ITenants.cs:353`; `TenancyEvents.cs:86,96`.
- **Admin API:** `src/Gatekeep.Host.Admin/TenantSettingsApi.cs:52-91,238,265`; `AdminApi.cs:1029`; `AdminCapabilities.cs:164`.
- **Dashboard:** `apps/admin-dashboard/src/shell/MfaPolicyPage.tsx:65-368`, `mfa.ts:20`.
- **Tests:** `tests/Isolation/Tenancy/MfaPolicyApiTests.cs` (:271 flips); `MigrateCommandTests.cs`.
- **Consumers of the settings record:** `ConnectionManagement.cs:327,343`, `EnrolmentService.cs:33`, `MfaChallengeService.cs:36`. These must still compile; their behaviour is unchanged.

## Tasks & Acceptance

**Execution:**
- Migration, model, storage, lowering rule, API, dashboard switch, copy, tests, pins.

**Acceptance Criteria:**
- Given Never, an Admin can allow email recovery after re-authentication. It is logged as a lowering and raises an alert.
- Given Always, email recovery is never effective, whatever is stored.
- Given an existing client that omits the field, saving keeps the stored value.

## Spec Change Log

- **Modal copy (allowing it under Never):** title "Allow email recovery?", body "Users of {name} with only a Passkey will be able to recover by email after a 24-hour delay. This change is recorded in the Log.", confirm "Allow email recovery". In `messages.tsx` (`mfaEmailRecoveryTitle`, `mfaEmailRecoveryBody`, `mfaEmailRecoveryConfirm`).
- **"Stop requiring MFA?" body:** when the Always → Never save has email recovery on, the body adds "Email recovery for Passkey-only Users will also be on." (`mfaLowerBodyEmailRecovery`).
- **`Lowers`:** kept as the static two-argument form `TenantMfaSettings.Lowers(stored, requested)`, not the `Lowers(previous)` instance method this spec named; the rule is the one stated above.
- **Security Alert:** not raised by this story's code. It comes from the `tenancy.tenant.mfa_policy_lowered` event, which Story 11.1 turns into the alert.
- **Dashboard (review):** under Always the hidden switch's value is never sent: the save carries the stored value, and a hidden-switch difference doesn't make the page dirty. Before a lowering modal opens, the settings are read again and the modal (and whether one is needed) follows that read; if the policy changed elsewhere, the page shows the fresh settings instead of saving.

## Review Triage Log

One reviewer covered all four lenses (the half is small: one setting). 12 findings. The server side is sound: the lowering decision and an absent field are both read under the settings row lock, so nothing allows email recovery without fresh re-authentication.

- **Patched (11):**
  - **Hidden switch:** its value is never saved under Always (L1).
  - **Lowering modal:** the page rereads the settings before showing it, so a stale page can't turn another Owner's switch to Always back into Never (L1/Intent).
  - **"Stop requiring MFA?":** it now says when email recovery will also be on (Intent).
  - **Tests added:**
    - cross-Tenant enabling, with B's grant left unused;
    - raising to Always with recovery on;
    - a turn-off save that uses up a grant;
    - field-less request variants;
    - a used grant, and a grant from another Tenant;
    - the full Always→Never browser flow.
  - **Housekeeping:** a test renamed, and the copy recorded in the Change Log.
- **Rejected (1):** the 403 body assertion was replaced rather than kept (L2 #12).

## Design Notes

- **Storing it under Always:** the value is kept and the switch hidden, so moving Always → Never restores the Admin's choice. That move is treated as a lowering, so it can't happen silently.

## Verification

**Commands:**
- None locally: CI is the only test run.
- Build in Docker: `dotnet build Gatekeep.slnx` including the test projects, then `pnpm -r build`.

## Auto Run Result

Status: done

**Summary:** a Tenant under MFA policy Never can allow email recovery for Passkey-only Users.
- **Storage:** migration 20261228000000 adds `tenant_settings.email_recovery_allowed` (default false; count 66). `TenantMfaSettings` carries `EmailRecoveryAllowed`, and `EmailRecoveryEffective` is true only under Never.
- **Lowering:** `Lowers` is true when the effective value goes from false to true (switching it on under Never, or Always→Never with it stored on). It needs a fresh assertion and writes `tenancy.tenant.mfa_policy_lowered`. Turning it off is a plain update.
- **Admin API:** the PUT takes an optional `emailRecovery`; absent keeps the stored value, wrong types are 400, and GET/PUT answers include it.
- **Dashboard:** the switch shows under Never only; its value is never saved under Always; the page rereads the settings before a lowering modal.

**Verification:** CI run 48575144311 green (the SMTP STARTTLS email test failed once and passed on rerun; this change doesn't touch email).

**Follow-up review recommended:** the Security Alert depends on Story 11.1 consuming `mfa_policy_lowered`, and 6.9b must read `EmailRecoveryEffective`, not the stored flag.