---
title: 'Story 6.4: Set MFA policy'
type: 'feature'
created: '2026-12-06'
baseline_revision: '5e947b39e4d1605b531e1e0a7045b7800d180239'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-1-create-a-passkey.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** A Tenant Owner can't require a second factor yet (FR-25). No MFA policy is stored, and the Admin Dashboard has no Multi-factor auth page, although the capability `tenant.mfa_policy.manage` already exists (Owner only, machines refused, fresh assertion `WhenLoweringPolicy`).

**Approach:**
- Store a per-Tenant MFA policy (`never` or `always`) plus the allowed Factors (TOTP and security key) in `tenant_settings`.
- Expose it through `GET`/`PUT /api/v1/tenants/{tenantId}/settings/mfa`.
- Add the Admin page "Multi-factor auth" in the Security group.
- Each change writes one audit event. Lowering Always to Never needs a fresh Admin WebAuthn assertion.
- Sign-in enforcement is for later stories.

## Boundaries & Constraints

**Always:**
- **Storage:** one migration adds `tenant_settings.mfa_policy text NOT NULL DEFAULT 'never'` (CHECK `never`/`always`), `mfa_totp_allowed boolean NOT NULL DEFAULT true` and `mfa_security_key_allowed boolean NOT NULL DEFAULT true`.
  - Existing Tenants read Never with both Factors allowed.
  - Grant `gk_admin` only the column access this story uses (SELECT, and UPDATE on the three columns), as Migration20261211000000 did for `passkey_prompt_off`.
  - The existing `tenant_settings_guard_update` trigger keeps writes to active Tenants.
- **Read:** `GET` uses `TenantConfigurationRead`, so Viewers, Editors and Owners all read it. It answers `{ "policy": "never"|"always", "factors": { "totp": bool, "securityKey": bool } }`.
- **Write:** `PUT` with the same body uses `TenantMfaPolicyManage`, carries `EvaluatesFreshAssertion.Instance`, and follows the label change's gate pattern:
  - authorize again in the module (`AdminCapabilities.Allows`);
  - lock the settings row and require the Tenant to be active (409 `tenant_not_active`);
  - write nothing and no event when nothing changes;
  - require `FreshAssertionGate.RequireAsync` only when the stored policy is `always` and the new one is `never`, deciding on the locked value. Otherwise `DiscardAsync`;
  - write the change and its audit event in one command, and commit only on Done.
- **Answers:**
  - a malformed body (unknown policy, missing or extra fields, wrong types) is 400 `tenant_settings_invalid`;
  - a missing assertion is 403 `fresh_assertion_required`;
  - an Editor, a Viewer or a machine principal is 403 `access_denied`;
  - another Tenant's Owner is refused as the Passkeys settings route refuses them.
- **Events:** exactly one per effective change. Neither holds detail.
  - `tenancy.tenant.mfa_policy_lowered` for Always to Never, whatever happens to the Factors;
  - `tenancy.tenant.mfa_policy_updated` for every other change, including Factor-only changes.
  - Summaries are one line of 200 characters or fewer. Regenerate the catalogue, `LogCatalogue.Generated.cs` and `docs/audit-events.md`.
- **Isolation:** a change at Tenant A never changes Tenant B's stored policy or events.
- **Dashboard:**
  - **Page:** route `/tenants/{tenantId}/mfa` ("Multi-factor auth", Security nav group, after Signing keys), apply the design L817-860 Delta (EXPERIENCE.md L280, L449):
    - heading "Multi-factor authentication", with no stats subtitle;
    - a "Require MFA" segmented control with Never and Always only, and no override copy;
    - a "Factors" list with two toggle rows: "Authenticator app (TOTP)" ("Any RFC 6238 app") and "Security keys (WebAuthn)" ("Roaming FIDO2 keys"), with no percentage column;
    - Save in the header.
  - **Roles:** Owners edit. Editors see it read-only with "Tenant Owner only" (`messages.tenantOwnerOnly`). Viewers get the view-only banner.
  - **Save:** shows the toast "Changes saved".
  - **Lowering:** saving Always to Never first opens a `ConfirmModal` naming the action and the Tenant. Its confirm runs the fresh assertion through `fresh.withFreshAssertion` with binding `{ action: 'tenant.mfa_policy.manage', target: null, tenantId }`. Cancel or failure is shown inside the same modal, as `TenantSettingsPage` does, and nothing is saved.
  - **Load failure:** a failed read shows the load-failed banner with Retry.
  - **Copy:** all copy lives in `messages.tsx`.
- **Pins:**
  - registries and lists: `CapabilityRuleTests` (route table, `HandlerEnforced`, the fresh-assertion rule), `RouteRegistry` (GET and PUT TenantPath), the `CanaryFlows` reason entry and `MigrateCommandTests` (+1);
  - generated docs and the client: OpenAPI doc and generated client schema, `packages/api-client` client functions;
  - dashboard wiring: `nav.ts`, `Shell.tsx` `TENANT_ROUTE` and its page switch (passing `fresh`), and the `playwright.config.ts` project and `testIgnore` for the new spec;
  - grants and docs: every grant pin a new `tenant_settings` column grant trips, and the threat model.

**Never:**
- Enforcing the policy at sign-in (enrolment, the MFA challenge, token refusal): that is 6.5, 6.7 and 6.12. No Hosted Login change.
- An Adaptive option, step-up, "remember browser" or any other Factor kind.
- The email recovery setting (6.9).
- Raising a Security Alert (Story 11.1 derives it from the lowered event).
- A new table.
- Requiring the fresh assertion for anything but Always to Never.
- Allowing a machine principal.
- Changing the Passkeys settings route or `TenancyEvents.SettingsUpdated`.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Default read | New or existing Tenant | 200 `never`, both Factors true | — |
| Raise | Owner PUT `always` from `never` | 200, stored, one `mfa_policy_updated`, no assertion asked | — |
| Factor change | Owner PUT that changes only `totp` or `securityKey` | 200, stored, one `mfa_policy_updated` | — |
| Unchanged | Owner PUT of the stored values | 200, no write, no event; an unused grant is discarded | — |
| Lower without assertion | Owner PUT `never` from `always`, no grant | 403 `fresh_assertion_required`; nothing stored, no event | — |
| Lower with assertion | Owner with a fresh grant for this Tenant and action | 200, stored, one `mfa_policy_lowered`; grant used up | — |
| Grant for another Tenant | Owner with a grant bound to Tenant B lowers A | 403 `fresh_assertion_required` | — |
| Editor or Viewer | PUT | 403 `access_denied`; nothing stored | — |
| Machine principal | Client token PUT | 403; nothing stored | — |
| Another Tenant's Owner | PUT to A | Refused; A unchanged | — |
| Malformed | Unknown policy, missing or extra field, wrong type | 400 `tenant_settings_invalid` | — |
| Not active | Tenant deleting or deleted | 409 `tenant_not_active` | — |
| Isolation | Change at A | B's settings and events unchanged | — |

</intent-contract>

## Code Map

- `src/Gatekeep.Host.Admin/AdminApi.cs:975-1010` -- the Passkeys settings GET/PUT to mirror; `AdminApi.cs:2043-2067` -- the label change route with `EvaluatesFreshAssertion.Instance` (required for a `When…` capability, or the OpenAPI build refuses it).
- `src/Gatekeep.Host.Admin/TenantSettingsApi.cs:37-48,128-200` -- DTOs, `GetPasskeysAsync`/`SetPasskeysAsync`/answers, the 400/403/409 mapping; `TenantLabelApi.cs:73-159` -- passing the `gate => FreshAssertionGate.RequireAsync(...)` lambda, `DiscardAsync` when not passed, early `FreshAssertionRequired`.
- `src/Gatekeep.Host.Admin/FreshAssertionGate.cs:19,51,78-88`, `AdminResponses.cs:98` -- the gate and the 403 `fresh_assertion_required`.
- `src/Modules/Management/Contracts/IConnectionManagement.cs:159-176`, `Core/ConnectionManagement.cs:286-325` -- Passkeys settings management; `src/Modules/Management/Core/TenantManagement.cs:268-340` -- authorize, lock, unchanged check, predicate on the locked value, then write.
- `src/Modules/Tenancy/Contracts/ITenants.cs:335-345`, `TenantSettings.cs`, `Core/Tenants.cs:127-142,506-536` -- settings SQL and write-plus-append; `TenancyEvents.cs` -- add the two events.
- `src/Modules/Admins/.../AdminCapabilities.cs:25-31,69-72,161-164` -- `FreshAssertion.WhenLoweringPolicy` and `TenantMfaPolicyManage` (exists; don't change the capability table or matrix counts).
- `src/Adapters/Postgres/Migrations/Migration20261211000000CreatePasskeys.cs:~119` -- the column and grant pattern. The newest migration is `20261214000000`, so use `Migration20261216000000AddMfaPolicy` and bump `tests/Isolation/MigrateCommandTests.cs` 59 → 60 in its 4 places.
- Grant pins: grep `tenant_settings` in `tests/Architecture/AdminApiRuleTests.cs:92-97`, `tests/Isolation/**/AdminCredentialIsolationTests.cs`, `TenantTablesTests.cs`, `DatabaseConnectionTests.cs`, `SessionTablesTests.cs` (UngrantedRoles).
- Dashboard:
  - `apps/admin-dashboard/src/shell/PasskeysSettingsPage.tsx`, `passkeys.ts` -- the page and path template;
  - `TenantSettingsPage.tsx:167-242,342-366`, `freshAssertion.ts:81,120` -- the ConfirmModal with the `reauthentication` slot, `withFreshAssertion`, and the copy `freshAssertionPrompt`/`Cancelled`/`Unavailable` (`messages.tsx:1531-1533`);
  - `nav.ts:106-111` (Security group), `Shell.tsx:37,187,592-599` (`fresh`, `TENANT_ROUTE`, page switch);
  - `DatabasePage.tsx:583` (`tenantOwnerOnly`), `messages.tsx:1024-1030,2016-2022`;
  - `packages/api-client/src/client.ts:916-919`, `schema.generated.ts`, `docs/api/openapi-v1.json`.
  - The fixture already expects `/tenants/ten_a/mfa` labelled "Multi-factor auth" (`tests/browser/fixture/src/ShellFixture.tsx:21`, `shell.spec.ts:34,218-232`).
- Pins:
  - `tests/Architecture/CapabilityRuleTests.cs:72-77` (HandlerEnforced), `:183-200` (fresh-assertion rule), `:417-419` (route table);
  - `tests/Isolation/Canary/CanaryFlows.cs:528`, `tests/Isolation/CrossTenant/RouteRegistry.cs:113-114`, `tests/Isolation/Audit/EventClassTests.cs`;
  - `tests/browser/playwright.config.ts` (an `admin-mfa` project on `localhost:${adminHost.port}`, plus `testIgnore`), `tests/browser/admin-signing-keys.spec.ts` (`ADMIN_NAV_GROUPS`, only if the group order changes).
- Tests to model: `tests/Isolation/Tenancy/PasskeySettingsApiTests.cs`, `TenantLabelTests.cs` (fresh-assertion flow), `tests/browser/admin-passkeys.spec.ts`, and the label/settings ConfirmModal browser tests.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261216000000AddMfaPolicy.cs` -- the three columns and gk_admin grants.
- `src/Modules/Tenancy/**` -- the read and save (lock-held, unchanged check, lowered vs updated event).
- `src/Modules/Management/**` -- the management command with the fresh-assertion predicate on the locked value.
- `src/Gatekeep.Host.Admin/**` -- the routes and handlers, OpenAPI descriptions and the regenerated docs/catalogue.
- `apps/admin-dashboard/**`, `packages/ui/src/messages.tsx`, `packages/api-client/**` -- the page, nav, route, ConfirmModal lowering flow, and client.
- Tests:
  - `tests/Isolation/Tenancy/MfaPolicyApiTests.cs`: every matrix row, through the running Admin host;
  - `tests/browser/admin-mfa.spec.ts`: Owner raise and save toast, Factor toggle, lowering through the modal (confirmed, cancelled, refused), Editor read-only with "Tenant Owner only", Viewer banner, load failure Retry, light and dark, axe;
  - the pins above.

**Acceptance Criteria:**
- Given an Owner saves a change on the Multi-factor auth page, when the Log is read, then it shows `tenancy.tenant.mfa_policy_updated` (or `_lowered`) for that Tenant only, and a reload shows the saved values.
- Given Always, when the Owner selects Never and saves, then a modal naming the action and Tenant asks for re-authentication first, and nothing is saved unless the assertion succeeds.
- Given an Editor, when the page opens, then its controls are read-only with "Tenant Owner only", and a direct PUT is 403.

## Spec Change Log

## Review Triage Log

### 2026-12-06 — Review pass
- verdicts: 24 findings — high 0, medium 4, low 15, false 3, maybe-false 0 (2 verification-gap gaps taken as filed)
- findings:
  - `[medium]` `[patch]` BH1: `SaveMfaAsync` caught every InvalidOperationException as 409 tenant_not_active, hiding faults — catch removed; the inactive case is already decided under the lock.
  - `[low]` `[reject]` BH2: lowering decided twice (management and Tenants) — both read under the same held lock, so they can't disagree; not worth reshaping.
  - `[low]` `[patch]` BH3: `TenantMfaSettings.Defaults` unused — deleted.
  - `[medium]` `[patch]` BH4: the OpenAPI request schema made every member optional and nullable while the server requires them — request types made `required` non-nullable as `SetTenantLabelRequest`; doc and client regenerated; a JSON null is 400.
  - `[low]` `[reject]` BH5: Always with both Factors off has no warning — the spec decides both off is valid (a user-verified Passkey satisfies Always); enforcement is 6.5/6.7.
  - `[low]` `[reject]` BH6: Save with no change sends a PUT and toasts — the Passkeys page behaves the same; the server writes nothing.
  - `[medium]` `[patch]` BH7: the plain-save fresh_assertion_required fallback is untested and opens the modal even after a failed reread — guarded and tested (grouped with VG1, EC1, EC2).
  - `[low]` `[patch]` BH8: the page's refusal branches are untested — tests added (as VG2).
  - `[low]` `[patch]` BH9: no over-1024-byte body case (also no grant-after-failed-write or other-Session grant cases) — oversize and null-factors cases added; the gate's Session binding is the shared FreshAssertionGate's, tested with the label change.
  - `[low]` `[reject]` BH10: refusals don't discard an unused grant — the same as the label change's template (`TenantLabelApi.cs:106`).
  - `[low]` `[patch]` BH11: T-22's opening sentence is stale and its Tests column lacks the new tests — rewritten; six test names added.
  - `[false]` `[reject]` BH12: `mfa_policy_updated` holds no detail — the spec's events hold no detail by design.
  - `[low]` `[patch]` BH13: the modal body split a message on NUL — now `fillNodes`.
  - `[false]` `[reject]` BH14: the migration timestamp is ahead of today — deliberate, to avoid the timestamp clashes parallel sessions have hit.
  - `[low]` `[reject]` BH15: `refresh()` has no AbortSignal — a late setState after unmount is harmless in React 18.
  - `[low]` `[reject]` IA R1a: no column-level grant added — the spec's precedent added none; table-level grants already cover gk_admin, and the columns hold nothing secret for gk_hosted/gk_worker to read.
  - `[low]` `[reject]` IA R1d: the machine refusal is tested at the module, not over HTTP — nothing builds a machine principal against Host.Admin yet.
  - `[low]` `[reject]` IA R1e: the `deleted` state isn't tested — `deleting` and `creating` take the same non-active branch.
  - `[low]` `[patch]` IA: the lowered event's detail isn't checked — the test asserts no audit_detail row.
  - `[false]` `[reject]` IA: the browser spec fakes the Admin API — the established pattern for every Admin page spec; the server rules are in MfaPolicyApiTests.
  - `[medium]` `[patch]` VG1: plain save answered fresh_assertion_required — the "Always set elsewhere" browser test added.
  - `[low]` `[patch]` VG2: refusal branches — three browser tests added (409 not active, 403 on save, 403 on read).
  - `[low]` `[patch]` EC1: a second Save while the reread is pending sends a duplicate PUT — the save stays in flight until the reread resolves.
  - `[medium]` `[patch]` EC2: a failed reread still opened the modal over stale settings — the modal opens only when the reread succeeds and still lowers; otherwise saveFailed.

## Design Notes

- **"Lowering" is Always to Never only.** A Factor change keeps or tightens the bar: disallowing a Factor makes its Users enrol a replacement (FR-25), and allowing one adds no path around the second factor. A user-verified Passkey satisfies Always even with no Factor allowed, so both Factors off is valid.
- **Two events.** A distinct `mfa_policy_lowered` lets Story 11.1 raise "MFA lowered" from the sealed Log without reading detail.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker (`dotnet build Gatekeep.slnx` including test projects, then `pnpm -r build`). Regenerate the audit catalogue, OpenAPI doc and client schema with their generators.

## Auto Run Result

Status: done

**Summary:** Tenant Owners set the MFA policy (Never or Always) and the allowed Factors (TOTP, security key) through `GET`/`PUT /api/v1/tenants/{tenantId}/settings/mfa` and the new Admin page "Multi-factor auth" (Security group). Always to Never needs a fresh Admin WebAuthn assertion, run from a ConfirmModal. Each effective change writes `tenancy.tenant.mfa_policy_lowered` or `tenancy.tenant.mfa_policy_updated`. Enforcement at sign-in is left to 6.5, 6.7 and 6.12.

**Files changed:**
- `src/Adapters/Postgres/Migrations/Migration20261216000000AddMfaPolicy.cs`: three `tenant_settings` columns.
- `src/Modules/Tenancy/**`: the policy type, settings record, read and save, the two events.
- `src/Modules/Management/**`: the management command with the fresh-assertion predicate on the locked value.
- `src/Gatekeep.Host.Admin/**`: routes, handlers, OpenAPI, the regenerated log catalogue.
- `apps/admin-dashboard/**` (`MfaPolicyPage`, `mfa.ts`, nav, Shell), `packages/ui/src/messages.tsx`, `packages/api-client/**`.
- Tests: `MfaPolicyApiTests.cs`, `admin-mfa.spec.ts`, `mfa.test.mjs`, plus the pins (CapabilityRuleTests, RouteRegistry, CanaryFlows, MigrateCommandTests 60, playwright config).
- `docs/api/openapi-v1.json`, `docs/audit-events.md`, `docs/threat-model.md`.

**Review findings:** 24 findings. 13 patched (as 9 fixes), none deferred, 11 rejected; each reason is in the triage log.

**Follow-up review:** recommended (`true`). Patched at entry verdict: 4 medium (BH1, BH4, BH7 group, EC2), 0 high. Unverified risk: the page's plain-save fallback (reread, then the lowering modal) was reworked after review and is checked only against the mocked Admin API.

**Verification:** no local test run (CI only). `dotnet build Gatekeep.slnx` in Docker: 0 warnings, 0 errors; `pnpm -r build` passed; OpenAPI, client schema and audit catalogue regenerated.

**Residual risks:** the machine-principal refusal is tested at the module only; no Security Alert on save (Story 11.1); table-level grants let gk_hosted and gk_worker read the new columns (nothing secret).
