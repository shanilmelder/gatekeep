---
title: 'Story 6.2: Show Recovery Codes at first enrolment'
type: 'feature'
created: '2026-12-06'
status: 'ready-for-dev'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-1-create-a-passkey.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** A User who creates their first Passkey gets no way back in if they lose the device (FR-27). No Recovery Codes are issued, stored, or shown.

**Approach:**
- When a User's first Passkey is created on the 6.1 offer, the same command issues 8 Recovery Codes.
- Each is stored as an HMAC under the Tenant's Transit `hmac` key, unconfirmed. The plaintext set is kept only as Transit ciphertext under the Tenant's `totp` key until the User confirms (AD-24).
- Hosted Login then shows a "Save your recovery codes" step. The codes are fetched from `/login/api/recovery-codes` as `RevealOnce`, never embedded in first-response JSON.
- Continue with "I've saved these codes" ticked confirms the codes, destroys the ciphertext, and redirects. After that, the codes never appear again.

## Boundaries & Constraints

**Always:**
- **Code format:** 8 Crockford base32 characters (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), shown as `XXXX-XXXX`.
  - They're drawn with a CSPRNG and unique within the set.
  - A shared contract type (`UserRecoveryCode` in Identity's contracts, like `AdminRecoveryCode`) owns generation, display and `Normalize`. `Normalize` uppercases, strips hyphens and spaces, and reads O as 0 and I/L as 1. 6.8 consumes it.
- **Storage** (`recovery_code`, Tenant table, owner Identity, RLS):
  - Columns: `tenant_id`, `id`, `user_id` (FK to `"user"`), `code_hmac bytea`, `hmac_key_version int`, `created_at`, `confirmed_at NULL`, `used_at NULL`.
  - Constraints: `UNIQUE (tenant_id, code_hmac)` and an index on `(tenant_id, user_id)`.
  - The HMAC input is a domain label (`"gatekeep-recovery-code\0"`) plus the normalized code, through `IKeyCustody.HmacAsync(KeyName.ForTenant(TenantKeyClass.Hmac, tenantId))`.
  - Grants: `gk_hosted` SELECT, INSERT, DELETE and UPDATE (`confirmed_at`, `used_at`); `gk_worker` SELECT (`tenant_id`, `user_id`) and DELETE; no `gk_admin` grant.
  - `TableRegistry` changes in the same migration.
- **Pending set:**
  - `signin_transaction.recovery_codes_ciphertext text NULL` (length-checked) holds the 8 codes as one `IKeyCustody.EncryptAsync(KeyName.ForTenant(TenantKeyClass.Totp, tenantId), tenantId, …)` ciphertext.
  - Plaintext byte buffers are zeroed after use.
  - The ciphertext dies with the transaction through the existing purges.
- **Issue** happens inside `PasskeyOfferService.FinishAsync`, after a successful `AddAsync` and in the same Tenant-scope command, only when the User has no confirmed `recovery_code` row:
  1. delete the User's unconfirmed rows;
  2. HMAC and insert the 8 rows (custody first: if any custody call fails, nothing is written and the create answers 503 as today's custody failures do);
  3. store the ciphertext;
  4. append the step marker `recovery_codes_offered` alongside the passkey's resolved step.

  "Not now" never issues codes. Existing behaviour of Finish (event, notification, `RevokeAccess`) is unchanged.
- **Current:** while `recovery_codes_offered` is passed and `recovery_codes` is not, `SignInStepResponses.Current` answers the `recovery_codes` step, with no codes in it, instead of the Redirect. The authorize resume guard treats it as pending, as it does the passkey offer.
- **Reveal:** `POST /login/api/recovery-codes` uses the standard Origin, CSRF, step version and step checks.
  - It decrypts the ciphertext at that moment and answers `{ codes: RevealOnce<string[]> }` in `XXXX-XXXX` display form, with `Cache-Control: no-store` as every Login JSON already has.
  - A reload before Continue reveals the same set again. The codes are pending until confirmed.
  - A missing ciphertext answers Current.
- **Confirm:** `POST /login/api/recovery-codes/confirm` with `{ saved: true }`, in one command:
  - set `confirmed_at` on the User's unconfirmed rows;
  - clear the ciphertext;
  - append `recovery_codes`;
  - write `identity.recovery_codes.issued` (Actor and target the User, no detail, `TenantLogClass.RecoveryCode`; the catalogue's "Recovery Code events" class stops pending on 6.8 and gets its proof in `EventClassTests`);
  - answer the Redirect.

  `saved` false or missing answers the step with error code `recovery_codes_unsaved`, and nothing is written.
- **Codes are never** logged, put in an audit event, error, export or job payload (NFR-3). The table is in `UserExportExcludedTables` with the reason "credential-equivalent HMACs".
- **Purges:** the Tenant purge and the User purge (`UserPurgeTables`, and so the erase list) delete `recovery_code`.
- **Screen** (design L205, corrected copy):
  - Title "Save your recovery codes". Body "If you lose your device, each code works once. We won't show them again."
  - The 8 codes as a real list in two columns (`recovery-code-block` tokens).
  - "Copy" (`CopyButton`, one code per line) and "Download .txt", which saves `{tenant}-recovery-codes.txt`.
  - Checkbox "I've saved these codes somewhere safe", unticked. Primary "Continue".
  - Continue while unticked shows "Confirm you've saved your codes." and sends nothing.
  - Any status icon is decorative. Codes live only in React state and are cleared on `pagehide`.
  - All copy lives in `messages.tsx`, and the bundle stays within budget.
- **Pins:**
  - `screens-props-only.test.mjs` path list;
  - `hosted-step-server.mjs` stubs;
  - `tests/browser/fixture/src/main.tsx` `HOSTED` (only if a new shared ui export);
  - `RouteRegistry` (the two HostResolved routes);
  - `RevealOnceRuleTests` `Responses`/`Builders` (use `RevealOnce<string[]>`; the rule's regex can't match nested generics);
  - `TenantSeeds`, `TenantPurgeRegistryTests` expected leftovers (in seed order), `TenantTablesTests`, `MigrateCommandTests` (57 to 58);
  - `UserDeleteApiTests.SeedEverythingAsync`, the audit catalogue, and the threat model (the L5 list and the Recovery Code row).

**Never:**
- Using codes at sign-in or the MFA step (6.8), regeneration (16.6), or a notification for first issue (FR-36 doesn't list it).
- Storing codes reversibly in `recovery_code`, or plaintext anywhere.
- Embedding codes in the step JSON or the first page response.
- Issuing codes on "Not now", or when the User already holds confirmed codes.
- A `gk_admin` grant.
- Showing codes after confirm.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| First passkey | Create on the offer, the User has no codes | 8 unconfirmed `recovery_code` rows (HMACs, key version), ciphertext stored, step `recovery_codes` answered with no codes | — |
| Reveal | POST reveal on the step | 8 distinct `XXXX-XXXX` codes; each HMAC matches a stored row | — |
| Reload before Continue | GET /login, then reveal again | Same step; the same 8 codes | — |
| Continue unticked | Client | "Confirm you've saved your codes."; no request | — |
| Confirm not saved | POST confirm `{saved:false}` | Step with `recovery_codes_unsaved`; nothing changes | — |
| Confirm | POST confirm `{saved:true}` | Rows confirmed, ciphertext null, `identity.recovery_codes.issued`, Redirect | — |
| Back after Continue | GET /login or reveal | Redirect / Current; the codes are never returned again | — |
| Not now | Skip on the offer | No rows, no ciphertext, Redirect as in 6.1 | — |
| Already has codes | The User holds confirmed codes, creates a passkey | No new codes, Redirect | — |
| Custody down | HMAC or encrypt fails at create | 503; no passkey, no rows (the whole command rolls back) | — |
| Wrong step | Reveal or confirm without a pending set | `AnswerCurrentAsync`; nothing written | — |
| Cross-Tenant | A Tenant A transaction at Tenant B | Refused like every HostResolved route | — |
| No leak | The step JSON, the first page HTML, logs, audit rows, the export | No code and no ciphertext appears | — |

</intent-contract>

## Code Map

- `src/Modules/Admins/Core/AdminRecoveryCodes.cs` and `src/Modules/Admins/Contracts/IAdminRecoveryCodes.cs:12-70` -- the template:
  - `AdminRecoveryCode` alphabet and normalize;
  - HMAC with a domain label and `ZeroMemory`;
  - custody first, then DeleteUnconfirmed, Insert, Confirm, Use.
- `src/Gatekeep.Host.Admin/RecoveryCodeApi.cs:13-19,46-86` -- the `RevealOnce` response, `KeyCustodyException` to 503, and `23505` to 503.
- `src/Gatekeep.Kernel/Secrets/IKeyCustody.cs`, `KeyName.cs:17-38` -- `HmacAsync`, `EncryptAsync`/`DecryptAsync` (Tenant ID as associated data), and `KeyName.ForTenant(TenantKeyClass.Hmac|Totp, id)`. Bound each call with `SecurityLimits.KeyCustodyCallTimeout` (see `EmailProviderStore.cs:240-242`).
- `src/Gatekeep.Host.Hosted/Program.cs:52`, `GatekeepHosting.cs:64-67`, `ProtocolServer.cs:100-104`, `TokenEndpoint.cs:30-55` -- how Hosted gets `IKeyCustody` and wires services. `deploy/openbao/policies/host-hosted.hcl` already allows `hmac-*` and `totp-*`.
- `src/Gatekeep.Kernel/Secrets/RevealOnce.cs`, `tests/Architecture/RevealOnceRuleTests.cs:24-38` -- the allowed shape, and the `Responses`/`Builders` lists.
- `src/Modules/Authentication/Contracts/IAuthentication.cs:24-95` -- `SignInSteps` (`PasskeyOffered`, `Passkey`), `SignInTransaction.PasskeyOfferPending`. Add the recovery-codes markers and the pending state.
- `src/Modules/Authentication/Core/PasskeyOfferService.cs:51-59,95-169` -- `FinishAsync`, `ResolveAsync`, the `Resolve` SQL. The issue goes here.
- `src/Modules/Protocol/Core/HostedPasskeyOffer.cs:74-125` -- `PasskeyCreateAsync` answers the Redirect on `Created`. Answer the new step when codes were issued. Endpoints are mapped at `HostedSignIn.cs:445-447`, with paths in `ProtocolContract.cs:130-142`.
- `src/Modules/Protocol/Core/HostedSignIn.cs:180-204` (`Current`), `:331-342` (resume guard), `:825-871` (`PageAsync`). Also `StepResponse.cs:177-243` (`StepNames` and factories).
- `src/Adapters/Postgres/Migrations/Migration20261211000000CreatePasskeys.cs` -- the Tenant-table RLS, guard and grant template. The new migration is `Migration20261212000000CreateRecoveryCodes.cs`.
- `src/Adapters/Postgres/Schema/TableRegistry.cs:398-411,474-485` -- the `webauthn_credential` entry to mirror. `signin_transaction` has table-level `gk_hosted` grants.
- `src/Modules/Identity/Core/IdentityPurge.cs:12-21`, `src/Modules/Operations/Core/UserPurge.cs:66-74`, `ManagementContract.cs:285-308` -- the purge and export lists.
- `src/Modules/Identity/Contracts/IdentityEvents.cs:124-128`, `tests/Architecture/Generator/AuditCatalogue.cs:60`, `tests/Isolation/Audit/EventClassTests.cs` -- the event and its class proof. Regenerate with `dotnet run --project tests/Architecture/Generator`.
- `packages/hosted-screens/src/PasskeyOfferScreen.tsx`, `index.ts`; `@gatekeep/ui/hosted` `CopyButton`, `Checkbox` (`components/Choice.tsx:14`), `Banner`.
- `apps/admin-dashboard/src/CredentialSetupPage.tsx:51-62,214-216,336-356` -- the saved checkbox and unticked banner. `apps/admin-dashboard/src/shell/UserDetailPage.tsx:224-235` -- the Blob download.
- `apps/hosted-login/src/step.ts:202,492`, `api.ts:61-92,207-219`, `App.tsx:31,82-110,287-336,384`, `StepScreen.tsx:76,143`; `packages/ui/src/messages.tsx:227-233,~1441`; `DESIGN.md:391-396` (`recovery-code-block`).
- Tests and pins:
  - `tests/Isolation/Identity/PasskeyCreateTests.cs` and `SignUpFlow` (OpenBao collection, `ControlledCustody` failure injection at `tests/Isolation/Protocol/ProtocolHost.cs:94,394-516`);
  - `packages/ui/scripts/screens-props-only.test.mjs:85-95`, `tests/browser/hosted-step-server.mjs` (~L417, 466, 512, 559), `tests/browser/hosted-passkey.spec.ts`;
  - `tests/Isolation/CrossTenant/RouteRegistry.cs:218-220`;
  - `tests/Isolation/Tenancy/TenantSeeds.cs:62-64`, `TenantPurgeRegistryTests.cs:105-108`, `TenantTablesTests.cs:668-676`, `MigrateCommandTests.cs:20,28,43,78`, `tests/Isolation/Users/UserDeleteApiTests.cs` (~L640-683);
  - `docs/threat-model.md:5,130`.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261212000000CreateRecoveryCodes.cs`, `TableRegistry.cs` -- the `recovery_code` table and the `signin_transaction.recovery_codes_ciphertext` column.
- `src/Modules/Identity/**` -- `UserRecoveryCode` (generate, normalize, display), and a recovery-code store: issue unconfirmed with HMACs, confirm, whether the User has confirmed codes, and purge. Includes the event.
- `src/Modules/Authentication/**` -- the issue in `FinishAsync`, the pending markers, a reveal (decrypt) and a confirm service, and custody wiring.
- `src/Modules/Protocol/**` -- the `recovery_codes` step in Current and the resume guard, the create answer, the two endpoints, and a `RevealOnce` response type.
- `src/Gatekeep.Host.Hosted/*` -- pass `IKeyCustody`.
- `packages/hosted-screens/src/RecoveryCodesScreen.tsx`, `apps/hosted-login/**`, `packages/ui/src/messages.tsx` -- the screen, reveal on show, Copy, Download, the checkbox validation, confirm, and clearing on `pagehide`.
- The purge and export lists, the audit catalogue, the threat model, and the pins listed in the Code Map.
- Tests:
  - `tests/Isolation/Identity/RecoveryCodeIssueTests.cs`: every server matrix row, including custody failure through `ControlledCustody`, the HMAC check, and the no-leak checks over the step JSON, the page HTML and the audit rows.
  - `tests/browser/hosted-recovery-codes.spec.ts`: the list, Copy, Download filename, unticked message, confirm, Back, light and dark, axe.

**Acceptance Criteria:**
- Given stored codes, when a revealed code is normalized and HMACed with the Tenant's `hmac` key, then it equals exactly one row's `code_hmac`, and no row holds plaintext.
- Given the first response of `/login` on the `recovery_codes` step, when its HTML and JSON are searched, then no code and no ciphertext appears.
- Given a deleted User with codes, when the purge runs, then their `recovery_code` rows are gone.

## Spec Change Log

## Review Triage Log

## Design Notes

- **Pending ciphertext, not generate-on-reveal.** AD-24 says "A pending value is Transit ciphertext until confirmed". HMAC rows written at create make the codes durable in the same command as the passkey, and a reload before Continue shows the same set rather than a different one the User may have half-saved.
- **Rows count only once confirmed** (`confirmed_at`), so codes the User never saw can't be used (6.8 will match `confirmed_at IS NOT NULL AND used_at IS NULL`).
- **No FR-48 trigger:** first issue rides on "Passkey added", which already revokes and notifies. Regenerated and used codes stay pending on 16-6 and 6.8.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker (`dotnet build` and `pnpm -r build`). Regenerate the audit catalogue with the Architecture Generator. The OpenAPI document is unchanged (Hosted isn't in it).
