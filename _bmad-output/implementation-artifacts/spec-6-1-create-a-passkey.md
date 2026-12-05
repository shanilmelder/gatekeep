---
title: 'Story 6.1: Create a Passkey'
type: 'feature'
created: '2026-12-05'
status: 'ready-for-dev'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-5-9-erase-a-user-s-data.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** Users can only sign in with a password (FR-21). Hosted Login never offers a Passkey, there's nowhere to store one, and a Tenant can't control the offer.

**Approach:**
- Right after a sign-up's email is verified and its Session starts, Hosted Login shows a "Create a passkey" card, unless the Tenant turned the prompt off.
- Creating one runs the WebAuthn registration ceremony through the Kernel `IWebAuthnVerifier`, with the RP ID and origin taken from the stored Tenant record.
- It stores a `webauthn_credential` row (kind `passkey`), writes `identity.passkey.created`, sends the security notification, and calls `RevokeAccess` for every other Session of the User; the acting Session continues.
- Owners and Editors toggle the prompt on a new Admin "Passkeys" page.

## Boundaries & Constraints

**Always:**
- **When the card shows:** a sign-up transaction records `authenticated` with a **verified** email, i.e. through `SignUpService.VerifyLinkAsync` (same browser) or `ContinueAsync` when the credential's User is verified, and the Tenant's prompt is on. Then `SignInStepResponses.Current` answers a `passkey` step, not the Redirect, until the offer is resolved (created or "Not now"). Not after a plain password sign-in, not when verification is off and the email unverified, not when the prompt is off.
- **Resolution** is recorded on `signin_transaction` as a completed step. Once resolved, Current answers the same Redirect it answers today. A post-offer URL can't skip it: Current is the only source of truth.
- **Registration ceremony** (AD-24):
  - `POST /login/api/passkey/options`: requires the `passkey` step, the live transaction's Session and the usual Origin and CSRF checks. It returns creation options from `BeginRegistration`, with RP `(ResolvedTenant.RpId, Tenant name, Login.ExpectedOrigin)`, never a request value. User verification is required, attestation is `none`, and the User's existing credentials are excluded. A fresh 32-byte challenge is stored on the transaction only as its SHA-256, with an expiry of 5 minutes; a new options call replaces it.
  - `POST /login/api/passkey`: takes the attestation and verifies it with `FinishRegistrationAsync` against the stored challenge hash. The challenge is consumed (cleared) whatever the result. On success, in one Tenant-scope command:
    - insert `webauthn_credential` (kind `passkey`);
    - append `identity.passkey.created` (Actor = the User, target = the User, no secret or credential bytes in detail);
    - `RevokeAccess(new RevocationScope.User(userId), exceptSessionId: <the transaction's Session>, RevocationReason.CredentialChange, actor)`;
    - enqueue `NotificationsContract.SendEmailJob` with `SecurityNotificationTemplate`, payload as `PasswordResetService.CompleteAsync` does (no credential data);
    - record the offer resolved;
    - then answer the Redirect.
  - Any refusal (`WebAuthnRefusal`, expired or missing challenge) answers the `passkey` step again with error "That passkey didn't work. Try again or use another method." and writes nothing else.
  - `POST /login/api/passkey/skip` ("Not now"): records the offer resolved, then answers the Redirect.
- **Cancelled sheet:** the browser's `NotAllowedError`/`AbortError` returns to the card with no error and sends nothing to the server.
- **User handle:** `"user".webauthn_handle bytea NOT NULL`, 16 random bytes per row (`uuid_send(gen_random_uuid())` as a volatile default, so existing rows are backfilled), `UNIQUE (tenant_id, webauthn_handle)`, and immutable through `user_guard_update`. It's never an internal ID.
- **`webauthn_credential`** (Tenant table, owner Identity, RLS):
  - columns: `id`, `tenant_id`, `user_id` (FK to `"user"`), `kind` CHECK in (`passkey`, `security_key`), `credential_id` (1..1023 bytes, `UNIQUE (tenant_id, credential_id)`), `public_key` (1..2048), `sign_count` (0..2^32-1), `aaguid`, `transports text[]` (same allowed list as `admin_credential`), `backup_eligible`, `backed_up`, `created_at`, `last_used_at`;
  - grants: `gk_hosted` SELECT, INSERT and UPDATE (`sign_count`, `last_used_at`); `gk_worker` SELECT and DELETE (purge); no `gk_admin` grant in this story;
  - `TableRegistry` updated in the same migration.
- **Challenge columns** on `signin_transaction`: `passkey_challenge_sha256 bytea NULL` and `passkey_challenge_expires_at timestamptz NULL`, with `gk_hosted` grants in the same migration.
- **Tenant setting:** `tenant_settings.passkey_prompt_off boolean NOT NULL DEFAULT false`. Hosted reads it through `ITenants.GetSignupSettingsAsync` (`TenantSignupSettings` gains it).
- **Admin API:** `GET` and `PUT /api/v1/tenants/{ten_}/settings/passkeys`, body and response `{ "promptOff": bool }`.
  - GET requires `tenant.configuration.read`; PUT requires `tenant.settings.manage` (both existing). Management re-checks.
  - PUT appends `tenancy.tenant.settings_updated` (existing) only when the value changes.
  - The existing `/settings` routes and body are unchanged.
- **Admin dashboard:** a "Passkeys" page in the Authentication nav group with a single row: a toggle "Offer a passkey after email verification" (on = `promptOff: false`). Saving shows a `toast`. It is read-only without `tenant.settings.manage`. No stats, attestation or user-verification selects, and no "Enable passkeys" switch.
- **Hosted card** (design L107): title "Create a passkey"; body "Sign in with your fingerprint, face or screen lock. No password to remember or leak."; ticks "Works across your synced devices" and "Can't be phished or reused"; primary "Create passkey"; text link "Not now" (tx2). All copy lives in `packages/ui/src/messages.tsx`. The bundle stays within the 150 kB budget.
- **Wiring:** Host.Hosted references `Adapters.Fido2` (module-edges and module-dependencies doc updated).
- **Registries and pins:**
  - `Fr48TriggerRegistry` "Passkey added" becomes Covered by a test tagged `[Trait("FR-48","Passkey added")]`.
  - The User purge deletes `webauthn_credential` (`UserPurgeTables`, and so `UserEraseTables`).
  - The User export includes the User's passkeys as `{ kind, createdAt, lastUsedAt, backedUp }`, never the credential ID or public key. OpenAPI and `schema.generated.ts` are regenerated.
  - Also: RouteRegistry (HostResolved login routes and the two admin routes), CanaryFlows, MigrateCommandTests (56 to 57), TenantTablesTests, TenantSeeds, the audit catalogue, and the threat model (T-11, G-8).

**Never:**
- Attestation, a stats panel, or Passkey sign-in (that's 6.3).
- Recovery Codes (6.2 inserts its step after this one).
- Security keys, MFA policy, or self-service add or remove outside the offer (16.5).
- An RP ID or origin from request headers.
- Storing the raw challenge.
- Returning credential bytes to the Admin API.
- Offering the card after a plain password sign-in, or for an unverified email.
- Changing the `/settings` PUT contract.
- Ending the acting Session.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Offer after verification | Sign-up, link verified in the same browser, prompt on | Current answers `passkey` | — |
| Verified elsewhere, Continue | Original tab continues after the email is verified | `passkey` step | — |
| Prompt off | `passkey_prompt_off = true` | Redirect as today, no card | — |
| Verification off | Dev Tenant, unverified email, authenticated | Redirect, no card | — |
| Password sign-in | Existing User signs in with a password | Redirect, no card | — |
| Create | Valid attestation for the stored challenge | One `webauthn_credential` row (kind passkey, the User's handle), `identity.passkey.created`, one security email job, the User's other Session ended with `credential_change`, the acting Session alive, then Redirect | — |
| Bad attestation | Wrong origin, RP ID, UV false, challenge mismatch, excluded credential | `passkey` step with the error; no row, event, job or revocation; challenge cleared | — |
| Expired challenge | Finish more than 5 minutes after options | The same error | — |
| Wrong step | options, finish or skip without a pending offer | `AnswerCurrentAsync`; nothing written | — |
| Not now | skip | Offer resolved, Redirect; a later Current never shows the card | — |
| Cancelled sheet | Browser `NotAllowedError` | The card with no error; no request | — |
| Cross-Tenant | A Tenant A transaction used at Tenant B | Refused like every HostResolved route | — |
| Admin toggle | Owner or Editor PUT `{promptOff:true}` | 200; settings event; Hosted stops offering | Viewer 403; malformed body 400 |

</intent-contract>

## Code Map

- `src/Gatekeep.Kernel/WebAuthn/IWebAuthnVerifier.cs:11-49` -- `BeginRegistration(WebAuthnRegistrationBegin)` and `FinishRegistrationAsync(WebAuthnRegistrationFinish)`. The records include `WebAuthnRelyingParty(Id, Name, Origin)`, `WebAuthnUser(Handle 1-64 bytes, Name, DisplayName)` and `WebAuthnRegisteredCredential(...)`, plus the `WebAuthnRefusal` set.
- `src/Adapters/Fido2/Fido2WebAuthnVerifier.cs` -- `Fido2WebAuthn.Create()` (L18) is stateless. Attestation is `none`, user verification and resident key are required, only ES256 and RS256 are allowed, and `RequireRelyingParty` (L441) needs origin host = RP ID.
- `src/Gatekeep.Host.Admin/CredentialRegistrationApi.cs:318-322` and `AdminApiServices.cs:56-60` -- the Admin registration flow: how the RP is built and how the challenge SHA-256 is stored and checked (`admin_session.registration_challenge_sha256`). Mirror it.
- `src/Modules/Admins/Core/AdminCredentials.cs:112-116` -- the passkey-or-security-key classification (6.1 always stores `passkey`).
- `src/Adapters/Postgres/Migrations/Migration20261103020000CreateAdminCredentialTable.cs` -- the credential column checks to copy. `password_credential`/`one_time_token` in `TableRegistry.cs:364-403` are the Tenant-table RLS, grant and RowGuard template. The latest migration is `Migration20261210000000UserErase.cs`.
- `src/Modules/Protocol/Core/HostedSignIn.cs`:
  - `LoginEndpoints.Map` L394-427 and paths in `ProtocolContract.cs:54-127`;
  - the POST pattern in `ContinueAsync` L1303-1356 (`Login.Of`, `CheckAsync` for Origin and CSRF, `StepVersion`, `TenantScope.BeginAsync`, `UsableAsync`, `AnswerCurrentAsync`, commit, `AnswerAsync`);
  - `SignInStepResponses.Current` L179-244 (where the `passkey` step goes);
  - `VerifyEmailPageAsync` L1364-1427, and `Login.ExpectedOrigin` L1765.
- `src/Modules/Authentication/Contracts/IAuthentication.cs:23-77` -- `SignInSteps`, the `SignInTransaction` record (add the challenge fields and the offer state).
- `src/Modules/Authentication/Core/SignUpService.cs:293-366,406-440` -- `ContinueAsync`, `VerifyLinkAsync` and `AuthenticateAsync` record `authenticated`, which is where the offer is recorded (verified email and prompt on).
- `src/Modules/Authentication/Core/PasswordResetService.cs:262-274` -- the revoke-then-enqueue security notification to copy.
- `src/Modules/Sessions/Contracts/ISessions.cs:153`, `Revocation.cs:64-95` -- `RevokeAccessAsync(context, scope, exceptSessionId, reason, actor, ct)`; reuse `CredentialChange`.
- `src/Modules/Tenancy/Contracts/TenantSettings.cs`, `ITenants.cs:310,337` -- `TenantSignupSettings`, `GetSignupSettingsAsync`, and `ResolvedTenant(TenantId, Issuer, RpId, EmailLinkBase, Name)`.
- `src/Gatekeep.Host.Admin/TenantSettingsApi.cs`, `AdminApi.cs:931,946`, `Management/Core/ConnectionManagement.cs:207` (`TenantSettingsManagement`) -- the settings API pattern to mirror for `/settings/passkeys`.
- `src/Modules/Identity/Contracts/IdentityEvents.cs` -- add `identity.passkey.created` (one line of 200 characters or fewer). Regenerate `LogCatalogue.Generated.cs` and `docs/audit-events.md` with `dotnet run --project tests/Architecture/Generator`.
- `src/Modules/Identity/Core/IdentityPurge.cs:15,66`, `src/Modules/Operations/Core/UserPurge.cs:67-82` -- purge tables. `ManagementContract.UserExportTables` and `UserManagement.Export.cs` -- the export.
- `apps/hosted-login/src/api.ts`, `step.ts:305` (readers), `StepScreen.tsx:43,143`; `packages/hosted-screens/src/*Screen.tsx` (props-only screens); `packages/ui/src/messages.tsx`; `apps/admin-dashboard/src/webauthn.ts` (`creationOptions`, `registrationRequest`, `isCancelled`), to copy into Hosted; `apps/hosted-login/scripts/check-bundle-budget.mjs:14`.
- `apps/admin-dashboard/src/shell/TenantSettingsPage.tsx:420` (`SettingsRow`, `Toggle`), `shell/nav.ts` (the Authentication group).
- `tests/Architecture/module-edges.txt:29`, `docs/architecture/module-dependencies.md` -- add `Host.Hosted -> Adapters.Fido2`. `AdminCredentialIsolationTests.cs:218-223` allows it.
- Tests and pins:
  - `tests/Isolation/Identity/SignUpTests.cs`, `SignUpFlow.cs`, `tests/Isolation/Protocol/SignInTransactionTests.cs` (flow helpers);
  - `tests/browser/hosted-*.spec.ts` with `hosted-step-server.mjs`, and the virtual-authenticator example in `credential-setup.spec.ts:45-48`;
  - `tests/Isolation/Revocation/Fr48TriggerRegistry.cs:72` ("Passkey added" is Pending 16-5, and becomes Covered);
  - `tests/Isolation/CrossTenant/RouteRegistry.cs:111,182-215`, `ArtifactRegistry.cs:44` (stays Pending 6-3);
  - `tests/Isolation/Canary/CanaryFlows.cs:521`, `tests/Isolation/MigrateCommandTests.cs:20,28,43,78`, `TenantTablesTests.cs:669-675`, `TenantSeeds.cs`, and the `UserReferenceRegistryTests`/`UserEraseRegistryTests`/`UserExportRegistryTests`;
  - `docs/threat-model.md:5,208,320`.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261211000000CreatePasskeys.cs` -- one migration: the `webauthn_credential` table with RLS and grants; `"user".webauthn_handle` with its UNIQUE constraint, guard-trigger immutability and the `gk_hosted` SELECT grant; the `signin_transaction` challenge columns and grants; `tenant_settings.passkey_prompt_off` and its grants -- the schema in one change.
- `src/Adapters/Postgres/Schema/TableRegistry.cs` -- the entries and grants matching the migration.
- `src/Modules/Identity/**` -- a contract and core to read the User's handle and credential IDs, insert a passkey with its event, and purge the User's credentials -- Identity owns the table.
- `src/Modules/Authentication/**` -- the offer state on the transaction (recorded with `authenticated` on the verified sign-up paths when the prompt is on), challenge store and consume, and a passkey service that orchestrates finish (Identity insert, `RevokeAccess`, notification, resolve) and skip.
- `src/Modules/Protocol/Core/HostedSignIn.cs`, `ProtocolContract.cs` -- the `passkey` step in Current, and the three endpoints following the `ContinueAsync` pattern.
- `src/Gatekeep.Host.Hosted/*` -- the Fido2 reference and DI wiring.
- `src/Modules/Tenancy/**`, `src/Modules/Management/**`, `src/Gatekeep.Host.Admin/*` -- the setting read and write, and the `/settings/passkeys` GET and PUT with re-checked capabilities and the event.
- `apps/hosted-login/**`, `packages/hosted-screens/src/PasskeyOfferScreen.tsx`, `packages/ui/src/messages.tsx` -- the card, the WebAuthn helper, and the cancel and error handling.
- `apps/admin-dashboard/src/shell/PasskeysSettingsPage.tsx`, `nav.ts`, `packages/api-client/**` -- the Passkeys page and the client calls.
- The User export, `IdentityEvents` and catalogue, the threat model, the module-edges doc, and OpenAPI with `schema.generated.ts` -- the pins listed in the Code Map.
- Tests:
  - `tests/Isolation/Identity/PasskeyCreateTests.cs`: every matrix row except the browser-only ones, a virtual credential built with a test helper, and the FR-48 trait.
  - `tests/Isolation/Tenancy/PasskeySettingsApiTests.cs`: GET, PUT, 403, 400 and the event.
  - `tests/browser/hosted-passkey.spec.ts`: the card, create with a virtual authenticator, cancel with no error, Not now, the error copy, light and dark, axe.
  - The admin passkeys browser spec.
  - The updated registries and pins.

**Acceptance Criteria:**
- Given a registration, when options are issued, then the RP ID and origin equal the stored Tenant's `rp_id` and issuer origin whatever the request's Host header, `userVerification` is `required` and `attestation` is `none`.
- Given a created Passkey, when its row is read, then it holds the User's `webauthn_handle`-bound credential with kind `passkey`, and the export lists it without credential bytes.
- Given the purge of a deleted User, when it runs, then their `webauthn_credential` rows are gone.

## Spec Change Log

## Review Triage Log

## Design Notes

- **Offer only after verification.** FR-21 and EXPERIENCE L183/L268 say "after email verification", and the story's AC1 says "Given a verified email". The Admin design's "Progressive enrollment for password users" label belongs to the cut stats and policy panel, so the toggle is reworded to match.
- **Handle per User, not per credential,** so 6.3 can map an assertion's userHandle to one User. 16 random bytes from `gen_random_uuid()` is opaque and needs no extension.
- **The challenge lives on `signin_transaction`,** mirroring `admin_session.registration_challenge_sha256`. The transaction is already the only record of the sign-in state.
- **`CredentialChange` is reused** as the revocation reason, so no `end_reason` check changes.
- **A dedicated `/settings/passkeys` route** avoids breaking the replace-all `/settings` PUT, whose body requires every field.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker, then regenerate the contract with `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out`, and the catalogue with the Architecture Generator. Expected: only the passkey settings routes and the export's passkeys schema are added.
