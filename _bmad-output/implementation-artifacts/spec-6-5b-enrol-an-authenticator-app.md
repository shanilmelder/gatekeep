---
title: 'Story 6.5b: Enrol an authenticator app'
type: 'feature'
created: '2026-12-07'
status: 'ready-for-dev'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-5a-require-first-factor-enrolment.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** Story 6.5a sends a User with no second method to the "Secure your account" choice under MFA Always, but the only row is a Passkey. Story 6.5 still owes TOTP (FR-26), and its criteria are not met yet:
- the seed is stored as Transit ciphertext under `totp` and shown only through `RevealOnce`;
- "That code is incorrect." keeps the seed;
- completion notifies the User and revokes their other Sessions.

A User without WebAuthn has no way through enrolment (6.5a's deferred item).

**Approach:**
- Add the `totp_factor` table (Identity).
- During 6.5a's enrolment, add an "Authenticator app" row to the choice when the Tenant allows TOTP. Choosing it generates a seed, held encrypted on the sign-in transaction and revealed once with a server-rendered QR.
- A correct 6-digit code stores the Factor and completes enrolment through the same path as the Passkey: Session, `signin.succeeded`, notification, `RevokeAccess` except the new Session, and Recovery Codes.

## Boundaries & Constraints

**Always:**
- **Table:** `totp_factor` is owned by Identity, with columns `tenant_id`, `id`, `user_id`, `seed_ciphertext`, `key_version`, `created_at`, `last_used_step`, `last_used_at`. It goes through the full new-table checklist (RLS, row guard, `TableRegistry`, grants, seeds, purges, user delete and export exclusions, `TenantTablesTests`). Constraints and grants:
  - at most one per User (unique on `(tenant_id, user_id)`);
  - `seed_ciphertext` uses the vault ciphertext CHECK, as the Recovery Code columns do;
  - `gk_hosted` may insert, select, and update only `last_used_step` and `last_used_at`. `gk_admin` gets nothing; `gk_worker` reads only the references its purges use.
- **Seed:** 20 random bytes (160-bit, RFC 4226).
  - **At rest:** encrypted with `IKeyCustody.EncryptAsync(KeyName.ForTenant(TenantKeyClass.Totp, tenantId), tenantId, …)` (the Tenant ID is the associated data), with plaintext buffers zeroed and the custody call bounded, as `RecoveryCodeSets` does.
  - **While pending:** the seed is held only as the new `signin_transaction.totp_seed_ciphertext` (vault CHECK).
  - **Decryption:** only at the moment of use (setup reveal, code check).
- **TOTP:** RFC 6238 is implemented in-house (HMAC-SHA1, 30-second step, 6 digits). The check accepts the current step and one step either side, compares in constant time, and refuses a step at or below `last_used_step`. `TotpTests` checks it against the RFC 6238 vectors.
- **Enrolment choice:** `EnrolmentMethods` lists `totp` after `passkey` when the Tenant's `mfa_totp_allowed` is true. `POST /login/api/enrolment/choose` with `totp` moves to step `enrolment_totp`.
  - A new seed is generated and its ciphertext stored. It replaces any earlier one only when there is none (the seed stays until the screen closes). Choosing again after leaving the screen issues a new one.
  - `totp` is refused when the Tenant disallows it.
- **Setup reveal:** `POST /login/api/enrolment/totp` (Origin and CSRF, at `enrolment_totp`) answers a `RevealOnce` response, never embedded in the step's first-response JSON. It holds:
  - `setupKey`: Base32, unpadded, uppercase;
  - `otpauthUri`: `otpauth://totp/{Tenant display name}:{email}?secret=…&issuer={Tenant display name}&digits=6&period=30`, URL-encoded;
  - `qr`: the QR of that URI as an SVG `viewBox` size and one `path` `d` string, rendered server-side with QRCoder (new NuGet dependency, medium error correction, quiet zone 4). Add it to `Directory.Packages.props`, the Hosted lock file and `THIRD-PARTY-NOTICES.md`.

  It is added to the `RevealOnceRuleTests` allow-lists, and `IStepPages.WriteRevealAsync` is widened to take it.
- **Confirm:** `POST /login/api/enrolment/totp/confirm` with `{stepVersion, code}` (6 digits after stripping whitespace).
  - **Wrong code:** answers the same step with error `code_incorrect` and the seed kept. It is counted after verification against `signin.totp.source` (30 per 15 minutes) and `signin.totp.tenant` (1200 per 15 minutes). Over either limit, any submission answers the limited 429 before verifying (as 6.5a's code check). Input that isn't 6 digits counts nothing.
  - **Correct code, in one command:**
    - store `totp_factor` with the seed re-encrypted fresh, or the same ciphertext, and `last_used_step` set to the matched step;
    - clear `totp_seed_ciphertext`;
    - append `identity.totp_factor.added` (actor and target the User, no detail);
    - complete enrolment exactly as 6.5a's Passkey finish does: hold check (Blocked → the Blocked step), Connection check (`temporarily_unavailable`), Session with amr `["pwd","mfa"]` on the User's Connection, `authentication.signin.succeeded`, `SecurityNotificationTemplate` job, `RevokeAccess(User, except the new Session, CredentialChange)`, then 6.2's Recovery Codes step (or Redirect when codes are already confirmed), with the Session cookie set.
  - **Shared code:** factor the completion out of `PasskeyOfferService` into one shared path rather than copying it.
- **Gate:** `HoldsPasskeyOrFactorAsync` also counts a `totp_factor`, so a User with TOTP is no longer sent to enrolment. The 6.7 challenge comes later.
- **FR-48:** `Fr48TriggerRegistry` "Factor added" moves from `Pending("16-5")` to Covered by the confirm test.
- **UI:**
  - **Choice row:** "Authenticator app", "6-digit codes".
  - **TOTP screen** (design L159-167 and EXPERIENCE.md:186,387):
    - heading "Scan with your app", subtitle "Use any authenticator app, then enter the code.";
    - numbered steps;
    - a QR of dark modules on `#fff` in every theme, through the reserved `packages/ui/src/qr/qr-code.tsx` (renders the server's path; `role="img"`, label "QR code for your authenticator app. Can't scan it? Use the setup key below.");
    - a labelled "Setup key" shown in groups of 4, whose `CopyButton` copies it unspaced;
    - an "Open in authenticator app" link to the `otpauth` URI, shown on narrow viewports;
    - the 6.5a `CodeInput`, and primary "Verify & continue".
  - **Wrong code:** "That code is incorrect." in the field's error, and the same QR and key.
  - **Copy:** all copy lives in `messages.tsx`. No new Hosted JS dependency; the bundle stays within budget.
- **Pins:**
  - routes and stubs: RouteRegistry, the `screens-props-only.test.mjs` paths, the `hosted-step-server.mjs` stubs and fixtures, the fixture `HOSTED` list for new ui exports;
  - schema, catalogue and limits: MigrateCommandTests +1, the audit catalogue and `EventClassTests`, rate-limit registries (`TenantKeyedTypes`);
  - docs and canary: the threat model, and a canary flow proving the seed and setup key reach no log, audit row or job payload.

**Never:**
- The TOTP MFA challenge at sign-in, code-reuse refusal at sign-in, or factor removal (6.7, 16.5).
- Security keys (6.6).
- A seed in plaintext at rest, in a log, an audit row, the step JSON, or a job payload.
- A client-side QR or TOTP library.
- TOTP enrolment outside first-Factor enrolment (self-service is 16.5).
- Changing 6.5a's email-code check.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Row shown | Always, TOTP allowed, at choice | Methods `["passkey","totp"]` | — |
| Row hidden | TOTP disallowed | Methods `["passkey"]`; choose `totp` refused | — |
| Choose TOTP | `totp` at choice | Step `enrolment_totp`; `totp_seed_ciphertext` set (vault ciphertext, Tenant AD); no seed in the step | — |
| Reveal | POST reveal | `RevealOnce` with setup key, otpauth URI and QR path; same seed on a second reveal | — |
| Wrong code | Wrong 6 digits | `code_incorrect`; seed unchanged; counted | — |
| Malformed | 5 digits or letters | `code_incorrect`; nothing counted | — |
| Over limit | Any code while source over limit | 429 before verifying | — |
| Correct code | Current, previous or next step | `totp_factor` stored (ciphertext, `last_used_step`); seed column cleared; Session amr `["pwd","mfa"]` and cookie; `totp_factor.added`, `signin.succeeded`; notification job; other Sessions revoked; Recovery Codes step | — |
| Old step | Code two steps back | `code_incorrect` | — |
| Blocked meanwhile | User blocked before confirm | Blocked step; nothing stored | — |
| Has TOTP | Next sign-in under Always | No enrolment (gate counts TOTP) | — |
| Skipping ahead | Reveal or confirm before choosing TOTP | `AnswerCurrentAsync`; nothing written | — |
| Cross-Tenant | Tenant A transaction's confirm at B | Refused; nothing changes | — |

</intent-contract>

## Code Map

- `src/Modules/Authentication/Contracts/IEnrolment.cs:7-23` -- `EnrolmentMethods` (make `Available` Tenant-dependent: passkey, plus totp when allowed); `src/Modules/Authentication/Core/EnrolmentService.cs:31,125` -- `RequiresAsync`, `ChooseAsync`.
- `src/Modules/Authentication/Core/PasskeyOfferService.cs:43,76,155-200,272-280` -- the enrolment completion to factor out and share: `EnrolledAmr`, the hold and Connection checks, the Session on the User's Connection, `signin.succeeded`, notification, `RevokeAccess`, Recovery Codes, clearing `enrolling_user_id`.
- `src/Modules/Identity/Core/Passkeys.cs:86-95` -- `HoldsPasskeyOrFactorAsync` / `SelectHoldsMethod` (add `totp_factor`); `src/Modules/Identity/Core/RecoveryCodes.cs`, `IdentityPurge.cs:22,76` -- Identity table and purge patterns.
- `src/Modules/Identity/Core/RecoveryCodeSets.cs` (`EncryptAsync` :22-48, `BoundedAsync` :84-97, ciphertext check :39-42,99-100) -- the custody template for the seed; `src/Gatekeep.Kernel/Secrets/IKeyCustody.cs:63-74`, `KeyName.ForTenant(TenantKeyClass.Totp, …)`.
- `src/Gatekeep.Kernel/Secrets/RevealOnce.cs`, `src/Modules/Protocol/Contracts/StepResponse.cs:470-513` (`RecoveryCodesReveal`, `IStepPages.WriteRevealAsync`), `src/Modules/Protocol/Core/HostedRecoveryCodes.cs:18-67`, `HostedStepPages.cs:30-34`, `tests/Isolation/Protocol/TestStepPages.cs`, `tests/Architecture/RevealOnceRuleTests.cs:26-46`.
- `src/Modules/Protocol/Core/HostedEnrolment.cs` (6.5a endpoints, `OverLimitAsync` use) and `HostedSignIn.cs` (`Current`, `ResumeAsync`, route map), `ProtocolContract.cs` (paths, limits), `src/Gatekeep.Kernel/Limits/SecurityLimits.cs` (add TOTP constants).
- `src/Adapters/Postgres/Migrations/Migration20261218000000CreateEmailCodes.cs` (newest; the NO FORCE pattern around an FK added to an existing FORCE-RLS table) and `Migration20261212000000CreateRecoveryCodes.cs:27-76` (Identity table, vault CHECK on a `signin_transaction` ciphertext column). Name it `Migration20261220000000CreateTotpFactors`; MigrateCommandTests 61 → 62.
- New-table pins (as 6.5a): `TableRegistry.cs`, `TenantSeeds.cs`, `TenantTablesTests.cs`, `TenantPurgeRegistryTests.cs`, `UserPurge.cs:59-75`, `ManagementContract.cs:303-310`, `UserDeleteApiTests.cs`, and the `signin_transaction` grant pins (grep AdminCredentialIsolationTests, TenantTablesTests, DatabaseConnectionTests, SessionTablesTests).
- `tests/Isolation/Revocation/Fr48TriggerRegistry.cs:69` -- "Factor added".
- Frontend:
  - `packages/hosted-screens/src/EnrolmentChoiceScreen.tsx`, `RecoveryCodesScreen.tsx` (OneTimeReveal/CopyButton pattern);
  - `packages/ui/src/components/CodeInput.tsx`, `MethodRow.tsx` (named by visible text);
  - the reserved `packages/ui/scripts/check-no-raw-hex.mjs:11` QR exception path;
  - `apps/hosted-login/src/App.tsx` (reveal fetch pattern :240-257), `api.ts`, `step.ts`, `StepScreen.tsx`.
- `Directory.Packages.props`, `src/Gatekeep.Host.Hosted/packages.lock.json` (and any other lock file that pulls the Protocol module), `THIRD-PARTY-NOTICES.md`.
- Model tests: `tests/Isolation/Identity/EnrolmentGateTests.cs`, `tests/Isolation/Authentication/EmailCodeTests.cs`, `tests/browser/hosted-enrolment.spec.ts`, `tests/Isolation/Canary/CanaryFlows.cs` (`protocol.enrolment`).

## Tasks & Acceptance

**Execution:**
- Migration: `totp_factor` and `signin_transaction.totp_seed_ciphertext`.
- `src/Modules/Identity/**`: `ITotpFactors` (store, holds) and the RFC 6238 check, the seed custody helper, and the purge and export wiring.
- `src/Modules/Authentication/**`: the Tenant-dependent methods, the TOTP enrolment (choose, reveal, confirm), the shared enrolment completion, events and limits.
- `src/Modules/Protocol/**`: the endpoints, the `RevealOnce` setup response, `Current`/`ResumeAsync`, paths and limits.
- QRCoder package wiring.
- Frontend: `qr-code.tsx`, the TOTP screen, the choice row, api/step wiring, and copy.
- Tests:
  - `tests/Isolation/Identity/TotpEnrolmentTests.cs` covers every matrix row;
  - `tests/Isolation/Identity/TotpTests.cs` covers the RFC 6238 vectors, the window and the last-used step;
  - `tests/browser/hosted-enrolment.spec.ts` covers the row, the TOTP screen (QR on white in dark mode, setup key copy unspaced, wrong code keeps the seed, success to Recovery Codes), light and dark, and axe;
  - plus every pin above.

**Acceptance Criteria:**
- Given a User enrolling TOTP, when the database is read at any point, then the seed exists only as Transit ciphertext under the Tenant's `totp` key, and the setup key reaches the browser only through the reveal endpoint.
- Given a wrong code, when the User retries with the right one, then the QR and setup key shown are unchanged and enrolment completes.
- Given enrolment completes, when the User's earlier Sessions are checked, then they are ended, the new one continues, and a security notification job exists.

## Spec Change Log

## Review Triage Log

## Design Notes

- **Server-side QR (review R-8):** the Hosted bundle keeps an empty dependency allow-list. The server renders the QR into one SVG path, and `qr-code.tsx` (the file the raw-hex check already reserves) draws it on `#fff`.
- **Seed on the transaction until confirmed:** this is why the seed "stays until the screen closes". An abandoned transaction's ciphertext dies with it. `totp_factor` is written only on a correct code, so no unconfirmed Factor ever exists.
- **amr `["pwd","mfa"]`,** as 6.5a: proof of the password plus possession of a freshly enrolled second factor in one transaction.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker (`dotnet build Gatekeep.slnx` including the test projects, then `pnpm -r build`). Regenerate the audit catalogue and lock files.
