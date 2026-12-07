---
title: 'Story 6.5a: Require first-Factor enrolment at sign-in, with the enrolment email check'
type: 'feature'
created: '2026-12-07'
baseline_revision: 'd54b4ca4de6b5dc22865193f3d8b4e96abe342e3'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-1-create-a-passkey.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-4-set-mfa-policy.md'
warnings: ['oversized']
deferred:
  - summary: >-
      A required Passkey offer has no way out in a browser without WebAuthn, or for a User who keeps cancelling.
    evidence: |-
      Under Always with only the Passkey row (6.5a), PasskeyOfferScreen hides Not now; 6.5b adds the TOTP row, and a back-to-choice link may still be wanted.
    location: >-
      packages/hosted-screens/src/PasskeyOfferScreen.tsx
    severity: medium
---

<intent-contract>

## Intent

**Problem:** Story 6.4 stores the MFA policy, but nothing reads it. Under Always, a password sign-in or a fresh signup still gets a Session straight away, even when the User has no second method (FR-25). Story 6.5 is split in two: this half (6.5a) carries its email-code acceptance criteria, and 6.5b carries TOTP enrolment.
- A stolen password must stop before a first Factor can be enrolled.
- The email-code primitive the check needs doesn't exist yet. Story 14.6 will reuse it.

**Approach:**
- At the end of a password sign-in or a signup verification, read the Tenant's MFA policy. Under Always, a User with no Passkey and no Factor gets no Session.
- The transaction holds the User instead, and enrolment runs as Hosted steps:
  - after a password, an email code check;
  - after signup verification, no check;
  - then a Factor choice screen;
  - then the chosen method's enrolment. In this story that is only the 6.1 Passkey creation, made mandatory.
- Completion issues the Session, notifies the User, revokes their other Sessions, shows Recovery Codes (6.2) and redirects.

## Boundaries & Constraints

**Always:**
- **The gate:**
  - **Where:** in `SignInService` after the Block/Delete hold and the Connection check, and in `SignUpService` where it would start the Session after verification (`ContinueAsync`, `VerifyLinkAsync` → `AuthenticateAsync`).
  - **Who:** policy `always` (from `ITenants.GetMfaSettingsAsync`), and the User has no Passkey and no Factor. A Factor is any `webauthn_credential` of kind `security_key` (and, from 6.5b, a TOTP factor), read through an Identity port.
  - **No Session:** no `user_session`, no session cookie and no `authenticated` step. Instead, a new nullable `signin_transaction.enrolling_user_id` (FK to the User, same Tenant) is set.
  - **Steps:** the password path records `enrolment_code_sent` and the signup path `enrolment_choice`.
  - **Policy Never, or a User who already holds a Passkey or Factor:** behaves exactly as today (6.7 adds the challenge).
- **Email code primitive:** new table `email_code`, owned by Authentication. Columns: `tenant_id`, `id`, `user_id`, `purpose` (CHECK, `enrolment` for now), `transaction_id`, `code_hmac`, `key_version`, `expires_at`, `attempts`, `consumed_at`.
  - **Rules:** full new-table checklist (RLS, row guard, `TableRegistry`, grants, seeds, purges, `TenantTablesTests`).
  - **Code:** 6 random digits, from a CSPRNG with no modulo bias. Stored only as `IKeyCustody.HmacAsync` under the Tenant `hmac` key, with the label prefix `gatekeep-email-code\0` and the purpose and user bound into the input.
  - **Lifetime:** `SecurityLimits` constants: 6 digits, 10 minutes, 5 attempts. A new issue for the same purpose and transaction consumes the earlier one. Its attempt count carries over, so a resend doesn't reset it.
  - **Verify:** compares HMACs in constant time and is single-use (consumed on success). A wrong code increments `attempts`, and at 5 the code is spent.
  - **API:** a contract `IEmailCodes` (Issue → the code as `Secret<string>` for the job only; Verify → `Verified | Incorrect(attemptsLeft) | Expired | Exhausted`), documented for reuse by 14.6.
  - **Sending:** the code goes out by the existing `notifications.email.send` job with `OneTimeCodeTemplate` and the code as the job's `credential` (Transit ciphertext, erased after send). It never appears in a log, audit detail or response. A canary flow proves it.
- **Hosted endpoints:**
  - `POST /login/api/enrolment/email-code` with `{stepVersion, code}`, at `enrolment_code_sent`:
    - correct → step `enrolment_choice`;
    - incorrect → the same step with error `code_incorrect` and `attemptsLeft`;
    - expired → `code_expired`;
    - exhausted → `code_attempts_exhausted`.
  - `POST /login/api/enrolment/email-code/resend` issues a new code within the per-recipient email limit, answering the same step whatever the limit did.
  - Both endpoints need Origin and CSRF, are guarded on their step, and are refused at any other step (`AnswerCurrentAsync`).
  - Wrong codes are counted after verification against `signin.email_code.source` (30 per 15 minutes) and `signin.email_code.tenant` (1200 per 15 minutes); over either limit, they get the existing limited answer.
- **Factor choice:** step `enrolment_choice` lists the methods the User can enrol here:
  - `passkey` is always listed;
  - `totp` and `security_key` are listed only when the Tenant allows them and their enrolment exists. In this story neither exists, so the list is `["passkey"]`.
  - `POST /login/api/enrolment/choose` with `{stepVersion, method}` moves to that method's enrolment. For `passkey`, that is the 6.1 offer step with `required: true`, which means no "Not now", and skip is refused.
- **Passkey enrolment without a Session:** the 6.1 options and finish endpoints find the User from `enrolling_user_id` when it is set, instead of from the live Session.
  - **On finish:** start the Session (amr `["pwd","mfa"]`, the database Connection), set `authenticated_session_id` and clear `enrolling_user_id`.
  - Then run 6.1's notification and `RevokeAccess(User, except the new Session, CredentialChange)`, and 6.2's Recovery Codes step. The Session cookie is set at the same answer.
- **Resume:** with enrolment pending there is no Session, so `/authorize` can't skip it. `HostedAuthorizationSignIn.ResumeAsync` and `SignInStepResponses.Current` treat the new steps as pending, and a later step requested directly is refused.
- **Events:**
  - `authentication.enrolment.required`: the User was sent to enrolment; actor and target are the User.
  - `authentication.email_code.sent`: anonymous actor, target the User, no detail.
  - `authentication.email_code.failed`: written only when a code is exhausted.
  - Passkey creation keeps `identity.passkey.created`.
  - All summaries are one line of 200 characters or fewer, and the catalogue is regenerated.
- **UI:**
  - **Screens:** two new Hosted screens with all copy in `messages.tsx`.
    - "Confirm it's your email" uses a new shared `code-input` (label "Verification code", `inputmode="numeric"`, `autocomplete="one-time-code"`, paste accepted, spaces stripped, never auto-submits), Continue, and "Send a new code".
    - "Secure your account" ("{Tenant} requires a second step at sign-in.") lists a new shared `method-row` per method: the whole row is a button with title, subtitle and chevron. The Passkey row reads "Passkey", "Recommended · phishing-resistant".
  - **Errors:** "That code is incorrect. {n} attempts left.", "This code has expired. Request a new one." and "Too many attempts. Try again later, or use another method."
  - **Passkey screen:** the existing Passkey offer screen hides "Not now" when required.
- **Cross-Tenant:** `email_code` is covered by `ArtifactRegistry` "email code" moving from `Pending("14-6")` to Covered, with a test that a Tenant A transaction's code is refused at B.
- **Pins:**
  - route registries: RouteRegistry, `screens-props-only.test.mjs` paths, the `hosted-step-server.mjs` stubs and fixtures, the fixture `HOSTED` list for new ui exports;
  - schema and catalogues: MigrateCommandTests +1, `EventClassTests`, the audit catalogue, `RevealOnceRuleTests` (only if touched), the threat model.

**Never:**
- TOTP or security key enrolment (6.5b, 6.6), or the MFA challenge for already-enrolled Users (6.7).
- A Session, session cookie or token before enrolment completes.
- Email recovery (6.9).
- Changing the policy-Never flows or the password and Passkey sign-in events.
- Treating an email code as a second factor.
- Showing the code anywhere but the email.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Never | Policy never, User with nothing | Session as today | — |
| Has a Passkey | Always, User holds a Passkey | Session as today | — |
| Gate after password | Always, no Passkey or Factor | No Session or cookie; `enrolling_user_id` set; step `enrolment_code_sent`; email job with OneTimeCode; `enrolment.required` and `email_code.sent` | — |
| Gate after signup | Always, signup verified | No Session; step `enrolment_choice` (no email check) | — |
| Correct code | Code within 10 min | `enrolment_choice` with `["passkey"]`; code consumed | — |
| Wrong code | Wrong digits | `code_incorrect`, attemptsLeft 4..1; counted | — |
| Exhausted | 5th wrong code | `code_attempts_exhausted`; code spent; `email_code.failed` | — |
| Expired | After 10 min | `code_expired` | — |
| Resend | Resend then old code | Old code refused; attempts carried over | — |
| Reused code | Correct code a second time | Refused (consumed) | — |
| Over limit | Wrong code while source over limit | 429 limited answer | — |
| Choose Passkey | `passkey` at choice | Passkey offer, `required: true`; skip refused | — |
| Enrol Passkey | Valid creation | Session amr `["pwd","mfa"]` and cookie, `enrolling_user_id` cleared, notification, other Sessions revoked, Recovery Codes step, then Redirect | — |
| Skipping ahead | Choose or Passkey finish before the code | `AnswerCurrentAsync`; nothing written | — |
| Restart | `/authorize` again mid-enrolment | New transaction from Login; no Session | — |
| Cross-Tenant | Tenant A code at B | Refused; nothing changes | — |

</intent-contract>

## Code Map

- `src/Modules/Authentication/Core/SignInService.cs:35,111,151-205` -- password path: hold :182-188, Session :190-194, `RecordAuthenticated` :50-57 (guard `completed_steps = ARRAY['identifier']`). Insert the gate here.
- `src/Modules/Authentication/Core/SignUpService.cs:295-453` -- `ContinueAsync`/`VerifyLinkAsync` offer decision (:314, :359), `AuthenticateAsync` :417 (Session + `authenticated` + `passkey_offered`).
- `src/Modules/Authentication/Contracts/IAuthentication.cs:27-70,99-118` -- `SignInSteps`, `SignInTransaction` (add `EnrollingUserId`), `PasskeyOfferPending`. `AuthenticationService.cs:34,138` reads the transaction by column index.
- `src/Modules/Authentication/Core/PasskeyOfferService.cs:57-66,102-228` -- `FinishAsync` (RevokeAccess :145-151, notification :152-157, Recovery Codes :161-166), `AccountAsync` :198-207 and `RequireOffer` :216-228 (find the User from the Session today; add the `enrolling_user_id` path). `RecoveryCodeOfferService.cs:42-64` (`ConfirmAsync` finds the User from the Session too).
- `src/Modules/Protocol/Core/HostedSignIn.cs:181-259` (`SignInStepResponses.Current`), `:338-349` (`ResumeAsync` guard), `:1216-1226` (password → cookie + Redirect), `:1344-1398` (signup continue), `:453-455` (route map); `HostedPasskeyOffer.cs:25-138`.
- `src/Modules/Protocol/Contracts/StepResponse.cs:212-265` (`StepNames`), `ProtocolContract.cs:133-148,386-420` (paths, limits), `src/Gatekeep.Kernel/Limits/SecurityLimits.cs:337-340,405-433` (email limit, sign-in limits; add email-code constants).
- `src/Modules/Tenancy/Contracts/ITenants.cs:353`, `TenantSettings.cs:66-80` -- `GetMfaSettingsAsync`/`TenantMfaSettings`.
- `src/Gatekeep.Kernel/Secrets/IKeyCustody.cs:25,63-76`, `KeyName.ForTenant(TenantKeyClass.Hmac, …)`; `src/Modules/Identity/Core/RecoveryCodes.cs:22,60,146-162` -- the HMAC template (label, timeout bound).
- `src/Modules/Notifications/Contracts/NotificationsContract.cs:71,86,92,98-99` -- send job, `OneTimeCodeTemplate`, `SecurityNotificationTemplate`, `EmailPayload(credential)`; `SignInService.EnqueueVerificationAsync` :263-272.
- `src/Modules/Sessions/Contracts/ISessions.cs:12,153-159` -- `NewSession`, `RevokeAccessAsync`.
- `src/Adapters/Postgres/Migrations/Migration20261212000000CreateRecoveryCodes.cs:27-76` -- new-table template (RLS, policies, row guard, grants, signin_transaction column). Name it `Migration20261218000000CreateEmailCodes`; MigrateCommandTests 60 → 61.
- New-table pins:
  - `src/Adapters/Postgres/Schema/TableRegistry.cs:431-442,506-517`;
  - `tests/Isolation/Tenancy/TenantSeeds.cs:67-82`, `TenantTablesTests.cs:660-678`, `TenantPurgeRegistryTests.cs:105-108`;
  - `src/Modules/Authentication/Core/AuthenticationPurge.cs:11-15`, `AuthenticationExpiredStatePurge.cs:15-16`;
  - `src/Modules/Operations/Core/UserPurge.cs:59-75`, `ManagementContract.cs:303-310` (export exclusions), `tests/Isolation/Users/UserDeleteApiTests.cs:643-688`.
  - Also grep every grant pin for `signin_transaction` (the new column): AdminCredentialIsolationTests, TenantTablesTests, DatabaseConnectionTests, SessionTablesTests.
- Frontend:
  - `apps/hosted-login/src/App.tsx`, `StepScreen.tsx`, `api.ts` (paths :73), `step.ts:224-225,535-548`;
  - `packages/hosted-screens/src/PasskeyOfferScreen.tsx` (add `required`);
  - new `packages/ui` components `CodeInput` and `MethodRow` (design L148-157; DESIGN.md:376-401; EXPERIENCE.md:125,129,169,184-185).
- Tests and registries:
  - `tests/Isolation/Canary/CanaryFlows.cs:189-329,~2553-2620` (add a flow proving the code reaches no log);
  - `tests/Isolation/CrossTenant/ArtifactRegistry.cs:47`, `RouteRegistry.cs`, `CrossTenantRouteTests.cs`;
  - `tests/Isolation/Audit/EventClassTests.cs:406-476`, `tests/Isolation/Revocation/Fr48TriggerRegistry.cs:69`. "Factor added" stays `Pending`: 6.5a adds Passkeys only, already Covered.
- Model tests: `tests/Isolation/Identity/PasskeyCreateTests.cs`, `SignUpFlow`, `SignInTests.cs`, `PasskeySignInTests.cs`; browser `tests/browser/hosted-passkey.spec.ts`, `hosted-step-server.mjs`.

## Tasks & Acceptance

**Execution:**
- Migration: `email_code` and `signin_transaction.enrolling_user_id`.
- `src/Modules/Authentication/**`: `IEmailCodes` and its implementation, the gate in both services, the enrolment service (code check, resend, choose), the Session-less Passkey path in the offer services, steps, events and limits.
- `src/Modules/Identity/**`: a port answering "has a Passkey or Factor".
- `src/Modules/Protocol/**`: endpoints, step responses, `Current`/`ResumeAsync`, paths and limit wiring.
- Frontend: `CodeInput` and `MethodRow`, the two screens, the required Passkey offer, api/step wiring, and copy.
- Tests:
  - `tests/Isolation/Identity/EnrolmentGateTests.cs` and `tests/Isolation/Authentication/EmailCodeTests.cs` cover every matrix row, including the HMAC-only storage, cross-Tenant and the canary;
  - `tests/browser/hosted-enrolment.spec.ts` covers the code screen (paste, spaces, errors, resend), the choice screen, the required Passkey (virtual authenticator, no "Not now"), light and dark, and axe;
  - plus every pin above.

**Acceptance Criteria:**
- Given policy Always and a User with no Passkey or Factor, when they sign in with a password, then no Session or token exists until they confirm the emailed code and finish enrolling a Passkey, after which a token's `amr` is `["pwd","mfa"]`.
- Given a signup just verified under Always, when it completes, then the email check is skipped and the Factor choice shows.
- Given an email code, when it is stored, then only its HMAC under the Tenant's `hmac` key is in the database, it works once, within 10 minutes and 5 attempts.

## Spec Change Log

## Review Triage Log

### 2026-12-07 — Review pass
- verdicts: 32 findings — high 1, medium 11, low 15, false 5, maybe-false 0 (3 verification-gap gaps taken as filed)
- findings:
  - `[medium]` `[patch]` IA A2: the Dev verification-off signup skipped the email check with no verified email — that path now sends the code first (grouped with BH7).
  - `[low]` `[reject]` IA B2: a resume returns to the pending step, not Login — matches the Resume bullet and the 6.1/6.2 pattern; a new authorize starts from Login.
  - `[low]` `[reject]` IA C2: resends count against the email-code limits — bounds custody calls; the answer is the same step either way, as the spec asks.
  - `[high]` `[patch]` IA D1: attempts carried only within one transaction — now carried per User and purpose across transactions (grouped with BH1, EC1, EC7).
  - `[low]` `[patch]` IA E: a reused code was refused only by the step guard — the primitive's refusal of a spent code is now tested.
  - `[low]` `[patch]` IA: signup paths and a signup enrolment through to a Session were untested — tests added.
  - `[low]` `[patch]` IA: the Passkey finish wasn't tried before the code — added to the skip-ahead test.
  - `[low]` `[reject]` IA: the cross-Tenant refusal runs only when the two codes differ — a one-in-a-million skip; binding to Tenant, User and transaction is also asserted.
  - `[false]` `[reject]` IA: the browser spec runs against the step-server stub — the established pattern for every Hosted Login browser spec.
  - `[high]` `[patch]` BH1: a restart reset the 5-attempt cap, allowing repeated guesses — carry-over per User; a restart stays exhausted until the code life passes.
  - `[medium]` `[patch]` BH2: resend after exhaustion emailed a code that could never verify — now sends nothing and answers `code_attempts_exhausted`.
  - `[low]` `[patch]` BH3: malformed input spent an attempt — all whitespace stripped; non-6-digit input counts nothing.
  - `[medium]` `[patch]` BH4: blocked User or disabled Connection at finish showed "That passkey didn't work" — Blocked step or `temporarily_unavailable`, nothing kept.
  - `[medium]` `[patch]` BH5: the enrolment Session ignored the User's own Connection — now `account.ConnectionId ?? connection.Id`.
  - `[medium]` `[patch]` BH6: no `authentication.signin.succeeded` when the enrolment Session starts — appended in the same command.
  - `[medium]` `[patch]` BH7: the Dev verification-off path skipped the check (as IA A2).
  - `[low]` `[patch]` BH8: the threat model's HMAC input was wrong — corrected to the `\0`-separated form.
  - `[low]` `[reject]` BH9: "New code sent" shows when the limit suppressed the send — the spec asks for the same answer whatever the limit did.
  - `[low]` `[patch]` BH10: `email_code.sent` had no TenantLogClass — SignIn.
  - `[medium]` `[patch]` BH11: missing tests (reused code, resend after exhaustion, purge, mid-enrolment block, Dev path) — added; the Tenant-limit and policy-switch cases rejected as low.
  - `[false]` `[reject]` BH12: pins and module-dependencies missing — EventClassTests pins classes only; module-dependencies regenerated unchanged; the grant pins were updated in the first pass.
  - `[medium]` `[patch]` VG1: no test for the Session hold at enrolment finish — blocked and Connection-off tests added.
  - `[medium]` `[patch]` VG2: the expired-state purge of `email_code` untested — seeded in ExpiredStatePurgeTests.
  - `[low]` `[patch]` VG3: resend past the limit untested — added.
  - `[medium]` `[patch]` VG4: resend after exhaustion (as BH2).
  - `[medium]` `[patch]` EC1: the purge could reset the carry-over — moot with the per-User carry-over over unexpired codes.
  - `[medium]` `[patch]` EC2: over the limit a correct code still verified (a guessing oracle) — any code over the limit now answers 429 before verifying.
  - `[medium]` `[patch]` EC3: blocked or disabled at finish looped on passkey_failed (as BH4).
  - `[medium]` `[defer]` EC4: a required Passkey offer has no way out in a browser without WebAuthn — 6.5b adds TOTP; deferred.
  - `[medium]` `[patch]` EC5: resend after exhaustion (as BH2).
  - `[false]` `[reject]` EC6: the Session's Connection (as BH5) — fixed; logged once under BH5.
  - `[false]` `[reject]` EC7: the carry-over claim — fixed by the per-User carry-over; logged under BH1.

## Design Notes

- **Split of Story 6.5:** 6.5a (this spec) carries the email-check and email-code acceptance criteria. 6.5b, "Enrol an authenticator app", carries `totp_factor`, the seed under `totp` via `RevealOnce`, QR (server-side QRCoder, per review R-8), "That code is incorrect.", and completion through the same path. `sprint-status` keeps `6-5-enrol-an-authenticator-app` in progress until 6.5b merges.
- **A Passkey counts as enrolled** (epic: "Users with no Factor or Passkey enrol at their next sign-in"). Such a User is untouched here, and 6.7 adds their challenge.
- **No Session before enrolment.** The 6.1/6.2 offers issue the Session first and hold the redirect. For a requirement, that would be a bypass, because a later `/authorize` with the cookie completes at once. Hence `enrolling_user_id` (AD-29: required steps before any Session).
- **amr `["pwd","mfa"]` after enrolment:** the User proved the password, then proved possession of a newly enrolled, user-verified Passkey within the same transaction.
- **Choice with one row:** the screen still shows, so 6.5b and 6.6 only add rows.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker (`dotnet build Gatekeep.slnx` including the test projects, then `pnpm -r build`). Regenerate the audit catalogue.

## Auto Run Result

Status: done

**Summary:** Under MFA policy Always, a User with no Passkey and no Factor gets no Session after a password sign-in or signup verification. The transaction holds the User (`enrolling_user_id`), and enrolment runs as Hosted steps. After a password (or the Dev verification-off signup) comes an email code check, then "Secure your account" (Passkey only for now), then a required Passkey creation. Completion starts the Session with amr `["pwd","mfa"]` on the User's Connection, writes `signin.succeeded`, notifies, revokes the User's other Sessions and shows Recovery Codes. The new `email_code` primitive (`IEmailCodes`) stores an HMAC under the Tenant `hmac` key: single use, 10 minutes, 5 attempts carried per User. It is sent by the email job's encrypted credential.

**Files changed:** migration `20261218000000CreateEmailCodes`; Authentication (`IEmailCodes`/`EmailCodes`, `IEnrolment`/`EnrolmentService`, the gate in SignIn/SignUp, the Session-less Passkey offer path, events, limits); Identity (`HoldsPasskeyOrFactorAsync`); Protocol (`HostedEnrolment`, steps, `Current`/`ResumeAsync`, `OverLimitAsync`); Hosted Login (`EnrolmentCodeScreen`, `EnrolmentChoiceScreen`, `CodeInput`, `MethodRow`, required Passkey offer); tests (`EnrolmentGateTests`, `EmailCodeTests`, `hosted-enrolment.spec.ts`, canary flow `protocol.enrolment`, ExpiredStatePurgeTests and the new-table pins); docs.

**Review findings:** 32 findings. 21 patched (as 11 fixes), 1 deferred (no way out of a required Passkey offer without WebAuthn), 10 rejected; each reason is in the triage log.

**Follow-up review:** recommended (`true`). Patched at entry verdict: 1 high (attempt cap reset on restart), several medium. Unverified risk: the per-User attempt carry-over and `OverLimitAsync` (count then roll back) were added after review and are covered only by tests not yet run.

**Verification:** no local test run (CI only). Docker build of `Gatekeep.slnx` with warnings as errors: 0 warnings, 0 errors; `pnpm -r build` passed; audit catalogue regenerated.

**Residual risks:** `OverLimitAsync` adds one short transaction per code submission; the browser spec runs against the stub server.
