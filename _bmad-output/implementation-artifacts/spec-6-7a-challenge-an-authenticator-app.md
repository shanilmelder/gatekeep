---
title: 'Story 6.7a: Challenge an authenticator app at sign-in'
type: 'feature'
created: '2026-12-08'
baseline_revision: '36b7fda5f727ddd9b9db20776a543432793f6662'
status: 'done'
review_loop_iteration: 1
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-5b-enrol-an-authenticator-app.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-6-enrol-a-security-key.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** Under MFA Always, a User who already holds a Factor gets a full Session straight after their password (FR-25). Stories 6.5a/6.5b/6.6 only cover Users holding nothing. Story 6.7 is split, as 6.5 was:
- this half (6.7a) carries the challenge gate, the authenticator app (TOTP) challenge, code reuse, limits, Session rotation and the post-MFA refusals;
- 6.7b adds the method picker and the security key and Passkey challenges.

**Approach:**
- After the password (and at sign-up's `AuthenticateAsync`), under Always, a User who holds an allowed TOTP factor gets no Session. The transaction holds the User in a new `mfa_user_id`, and the step is `mfa_totp`.
- A correct, unused code completes sign-in with amr `["pwd","mfa"]`, rotating any Session the browser presented.
- Under Always, a Session without `mfa` is never reused at `/connect/authorize`.

## Boundaries & Constraints

**Always:**
- **Migration** `Migration20261224000000AddMfaChallenge`: `signin_transaction.mfa_user_id uuid NULL`, with a same-Tenant FK to `user` as `enrolling_user_id` has. Wrap the FK in NO FORCE / FORCE row level security on both tables (the PR #99 pattern). Grant `gk_hosted` the column as `enrolling_user_id` is granted, and update every grant pin that lists `signin_transaction` columns. MigrateCommandTests 63 → 64.
- **Pending flag:** `SignInTransaction.MfaUserId` and `MfaPending => MfaUserId is not null && !HasPassed(Authenticated)`, with the step `SignInSteps.MfaTotp = "mfa_totp"`.
- **Gate** (`IEnrolment` or a new `IMfaChallenge` in Authentication), run after 6.5a's `RequiresAsync` and in the same two places (`SignInService` before `StartOrRotateAsync`; `SignUpService.AuthenticateAsync` before its Session):
  - policy `always`, and the User holds a `totp_factor` while the Tenant allows TOTP → the transaction records `mfa_totp`, sets `mfa_user_id`, keeps the User row lock, starts no Session, sets no session cookie, and answers the step;
  - a User holding nothing allowed still enrols (6.5a);
  - a User holding only a Passkey or an allowed security key keeps today's behaviour until 6.7b;
  - Never: unchanged.
  - Read through an Identity port, e.g. `ITotpFactors.HoldsAsync`.
- **Challenge endpoint** `POST /login/api/mfa/totp` with `{stepVersion, code}`: Origin and CSRF first, at `mfa_totp`. A stale or skipped-ahead request gets `AnswerCurrentAsync` and nothing written.
  - **Over a limit:** 429 before verifying, with 6.5b's limited answer. It uses the existing `TotpLimits` (`signin.totp.source` 30 / 15 min, `signin.totp.tenant` 1200 / 15 min), so the method and source are both limited per Tenant. Only a wrong 6-digit code is counted, after verification; input that isn't 6 digits counts nothing and answers `code_incorrect`.
  - **Verify:** decrypt the stored seed under the Tenant `totp` key only now (custody bounded, buffers zeroed, as 6.5b), and match with `TotpCodes.Match` (±1 step, constant time) passing the factor's `last_used_step`.
  - **Reuse:** a code whose step is at or below `last_used_step` gets exactly the wrong-code answer (`code_incorrect`, "That code is incorrect.").
  - **Wrong code:** the same step with `code_incorrect`, plus a new audit event `authentication.mfa.failed` (Failure outcome; User as actor and target; detail `{method: "totp"}`; one line of 200 characters or fewer).
  - **Correct code, in one command:**
    - lock and update the factor's `last_used_step`/`last_used_at` by compare-and-set, audit-exempt (a lost race answers `code_incorrect`);
    - run the hold and Connection checks (`EnrolmentCompletion.CheckAsync`: Blocked → Blocked step, Connection disabled → `temporarily_unavailable`);
    - `StartOrRotateAsync` with amr `["pwd","mfa"]` on the User's Connection, passing the presented session cookie, so a Session the browser held is rotated (new identifier, old refused);
    - append `authentication.signin.succeeded`;
    - record `authenticated` with `authenticated_session_id`, clear `mfa_user_id`, set the session cookie, and answer Redirect to the resume location.
    - No `RevokeAccess`, notification or Recovery Codes: nothing about the User's credentials changed.
  - **Custody failure:** 503 and nothing kept, as 6.5b.
- **Post-MFA refusals:** while `MfaPending`, `ResumeAsync` treats the transaction as not authenticated (back to Login, as for `EnrolmentPending`). `/login/api/recovery-codes*` and `/login/api/passkey*` stay refused by their own pending flags. `SignInStepResponses.Current` maps `MfaPending` to `mfa_totp` before the `Authenticated` redirect.
- **Session reuse at `/connect/authorize`** (`HostedSignIn.cs:351-360`): under Always, a live Session whose amr lacks `mfa` is not reused, so the request goes to Login. Under Never, unchanged.
- **UI:**
  - **New `MfaTotpScreen`:** heading "Enter your code"; body "Enter the 6-digit code from your authenticator app."; 6.5a's `CodeInput`; primary "Verify".
  - **Errors:** "That code is incorrect." in the field's error. The over-limit answer is shown as 6.5b's enrolment shows it.
  - **Copy and wiring:** all copy in `messages.tsx`. `step.ts`, `api.ts` (path), `App.tsx`, `StepScreen.tsx` wiring.
- **Pins:**
  - routes: RouteRegistry and cross-Tenant routes (re-carry the cookie per path), `screens-props-only.test.mjs` paths;
  - browser stubs: `hosted-step-server.mjs` stubs, fixtures and its global CSRF allowlist; the fixture `HOSTED` list for any new ui export;
  - catalogue and canary: the audit catalogue, `docs/audit-events.md`, `LogCatalogue.Generated.cs`, `EventClassTests` if the event has a Tenant Log class, a canary flow proving the code and seed reach no log, audit row or job;
  - docs: the threat model.

**Never:**
- The method picker, security key or Passkey challenges, or "Try another method" (6.7b).
- Recovery Codes at the challenge (6.8).
- Backoff beyond the fixed windows (Epic 10).
- Changing 6.5a/6.5b/6.6 enrolment, or the Passkey sign-in (6.3), which needs no second factor.
- A seed or code in a log, audit detail, response or job.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Challenged | Always, User with TOTP, right password | Step `mfa_totp`; `mfa_user_id` set; no `user_session`, no session cookie | — |
| Sign-up path | Always, `AuthenticateAsync` for a User with TOTP | Step `mfa_totp`; no Session | — |
| Never | Policy Never, User with TOTP | Session as today | — |
| TOTP disallowed | Always, TOTP disallowed, only TOTP held | Enrolment (6.5a) | — |
| Only WebAuthn | Always, only a Passkey or allowed security key | Session as today (6.7b) | — |
| Right code | Current step's code | Session amr `["pwd","mfa"]` + cookie; `signin.succeeded`; `last_used_step` = matched step; Redirect | — |
| Rotation | Browser presents an earlier Session of the User | Same row, new identifier; the earlier cookie is refused | — |
| Reused code | The code just accepted, again (new transaction) | `code_incorrect`, identical to a wrong code; no Session | — |
| Wrong code | Wrong 6 digits | `code_incorrect`; `authentication.mfa.failed`; counted | "That code is incorrect." |
| Malformed | 5 digits or letters | `code_incorrect`; nothing counted | — |
| Over limit | Source over `signin.totp.source` | 429 before verifying; nothing written | Limited answer |
| Post-MFA URL | Resume location requested at `mfa_totp` | Not completed: back to Login; no Session; nothing issued | — |
| Recovery codes early | `/login/api/recovery-codes` at `mfa_totp` | Refused (not pending) | — |
| Session reuse | Always; browser has a live `["pwd"]` Session; authorize | Login, not reuse | — |
| Blocked meanwhile | User blocked before the code | Blocked step; nothing kept | — |
| Skipping ahead | Code posted at another step | `AnswerCurrentAsync`; nothing written | — |
| Cross-Tenant | Tenant A's transaction at B | Refused; nothing changes | — |

</intent-contract>

## Code Map

- `src/Modules/Authentication/Core/SignInService.cs:62` (`RecordEnrolling`, the model for a `RecordMfa`), `:195` (row lock), `:205-221` (6.5a gate), `:223-228` (`StartOrRotateAsync` with the presented Session, `RecordAuthenticated`).
- `src/Modules/Authentication/Core/SignUpService.cs:456-501` -- `AuthenticateAsync`, gate at :474, Session at :501 (callers :338, :389).
- `src/Modules/Authentication/Contracts/IAuthentication.cs:56-92` (step names), `:154-192` (pending flags; `EnrolmentPending` :165 is the model); `SignInTransaction` columns and the transaction SELECT.
- `src/Modules/Authentication/Core/EnrolmentService.cs:31-34` (gate), `EnrolmentCompletion.cs:69-86` (`CheckAsync`, reuse), `SessionService.cs:26` (`RotateSession` / `StartOrRotateAsync`).
- `src/Modules/Identity/Contracts/ITotpFactors.cs:57` (`TotpCodes.Match`), `src/Modules/Identity/Core/TotpFactors.cs:25,84` (insert; `VerifyAsync` passes `lastUsedStep: null` today; add stored-factor read and the `last_used_step` compare-and-set); `Migration20261220000000CreateTotpFactors.cs:64` (`gk_hosted` UPDATE grant on `last_used_step`, `last_used_at` exists).
- `src/Modules/Protocol/Core/HostedTotpEnrolment.cs:97-200` -- the handler shape: checks, `OverLimitAsync` before verifying (:128), counting a wrong code (:172), custody failure; `HostedSignIn.cs:185-260` (`Current`), `:315` (`ResumeLocation`), `:345-360` (Session reuse), `:374-415` (`ResumeAsync`), `:472-528` (routes), `:1329-1338` (password answer), `:1494/1519`, `:1588/1595`, `:1217/1233` (sign-up answers), `:1840/1873` (`LimitAsync`/`OverLimitAsync`); `ProtocolContract.cs:497` (`TotpLimits`).
- `src/Modules/Authentication/Contracts/AuthenticationEvents.cs:53-116` -- event shapes (`passkey_signin.failed` :86 is the model).
- `src/Adapters/Postgres/Migrations/Migration20261218000000CreateEmailCodes.cs` / `Migration20261211...` for the `enrolling_user_id` FK and NO FORCE pattern; newest is `Migration20261222000000CreateDeploymentRestore.cs`.
- Frontend: `packages/hosted-screens/src/EnrolmentTotpScreen.tsx` (code entry), `apps/hosted-login/src/step.ts:202,269-272,615-643`, `App.tsx:61-64`, `StepScreen.tsx:86-93,376-415`, `api.ts:79-85`; `packages/ui/src/messages.tsx:268-304`.
- Tests to model: `tests/Isolation/Identity/EnrolmentGateTests.cs` (`EnrolmentFlow.SetAlwaysAsync`, `PasswordAsync`), `TotpEnrolmentTests.cs` (limits :325,:715; `TotpFlow`), `SecurityKeyEnrolmentTests.cs`; `tests/browser/hosted-enrolment.spec.ts` / `hosted-step-server.mjs` (CSRF allowlist ~:868); `tests/Isolation/CrossTenant/RouteRegistry.cs:230-245`; `CanaryFlows.cs`; `tests/Isolation/MigrateCommandTests.cs`; grant pins in AdminCredentialIsolationTests, TenantTablesTests, DatabaseConnectionTests, SessionTablesTests.

## Tasks & Acceptance

**Execution:**
- Migration and grant pins -- `mfa_user_id`.
- `src/Modules/Identity/**` -- holds-TOTP read, stored-factor verify with `last_used_step` compare-and-set.
- `src/Modules/Authentication/**` -- the challenge gate in both paths, `MfaPending`, the challenge service (verify, complete), `authentication.mfa.failed`.
- `src/Modules/Protocol/**` -- `/login/api/mfa/totp`, `Current`, `ResumeAsync`, Session-reuse rule, path.
- Frontend -- `MfaTotpScreen`, wiring, copy.
- Tests -- `tests/Isolation/Identity/MfaChallengeTests.cs` covering every matrix row; the browser spec (screen light and dark, wrong code, success redirect, axe); every pin above.

**Acceptance Criteria:**
- Given the first factor passes under Always for a User with an authenticator app, when the database is read before the code, then no `user_session` exists for that sign-in and no session cookie was set.
- Given a code accepted once, when it is reused in its window, then the answer is identical to a wrong code.
- Given repeated wrong codes, when a source passes the limit, then further codes from it are refused before verification, per Tenant.
- Given a browser holding an earlier Session, when the challenge completes, then the Session identifier is new and the earlier one is refused.
- Given the resume location requested directly at the challenge, then no Session or code is issued.

## Spec Change Log

- **`authentication.mfa.failed` carries no `{method}` detail.** AD-16's audit detail has no free-form field, and an architecture test enforces that, so the event is written with no detail (the User as Actor and target). The method is implicit until 6.7b adds others.
- **Per-transaction wrong-code cap (added in review).** The `signin.totp.*` limits alone let one sign-in guess up to the source limit. `signin_transaction.mfa_failures smallint NOT NULL DEFAULT 0` (same migration, covered by `gk_hosted`'s table grants) counts each counted wrong or reused code in the same command, under the transaction's locked row; malformed input counts nothing. The fifth (`MfaChallenge.MaxFailures = 5`) answers `mfa_totp` with `code_attempts_exhausted`, as the fifth wrong email code does (Story 6.5a), and retires the challenge: every later code, the right one included, gets the same answer unchecked and writes nothing, so the User starts a new sign-in and gives the password again. The migration also adds a partial index on `(tenant_id, mfa_user_id) WHERE mfa_user_id IS NOT NULL` for the purge.
- **Session reuse kept for Users the gate doesn't challenge.** Refusing every Session without `mfa` under Always also sent Users the challenge would never hold (no allowed authenticator app, e.g. WebAuthn-only until 6.7b) back to Login on every request, where the password signs them in again without `mfa`: a regression with no security gain. A Session without `mfa` is now refused only when `IMfaChallenge.ChallengesAsync` (the gate sign-in uses) says the User would be challenged, and never reused with no Tenant in context.

## Review Triage Log

Four reviewers (Blind Hunter, Edge Case Hunter, Verification Gap, Intent Alignment); 33 findings, deduplicated to 24. No path reaches a Session or token while `mfa_totp` is pending.

- **Patched (12):**
  - Session reuse refused only for Users the gate would challenge, so WebAuthn-only Users keep today's reuse (BH4, IA1, VG5).
  - The reuse check fails closed with no Tenant (BH5, EC10).
  - Five wrong codes per transaction exhaust it (`mfa_failures`, `code_attempts_exhausted`, modelled on the email code) (BH1, EC1, part).
  - Partial index on `mfa_user_id` (EC9).
  - A null ConnectionId answers Unavailable instead of throwing (BH6).
  - `TokenEndpoint`'s `mfaChallenge` made required (BH9).
  - Tests: same-browser link verification (VG1), sign-up completes the challenge (VG2), concurrent right codes (VG3), purge of an `mfa_user_id`-only row (VG4), no decrypt when Tenant-limited (VG7), resume lands on Login with no authorization (VG8).
  - The canary no longer scans the log for the fixed wrong code (VG9).
  - The `{method}` detail departure recorded in the Spec Change Log (IA2, VG6).
- **Deferred (8):**
  - A per-User wrong-code counter, and the Tenant bucket refusing right codes before verifying (BH1/BH2, EC1). Epic 10 backoff; the per-transaction cap bounds one sign-in.
  - Users holding only a Passkey or security key under Always finish with `["pwd"]` (BH3, EC2). This is 6.7b, already recorded in T-11.
  - The Tenant's allowance and policy not re-checked at verify (BH7, EC5, IA3).
  - A factor deleted mid-challenge leaves the User at the step (BH8, EC4).
  - Refresh token families from before a Never→Always switch keep refreshing (EC3).
  - Lock order between the factor row and the User hold (EC8).
  - The Passkey offer and Recovery Codes check skipped when sign-up meets the challenge (EC11).
  - An undecryptable seed with no fallback (EC12); 6.7b's picker gives another method.
- **Rejected (4):**
  - A deleted User answered Blocked (EC6). The same as 6.5a/6.5b's `CheckAsync`.
  - `mfa.failed` with the User as actor (EC7). Deliberate, matching the enrolment events.
  - A blocked User's wrong code is counted before Blocked (VG12). Matches 6.5b.
  - Cross-Tenant audit assertions and a CSRF negative test (VG10, VG11). Covered by `CrossTenantRouteTests` and the shared `Login.CheckAsync`.
- **CI fix:** the resume test read `.Query` on a relative Location.
- **Note:** the exhausted answer reuses "Too many attempts. Try again later, or use another method." There is no other method until 6.7b.

## Design Notes

- **Split:** 6.7a keeps every User who holds only WebAuthn methods on today's path. Their challenge needs the picker, non-discoverable assertions (`allowCredentials`, UV discouraged, an optional `userHandle`) and a kind-aware lock, which together are 6.7b.
- **A separate `mfa_user_id`, not `enrolling_user_id`:** every enrolment flag derives from `enrolling_user_id`. Reusing it would let a challenged User reach the enrolment endpoints.
- **amr `["pwd","mfa"]`,** as 6.5a/6.5b: the same claim an enrolled User receives.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker (`dotnet build Gatekeep.slnx` including the test projects, then `pnpm -r build`). Regenerate the audit catalogue.

## Auto Run Result

Status: done

**Summary:** Under MFA Always, a User who holds an authenticator app the Tenant allows gets no Session after the password, after a sign-up's submit, Continue, or verification link. The transaction holds the User in `mfa_user_id` at step `mfa_totp`.
- **Screen:** "Enter your code" takes six digits at `POST /login/api/mfa/totp`.
- **Right code:** the code is checked under a lock on the factor row and accepted once (`last_used_step` compare-and-set). It completes sign-in with amr `["pwd","mfa"]`, rotating any Session the browser presented, and writes `signin.succeeded`.
- **Wrong, reused or malformed code:** all get "That code is incorrect.". Wrong and reused codes write `authentication.mfa.failed` and are counted per source and per Tenant. Five in one transaction exhaust it (`code_attempts_exhausted`).
- **Refusals:** the resume and post-sign-in endpoints refuse a pending challenge. Under Always, a Session without `mfa` isn't reused for a User the gate would challenge.
- **Migration:** `20261224000000` (count 64).

**Files changed:**
- **Migration:** `Migration20261224000000AddMfaChallenge.cs`. It adds `mfa_user_id` with its FK, `mfa_failures`, and a partial index.
- **`src/Modules/Identity/**`:** `ITotpFactors.HoldsAsync`/`UseAsync`.
- **`src/Modules/Authentication/**`:**
  - `IMfaChallenge`, `MfaChallengeService`, `MfaChallengeGate`
  - the gate in `SignInService`/`SignUpService`
  - `MfaPending`, `mfa_totp`
  - `authentication.mfa.failed`
  - the purge
- **`src/Modules/Protocol/**`:** `HostedMfaChallenge`, `Current`, `ResumeAsync`, the Session-reuse rule, `TokenEndpoint`.
- **Frontend:** `MfaTotpScreen`, wiring, copy.
- **Tests:**
  - `MfaChallengeTests`, plus adjustments to `EnrolmentGateTests`/`TotpEnrolmentTests`/`UserDeleteApiTests`
  - canary `protocol.mfa_totp`
  - `hosted-enrolment.spec.ts` with step-server stubs
  - pins: routes, cross-Tenant, `screens-props-only`, the audit catalogue, tables and the migration count
- **Docs:** `docs/threat-model.md` T-11, `docs/audit-events.md`.

**CI:**
- Run 48027911054 failed one test (a relative URI's `.Query`).
- Run 48041914755 is green on every job.

**Follow-up review recommended:** this is a security-critical sign-in path with deferred items (per-User counting, a re-check at verify, WebAuthn-only Users under Always until 6.7b).