---
title: 'Story 6.8b: Use a Recovery Code from Login (Passkey-only accounts)'
type: 'feature'
created: '2026-12-08'
baseline_revision: '88ee7d96275ef595f56422464c1131d5469f86c0'
status: 'done'
review_loop_iteration: 1
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-8a-recovery-code-at-the-challenge.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-5a-require-first-factor-enrolment.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** A User whose only credential is a Passkey (no password; FR-27) and who has lost the device can't reach the MFA step, so 6.8a's picker never helps them.

**Approach:**
- **Entry:** Login gains "Use a recovery code" (UX-DR32) on every Login page. It leads to an email-plus-code screen.
- **Passkey-only account with a valid code:** the code replaces sign-in. It is used once, every Session of the User ends, the security notification is sent, and the User must enrol a new Passkey before any Session is issued.
- **Any other account, or an unknown one:** the same "That code isn't valid.", the same work, and nothing consumed.

## Boundaries & Constraints

**Always:**
- **Entry step:** `POST /login/api/recovery-login/start {stepVersion}`, accepted only at the Login step (`completed_steps` empty), moves to step `recovery_login`. Back returns to Login, like the password step's Back.
- **Endpoint** `POST /login/api/recovery-login` with `{stepVersion, email, code}`, at `recovery_login` only:
  - **Order:** Origin and CSRF, then the step and version checks.
  - **Limits:** new `signin.recovery_login.source` (10 / 15 min) and `signin.recovery_login.tenant` (300 / 15 min), modelled on the password limits (`ProtocolContract.cs`). Over a limit gives 429 before any lookup. Every refused attempt is counted, whatever the reason, so the counting can't reveal anything.
  - **Malformed input** (the email fails the Login email validation, or `UserRecoveryCode.Normalize` returns null) answers `recovery_code_invalid`. It is counted, but makes no lookup.
- **Passkey-only:**
  - **Definition:** the account exists (`IIdentity.FindSignInAccountAsync`) with no password credential, holds at least one `kind='passkey'` credential, and is not blocked or deleted. Put the read in Identity, e.g. `IPasskeys.IsPasskeyOnlyAsync` or a field on the sign-in account.
  - **Code lookup:** only for a Passkey-only User does `IRecoveryCodes.UseAsync` (6.8a) run against that User.
  - **Otherwise** (unknown email, an account with a password, or no Passkey):
    - compute the same keyed HMAC;
    - run the same `UPDATE`, with a User id that can't match (e.g. `Guid.Empty`), so the database work and the timing match;
    - consume nothing and answer `recovery_code_invalid`.

    The answer, status, headers, cookies and step are byte-identical to a wrong code for a Passkey-only account (NFR-20).
- **On a refusal:**
  - append `authentication.recovery_login.failed` (Failure; anonymous actor; no target; no detail; one line of 200 characters or fewer);
  - nothing is written for the account.
- **Success, in one command:**
  - **Code and Sessions:**
    - mark the code used (`identity.recovery_code.used`);
    - `RevokeAccessAsync(RevocationScope.User, exceptSessionId: null, RevocationReason.CredentialChange, Actor.User)`, so every Session and Token Family of the User ends now, before the new Passkey;
    - enqueue the security notification (`SecurityNotificationTemplate`).
  - **Transaction:**
    - set `enrolling_user_id` = the User;
    - record the identifier;
    - move to the **required** Passkey creation, the existing 6.5a `PasskeyRequired` step: "Scan with your app"/Passkey offer with no "Not now".
    - No Session is started and no session cookie is set.
  - **Then:** a Passkey created there completes through the existing `EnrolmentCompletion`. That gives the Session, `RevokeAccess` except the new Session, the notification, and Recovery Codes when none are unused (6.8a re-issue).
  - **Hold checks:** a User blocked between the code and its use gets the uniform `recovery_code_invalid` and nothing is consumed. The check runs inside the same command.
- **Abandoning:** a User who leaves the required Passkey creation has used a code and keeps no Session. They can start again with another code. Every other path into the transaction stays refused while `EnrolmentPending`, as for 6.5a.
- **Policy:** this works under both Never and Always. A Passkey-only User needs no second factor: the new Passkey carries `pop,user,mfa`, as 6.5a does.
- **UI:**
  - **Login:** `LoginScreen` gains the link "Use a recovery code" near "Sign up", shown always (EXPERIENCE.md :49).
  - **New `RecoveryLoginScreen`:**
    - heading "Use a recovery code"
    - email field, prefilled if Login had one typed
    - the code field, per `code-input-recovery` (as 6.8a's field)
    - primary "Continue", and Back
  - **Error:** "That code isn't valid." on the code field.
  - **Wiring:** copy in `messages.tsx`; screens wired in `step.ts`, `api.ts`, `App.tsx` and `StepScreen.tsx`.
- **Pins:**
  - **Routes and stubs:**
    - both routes in RouteRegistry and cross-Tenant (re-carry the cookie per path);
    - `screens-props-only` paths;
    - step-server stubs, fixtures and the global CSRF allowlist.
  - **Audit and canary:**
    - the audit catalogue, `docs/audit-events.md` and `LogCatalogue.Generated.cs`;
    - a canary flow proving the code and the email reach no log, and that the email reaches no audit detail.
  - **Docs:** threat model T-11, and the NFR-20 row if there is one.
  - **Sprint status:** mark `6-8` done only in the finalize step.

**Never:**
- "No codes? Recover by email" (6.9). Leave the line out.
- Revealing whether an email exists, has a password, or holds a Passkey. That rules out any difference in answer, timing class or limit counting.
- Recovery Codes from Login for accounts with a password.
- Changing 6.8a's MFA-step path, or the Passkey sign-in at Login.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Link | Login page | "Use a recovery code" shown; start → `recovery_login` | — |
| Valid, Passkey-only | Passkey-only User, unused confirmed code | Code used; all Sessions and Families revoked; notification job; step = required Passkey creation; no Session or cookie | — |
| Then enrol | Passkey created at that step | Session (amr `pop,user,mfa`), Redirect; new codes if none unused | — |
| Wrong code, Passkey-only | Wrong code | `recovery_code_invalid`; nothing consumed; `recovery_login.failed`; counted | "That code isn't valid." |
| Used code | The same code again | Same as wrong | Same |
| Password account | Valid code of a User with a password | Same as wrong; code NOT consumed | Same |
| Unknown email | No such account | Same as wrong | Same |
| Identical answers | The four refusals above | Same status, body, headers and step | — |
| Malformed | Bad email or code shape | Same as wrong; counted; no lookup | Same |
| Over limit | Source over `signin.recovery_login.source` | 429 before any lookup | Limited answer |
| Blocked | Passkey-only User blocked | Same as wrong; nothing consumed | Same |
| Other Sessions | Passkey-only User with 2 live Sessions | Both revoked at code use | — |
| Abandon | Leave after a valid code; authorize again | Login; no Session | — |
| Not at Login | Start posted after the identifier | `AnswerCurrentAsync`; nothing written | — |
| Cross-Tenant | A's transaction at B's routes; A's code at B | Refused, or invalid; nothing consumed in A | — |

</intent-contract>

## Code Map

- **Recovery Codes (6.8a):** `IRecoveryCodes.UseAsync`/`HoldsUnusedAsync`; `RecoveryCodes.cs` (HMAC, `UPDATE ... RETURNING`); `identity.recovery_code.used`.
- **Accounts:** `IIdentity.FindSignInAccountAsync` (`IIdentity.cs:44,256`; `SignInAccount` with `CredentialId`/`PasswordHash`); `IPasskeys` (`MethodsAsync`/`HeldMethods`).
- **Timing pattern:** `SignInService.cs:19-21,143,316` (`DummyHashAsync`).
- **Required Passkey creation:** `IAuthentication.cs:204,210` (`PasskeyRequired`, `EnrolmentPending`); `PasskeyOfferService.cs:180`; `HostedPasskeyOffer.cs:18,70,146,189`; `StepResponse.Passkey(..., required)` (`StepResponse.cs:196`); `HostedSignIn.cs:264`; `EnrolmentCompletion.cs:113-135`.
- **Revoke and notify:** `ISessions.cs:153`; `Revocation.cs:64-73`; `NotificationsContract.cs:80-95`.
- **Login:** `packages/hosted-screens/src/LoginScreen.tsx:46,80-99`; `HostedSignIn.cs:962` (`PageAsync`), `:1011` (`IdentifierAsync`), `:1332` (`PasswordAsync`, Back), the routes block; `StepResponse.Login` (`:39`), `LoginData` (`:559`).
- **Limits:** the password limits and their registration in `ProtocolContract.cs` and `ProtocolServer.cs`; `SecurityLimits.cs`.
- **6.8a screen to copy:** `packages/hosted-screens/src/MfaRecoveryCodeScreen.tsx`.
- **Events:** `AuthenticationEvents.cs` (`signin.failed` is anonymous: the model to follow).
- **Tests to model:**
  - `MfaRecoveryCodeTests.cs` (seeding codes);
  - `PasskeySignInTests.cs` and `EnrolmentGateTests.cs` (a Passkey-only User, the required offer);
  - `SignInNeutralityTests`/`SignUpNeutralityTests` (identical answers);
  - `RouteRegistry.cs`, `CrossTenantRouteTests.cs`, `CanaryFlows.cs`;
  - `tests/browser/hosted-step-server.mjs`, and the Login browser spec.

## Tasks & Acceptance

**Execution:**
- **Identity:** the Passkey-only read, and a no-match consume for uniform work.
- **Authentication:** the recovery-login service (start, verify, success into the required Passkey enrolment), and the event.
- **Protocol:** routes, limits, the step and its rendering, errors.
- **Frontend:** the Login link, `RecoveryLoginScreen`, wiring, copy.
- **Tests:**
  - a new `tests/Isolation/Identity/RecoveryLoginTests.cs` covering every matrix row;
  - a neutrality test that compares the four refusal answers byte for byte;
  - browser cases: the link, the screen in light and dark, the error, axe;
  - every pin.

**Acceptance Criteria:**
- **Passkey-only success:** given a valid code from Login for a Passkey-only account, the code replaces sign-in, required Passkey enrolment follows, and every other Session has ended.
- **Other accounts:** given a code for any other account, "That code isn't valid." shows, identical to an unknown account, and no code is consumed.
- **Limits:** given repeated attempts past the limit, refusals happen before any lookup, per Tenant and per source.
- **The link:** given Login, "Use a recovery code" appears.

## Spec Change Log

From the review of the first implementation (patches on the same branch):

1. **The lost device is evicted.** When the new Passkey completes a `recovery_login` transaction, the same command deletes every other WebAuthn credential of the User (Passkeys and security keys), except the one just created, through `IPasskeys.RemoveAllExceptAsync`. Each removal writes its own event: `identity.passkey.removed` or `identity.security_key.removed` (Factor class). `gk_hosted` gains `DELETE` on `webauthn_credential` (migration `20261226000000_RemovePasskeysOnRecovery`, 65 migrations).
2. **Fresh Recovery Codes after recovery.** The same completion retires every code the User has left (`IRecoveryCodes.RetireAsync`) and issues a new set, whatever they still held, so the Recovery Codes reveal follows as it does after a first enrolment.
3. **One notification.** The recovery's completion enqueues no second security notice: the code's use already sent one.
4. **Its own success event.** A recovery's completion writes `authentication.recovery_login.succeeded` (Success, the User as Actor and target, sign-in class) in place of `authentication.signin.succeeded`, which says a password was used.
5. **Other completion paths are guarded.** An authenticator app's confirmation, a security key's registration and the MFA challenge's completion refuse a transaction that `HasPassed(RecoveryLogin)`, with nothing written: TOTP as `invalid_transaction`, the security key as a failed registration, the challenge as the current step. So no `pwd` amr can reach a recovered transaction.
6. **No dead end without WebAuthn.** Login shows "Use a recovery code" only where it shows "Sign in with a passkey". The server answers the current step to start and continue when no relying party resolves, with nothing written, looked up or used.
7. **The lock no longer tells accounts apart.** One statement reads any live User with the address `FOR SHARE`, whatever their credentials, and decides in the same statement whether they are Passkey-only and unblocked (`IPasskeys.HoldPasskeyOnlyUserAsync`). This replaces the Passkey-only read followed by `HoldForSessionAsync(found ?? Guid.Empty)`. A Block or Delete under way makes every existing account wait alike; an address no live User has takes no lock. The no-match `UPDATE` stays for non-eligible addresses. Threat model T-6 is worded to match.
8. **Missing fields are malformed.** A body with no `email` or no `code` is answered `recovery_code_invalid`, writes the failure event and is counted, like other malformed input. Only a missing or invalid `stepVersion` is an invalid request.

Accepted as built:
- (i) The "Back to login" label and the screen's body line stand as implemented.
- (ii) The recovered Session's amr stays `pop`, `user`, `mfa`: the new Passkey carries presence and verification, as a Passkey sign-in does.

Deferred:
- (iii) Making the check-then-count of the limits atomic, and keeping the Tenant-wide limit from being a lockout lever, are deferred. Every limited Hosted Login route shares the pattern; Epic 10 (backoff and lockout) owns it.

## Review Triage Log

Four reviewers (Blind Hunter, Edge Case Hunter, Verification Gap, Intent Alignment); three were re-run after an authentication error. 37 findings, deduplicated to 31. No reviewer found a way to escape the required Passkey into a Session, or any answer that tells accounts apart.

- **Patched (22):**
  - **Evict the lost device:** when a recovery completes, every other Passkey and security key is removed (`identity.passkey.removed`, `identity.security_key.removed`; migration 20261226000000 grants the DELETE) (BH1, EC1, IA1).
  - **Recovery Codes:** the remaining codes are retired and a fresh set is issued (BH7, EC7).
  - **One security notice** (EC8).
  - **`authentication.recovery_login.succeeded`** replaces "signed in with their password" (IA2).
  - **Other completion paths** refuse a recovered transaction (BH5, EC9).
  - **No link or route without WebAuthn,** so a code can't be spent into a dead end (EC2, EC10).
  - **One lookup statement** that locks any live account `FOR SHARE` (BH4, EC4, IA5).
  - **Missing fields** count as malformed (IA4).
  - **FR-48 Trait** on the Login success test (IA3).
  - **Tests:**
    - Origin and CSRF on all routes (VG1);
    - abandon in the same browser (VG2);
    - security-key-only and deleted Users in the neutrality set (VG3);
    - Tenant and source counting (VG4);
    - Token Families and another User's Session (VG5);
    - Connection disabled (VG7);
    - stale and ahead versions (VG8);
    - link states (VG9);
    - the same email in Tenant B (VG10);
    - a full then-enrol test (VG12).
- **Deferred (4):**
  - Check-then-count limit atomicity, and exceptions skipping the count (BH2, BH6, EC5). This is the same pattern as 6.5a/6.8a.
  - The Tenant-wide limit as a lever to lock everyone out of recovery (BH3, EC6). Epic 10 backoff.
  - Counting statements to prove "same work" (VG11), and the in-command hold check, which is untested (VG6).
  - No server-side test for the missing-relying-party refusal: the test host always has one.
- **Rejected (5):**
  - amr `pop,user,mfa` on a recovered Session (EC3). The new Passkey proves presence and verification, as Passkey sign-in does.
  - Microsecond `EXISTS` differences (BH9). Theoretical.
  - Two Users differing only by case (BH8). There is a unique index on `(tenant_id, lower(email))`.
  - The "Back to login" label and the body line (IA6). Accepted as copy.
  - An abandoned recovery leaves no Sessions (EC10). Intended.

## Design Notes

- **Revoking at code use** (not only at Passkey completion): someone holding a stolen device loses their Sessions at once, even if the User abandons enrolment.
- **Tighter limits than at the MFA step** (10 rather than 30 per source): the email-plus-code form is a pre-authentication surface.
- **Counting every refusal,** including malformed ones: otherwise counting would distinguish cases.

## Verification

**Commands:**
- None locally: CI is the only test run.
- Build in Docker: `dotnet build Gatekeep.slnx` (test projects included), then `pnpm -r build`.
- Regenerate the audit catalogue.

## Auto Run Result

Status: done

**Summary:** Every Login page that can create a Passkey shows "Use a recovery code". It leads to `recovery_login`: an email field, a code field, "Continue" and "Back to login".
- **Limits:** `signin.recovery_login.source` allows 10 and `.tenant` 300 per 15 minutes. Over a limit is a 429 before any lookup, and every refusal counts.
- **The lookup:** a single statement finds any live account by address `FOR SHARE` and decides passkey-only (no active password, at least one Passkey) and blocked.
- **Passkey-only User with a valid code:**
  - The code is used.
  - `RevokeAccess` ends every Session and Token Family.
  - The security notice is sent.
  - The transaction holds the User at the required Passkey creation, with no Session.
- **Completing that creation:**
  - It gives a Session with amr `pop,user,mfa`, writes `authentication.recovery_login.succeeded`, and ends any other Session.
  - Every other Passkey and security key is removed, so the lost device is evicted.
  - The remaining codes are retired and a fresh set is revealed.
- **Every other case** gets the same "That code isn't valid." with the same work, and consumes nothing: a wrong or used code, an account with a password, an unknown or deleted address, a security-key-only User, or a blocked User.
- **With 6.8a,** every acceptance criterion of Story 6.8 holds.
- **Migration** 20261226000000, which grants `gk_hosted` DELETE on `webauthn_credential` (count 65).

**Files changed:**
- **Identity:**
  - the passkey-only lookup with its lock;
  - `RemoveAllExceptAsync`;
  - `RetireAsync`;
  - the removal events.
- **Authentication:**
  - `IRecoveryLogin`/`RecoveryLoginService`;
  - the recovery completion in `PasskeyOfferService`/`EnrolmentCompletion`;
  - guards on the other completion paths;
  - the events.
- **Protocol:** `HostedRecoveryLogin` (start, continue, back), `RecoveryLoginLimits`, rendering.
- **Frontend:** the Login link, `RecoveryLoginScreen`, wiring, copy.
- **Tests:**
  - `RecoveryLoginTests`;
  - the canary `protocol.recovery_login`;
  - browser cases in `hosted-enrolment.spec.ts`, and the Login button lists in `hosted-step.spec.ts` and `hosted-passkey-signin.spec.ts`;
  - the pins: routes, cross-Tenant, `screens-props-only`, step-server stubs, rate-limit types, MigrateCommandTests 65, TableRegistry.
- **Docs:** `docs/threat-model.md` (T-6, T-11, Recovery Code row), `docs/audit-events.md`.

**CI:**
- Run 48108480693 (implementation): green.
- Run 48554165471 (review fixes): green on every job.

**Follow-up review recommended:** this is an unauthenticated account-recovery surface. Deferred items:
- limits are checked before they are counted, so the check isn't atomic;
- the Tenant-wide limit can be used as a lever to lock everyone out of recovery.