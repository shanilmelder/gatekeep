---
title: 'Story 6.7b: Challenge a security key or Passkey, and pick another method'
type: 'feature'
created: '2026-12-08'
baseline_revision: 'ddf80cc14e01d9c8ffb04256cfb9faa9aab6f887'
status: 'done'
review_loop_iteration: 1
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-7a-challenge-an-authenticator-app.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-6-enrol-a-security-key.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** After 6.7a, under MFA Always only Users holding an allowed authenticator app are challenged. A User whose second factor is a Passkey or a security key still finishes with a password-only Session (`["pwd"]`). A User who holds several methods can't choose between them. 6.7b closes both and completes Story 6.7.

**Approach:** Under Always, every User the enrolment gate lets through is challenged.
- **First challenge:** the strongest method the User holds and the Tenant allows, in the order Passkey, security key, authenticator app (EXPERIENCE.md: "Security key challenge appears, as their strongest method").
- **Switching methods:** "Try another method" opens a picker of only those methods.
- **WebAuthn challenges:** the security key and Passkey challenges are non-discoverable WebAuthn assertions limited to the User's own credentials of that kind. Both complete exactly as 6.7a's code does.

## Boundaries & Constraints

**Always:**
- **Gate** (`MfaChallengeGate.ChallengesAsync`, used by sign-in, sign-up and Session reuse):
  - Under Always, the gate passes when the User holds at least one allowed method: a Passkey always, a security key if allowed, TOTP if allowed.
  - Add an Identity read returning the User's allowed methods, e.g. `IPasskeys.MethodsAsync` / a `HeldMethods(passkey, securityKey, totp)` result, beside `HoldsPasskeyOrFactorAsync`.
  - The first step is the strongest held method: `mfa_passkey`, `mfa_security_key` or `mfa_totp`.
  - `MfaPending` covers every MFA step. `Current` maps the latest MFA step recorded in `completed_steps`, so each challenge and choice is one recorded step. No migration is needed unless the implementer proves one is (then count 65).
- **Picker:**
  - **The step:** `mfa_choice`. `POST /login/api/mfa/choose {stepVersion, method}` moves to that method's step.
  - **Validation:** a method the User doesn't hold, or the Tenant doesn't allow, answers 400 `method_unavailable` and writes nothing. Only the current MFA step (a challenge or the choice) may choose.
  - **Reaching it:** "Try another method" on each challenge screen posts `{stepVersion, method: null}` to the same route, which moves to `mfa_choice`. The link shows only when the User has two or more methods.
  - **What it lists:** the User's methods in the order Passkey, security key, authenticator app, with rows "Passkey", "Security key", "Authenticator app" (the 6.6 choice rows and icons). The heading is "Choose another method".
- **Security key challenge** (`mfa_security_key`):
  - **Endpoints:** `POST /login/api/mfa/security-key/options` and `POST /login/api/mfa/security-key`.
  - **Options:** `allowCredentials` holds the User's `kind='security_key'` credentials, with their transports. `userVerification` is `discouraged`. Store the challenge in the transaction's `passkey_challenge_*` columns (5 min lifetime), as 6.3 and 6.6 do.
  - **Finish:** consume the challenge first. The asserted credential must be one of the User's security keys, locked FOR UPDATE: User first, then the credential, as `Passkeys` does. User presence is required, and UV is not.
  - **User handle:** may be absent. If present, it must equal the User's handle.
  - **Afterwards:** advance the signature counter (compare-and-set) and complete.
- **Passkey challenge** (`mfa_passkey`): `/login/api/mfa/passkey/options` and `/login/api/mfa/passkey`. Same as the security key, except that `allowCredentials` holds the User's `kind='passkey'` credentials and `userVerification` is `required` (and verified).
- **WebAuthn port** (`IWebAuthnVerifier`):
  - `BeginAssertion` takes a scope: discoverable (today), or second factor with `WebAuthnCredentialUse` and the allowed credential descriptors.
  - `FinishAssertionAsync` honours it:
    - for `SecurityKey`, UV is not required;
    - for a second factor, the user handle is optional, but must match if given;
    - the credential must be in the allowed set.
  - The discoverable path (Passkey sign-in at Login, 6.3) is unchanged in behaviour.
  - The Fido2 adapter implements this, with `Fido2AdapterTests` cases: UV off accepted for a key and refused for a Passkey; no user handle accepted for a second factor; a credential outside the set refused; no presence refused.
- **Failures** (any WebAuthn verification failure, a credential not the User's, or the wrong kind):
  - **Answer:** the step's error: "That key didn't work. Try again." (`security_key_failed`) or "That passkey didn't work. Try again or use another method." (`passkey_failed`).
  - **Audit:** `authentication.mfa.failed`.
  - **Counting:** each failure increments the shared `mfa_failures`. At 5, it answers `code_attempts_exhausted` on any MFA step, with nothing verified.
  - **Limits:**
    - Counted into new per-method limits modelled on `TotpLimits`: `signin.mfa_security_key.source`/`.tenant` and `signin.mfa_passkey.source`/`.tenant`, each 30 per source and 1200 per Tenant per 15 minutes.
    - Over a limit gives 429 before verifying.
    - An expired or missing challenge, or malformed JSON, counts nothing and answers the step's failed error.
  - **Cancel:** a cancelled sheet is client-side: it stays on the step with no error.
- **Completion:** the same as 6.7a (`MfaChallengeService` path; extract a shared `CompleteAsync`).
  - **Checks:** the hold and Connection (`EnrolmentCompletion.CheckAsync`).
  - **Session:** `StartOrRotateAsync` with amr `["pwd","mfa"]`, passing the presented cookie.
  - **Records:** `signin.succeeded`, `authenticated`, the cookie and a Redirect.
  - **Not done:** no RevokeAccess, notification or Recovery Codes.
- **Session reuse:** under Always, any Session without `mfa` is now refused for every User the gate challenges, which is now everyone holding an allowed method.
- **UI:**
  - New screens: `MfaChoiceScreen`; `MfaSecurityKeyScreen` (heading "Use your security key", primary "Use security key"); `MfaPasskeyScreen` (heading "Use your passkey", primary "Use passkey").
  - `MfaTotpScreen` gains the optional "Try another method" link.
  - `webauthn.ts` `requestOptions` passes `allowCredentials` and `userVerification` from the server.
  - Copy goes in `messages.tsx`, and the new screens are wired in `step.ts`, `api.ts`, `App.tsx` and `StepScreen.tsx`.
  - The exhausted message ("…or use another method") now fits.
- **Pins:** the same list as 6.7a, applied to the new routes and steps:
  - RouteRegistry and cross-Tenant routes (re-carry the cookie per path);
  - `screens-props-only` paths;
  - the step-server stubs, fixtures and global CSRF allowlist;
  - the fixture `HOSTED` list;
  - the audit catalogue, if the event changes;
  - a canary flow for one WebAuthn challenge;
  - the threat model T-11, which closes the 6.7a residual.

**Never:**
- Recovery Codes in the picker or at the challenge (6.8).
- Passkey sign-in at Login: discoverable, no second factor (FR-25 unchanged).
- Enrolment (6.5a/6.5b/6.6).
- A per-User counter across transactions or backoff (Epic 10).
- Listing a method the User doesn't hold or the Tenant disallows, or revealing which methods exist before the password passes.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Key only | Always, key allowed, User holds only a security key | Step `mfa_security_key`; no Session; no "Try another method" | — |
| Passkey only | Always, User holds only a Passkey, signs in with password | Step `mfa_passkey`; no Session | — |
| Strongest first | Holds Passkey + key + TOTP | `mfa_passkey`; link shown | — |
| Disallowed method hidden | Holds key + TOTP, key disallowed | `mfa_totp`; no link | — |
| Picker | "Try another method" | `mfa_choice` listing held, allowed methods in order | — |
| Choose unheld | `method: security_key` without one | 400 `method_unavailable`; nothing written | — |
| Key success | Assertion from the User's key, no UV, no userHandle | Session amr `["pwd","mfa"]`; counter advanced; Redirect | — |
| Passkey success | The User's Passkey, UV | Same | — |
| Passkey without UV | UV flag off | `passkey_failed`; counted; `mfa.failed` | "That passkey didn't work. Try again or use another method." |
| Another User's key | Valid assertion from a key belonging to another User | `security_key_failed`; counted | — |
| Wrong kind | A Passkey asserted at `mfa_security_key` | `security_key_failed`; counted | — |
| Expired challenge | Finish after 5 min, or without options | Failed error; not counted | — |
| Exhausted | 5 failures across methods | `code_attempts_exhausted` on every MFA step; right assertion refused | — |
| Over limit | Source over `signin.mfa_security_key.source` | 429 before verifying | Limited answer |
| Rotation | Browser presents an earlier Session | New identifier; old refused | — |
| Reuse under Always | Live `["pwd"]` Session of a key holder; authorize | Login | — |
| Never | Policy Never | Session as today; no challenge | — |
| Passkey at Login | Discoverable sign-in | Unchanged (amr `pop,user,mfa`) | — |
| Cross-Tenant | A's transaction at B's MFA routes | Refused; nothing changes | — |

</intent-contract>

## Code Map

- **Gate and completion:** `src/Modules/Authentication/Core/MfaChallengeService.cs:17-30` (gate), `:98-188` (completion to extract); `IMfaChallenge.cs:8,46,62-88`; the gate's callers at `SignInService.cs:238-251` and `SignUpService.cs:535-546`; factories at `AuthenticationContract.cs:171,182`.
- **Steps:** `IAuthentication.cs:107` (steps), `:152-157` (passkey challenge columns), `:205` (`MfaPending`).
- **Hosted sign-in:** `HostedSignIn.cs:186-226,310-312` (`Current`, choice pattern), `:365,384-391` (reuse), `:409-423` (resume), `:527-553` (routes); `HostedMfaChallenge.cs:26-120`; `StepResponse.cs:236,244,337,419,567`; `ProtocolContract.cs:161-221,462-516` (paths, limits); limit registration at `ProtocolServer.cs:54-56,130-139` and `TokenEndpoint.cs:69-81`.
- **WebAuthn:**
  - Port: `src/Gatekeep.Kernel/WebAuthn/IWebAuthnVerifier.cs:12-83,164-207,286`.
  - Fido2 adapter: `src/Adapters/Fido2/Fido2WebAuthnVerifier.cs:182-311`. The user handle is mandatory at :225-231, the owner callback is at :270-273, and UV is required at :288-291 and :310-311.
- **Model handlers:** `PasskeySignInService.cs:36-187` (challenge, lock, verify, counter, failure audit); `HostedPasskeySignIn.cs:24-186` (options, limits, parser tolerating a null userHandle); `SecurityKeyEnrolmentService.cs`, `HostedSecurityKeyEnrolment.cs`.
- **Passkey storage:** `Passkeys.cs:18-21` (kinds), `:38-107` (`SelectCredentials`, `FindOwner`, `LockUser`, `LockCredential`, `AdvanceCounter`, `HoldsPasskeyOrFactorAsync`), `:211-275`; `IPasskeys.cs:11-90`.
- **Picker model:** `IEnrolment.cs:7-38` (`EnrolmentMethods`), `EnrolmentService.cs:201-224`, `HostedEnrolment.cs:166-224`, `EnrolmentChoiceScreen.tsx`.
- **Frontend:**
  - Screens and wiring: `MfaTotpScreen.tsx`, `EnrolmentSecurityKeyScreen.tsx`.
  - `apps/hosted-login/src/`: `webauthn.ts:99-146`, `step.ts:202-279,638-653`, `StepScreen.tsx:95,397-440,490`, `App.tsx:66,176-186,571-607,742-817`, `api.ts:369-379`.
- **Tests to model:**
  - `MfaChallengeTests.cs:751-801` (`MfaFlow`); `SecurityKeyEnrolmentTests.cs:612-677` (`SecurityKeyFlow.AddCredentialRowAsync`); `PasskeySignInTests.cs:594-657`.
  - `tests/Isolation/Admins/SoftwareAuthenticator.cs:47-154` (`OmitUserHandle`, `UserVerified`, `UserPresent`, `OtherKey`).
  - Browser: `tests/browser/hosted-step-server.mjs:102-145,415-551,638-908`, and `hosted-passkey-signin.spec.ts:82-127` for the virtual authenticator.

## Tasks & Acceptance

**Execution:**
- **Kernel and adapter:** the assertion scope, and the Fido2 changes with their adapter tests.
- **Identity:** the held-methods read; credential lists by kind for a User; a kind-aware lock and owner check for second-factor use.
- **Authentication:** the generalised gate and first step; the choice; the WebAuthn challenge service (begin, finish); shared completion.
- **Protocol:** the routes, `Current`, limits, step responses and reuse.
- **Frontend:** three screens, the link, `webauthn.ts`, wiring and copy.
- **Tests:**
  - A new `tests/Isolation/Identity/MfaWebAuthnChallengeTests.cs` covering every matrix row.
  - Existing tests that expected `["pwd"]` for WebAuthn-only Users under Always (6.7a's Only-WebAuthn test, and any in `EnrolmentGateTests`/`SecurityKeyEnrolmentTests`/`PasskeyOfferTests`) now expect the challenge.
  - The browser spec: the picker, the key screen with a virtual authenticator, axe, light and dark.
  - Every pin.

**Acceptance Criteria:**
- Given a User whose only factor is a security key, when the password passes under Always, then no Session exists until their key asserts.
- Given a User with several methods, when they open "Try another method", then only their held, allowed methods are listed.
- Given a key from another User, or a Passkey at the key step, then the answer is the failed error and nothing is issued.
- Given 5 failures across methods in one sign-in, then every MFA step refuses before verifying.
- Given completion by any method, then the Session identifier is new and the earlier one is refused.

## Spec Change Log

- **Review patch (exhaustion everywhere):** at 5 failures the challenge also refuses "Try another method", a choice and both options endpoints: each answers the current step with `code_attempts_exhausted` and writes nothing, and the step's view shows that error whenever it is rendered at the cap.
- **Review patch (method gone mid-challenge):** a security key, Passkey or authenticator app step re-checks at use that its method is still held and allowed. If not, nothing is verified, counted or logged and the transaction moves to `mfa_choice`; with no method left at all, the transaction is refused (cookie cleared, back to Login) instead of showing an empty picker.
- **Review patch (stale Login challenge):** entering MFA (sign-in or sign-up) clears any pending `passkey_challenge_*`, so an assertion over Login's Passkey sign-in challenge can't reach the MFA step.
- **Review patch (smaller):** a choice no longer extends the transaction's expiry; a transaction moved off the step mid-request answers its current step instead of failing; an empty user handle counts as none for a second factor.

## Review Triage Log

Four reviewers (Blind Hunter, Edge Case Hunter, Verification Gap, Intent Alignment); 41 findings, deduplicated to 30. None gives a Session before the second factor, or accepts another User's credential or the wrong kind. With 6.7a, all six of Story 6.7's acceptance criteria hold.

- **Patched (20):**
  - The Login Passkey challenge is cleared on entering MFA (EC1).
  - The method is re-checked at Begin, Finish and Verify. A disallowed or removed method moves to the picker uncounted; no methods left refuses the transaction; `Current` never renders an empty picker or falls through to `mfa_totp` (BH3, BH4, EC2, EC6, EC7).
  - Exhaustion refuses choose and options too, and shows at render (IA1, BH8, EC4).
  - A step race answers the current step instead of a 500 (BH2).
  - Choose no longer extends `expires_at` (BH8).
  - A zero-length user handle is treated as absent (BH6, EC5).
  - The `inFlight` guard on choose (BH9).
  - The stub's `mfa_totp_other` wrong-code answer (VG12).
  - New or widened tests:
    - owner and kind filters behind an always-verifying fake (VG1);
    - Passkey at Login under Always (VG2);
    - the picker hides a held disallowed method (VG3);
    - per-method and Tenant limits (VG4);
    - the sign-up path (VG5);
    - rotation for both kinds (VG6);
    - Blocked between options and assertion (VG7);
    - the browser `passkey_failed` and exhausted copy, plus axe on key-only (VG8).
- **Deferred (3):**
  - Per-method wording for the exhausted message: "…or use another method" while every method is refused (IA4, EC4).
  - Re-fetching stale prefetched options without losing the click's user activation in Safari (BH9).
  - The client showing the 400 `method_unavailable` answer, and other endpoints leaving the MFA challenge alone (VG9, VG11).
- **Rejected (7):**
  - The stale challenge copy (BH1): `FindAsync` already locks the transaction FOR UPDATE.
  - Not counting refusals over a rotated challenge (EC3): counting is the safer default, and only two tabs on one sign-in trigger it.
  - Choosing an unavailable method gets a 400 (EC8): as specified.
  - A null choose with one method (IA3): reveals nothing.
  - The challenge consumed after the exhaustion check (IA2): every later finish is refused anyway.
  - Null transports (BH5): the column is `NOT NULL DEFAULT '{}'`.
  - `LockCredential` filters (BH7): verified as `user_id` and `kind`, and now proved by VG1's test.

## Design Notes

- **Non-discoverable assertion:** a security key registered with `residentKey: discouraged` returns no user handle, so the Login path's mandatory handle check can't apply. Here the User is already known from `mfa_user_id`, and the credential set is fixed by `allowCredentials` and re-checked server-side.
- **Shared `mfa_failures`:** switching methods mustn't reset the attempt budget.
- **Picker copy** "Choose another method" is an assumption: EXPERIENCE.md names the screen but gives it no copy.

## Verification

**Commands:**
- None locally: CI is the only test run.
- Build in Docker: `dotnet build Gatekeep.slnx` (test projects included), then `pnpm -r build`.
- Regenerate the audit catalogue if events change.

## Auto Run Result

Status: done

**Summary:** Under MFA Always, every User the enrolment gate lets through is now challenged after the password, or after sign-up's Continue or verification link.
- **First challenge:** the strongest method they hold that the Tenant allows: Passkey, then security key, then authenticator app.
- **Picker:** "Try another method" (shown only with two or more methods) opens "Choose another method", which lists only those methods. An unheld or disallowed choice answers 400 `method_unavailable`.
- **WebAuthn challenges:**
  - The security key and Passkey challenges are non-discoverable assertions over only the User's credentials of that kind.
  - A key needs presence but not user verification; a Passkey needs verification.
  - The user handle is optional but must match when sent.
  - The credential is locked as the User's own of that kind, and the signature counter is advanced by compare-and-set.
- **Failures:**
  - Failures write `authentication.mfa.failed` and share 6.7a's five-per-transaction cap. At the cap every MFA route refuses, the picker and options included.
  - Each method has its own limits (`signin.mfa_security_key.*`, `signin.mfa_passkey.*`).
- **Changes mid-challenge:** a method disallowed or removed mid-challenge moves the User to the picker uncounted, or back to Login when none remain.
- **Completion:** shared with 6.7a: amr `["pwd","mfa"]`, the Session rotated.
- **Unchanged:** Passkey sign-in at Login. No migration.

**Files changed:**
- **Kernel and adapter:** `IWebAuthnVerifier` (assertion scope) and `Fido2WebAuthnVerifier`.
- **`src/Modules/Identity/**`:** held methods, credentials by kind, the second-factor lock.
- **`src/Modules/Authentication/**`:** the generalised `MfaChallengeGate`, choose, WebAuthn begin and finish, shared completion, statuses, and `RecordMfa` clearing the Login challenge.
- **`src/Modules/Protocol/**`:** `HostedMfaChallenge` (choose and four WebAuthn routes), `Current`, limits, step responses, Session reuse.
- **Frontend:** `MfaChoiceScreen`, `MfaSecurityKeyScreen`, `MfaPasskeyScreen`, the link on `MfaTotpScreen`, `webauthn.ts`, wiring, copy.
- **Tests:**
  - New: `MfaWebAuthnChallengeTests`; `Fido2AdapterTests` cases; canary `protocol.mfa_security_key`; browser cases in `hosted-enrolment.spec.ts`.
  - Updated: `MfaChallengeTests`, `EnrolmentGateTests` and `SecurityKeyEnrolmentTests`.
  - Pins: routes, cross-Tenant, `screens-props-only`, step-server stubs.
- **Docs:** `docs/threat-model.md` T-11, which closes the 6.7a residual.

**CI:**
- Run 48058264777 was cancelled when the fixes were pushed. Every job it had finished passed.
- Run 48064070470 is green on every job.

**Follow-up review recommended:** this is the security-critical second factor for every User under Always, and it changed the WebAuthn adapter.