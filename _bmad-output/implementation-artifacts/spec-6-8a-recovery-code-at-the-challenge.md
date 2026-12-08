---
title: 'Story 6.8a: Use a Recovery Code at the MFA challenge'
type: 'feature'
created: '2026-12-08'
baseline_revision: '2d66a3297dfd594daddfed4846bdb118928417d3'
status: 'in-progress'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-7b-challenge-a-key-or-passkey.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-7a-challenge-an-authenticator-app.md'
warnings: []
deferred: []
---

<intent-contract>

## Intent

**Problem:** A User at the MFA challenge who has lost every device can't sign in, though they saved Recovery Codes at enrolment (6.5a). Story 6.8 covers this case and a second one:
- **6.8a (this half):** a Recovery Code at the MFA step;
- **6.8b:** "Use a recovery code" from Login, for a Passkey-only account.

**Approach:**
- The MFA picker gains "Recovery code" whenever the User holds a confirmed, unused code.
- A valid code replaces the second factor once. It completes sign-in like any method, then ends every other Session (`RevokeAccess`) and sends the security notification.

## Boundaries & Constraints

**Always:**
- **Method:**
  - `MfaMethods.RecoveryCode = "recovery_code"` and step `SignInSteps.MfaRecoveryCode = "mfa_recovery_code"`.
  - Recovery code is always ordered last, and is never the first challenge: the gate's first step stays the strongest Factor.
  - It is "held" when the User has at least one `recovery_code` row with `confirmed_at` set and `used_at` NULL. Read it in the held-methods query (`IPasskeys.MethodsAsync` / `HeldMethods`, or an `IRecoveryCodes` read joined in the gate).
  - It doesn't count as a Factor for the enrolment gate (unchanged), and no Tenant allowance applies to it.
  - "Try another method" therefore shows for any User holding a Factor plus codes.
- **Picker:** `POST /login/api/mfa/choose {method: "recovery_code"}` moves to `mfa_recovery_code` when the User holds codes, and otherwise answers 400 `method_unavailable` (as 6.7b).
- **Endpoint** `POST /login/api/mfa/recovery-code` with `{stepVersion, code}`:
  - **Checks:** the shape of `/login/api/mfa/totp`: Origin and CSRF, then the step and version checks, then the exhausted check (`mfa_failures` at the cap → `code_attempts_exhausted`, nothing verified), then `StillHeldAsync` (codes gone → the picker, uncounted, as 6.7b).
  - **Over limit:** 429 before verifying, on new limits `signin.recovery_code.source` (30 / 15 min) and `signin.recovery_code.tenant` (1200 / 15 min), modelled on `TotpLimits`.
  - **Malformed input** (empty after `UserRecoveryCode.Normalize`, or longer than `MaxInputLength`) answers `recovery_code_invalid` uncounted.
- **Consume** with a new Identity `IRecoveryCodes.UseAsync(context, userId, Secret<string> code, ct)`:
  - **Lookup:** normalise, then the keyed HMAC (`HmacAsync`, the current and previous key versions as the issue path stores them).
  - **The update:** `UPDATE recovery_code SET used_at = now WHERE tenant_id AND user_id = @user AND code_hmac = @hmac AND confirmed_at IS NOT NULL AND used_at IS NULL RETURNING id`, as `AdminRecoveryCodes` does. Exactly one row means used.
  - **Audit:** append `identity.recovery_code.used` (Success; the User as actor and target; one line of 200 characters or fewer).
  - **The code itself:** never logged, audited or returned.
- **Wrong or used code:** a code already used, another User's, or another Tenant's gets the same answer: `recovery_code_invalid` ("That code isn't valid."), `authentication.mfa.failed`, a count into `mfa_failures`, and the limits.
- **Completion** (in one command with the consume, via 6.7a/6.7b's shared `CompleteAsync`):
  - **The Session:** the hold and Connection checks, then the Session with amr `["pwd","mfa"]`, rotating the presented cookie, and `signin.succeeded`.
  - **Then, unlike the other methods:**
    - `RevokeAccessAsync(RevocationScope.User, exceptSessionId: the new Session, RevocationReason.CredentialChange, Actor.User)`;
    - enqueue `SendEmailJob` with `SecurityNotificationTemplate`, as `EnrolmentCompletion` does.
  - **If a hold check refuses:** nothing is kept, and the code stays unused.
- **No new codes:** none are issued here. A User down to their last codes keeps them (re-issue is later work).
- **UI:**
  - **New `MfaRecoveryCodeScreen`:**
    - heading "Use a recovery code";
    - body "Enter one of the recovery codes you saved.";
    - a text field following the `code-input-recovery` spec in EXPERIENCE.md (monospace, `autocomplete="one-time-code"` off, autocapitalize off);
    - primary "Verify";
    - the "Try another method" link.
  - **Error:** "That code isn't valid." on the field.
  - **Picker row:** "Recovery code", with an icon from the existing set.
  - Copy in `messages.tsx`; wiring in `step.ts`, `api.ts`, `App.tsx` and `StepScreen.tsx`.
- **Pins:**
  - **Registries:**
    - `tests/Isolation/CrossTenant/ArtifactRegistry.cs:45`: "Recovery Code" changes from `Pending("6-8")` to `Covered(<test>)`, with a test that presents Tenant A's valid code at Tenant B's challenge → invalid, and A's code still unused.
    - `tests/Isolation/Revocation/Fr48TriggerRegistry.cs:77`: "Recovery Code used" becomes `Covered(<test>)`, and that test carries the FR-48 Trait.
  - **Routes:** RouteRegistry plus the cross-Tenant route case; `screens-props-only` paths.
  - **Stubs:** step-server stubs, fixtures and the global CSRF allowlist.
  - **Catalogue and canary:** the audit catalogue, `docs/audit-events.md`, `LogCatalogue.Generated.cs`; a canary flow proving the code reaches no log, audit row or job.
  - **Docs:** threat model T-11.
  - **Existing test:** rewrite `MfaWebAuthnChallengeTests.cs:159`, which asserts `recovery_code` is unavailable.
  - **Status:** do NOT mark 6-8 done in sprint-status (6.8b remains). The registry tests key on story status; keep them consistent.

**Never:**
- "Use a recovery code" on Login, or recovery for Passkey-only accounts (6.8b).
- Issuing new codes, or showing how many remain.
- "Recover by email" (6.9).
- Changing enrolment, or the other challenge methods' behaviour beyond adding the picker row.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Listed | Always, User with TOTP + confirmed codes | Picker lists `totp`, `recovery_code`; link on the TOTP screen | — |
| Not listed | Codes unconfirmed, or all used | Not in the picker; choose → 400 `method_unavailable` | — |
| Valid code | One of the User's unused codes | Session amr `["pwd","mfa"]`; `used_at` set; `identity.recovery_code.used`; other Sessions revoked; notification job; Redirect | — |
| Formatting | Valid code with spaces, dashes or lower case | Accepted (`Normalize`) | — |
| Used again | The same code in a new sign-in | `recovery_code_invalid`; counted; no Session | "That code isn't valid." |
| Wrong code | Random code | Same as used | Same |
| Another User's | Valid code of another User, same Tenant | Same; that code stays unused | Same |
| Cross-Tenant code | Tenant A's code at B | Same; A's code stays unused | Same |
| Malformed | Empty or longer than 32 characters | `recovery_code_invalid`; not counted | — |
| Exhausted | 5 failures across methods | `code_attempts_exhausted`; nothing verified | — |
| Over limit | Source over `signin.recovery_code.source` | 429 before verifying | Limited answer |
| Blocked | User blocked before the code | Blocked; code unused; nothing kept | — |
| Rotation | Browser presents an earlier Session | New identifier; earlier one refused | — |
| Other Sessions | User has two other live Sessions | Both revoked; the new one live | — |
| Cross-Tenant route | A's transaction at B's route | Refused; nothing changes | — |

</intent-contract>

## Code Map

- **Recovery Codes:**
  - Schema: `Migration20261212000000CreateRecoveryCodes.cs:10,27-42,64-65`. `gk_hosted` already holds `UPDATE (confirmed_at, used_at)`, so no migration is expected.
  - Contract and store: `src/Modules/Identity/Contracts/IRecoveryCodes.cs:24,50,103-127`; `src/Modules/Identity/Core/RecoveryCodes.cs:13-43,120,146`.
  - The consume to copy: `src/Modules/Admins/Core/AdminRecoveryCodes.cs:40-41,115`.
  - Events: `IdentityEvents.cs:135`.
- **MFA:**
  - Contract: `IMfaChallenge.cs:9,68,74-118` (`MfaMethods`, `Ordered`, `StepOf`), `:121,175,213,272`.
  - Service: `MfaChallengeService.cs:20-139` (gate, SQL), `:167` (`ChooseAsync`), `:336-383` (the `VerifyTotpAsync` shape), `:389` (`FailAsync`), `:409-469` (`CompleteAsync`; its doc says nothing is revoked, so add a flag for revoke and notify).
  - Steps: `IAuthentication.cs:128-131,189,251`.
- **Revoke and notify:** `EnrolmentCompletion.cs:113-126`; `ISessions.cs:153`; `Revocation.cs:64-73`; `NotificationsContract.cs:80-95`.
- **Protocol:** `HostedMfaChallenge.cs:30-137`; routes at `HostedSignIn.cs:577-584`; rendering at `:209-225`; `ProtocolContract.cs:221-254,537-579`; `ProtocolServer.cs:56-57,143`; `SecurityLimits.cs:415,477-486`; `StepResponse.cs:237,276,386,498,531,651`.
- **Frontend:**
  - Screens: `MfaChoiceScreen.tsx:4,7`, `MfaTotpScreen.tsx`.
  - `apps/hosted-login/src/`: `step.ts:246,733`, `StepScreen.tsx:499`, `api.ts:381-389`.
  - Copy: `packages/ui/src/messages.tsx`, which already has an admin `recoveryRefused` string.
  - Field spec: EXPERIENCE.md :126 (`code-input-recovery`) and :173.
- **Tests:**
  - To model: `MfaChallengeTests.cs:744-798` (`MfaFlow`; recovery_code rows at :155/:453); `MfaWebAuthnChallengeTests.cs:159,912+`.
  - Registries: `ArtifactRegistry.cs:40-48`; `ArtifactRegistryTests.cs:200-213`; `Fr48TriggerRegistry.cs:68-77`; `RouteRegistry.cs:225-227`; `CrossTenantRouteTests.cs:277-298`.
  - Issuing codes in tests: find how 6.5a tests confirm codes (`RecoveryCodeOfferService`), or insert rows with the HMAC directly.

## Tasks & Acceptance

**Execution:**
- **Identity:** `UseAsync`, the held-codes read, the event.
- **Authentication:**
  - the method, step and order;
  - the choose rule;
  - `VerifyRecoveryCodeAsync`;
  - completion with revoke and notify.
- **Protocol:** the route, limits, rendering, errors.
- **Frontend:** the screen, the picker row, wiring, copy.
- **Tests:**
  - a new `tests/Isolation/Identity/MfaRecoveryCodeTests.cs` covering every matrix row;
  - the registry flips;
  - the browser spec (picker row, screen in light and dark, wrong code, axe);
  - every pin.

**Acceptance Criteria:**
- **Valid code:** at the MFA step, it replaces only the Factor step, works once, and a notification job is enqueued.
- **Revocation:** when a code commits, every other Session of the User is revoked.
- **Limits:** past the limit, codes are refused before verification, per Tenant and per source.
- **Picker:** a User holding confirmed codes sees "Recovery code".
- **Cross-Tenant:** the Recovery Code artifact's cross-Tenant case runs, and leaves the Story 1.31 pending list.

## Spec Change Log

## Review Triage Log

## Design Notes

- **Split:** 6.8b, the Login entry for Passkey-only accounts, needs:
  - a Passkey-only notion;
  - an account-neutral answer with no consumption for other accounts (NFR-20);
  - a mandatory Passkey enrolment after the code.

  That is independent of the challenge path.
- **amr:** `["pwd","mfa"]` keeps the claim uniform across second factors. Revocation and the notification mark the recovery.

## Verification

**Commands:**
- None locally: CI is the only test run.
- Build in Docker (`dotnet build Gatekeep.slnx` including the test projects, then `pnpm -r build`).
- Regenerate the audit catalogue.
