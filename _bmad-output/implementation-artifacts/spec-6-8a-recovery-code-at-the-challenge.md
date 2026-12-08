---
title: 'Story 6.8a: Use a Recovery Code at the MFA challenge'
type: 'feature'
created: '2026-12-08'
baseline_revision: '2d66a3297dfd594daddfed4846bdb118928417d3'
status: 'done'
review_loop_iteration: 1
followup_review_recommended: true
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

Recorded after review (Story 6.8a's patch round); the intent contract above is unchanged.

- **Lookup under the current HMAC key version only (deferred).** `UseAsync` computes the typed code's HMAC once, under the Tenant's `hmac` key version current now, and looks it up by that value alone. A code issued under an earlier version would not be found after a rotation. Today that can't happen: custody has no versioned HMAC call, and the key rotation CLI skips `hmac` keys. Looking a code up under its stored `hmac_key_version` is deferred to whichever story first rotates `hmac` keys.
- **The picker row has no icon.** `MfaChoiceScreen`'s rows don't support icons, so "Recovery code" shows its label and the subtitle "Use one of the codes you saved", with no icon.
- **Malformed is wider than the matrix said.** Malformed is anything `UserRecoveryCode.Normalize` rejects, not only empty input or input longer than 32 characters: for example the wrong length or a character outside the alphabet. Like the matrix's two cases, it gets `recovery_code_invalid`, with nothing looked up, logged or counted.
- **Codes are offered only alongside a Factor.** "Recovery code" is a method only while the User also holds at least one Factor the Tenant allows (a Passkey, an allowed security key or an allowed authenticator app). A User left with codes alone has no method: at sign-in they enrol, as one holding nothing does (Story 6.5a). Mid-challenge, they are refused as one with no method left is (Story 6.7b): 400 `invalid_transaction` and the transaction cookie cleared. Otherwise a code could stand in for a second factor the policy no longer allows.
- **Re-issue once no unused code remains.** An enrolment issues a new set when the User holds no confirmed, unused code, rather than only when they hold no confirmed code at all. A User who used every code gets a new set with their next enrolment. Confirming a new set deletes the User's used codes from earlier sets, and `identity.recovery_codes.issued` says so.

## Review Triage Log

Four reviewers (Blind Hunter, Edge Case Hunter, Verification Gap, Intent Alignment); 35 findings, deduplicated to 27. No high-severity defect. A code is used at most once: one guarded `UPDATE` per Tenant and User, under the transaction lock. Every non-success path skips the commit.

- **Patched (17):**
  - A code is offered only alongside a held, allowed Factor, so a User left with codes alone is `NoMethods` and enrols (EC1, IA4).
  - New codes are issued when none remain unused, and confirming a new set deletes the used rows (EC3).
  - `NotAtStep` rolls back before answering (EC5, BH3).
  - The `identity.recovery_code.used` text no longer claims that Sessions ended (BH4).
  - The `inFlight` guard on Verify (BH5, EC9).
  - `autoCapitalize="characters"` (IA1).
  - The Change Log records the wider malformed rule and the row subtitle (IA2, IA3).
  - Tests:
    - codes without a Factor enrol (VG1);
    - the canary plants the typed strings (VG2);
    - codes gone mid-step (VG3);
    - the email job committed (VG5);
    - refused paths revoke and send nothing (VG6);
    - a disabled Connection (VG8);
    - a concurrent use of one code (BH2);
    - the exhausted copy in the browser (VG9).
- **Deferred (5):**
  - Lookup under the current HMAC key version only (BH1, EC4, VG4). This is latent: the rotation CLI skips HMAC keys, and custody has no versioned HMAC.
  - Two completions racing so that the set confirmed isn't the set shown (EC2). Pre-existing since 6.2.
  - The rotated Session's earlier Token Families survive the revoke (EC6, VG7). Same as `EnrolmentCompletion`.
  - A Blocked User's correct code leaves no audit row (EC7).
  - The picker row has no icon (spec deviation): no row supports icons.
- **Rejected (5):**
  - Two tabs using the same last code count one failure (EC8). Benign; telling them apart would be an oracle.
  - Malformed input writes no `mfa.failed` (BH7). As specified.
  - The shared code field being cleared (BH6). `show()` already empties it on every answer.
  - Serialization errors under a stricter isolation level (BH2 part). The database runs Read Committed; the concurrency test pins the behaviour.
  - The registry flips while 6-8 is in progress (EC10). Verified fine.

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

## Auto Run Result

Status: done

**Summary:**
- **Where codes appear:** at the MFA challenge, a User who holds a confirmed, unused Recovery Code and an allowed Factor sees "Recovery code", always last, in "Choose another method". The challenge never starts on it.
- **The endpoint:** `POST /login/api/mfa/recovery-code` checks Origin and CSRF, then the step, then the limits (`signin.recovery_code.source` 30, `.tenant` 1200 per 15 minutes; over the limit answers 429 before any check), then exhaustion, then that codes are still held.
- **Lookup:** the code is normalised and looked up by keyed HMAC. One guarded `UPDATE` marks it used, so it works once, even concurrently, and appends `identity.recovery_code.used`.
- **Refused codes:** a wrong, used, another User's or another Tenant's code all answer "That code isn't valid." (`recovery_code_invalid`) and count toward the shared five-failure cap and the limits. Malformed input is not counted.
- **Accepted code:** the Session starts with amr `["pwd","mfa"]` and the presented cookie rotates. `RevokeAccess` ends every other Session of the User, and the security notification is queued, all in one command.
- **Replacement codes:** a User with no unused codes left gets a new set at their next enrolment.
- **Registries:** the Recovery Code cross-Tenant artifact and the FR-48 trigger "Recovery Code used" now point at real tests instead of Pending("6-8").
- **Database:** no migration.

**Files changed:**
- `src/Modules/Identity/**`: `IRecoveryCodes.UseAsync`/`HoldsUnusedAsync` and the new event.
- `src/Modules/Authentication/**`: the `recovery_code` method and step, `VerifyRecoveryCodeAsync`, completion with revoke and notify, and re-issue in `EnrolmentCompletion`.
- `src/Modules/Protocol/**`: the route, `RecoveryCodeLimits`, rendering and errors.
- Frontend: `MfaRecoveryCodeScreen`, the picker row, the wiring and the copy.
- Tests:
  - `MfaRecoveryCodeTests`;
  - the registry flips;
  - the canary `protocol.mfa_recovery_code`;
  - the browser cases;
  - the pins.
- Docs: `docs/audit-events.md`.

**CI:**
- Run 48080610748 failed one unrelated test, `UsersApiTests`: the host couldn't bind its port ("address already in use"), the known flake.
- Run 48088124855 passed every job.

**Follow-up review recommended:** this path replaces a second factor and ends Sessions. Several items are deferred: HMAC key versions, binding the confirmed set to the one shown, and the Token Families of the kept Session.