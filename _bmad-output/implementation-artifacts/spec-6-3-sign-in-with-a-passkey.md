---
title: 'Story 6.3: Sign in with a Passkey'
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

**Problem:** A User who created a Passkey (6.1) still has to type an email and password to sign in (FR-21). There is no Passkey sign-in, and the cross-Tenant suite still lists the Passkey artifact as pending (Story 1.31).

**Approach:**
- The Login card gets a discoverable, usernameless WebAuthn assertion, started from browser autofill (conditional mediation on the email field) or a "Sign in with a passkey" button.
- The server verifies the assertion through the Kernel `IWebAuthnVerifier`, with the RP ID and origin taken from the stored Tenant record. It finds the credential by its ID inside the Tenant, checks the user handle, and advances the sign count.
- It then starts a Session with `amr ["pop","user","mfa"]` and redirects, with no further step.
- Failures show "That passkey didn't work. Try again or use another method." and are counted per source and per Tenant. The count never blocks a valid Passkey.

## Boundaries & Constraints

**Always:**
- **Options:** `POST /login/api/passkey-signin/options` runs at the Login step (empty `completed_steps`) with the standard Origin and CSRF checks.
  - It answers `BeginAssertion` request options: RP from `Login.RelyingParty()` (stored Tenant record), empty `allowCredentials`, `userVerification: required`.
  - It stores a fresh 32-byte challenge only as its SHA-256 in the existing `signin_transaction.passkey_challenge_sha256`/`_expires_at` (5 minutes, `SecurityLimits.WebAuthnChallengeLifetime`), replacing any earlier one, guarded on the Login step.
  - It answers the same for every caller (no account is known), and it isn't rate limited.
- **Finish:** `POST /login/api/passkey-signin` takes the assertion. It is guarded on the Login step and the stored, unexpired challenge, and it consumes (clears) the challenge whatever the result.
  - The credential ID is bounded (1..1023 bytes) and looked up by `(tenant_id, credential_id)` under RLS. The credential row and its User are locked `FOR UPDATE` (deleted Users excluded).
  - `FinishAssertionAsync` runs with the stored public key, sign count, backup eligibility and the User's `webauthn_handle`. The adapter refuses an absent or mismatched user handle.
  - On a verified assertion with user verification:
    - advance `sign_count` by compare-and-set and set `last_used_at` (audit-exempt; `backed_up` isn't updated in this story);
    - `HoldForSessionAsync` (Blocked → the Blocked answer; Missing → the failure);
    - require the database Connection enabled for the Application, as the Login card does;
    - `StartOrRotateAsync(new NewSession(userId, ["pop","user","mfa"], now, connectionId))`;
    - a guarded UPDATE from the Login step to `['authenticated']` with `authenticated_session_id`;
    - append `authentication.passkey_signin.succeeded` (Actor = the User);
    - commit, set the Session cookie, and answer the same Redirect as the password sign-in (`ResumeLocation`).
  - No Passkey offer, recovery-code or other step follows.
- **Failure** answers the Login step with error `passkey_failed`. That covers an unknown credential, a refusal, an expired or missing challenge, a regressed counter, or a missing User.
  - The answer is identical in status, body and next step for an unknown credential and a known credential that fails (NFR-20).
  - Only refusals after a verified signature are audited: `authentication.passkey_signin.failed`, with the User as target and no detail, and for a regressed counter the same event. An unattributed failure writes no audit row.
  - Every failure is counted, after verification and in a separate committed scope (the `FailureContext` pattern), against new policies `signin.passkey.source` (per source, 30 per 15 minutes) and `signin.passkey.tenant` (1200 per 15 minutes).
  - A failure arriving while over either limit answers the existing limited response (429, Retry-After, Generic error). A valid assertion is never checked against or blocked by the counters.
- **Client:**
  - **Conditional request:** on the Login card, when `PublicKeyCredential.isConditionalMediationAvailable()` is true, prefetch options and start `navigator.credentials.get({ mediation: 'conditional' })` with an `AbortController`. The email field keeps `autocomplete="username webauthn"`.
  - **Button:** "Sign in with a passkey" (secondary, below an "OR" divider, design L41-50) aborts the pending conditional request and calls a modal `get` with the same prefetched options, with no await before it (Safari user activation). If none are prefetched, it fetches then calls.
  - **Cancel:** a cancelled or aborted sheet returns to the card with no error and sends nothing.
  - **Error:** `passkey_failed` shows the copy in a Banner on the card, not as the email field's error, and options are refetched after every finish.
  - **Cleanup:** step changes and `show()` abort the conditional request.
  - All copy lives in `messages.tsx`, using the existing `passkeyOfferFailed` text. The bundle stays within the 150 kB budget.
- **Cross-Tenant:** a Passkey created at Tenant A, presented at Tenant B, fails with `passkey_failed` and changes nothing at either Tenant. The test `PasskeySignInTests.Tenant_As_passkey_presented_at_Tenant_B_is_refused` covers it, and `ArtifactRegistry` changes `["Passkey"]` from `Pending("6-3")` to `Covered(...)`.
- **Pins:**
  - `RouteRegistry` (the two HostResolved routes), and the `screens-props-only.test.mjs` path list;
  - `hosted-step-server.mjs` stubs and fixtures, and the `tests/browser/fixture/src/main.tsx` `HOSTED` list (only if a new shared ui export);
  - the `AuthenticationEvents` catalogue (regenerated), `EventClassTests` if a class is mapped, and the threat model (T-11, G-8 and the L5 list);
  - `LoginScreen` doc comment.

**Never:**
- An account lookup or `allowCredentials` before the assertion.
- Counting or limiting before verification, or limiting the options endpoint.
- A step after a Passkey sign-in, including the 6.2 recovery-code re-offer (that stays with 6.7).
- MFA policy enforcement (6.4/6.7).
- A new Connection kind.
- Changing the password sign-in or its events.
- Updating `backed_up`, or adding a migration.
- Different answers for unknown and known-but-failing credentials.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Sign in | A valid UV assertion from the User's Passkey at Login | Session with amr `["pop","user","mfa"]` and the database Connection, transaction `authenticated`, `sign_count` advanced, `last_used_at` set, `authentication.passkey_signin.succeeded`, Redirect; no further step | — |
| Options | POST options at Login | Request options with the Tenant's RP ID, empty `allowCredentials`, UV required; challenge hash stored | — |
| Unknown credential | Credential ID not in the Tenant | `passkey_failed`; no audit row; counted | — |
| Bad signature, wrong origin or RP, UV false | Known credential | `passkey_failed`, identical to unknown; `passkey_signin.failed` only after a verified signature; counted | — |
| Handle mismatch | userHandle differs or is absent | `passkey_failed` | — |
| Regressed counter | sign count ≤ stored (non-zero) | `passkey_failed`; failed event; counter unchanged | — |
| Expired or missing challenge | Finish after 5 minutes, or without options | `passkey_failed`; challenge cleared | — |
| Blocked User | Valid assertion, User blocked | Blocked answer; no Session | — |
| Deleted User | Valid assertion, User deleted | `passkey_failed`; no Session | — |
| Over limit | Failure while the source count is exceeded | 429 limited answer | — |
| Valid while over limit | Valid assertion with the source count exceeded | Signed in as normal | — |
| Wrong step | Options or finish when not at Login | `AnswerCurrentAsync`; nothing written | — |
| Cross-Tenant | A Tenant A Passkey at Tenant B | `passkey_failed`; nothing changes at A or B | — |
| Cancelled sheet | Browser NotAllowedError or AbortError | Card with no error; no request | — |

</intent-contract>

## Code Map

- `src/Gatekeep.Kernel/WebAuthn/IWebAuthnVerifier.cs` -- `BeginAssertion(WebAuthnAssertionBegin(Rp, Challenge))` (`AllowCredentials` is always empty); `FinishAssertionAsync(WebAuthnAssertionFinish(Rp, ChallengeSha256, WebAuthnAssertion, WebAuthnStoredCredential(CredentialId, PublicKey, SignCount, UserHandle, BackupEligible)))`. The result's `Refusal` includes `SignCountRegressed` and `UserHandleMismatch`, and its `SignatureVerified` marks auditable refusals.
- `src/Modules/Admins/Core/AdminAssertions.cs:64-188`, `AdminSignIn.cs` -- the template: bound the ID, find the owner, lock the owner and the credential `FOR UPDATE`, verify with the stored handle, compare-and-set the counter, and audit only refusals after the signature.
- `src/Modules/Identity/Contracts/IPasskeys.cs`, `src/Modules/Identity/Core/Passkeys.cs:27-36` -- add a locked find by credential ID (row id, user id, public key, sign count, backup eligible, the User's handle; deleted excluded) and a compare-and-set counter advance. `gk_hosted` already has `UPDATE (sign_count, last_used_at)` (Migration20261211000000CreatePasskeys.cs).
- `src/Modules/Authentication/Core/SignInService.cs:35,88-212` -- the password sign-in to mirror: `PasswordAmr`, the Connection check, `HoldForSessionAsync`, `StartOrRotateAsync(NewSession(...))`, `RecordAuthenticated`, `SignInSucceeded`.
- `src/Modules/Authentication/Core/PasskeyOfferService.cs:33-66` -- the challenge store and clear SQL (guarded `AtOffer`). Add a Login-step guarded pair.
- `src/Modules/Authentication/Contracts/IAuthentication.cs:24-69` (steps; Login = empty `completed_steps`), `AuthenticationEvents.cs:52-67` (add the passkey sign-in events), `src/Modules/Sessions/Contracts/ISessions.cs:12` (`NewSession`).
- `src/Modules/Protocol/Core/HostedSignIn.cs`:
  - the password handler at 1170-1259, to mirror: `CheckAsync`, `StepVersion`, `IsAt(Identifier)`, `FailureContext.CommitAfterRollbackAsync`, `SignInCookies.SetSession`, `StepResponse.Redirect`;
  - `Login.LimitAsync` 1699, `AnswerLimitedAsync` 1755, `Login.RelyingParty()` 1821;
  - `Current` 249-256.
- `src/Modules/Protocol/Contracts/ProtocolContract.cs:130-142,367-381` (paths, `SignInLimits`), `src/Gatekeep.Kernel/.../SecurityLimits.cs:405-415` (add the passkey policy constants), and `ProtocolServer.cs:52,84` and `TokenEndpoint.cs:46,84` (limit wiring).
- `src/Modules/Protocol/Core/StepResponse.cs:331-335` -- `PasskeyErrors.Failed = "passkey_failed"`.
- Frontend:
  - `packages/hosted-screens/src/LoginScreen.tsx` (email `autoComplete="username webauthn"` exists; add the button, the divider and a Banner error);
  - `apps/hosted-login/src/App.tsx:119-133,389-430` (6.1 prefetch and create pattern), `webauthn.ts` (add the assertion helpers from `apps/admin-dashboard/src/webauthn.ts:78-112`);
  - `step.ts:283,406` (`LOGIN_ERRORS` and the login reader), `api.ts`, `StepScreen.tsx:163-175`;
  - `packages/ui/src/messages.tsx:1458` (`passkeyOfferFailed`). `screens-props-only.test.mjs:30` bans `window.`, so use `typeof PublicKeyCredential`.
- Tests:
  - `tests/Isolation/Admins/SoftwareAuthenticator.cs` (makes assertions, with tweaks for RpId, Origin, SignCount, UserHandle, UV);
  - `tests/Isolation/Identity/PasskeyCreateTests.cs` and `SignUpFlow` (create a Passkey first);
  - `tests/Isolation/Identity/PasswordResetTests.cs:725` (cross-Tenant test shape);
  - `tests/Isolation/CrossTenant/ArtifactRegistry.cs:44` (fails once 6-3 is `done` while still Pending), `RouteRegistry.cs:218-227`;
  - `packages/ui/scripts/screens-props-only.test.mjs:81-100`, `tests/browser/hosted-step-server.mjs` (~L550, 590-617), `tests/browser/hosted-passkey.spec.ts` (localhost:4310, virtual authenticator);
  - `docs/threat-model.md`.

## Tasks & Acceptance

**Execution:**
- `src/Modules/Identity/**` -- the locked credential find and the counter advance.
- `src/Modules/Authentication/**` -- a passkey sign-in service (options challenge at Login; finish: verify, hold, Session, record, events, failure counting), plus the events and the limit policies.
- `src/Modules/Protocol/**` -- the two endpoints, the limit wiring and the paths.
- `packages/hosted-screens/src/LoginScreen.tsx`, `apps/hosted-login/**`, `packages/ui/src/messages.tsx` -- the button, divider, conditional request, Banner error, abort and refetch.
- The registries, catalogue, threat model and pins listed in the Code Map.
- Tests:
  - `tests/Isolation/Identity/PasskeySignInTests.cs`: every server matrix row, including the cross-Tenant case, the NFR-20 identical answer, and the limit behaviour.
  - `tests/browser/hosted-passkey-signin.spec.ts`: the button sign-in with a virtual authenticator, conditional autofill where Chromium supports it, cancel, the error Banner, light and dark, axe.

**Acceptance Criteria:**
- Given a Passkey sign-in, when the token is issued after the Redirect, then the Session's `amr` is `["pop","user","mfa"]` and its `auth_time` is the assertion time.
- Given `sprint-status.yaml` marks 6-3 done, when `ArtifactRegistryTests` runs, then the Passkey artifact is Covered by a test that exists.

## Spec Change Log

## Review Triage Log

## Design Notes

- **amr `["pop","user","mfa"]`.**
  - `pop` is proof of possession of the key, true of synced and device-bound Passkeys alike, where `hwk`/`swk` would be wrong for one or the other.
  - `user` is the required user verification.
  - `mfa` says it is both factors, which is how FR-25 lets a user-verified Passkey satisfy Always alone (6.4/6.12 read it).
- **Count failures only.** `IRateLimiter` counts every call and must not wrap slow verification. Counting failures after verification, as `RecordFailureAsync` does for passwords, keeps "a failed-attempt limit never blocks a valid Passkey" (FR-28).
- **One challenge for autofill and button.** The button reuses the prefetched options (the conditional request is aborted first), so a fresh fetch never strands the pending request, and Safari keeps its user activation.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker (`dotnet build` including the test projects, and `pnpm -r build`). Regenerate the audit catalogue with the Architecture Generator.
