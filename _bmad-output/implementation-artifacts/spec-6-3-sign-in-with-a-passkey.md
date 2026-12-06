---
title: 'Story 6.3: Sign in with a Passkey'
type: 'feature'
created: '2026-12-06'
baseline_revision: '602ff7fdff92b840f4d4fd988fd1bf1799877728'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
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

### 2026-12-06 — Review pass
- verdicts: 34 findings — high 0, medium 4, low 18, false 7, maybe-false 0 (5 verification-gap gaps taken as filed)
- findings:
  - `[low]` `[reject]` IA R1: options are prefetched on every Login display, not only where conditional mediation is available — the spec's button reuses prefetched options, so prefetching for the button is the intended reading; no user harm.
  - `[medium]` `[patch]` IA R2: a cancelled sheet re-showed Login and refetched options, against the matrix row "no request" — cancel now keeps the held options and sends nothing; the browser test asserts only the first OPTIONS.
  - `[low]` `[patch]` IA R3: the PasskeySignInFailed doc comment claimed a missing UV writes the event — reworded (grouped with BH1, VG4).
  - `[low]` `[reject]` IA R4: the counter advances before the Blocked/Unavailable answer — the spec lists the advance before the hold; only `last_used_at` is affected.
  - `[medium]` `[patch]` IA: the Unavailable (Connection off) path had no test — added (grouped with VG1).
  - `[low]` `[reject]` IA: the Blocked test doesn't assert `sign_count` — the behaviour follows the spec's order; not worth a pin.
  - `[low]` `[patch]` IA: "valid while over limit" was tested only against the source limit — the Tenant-limit test now also signs in a valid assertion.
  - `[low]` `[reject]` IA: browser tests run against the step-server stub with simulated conditional mediation — the established pattern for every Hosted Login browser spec.
  - `[false]` `[reject]` IA: the 150 kB budget isn't verified — the bundle builds at 106.2 kB, and the budget check runs in CI.
  - `[low]` `[patch]` BH1: PasskeySignInFailed doc comment wrong about UV — reworded.
  - `[low]` `[reject]` BH2: an unauthenticated request locks the User row before verification — the spec forbids limiting before verification; locks last one short command, the same as the Admin assertion template.
  - `[low]` `[reject]` BH3: the options endpoint isn't limited — the spec's Never list excludes limiting it.
  - `[low]` `[reject]` BH4: an unknown credential answers faster than a known one — credential IDs are random and unguessable; NFR-20 as written covers status, body and step.
  - `[medium]` `[patch]` BH5: the autofill request keeps its challenge past its 5-minute life — Login now renews the options before PASSKEY_OPTIONS_LIFE_MS and restarts autofill (grouped with EC2).
  - `[low]` `[reject]` BH6: `last_used_at` set for a Blocked User — follows the spec's order (as IA R4).
  - `[low]` `[reject]` BH7: a Blocked User's verified assertion writes no audit row — not asked for by the spec; the Blocked answer itself is unchanged from the password path.
  - `[false]` `[reject]` BH8: BS flag never updated — the spec's Never list excludes updating `backed_up`.
  - `[low]` `[reject]` BH9: the success event doesn't name the Passkey — the spec defines no detail; an addition for a later story.
  - `[medium]` `[patch]` BH10: Unavailable branch untested — added (as VG1).
  - `[low]` `[patch]` BH11: Session rotation untested — added (as VG2).
  - `[false]` `[reject]` BH12: the counter compare-and-set doesn't enforce an increase — the row is locked FOR UPDATE and the adapter refuses a regression before the update.
  - `[false]` `[reject]` BH13: the sign-in reuses `passkeyOfferFailed`, and the Login challenge lingers — the spec says to reuse `passkeyOfferFailed`; a lingering challenge is usable only at Login, and the offer replaces it with its own.
  - `[medium]` `[patch]` VG1: no Connection-off test — added `With_the_database_Connection_off_a_valid_assertion_is_Generic_error_and_starts_no_Session`.
  - `[low]` `[patch]` VG2: no Session-rotation test — added `Signing_in_again_with_the_live_Session_of_the_same_User_rotates_it`.
  - `[low]` `[patch]` VG3: no button test with stale or missing options — added the two browser tests (clock past four minutes; held-back first response).
  - `[low]` `[patch]` VG4: event doc comment wrong — reworded (as BH1).
  - `[medium]` `[patch]` EC1: the lookup matched any credential kind, so a Story 6.6 `security_key` row could sign in without a password — both queries require `kind = 'passkey'`; added `A_security_key_is_refused_like_an_unknown_credential`.
  - `[medium]` `[patch]` EC2: autofill outlives its challenge — fixed by the renewal timer (as BH5).
  - `[low]` `[reject]` EC3: options under 4 minutes old plus a long-open sheet can expire — needs over a minute in the sheet after a near-stale prefetch; the renewal timer narrows it further.
  - `[low]` `[reject]` EC4: the fallback fetch loses Safari's user activation — with the renewal timer, the fallback runs only before the first prefetch lands.
  - `[low]` `[reject]` EC5: the effect's options request and the button's fallback request can race — needs a click in the first instant of Login; a shared promise adds complexity for a rare case.
  - `[low]` `[reject]` EC6: a non-abort rejection of the conditional get drops autofill until the step changes — rare browser case; the button still works.
  - `[false]` `[reject]` EC7: the expiry countdown restarts from stale `expiresInSeconds` — cancel now re-shows the held options with the time they were fetched.
  - `[false]` `[reject]` EC8: a malformed post leaves the challenge live — a challenge can only be used by an assertion the credential's holder signs, and a malformed body never reaches verification.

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

## Auto Run Result

Status: done

**Summary:** Hosted Login signs a User in with a discoverable Passkey, from autofill (conditional mediation) or a "Sign in with a passkey" button. Two endpoints (`/login/api/passkey-signin/options`, `/login/api/passkey-signin`) verify the assertion against the stored Tenant RP, lock the credential and its User, advance the counter, and start a Session with amr `["pop","user","mfa"]`, with no further step. Refusals answer `passkey_failed` identically, are counted after verification against `signin.passkey.source` (30/15 min) and `signin.passkey.tenant` (1200/15 min), and are audited only after a verified signature. The cross-Tenant Passkey artifact is now Covered.

**Files changed:**
- `src/Modules/Identity/**`: locked credential lookup (passkey kind only) and counter compare-and-set.
- `src/Modules/Authentication/**`: `IPasskeySignIn`/`PasskeySignInService`, the passkey sign-in events, and the limit policies.
- `src/Modules/Protocol/**`: `HostedPasskeySignIn` endpoints, the paths, `PasskeySignInLimits` and wiring, and the `passkey_failed` step data.
- `src/Gatekeep.Kernel/Limits/SecurityLimits.cs`: the failure limits.
- `apps/hosted-login/**`, `packages/hosted-screens/src/LoginScreen.tsx`, `packages/ui/**` (new `OrDivider`, messages): the button, divider, autofill, renewal timer, Banner error.
- Tests: `PasskeySignInTests.cs` (server matrix, cross-Tenant, NFR-20, limits, Connection off, rotation, security key), `hosted-passkey-signin.spec.ts`, plus pins (RouteRegistry, ArtifactRegistry, CrossTenantRouteTests, SignInTransactionTests, hosted-step spec/server, screens-props-only, fixture HOSTED list, TenantKeyedTypes, AuditCatalogue).
- `docs/threat-model.md`, `docs/audit-events.md`.

**Review findings:** 34 findings. 13 patches (as 8 fixes): passkey kind filter, event doc comment, autofill renewal, no request on cancel, 4 new tests (Connection off, rotation, Tenant limit valid, stale/missing options in the browser), plus a security-key test. Deferred: none. Rejected: 21, each with its reason in the triage log.

**Follow-up review:** recommended (`true`). Patched at entry verdict: 4 medium (EC1 kind filter, BH5/EC2 autofill renewal, IA R2 cancel, VG1 Connection-off test), 0 high. Unverified risk: the renewal timer and keep-on-cancel logic in `apps/hosted-login/src/App.tsx` were added after review and are exercised only against the step-server stub with simulated conditional mediation.

**Verification:** no local test run (CI is the only test run). The full .NET solution including test projects built in Docker with 0 warnings and 0 errors; `pnpm -r build` passed; Hosted Login bundle 106.2 kB of 150 kB.

**Residual risks:** browser autofill is simulated in tests; Safari's user-activation fallback (a click before the first prefetch lands) is untested; `last_used_at` advances for a Blocked User's verified assertion (spec order).

**CI (PR #97):** the first run failed on three things, fixed in 04993b9: the "OR" label in `tx3` failed axe colour contrast (now `tx2`); the autofill browser test read `window.__gets` after the redirect had navigated away (the sign-in answer is now held until it is read); the cross-Tenant test counted all of B's audit events, which B's own flow start writes (it now counts only Passkey sign-in events at B). One host-start flake (`ApplicationTokensApiTests.No_Session_is_401`, connection refused). The second run passed every job.
