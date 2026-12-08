---
title: 'Story 6.6: Enrol a security key'
type: 'feature'
created: '2026-12-08'
baseline_revision: '26bfd866f55041591c02b98736ee77694e5298b1'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-5b-enrol-an-authenticator-app.md'
warnings: ['oversized']
deferred:
  - summary: >-
      No way back from "Use your security key" to the Factor choice, and a browser without WebAuthn gets "That key didn't work."
    evidence: |-
      The choice is made once per transaction (as 6.5a/6.5b's deferred items); a User without a key waits for the transaction to expire or restarts sign-in.
    location: >-
      packages/hosted-screens/src/EnrolmentSecurityKeyScreen.tsx
    severity: medium
---

<intent-contract>

## Intent

**Problem:** Under MFA Always, "Secure your account" (6.5a/6.5b) offers a Passkey and an authenticator app, but not the WebAuthn security key FR-26 promises. The Tenant's `mfa_security_key_allowed` setting (6.4) is stored but nothing reads it. Story 6.6's criteria are not met yet:
- a touched key is stored in `webauthn_credential` with `kind` security key;
- an already registered key shows "This key is already set up.";
- a disallowed Factor isn't offered, and its Users enrol a replacement at next sign-in;
- adding one notifies the User and `RevokeAccess` ends their other Sessions while the acting one continues.

**Approach:**
- Add a "Security key" row to the Factor choice when the Tenant allows it.
- Choosing it moves to a new `enrolment_security_key` step. That step runs a WebAuthn registration with second-factor options: cross-platform, no resident key, user verification discouraged.
- A verified attestation stores the credential as `kind = 'security_key'` and completes enrolment through 6.5b's shared `EnrolmentCompletion`.
- The enrolment gate counts only the Factors the Tenant still allows, so a User whose only Factor was disallowed enrols a replacement.

## Boundaries & Constraints

**Always:**
- **No migration.** `webauthn_credential.kind` already allows `security_key`. The pending challenge reuses `signin_transaction.passkey_challenge_sha256` / `passkey_challenge_expires_at`, as the Passkey offer does; the step decides which ceremony it belongs to. MigrateCommandTests stays at 62.
- **Kernel port** (`IWebAuthnVerifier`): add `WebAuthnCredentialUse { Passkey, SecurityKey }` as a new last parameter of `WebAuthnRegistrationBegin` and `WebAuthnRegistrationFinish`, defaulting to `Passkey`, so Admin and 6.1 callers are unchanged. Add `string? AuthenticatorAttachment` to `WebAuthnCreationOptions`, which is null for a Passkey.
  - **Passkey:** unchanged (resident key required, UV required, no attachment).
  - **SecurityKey:** `residentKey` discouraged, `userVerification` discouraged, `authenticatorAttachment` cross-platform, attestation none, the same algorithms. Finish uses the same options as `OriginalOptions`, so UV is not required but user presence still is.
  - The Fido2 adapter maps these. Update the port's class summary, which today says registration always requires UV and a resident key.
- **Identity:** `IPasskeys.AddAsync` takes the kind (`Passkey` / `SecurityKey`; the existing callers pass Passkey).
  - A security key writes a new event `identity.security_key.added` (`TenantLogClass.Factor`, actor and target the User, no detail) instead of `identity.passkey.created`.
  - Passkey sign-in's `kind = 'passkey'` filter stays, so a security key can never sign in alone.
- **Gate:** `HoldsPasskeyOrFactorAsync` takes the Tenant's allowed Factors. It counts a Passkey always, a `security_key` row only when security keys are allowed, and `totp_factor` only when TOTP is allowed. `EnrolmentGate.RequiresAsync` passes the settings it already reads. A User whose only methods are disallowed gets 6.5a's enrolment (the email code check after a password), and the choice lists only allowed methods.
- **Methods:** `EnrolmentMethods.Available(totpAllowed, securityKeyAllowed)` lists `passkey`, then `security_key` when allowed, then `totp` when allowed (EXPERIENCE.md's row order). Update every caller, including `HostedSignIn.cs:212`'s fallback.
- **Choose:** `POST /login/api/enrolment/choose` with `security_key` records the new step `enrolment_security_key`, with the pending flag `EnrolmentSecurityKeyPending`. It is refused, as any unlisted method is, when the Tenant disallows security keys.
- **Endpoints** (Origin and CSRF first, at `enrolment_security_key`, step version checked, a skipped-ahead or stale request gets `AnswerCurrentAsync` and nothing written):
  - `POST /login/api/enrolment/security-key/options` `{stepVersion}`: stores a fresh 32-byte challenge (as its SHA-256, with expiry) and answers the step with the creation options.
  - `POST /login/api/enrolment/security-key` `{stepVersion, attestation}` (same body shape as `/login/api/passkey`):
    - clears the challenge first, then verifies;
    - **verified:** in one command, store the credential as `security_key`, append `identity.security_key.added`, and complete via `EnrolmentCompletion` exactly as TOTP does. That covers Blocked → the Blocked step, Connection disabled → `temporarily_unavailable`, the Session with amr `["pwd","mfa"]` and its cookie, `signin.succeeded`, the security notification job, `RevokeAccess(User, except the new Session, CredentialChange)`, then Recovery Codes, or Redirect when codes are already confirmed;
    - **`ExcludedCredential` refusal or an `AddAsync` Duplicate:** the same step with error `security_key_registered`, nothing stored;
    - **any other refusal, or an expired or missing challenge:** the same step with error `security_key_failed`, nothing stored;
    - **Tenant disallowed security keys since the choice** (at options or finish): nothing stored, the transaction goes back to the choice, answered as 6.5b's `WithdrawDisallowedTotpAsync` path does. Generalise that helper rather than copying it.
  - No new rate limit: the same posture as `/login/api/passkey`.
- **FR-48:** tag the completion test `[Trait("FR-48", "Factor added")]`. The registry entry stays Covered by the TOTP test; a second tagged test is allowed.
- **UI:**
  - **Choice row:** "Security key" / "Use a USB or NFC key".
  - **New `EnrolmentSecurityKeyScreen`** (design L194, EXPERIENCE.md:187,417):
    - key icon, heading "Use your security key", body "Insert your key and touch it when it flashes." (the design's "gold contact" copy is dropped);
    - primary "Use security key", which fetches the options and calls `navigator.credentials.create` with `authenticatorAttachment` passed through.
  - **Outcomes:** a cancel (`NotAllowedError`/`AbortError`) stays with no error. `InvalidStateError` (the browser's excluded-credential answer) or `security_key_registered` shows "This key is already set up." Any other failure, or `security_key_failed`, shows "That key didn't work. Try again."
  - **Copy:** all copy in `packages/ui/src/messages.tsx`. No new Hosted JS dependency.
- **Pins:**
  - routes and stubs: RouteRegistry and the cross-Tenant route tests, the `screens-props-only.test.mjs` paths, `hosted-step-server.mjs` stubs and fixtures, the fixture `HOSTED` list for any new ui export;
  - catalogue and canary: the audit catalogue and `EventClassTests`, a canary reason or flow for the two new routes (`CanaryFlows.cs`);
  - docs: the threat model.

**Never:**
- The security key MFA challenge at sign-in, or `allowCredentials` assertions (6.7).
- Self-service add or remove (16.5), Admin Factor reset (6.10).
- A "Try another method" back path to the choice (deferred, as in 6.5a/6.5b).
- Attestation, AAGUID allow-lists, or classifying the key from its flags. The kind is the path the User chose.
- Changing Admin credential registration or 6.1/6.3 Passkey behaviour.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Row shown | Always, both Factors allowed | Methods `["passkey","security_key","totp"]` | — |
| Row hidden | Security keys disallowed | No `security_key`; choosing it refused | — |
| Choose | `security_key` at choice | Step `enrolment_security_key` | — |
| Options | POST options | Challenge stored; `authenticatorSelection` `{residentKey: discouraged, userVerification: discouraged, authenticatorAttachment: cross-platform}`; exclude list holds the User's credentials | — |
| Key touched | Valid attestation, UV not set | Row `kind='security_key'`; `identity.security_key.added`, `signin.succeeded`; Session amr `["pwd","mfa"]` and cookie; notification job; other Sessions ended; Recovery Codes step | — |
| Already registered | Attestation for an excluded or existing credential ID | `security_key_registered`; nothing stored | "This key is already set up." |
| Bad attestation | Wrong challenge, origin or RP ID | `security_key_failed`; nothing stored | "That key didn't work. Try again." |
| Disallowed meanwhile | Tenant disallows before finish | Back to the choice without the row; nothing stored | — |
| Blocked meanwhile | User blocked before finish | Blocked step; nothing stored | — |
| Skipping ahead | Options or finish before choosing | `AnswerCurrentAsync`; nothing written | — |
| Key can't sign in | Security key used at Passkey sign-in | Refused as an unknown credential | — |
| Disallowed Factor holder | Only a security key, now disallowed; password sign-in | Enrolment (email code, then choice without `security_key`) | — |
| Allowed Factor holder | Security key allowed | No enrolment | — |
| Cross-Tenant | Tenant A's transaction at B | Refused; nothing changes | — |

</intent-contract>

## Code Map

- `src/Gatekeep.Kernel/WebAuthn/IWebAuthnVerifier.cs:1-115` -- port summary, `WebAuthnRegistrationBegin`/`Finish`, `WebAuthnCreationOptions` (add the use and the attachment).
- `src/Adapters/Fido2/Fido2WebAuthnVerifier.cs:64-92` (`BeginRegistration`), `:94-150` (`FinishRegistrationAsync`; `OriginalOptions` must match Begin), `:391-408` (`Options()`: the fixed resident key and UV to make per-use).
- `src/Modules/Admins/Core/AdminCredentialRegistration.cs:112` -- an Admin caller that must stay on the Passkey default.
- `src/Modules/Identity/Core/Passkeys.cs:17` (`PasskeyKind`), `:41-48`/`:138-190` (`AddAsync`, `ON CONFLICT DO NOTHING` → Duplicate, the event at :184), `:51-70`/`:208,:238` (the sign-in kind filter, which stays), `:80-98` (`SelectHoldsMethod` / `HoldsPasskeyOrFactorAsync`); `src/Modules/Identity/Contracts/IPasskeys.cs`, `IdentityEvents.cs:124-149`.
- `src/Modules/Authentication/Contracts/IEnrolment.cs:7-27` (`EnrolmentMethods`, `SecurityKey` const exists), `TotpEnrolmentStatus` (model for a security key status enum); `IAuthentication.cs:56-92` (step names), `:144-169` (pending flags).
- `src/Modules/Authentication/Core/EnrolmentService.cs:31-33` (gate), `:97-120` (`AtChoice`, `RecordOffered`, `RecordTotp`), `:182-213` (`MethodsAsync`, `ChooseAsync`: non-TOTP falls to Passkey today; add the branch), `WithdrawDisallowedTotpAsync` (generalise).
- `src/Modules/Authentication/Core/PasskeyOfferService.cs:38-44,75-173` -- challenge storage SQL, `BeginAsync`/`FinishAsync`: the template for the security key begin/finish (clear the challenge first, verify, add, complete). `EnrolmentCompletion.cs:69-138` -- `CheckAsync`/`CompleteAsync` to reuse as-is.
- `src/Modules/Protocol/Core/HostedPasskeyOffer.cs:26-163,207-240` -- options/create handlers, `OptionsData` (add `authenticatorAttachment`), `Attestation()` parsing; `HostedTotpEnrolment.cs` (handler shape, `AnswerChoiceAgainAsync`); `HostedEnrolment.cs:170-223` (choose answers); `HostedSignIn.cs:212,293,490-492` (fallback methods, `Current`, route map); `ProtocolContract.cs:133-142` (paths); `StepResponse.cs:389` (`PasskeyErrors`; add `SecurityKeyErrors`), `:500` (`PasskeyData`).
- Frontend: `packages/hosted-screens/src/EnrolmentChoiceScreen.tsx:4-10`, `PasskeyOfferScreen.tsx` (screen template), `EnrolmentTotpScreen.tsx`; `apps/hosted-login/src/step.ts:178,198,253-257,358,600-606`, `api.ts:66-85,246-251`, `App.tsx:169-173,507-545,681-683`, `StepScreen.tsx:81-90,347-407`, `webauthn.ts:41-70` (`creationOptions`, `isCancelled`; map `InvalidStateError`, as `apps/admin-dashboard/src/webauthn.ts:71` does); `packages/ui/src/messages.tsx:271-277,1555-1560,1639`; `packages/ui/src/components/MethodRow.tsx`.
- Tests to model: `tests/Isolation/Identity/PasskeyCreateTests.cs` (options :100-132, refusals :217-259, duplicate :262-288); `tests/Isolation/Admins/SoftwareAuthenticator.cs:10-41,135,198-247` (`AttestationTweaks`: needs a UV-off attestation); `TotpEnrolmentTests.cs` (methods :35-64,618-646, completion :129-186, cross-Tenant ~:437, `TotpFlow` :743); `EnrolmentGateTests.cs:138-170,387-438` (`EnrolmentFlow`); `tests/browser/hosted-enrolment.spec.ts:105-130,340-385` (CDP virtual authenticator; use `transport:'usb'`, `hasResidentKey:false`); `tests/browser/hosted-step-server.mjs:109-131,431-436,683-694`.
- Pins: `tests/Isolation/CrossTenant/RouteRegistry.cs`, `CrossTenantRouteTests.cs`, `tests/Isolation/Canary/CanaryFlows.cs`, `tests/Architecture/Generator/AuditCatalogue.cs`, `tests/Isolation/Audit/EventClassTests.cs`, `packages/ui/scripts/screens-props-only.test.mjs`, `tests/browser/fixture/src/main.tsx`, `docs/threat-model.md`. A refusal clears the transaction cookie: a cross-Tenant test looping over both paths re-carries it each time.

## Tasks & Acceptance

**Execution:**
- `src/Gatekeep.Kernel/WebAuthn/IWebAuthnVerifier.cs`, `src/Adapters/Fido2/Fido2WebAuthnVerifier.cs` -- the credential use and attachment -- second-factor options without touching Passkey/Admin ones.
- `src/Modules/Identity/**` -- `AddAsync` kind, the new event, the gate's allowed-Factor counting.
- `src/Modules/Authentication/**` -- methods, choose branch, new step and pending flag, a `SecurityKeyEnrolmentService` (begin/finish) reusing `EnrolmentCompletion`, the generalised disallowed-withdrawal.
- `src/Modules/Protocol/**` -- paths, `HostedSecurityKeyEnrolment` handlers, `Current`/`ResumeAsync` for the step, `SecurityKeyErrors`, options data.
- Frontend -- the choice row, `EnrolmentSecurityKeyScreen`, api/step/App wiring, `webauthn.ts` attachment and `InvalidStateError`, copy.
- Tests -- `tests/Isolation/Identity/SecurityKeyEnrolmentTests.cs` covering every matrix row; Fido2 adapter tests for the second-factor options and a UV-off attestation accepted for SecurityKey but refused for Passkey; gate tests for disallowed TOTP and security key holders; the browser spec (row, screen light and dark, cancel stays, already-set-up copy, failure copy, success to Recovery Codes, axe); plus every pin above.

**Acceptance Criteria:**
- Given the security key setup screen, when a key is touched, then a `webauthn_credential` row with `kind = 'security_key'` exists for the User and the Recovery Codes step follows.
- Given a key already registered to the User, when it is used again, then "This key is already set up." shows and nothing is stored.
- Given a Tenant that disallows security keys, when the Factor choice renders, then no Security key row shows, and a User whose only Factor is a security key enrols a replacement at their next password sign-in.
- Given a security key added, when it commits, then a security notification job exists and the User's other Sessions are ended while the new one continues.

## Spec Change Log

## Review Triage Log

### 2026-12-08 — Review pass
- verdicts: 20 findings — high 0, medium 4, low 13, false 3, maybe-false 0 (2 verification-gap gaps taken as filed)
- findings:
  - `[low]` `[reject]` IA: a signed-in User adding a key (and Tenants on Never) isn't built — self-service add is Story 16.5 in the epic; this story's setup screen is first-Factor enrolment.
  - `[false]` `[reject]` IA: the UI is tested only against the step-server stub — the established split (HTTP Isolation tests against the real host plus the browser spec on the stub), as 6.5b.
  - `[low]` `[reject]` IA: no browser test renders the choice with security keys disallowed — the client draws the server's list, which the Isolation test pins; a stub variant adds a fixture for a path the client doesn't branch on.
  - `[false]` `[reject]` IA: other first-factor paths not tested for a disallowed-Factor holder — the gate runs only in the password and signup paths (6.5a), both reached through `RequiresAsync`, which the tests drive.
  - `[false]` `[reject]` IA: notification only checked as a queued job — delivery is the notifications job's own suite; every enrolment story checks the job.
  - `[medium]` `[patch]` VG1: no test that a security key registration without user presence is refused — `AttestationTweaks.UserPresent` plus adapter and Hosted refusal rows.
  - `[medium]` `[patch]` VG2: "a Passkey always counts" untested with both Factors disallowed — gate test added.
  - `[low]` `[reject]` EC1: the options prefetch can race a fast click, replacing the challenge — the same pattern as the Passkey offer's prefetch; needs a click within the prefetch's round trip, and the fix adds in-flight promise state.
  - `[low]` `[reject]` EC2: on Blocked/Unavailable/custody failure the challenge clear rolls back — replay needs the browser's own attestation for this origin and challenge within 5 minutes after the hold lifts; committing in a separate scope adds a branch for a negligible case. The docs are corrected under EC3.
  - `[low]` `[patch]` EC3: the "consumed whatever its outcome" claim is wrong for those outcomes — wording narrowed in the contract and T-11.
  - `[low]` `[reject]` BH1: "already set up" for another User's credential ID reveals the ID exists in the Tenant — credential IDs are random and never shown to other Users, and the spec's Always section maps a Duplicate to `security_key_registered`; the fix edits this build's spec.
  - `[low]` `[patch]` BH2: `BeginAsync` doesn't check the allowance itself — the precondition is stated in its contract doc.
  - `[low]` `[patch]` BH3: the client accepts any `authenticatorAttachment` string — only null, `platform` or `cross-platform` read.
  - `[low]` `[patch]` BH4: no Origin/CSRF refusal test on the new endpoints — added.
  - `[medium]` `[patch]` BH5: presence untested (as VG1) — same fix.
  - `[low]` `[patch]` BH6: until 6.7 a key holder signs in with the password alone — stated as a T-11 residual risk.
  - `[low]` `[patch]` BH7: the gate change for TOTP and the left-behind rows aren't written down — T-11 updated.
  - `[medium]` `[defer]` BH8: no way back from "Use your security key", and an unsupported browser gets "That key didn't work." — the back path is the existing 6.5a/6.5b deferral; the intent's Never excludes it here.
  - `[low]` `[patch]` BH9: deleted-at-finish branch untested — test added; the `Missing` branch is the same race one step later, and the expired-and-blocked ordering answers `security_key_failed`, which leaks nothing.
  - `[low]` `[patch]` BH10: T-11's test list incomplete — completed; T-12's FR-48 count needs no change, as this story moves no trigger ("Factor added" was Covered by 6.5b).

## Design Notes

- **Why non-discoverable, UV discouraged:** a security key here is a possession Factor after the password, not a sign-in credential. Not asking for a resident key keeps keys with few slots usable, and keeps the key out of 6.3's discoverable sign-in. Story 6.7's challenge must therefore send `allowCredentials` (the User is known after the first factor) with UV discouraged.
- **Kind from the path, not the flags:** Admin classifies after the fact (`AdminCredentials.Kind`), but here the User chose "Security key", and `cross-platform` steers the browser. A phone over hybrid could still answer; it is stored as a security key and works as one.
- **Gate counts only allowed Factors:** this is how "Users relying on it enrol a replacement at next sign-in" works, for TOTP as well. A Passkey always counts, because it satisfies Always on its own.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker (`dotnet build Gatekeep.slnx` including the test projects, then `pnpm -r build`). Regenerate the audit catalogue.

## Auto Run Result

Status: done

**Summary:** Under MFA Always, "Secure your account" lists "Security key" between the Passkey and the authenticator app when the Tenant allows it. Choosing it moves to `enrolment_security_key`. "Use security key" runs a second-factor WebAuthn registration: cross-platform, no resident key, user verification discouraged, presence still required. A verified key is stored as `webauthn_credential` `kind = 'security_key'` with `identity.security_key.added`, and completes through the shared `EnrolmentCompletion`: Session amr `["pwd","mfa"]`, `signin.succeeded`, notification, `RevokeAccess` except the new Session, then Recovery Codes. An excluded or already-held key shows "This key is already set up."; any other failure "That key didn't work. Try again."; a cancelled sheet stays with no error. The enrolment gate now counts only the Factors the Tenant allows (a Passkey always), so a User whose only Factor was disallowed enrols a replacement. No migration.

**Files changed:**
- `src/Gatekeep.Kernel/WebAuthn/IWebAuthnVerifier.cs`, `src/Adapters/Fido2/Fido2WebAuthnVerifier.cs` -- `WebAuthnCredentialUse` and the attachment; per-use registration options.
- `src/Modules/Identity/**` -- `AddAsync` kind, `identity.security_key.added`, the allowed-Factor gate query.
- `src/Modules/Authentication/**` -- `EnrolmentMethods.Available(totp, securityKey)`, the choose branch and step, `SecurityKeyEnrolmentService`, `WithdrawDisallowedAsync` (generalised from TOTP).
- `src/Modules/Protocol/**` -- `HostedSecurityKeyEnrolment` (options, finish), paths, `SecurityKeyErrors`, `authenticatorAttachment` in the options data, `Current` for the step.
- Frontend -- the choice row, `EnrolmentSecurityKeyScreen`, `SecurityKeyIcon`, `step.ts`/`api.ts`/`webauthn.ts`/`App.tsx`/`StepScreen.tsx` wiring, copy.
- Tests -- `SecurityKeyEnrolmentTests`, `Fido2AdapterTests` (UV-off accepted for a key, refused for a Passkey; no presence refused), `EnrolmentGateTests` (disallowed TOTP; a Passkey with every Factor disallowed), `EventClassTests`, canary `protocol.security_key_enrolment`, `hosted-enrolment.spec.ts`, and the pins (route registry, cross-Tenant routes, `screens-props-only`, step-server stubs and its CSRF allowlist, fixture exports, audit catalogue); `docs/threat-model.md` T-11, `docs/audit-events.md`.

**Review findings:** 20 findings. 11 patched, 1 deferred (no way back from the security key screen, as in 6.5a/6.5b), 8 rejected; each reason is in the triage log.

**Follow-up review:** recommended (`true`). Patched at entry verdict: 0 high, 3 medium (presence untested, as VG1 and BH5; a Passkey with every Factor disallowed untested). Unverified risk: the gate's new allowed-Factor rule changes 6.5b TOTP holders' sign-in when a Tenant disallows TOTP, and no browser test renders the choice with security keys disallowed.

**Verification:** no local test run (CI only). Docker `dotnet build Gatekeep.slnx`: 0 warnings, 0 errors; `pnpm -r build` and `packages/ui` checks passed. CI run 1: all isolation shards, architecture, stack and conformance green; every security key browser test failed because the step server's global CSRF allowlist lacked the new tokens (found with temporary diagnostics, since removed); fixed.

**Residual risks:** until Story 6.7, a security key or authenticator app holder signs in under Always with the password alone; the options prefetch can race a very fast click (as the Passkey offer's); 6.7's challenge must send `allowCredentials` with UV discouraged, as these keys aren't discoverable.
