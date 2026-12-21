---
title: 'Story 6.9b: Recover a Passkey-only account by email'
type: 'feature'
created: '2026-12-22'
baseline_revision: '6953726bd52712708c6bd225d041cbe89251a951'
status: 'in-progress'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-9a-allow-email-recovery.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-8b-recovery-code-from-login.md'
warnings: []
deferred: []
---

<intent-contract>

## Intent

**Problem:** FR-27: under MFA policy Never, a Tenant may allow a Passkey-only User who has lost their Passkey and Recovery Codes to recover by email, with a 24-hour delay, a notification carrying a cancel link, then a single-use link to enrol a new Passkey. Story 6.9a added the setting (`TenantMfaSettings.EmailRecoveryEffective`). Nothing reads it yet.

**Approach:** the entry point is Forgot password, with its neutral confirmation unchanged. For a Passkey-only User whose Tenant has email recovery effective, the email Forgot password sends offers recovery instead of a password reset. Opening that link and confirming starts an `email_recovery` row with a 24-hour delay and sends a notification with a cancel link. A delayed job, which re-checks the row when it runs, then sends a single-use enrol link. Enrolling a Passkey through that link replaces every other credential, ends every Session, retires and re-issues Recovery Codes, and sends a notification. No Session is started: as after a password reset, the User then signs in with the new Passkey.

## Boundaries & Constraints

**Always:**
- **Who qualifies ("eligible"):** a live, not-blocked User with no active password and at least one Passkey (6.8b's Passkey-only definition; reuse its lookup), in a Tenant where `EmailRecoveryEffective` is true (policy Never and allowed). Eligibility is checked again at every step: offer, start, ready job, enrol page, and enrol completion. Failing at any later step ends the recovery as if the link were expired. Under Always, nothing is ever offered.
- **Offer (Forgot password, `PasswordResetService.RequestAsync`):**
  - A User with an active password gets the reset link as today.
  - An eligible User gets an offer link instead: a `one_time_token` with a new purpose `email_recovery_offer`, the Application id kept as reset links keep it, and the same lifetime as a reset link. It goes out through `SendEmailJob` with a new template `email_recovery_offer`.
  - Everyone else gets the existing rehearsal.
  - The neutral confirmation, the step and its timing are unchanged. The eligibility lookup runs for every request (one statement, as 6.8b's), so the work is the same whichever branch is taken.
  - The per-recipient limit that Forgot password already applies still applies.
- **Offer page:** `GET /login/recover?token=…` renders the "Email recovery" page and has no side effects (mail scanners and prefetch must not start a recovery).
  - The page shows the copy "Recover your account" and the line "We'll email you a link to set up a new passkey in 24 hours. If this wasn't you, ignore this email." with the button "Start recovery".
  - The button POSTs `/login/api/email-recovery/start` with link-bound CSRF (a new label, as `ResetLinkCsrf`).
  - An unusable link (unknown, used, expired, or no longer eligible) shows the existing Link expired screen without "Send a new link".
- **Start:**
  - Under one lock of the token and the User, it consumes the offer token, re-checks eligibility, and inserts an `email_recovery` row with `ready_at = now + 24h`.
  - It issues a cancel token (`one_time_token` purpose `email_recovery_cancel`, valid until the recovery ends), and enqueues `SendEmailJob` with a new template `email_recovery_started` that carries the cancel link.
  - It enqueues a delayed job `email_recovery.ready` with `runAfter = ready_at` and the payload `{recoveryId}`.
  - It writes `authentication.email_recovery.started`.
  - The answer shows "Your recovery starts in 24 hours." (EXPERIENCE :200).
  - A User with a pending recovery gets no second row: start answers the same waiting screen and enqueues nothing new.
- **Cancel:**
  - `GET /login/recover/cancel?token=…` renders the page with "Cancel recovery?" and the button "Cancel recovery". The GET has no side effects.
  - The button POSTs `/login/api/email-recovery/cancel` (link-bound CSRF). The POST sets `cancelled_at` on a pending or ready row, consumes the cancel token, invalidates any enrol token of that recovery, and writes `authentication.email_recovery.cancelled`. The answer is "Recovery cancelled. Your account hasn't changed."
  - A used, expired or ended recovery shows Link expired.
- **Ready job (Worker):** jobs can't be cancelled, so the job re-reads the row under a lock.
  - It acts only on a row that is still pending, not cancelled, whose `ready_at` has passed, and whose User is still eligible.
  - Then it issues an enrol token (`one_time_token` purpose `email_recovery_enrol`, single-use, 24-hour lifetime), marks the row `ready` (`ready_sent_at`), and enqueues `SendEmailJob` with a new template `email_recovery_ready` that carries the enrol link.
  - Otherwise it marks the row ended (`ended_at`, with a reason) and sends nothing.
  - It is idempotent: a second run does nothing.
  - A new job type needs its definition and the re-rendered insert guard (`JobGuardRenderer`) in the migration.
- **Enrol page:** `GET /login/recover/enrol?token=…` renders "Set up a new passkey" with the button "Create passkey". The GET has no side effects.
  - The button POSTs `/login/api/email-recovery/passkey/options` (link-bound CSRF). This returns WebAuthn creation options for the User, with the challenge stored on the `email_recovery` row with an expiry, as the sign-in Passkey challenge is.
  - The page then POSTs `/login/api/email-recovery/passkey`.
  - If the browser has no WebAuthn, the page says so (reuse 6.8b's copy) and offers nothing else.
- **Enrol completion:** in one transaction, under a lock of the enrol token, the row and the User:
  - re-check the token (unused, unexpired), the row (ready, not cancelled), the challenge and eligibility;
  - verify the attestation (user verification required, as the Passkey offer does);
  - add the Passkey, then `RemoveAllExceptAsync` every other Passkey and security key (each removal writes its event, as in 6.8b);
  - consume the token and mark the row `completed_at`;
  - `RevokeAccessAsync(RevocationScope.User, exceptSessionId: null, CredentialChange, Actor.User)`;
  - retire the remaining Recovery Codes and issue a fresh set;
  - enqueue `SecurityNotificationTemplate`;
  - write `authentication.email_recovery.succeeded`.

  The page then shows the fresh Recovery Codes, once, with the existing reveal component (as enrolment shows them), followed by "Passkey created. Sign in with it now." and a "Sign in" link to Login for the link's Application, as the reset page's end does. No Session or token is issued.
- **Refusals:** every refusal on these routes uses one Link expired answer, whatever the cause. There is no oracle for a User's state.
- **Limits:**
  - start, cancel, options and enrol each count per source and per Tenant (`EmailRecoveryLimits`: 10 per source and 300 per Tenant per 15 minutes, as 6.8b);
  - over a limit is a 429 before any lookup.
- **Login screen:** the Recovery Code screen from Login (6.8b) shows "No codes? Recover by email" only when the Tenant's `EmailRecoveryEffective` is true. It opens Forgot password (the existing reset start, with the email typed so far carried over if the screen has it). Otherwise the line is absent. Flip `hosted-enrolment.spec.ts:1082-1083` accordingly.
- **Table `email_recovery`:**
  - **Columns:** `id uuid pk`, `tenant_id`, `user_id`, `application_id null`, `created_at`, `ready_at`, `ready_sent_at null`, `cancelled_at null`, `completed_at null`, `ended_at null`, `ended_reason text null`, `passkey_challenge_sha256 bytea null`, `passkey_challenge_expires_at null`.
  - **Indexes:** a partial unique index on `user_id` where the recovery is not ended, cancelled or completed (one live recovery per User).
  - **Security:** RLS by `tenant_id`, as every Tenant table; minimal grants (`gk_hosted` SELECT/INSERT/UPDATE, `gk_worker` SELECT/UPDATE).
  - **Registration:** register the table in `TableRegistry`, and in `ArtifactRegistry` with a cross-Tenant case.
- **Migration** `Migration20261230000000AddEmailRecovery` creates the table. It also widens the `one_time_token` purpose CHECK with the three purposes, and the email template id CHECK (`Migration20261126000000SendEmail.cs:38` pattern) with the three templates. It adds the job type and re-renders the guard. MigrateCommandTests becomes 67.
- **Templates:** add the defaults to `EmailTemplateDefaults.cs` and the ids to `NotificationsContract.cs`. Plain text, as the existing templates. Their wording:
  - `email_recovery_offer`: "Recover your account" / "Someone asked to recover your account. Open this link to start a 24-hour recovery: {link}. If this wasn't you, ignore this email."
  - `email_recovery_started`: "Account recovery started" / "Recovery of your account starts in 24 hours. If this wasn't you, cancel it now: {link}"
  - `email_recovery_ready`: "Set up a new passkey" / "Your recovery is ready. This link works once, for 24 hours: {link}"
- **Events:** `authentication.email_recovery.started`, `.cancelled`, `.succeeded`, with the audit catalogue and generated files regenerated. Each also gets an FR-48 trigger entry if the registry requires one for this kind of event (follow 6.8b).
- **Routes:** add every new route to `RouteRegistry` with its cross-Tenant case: a token from Tenant A presented on Tenant B is Link expired and changes nothing.
- **Copy:** all copy goes in `messages.tsx`. The Hosted screens go in `@gatekeep/hosted-screens`, built from existing components.
- **Tests:**
  - **Isolation:**
    - offer vs reset vs rehearsal for each kind of account and under Always;
    - the GET pages have no side effects;
    - start creates one row, the started email and the delayed job; a second start creates nothing;
    - cancel before the ready job means the job sends nothing; cancel after the ready email invalidates the enrol link;
    - the ready job sends nothing when the policy turned Always, the User gained a password or was blocked, or the row was cancelled; it is idempotent;
    - enrol completion: Passkey added, others removed, every Session and Token Family revoked, codes retired and re-issued, notification sent, `succeeded` written, token single-use;
    - a replayed or expired enrol link is Link expired;
    - limits;
    - cross-Tenant for every route and for the table.
  - **Browser:**
    - the three link pages, in light and dark;
    - "No codes? Recover by email" is present when effective and absent otherwise.

**Never:**
- Starting a recovery on a GET.
- Issuing a Session or tokens at enrol completion.
- Revealing whether an address is eligible, through the response, the timing class or the step.
- Changing what a User with a password receives.
- Admin-side UI beyond 6.9a.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Eligible User asks | Forgot password, Never + allowed | Neutral confirmation; offer email | — |
| Always | Same, policy Always | Neutral confirmation; rehearsal only | — |
| Never, not allowed | Same | Rehearsal only | — |
| Password User | Forgot password | Reset email as today | — |
| Start | POST start, valid offer token | Row, started email with cancel link, delayed job; "Your recovery starts in 24 hours." | — |
| Second start | Live recovery exists | Same waiting answer; nothing new | — |
| Cancel | POST cancel | Row cancelled; job later sends nothing | — |
| Ready | 24h passes, still eligible | Enrol email, single-use 24h link | — |
| Ready, policy now Always | Job runs | Row ended; nothing sent | — |
| Enrol | Valid enrol link, Passkey created | Others removed, all Sessions revoked, codes re-issued and shown, notification | — |
| Replayed enrol link | Used token | Link expired | — |
| Cross-Tenant | Token from A on B | Link expired; nothing changed | — |
| Over limit | 11th start from a source | 429 | Retry-After |

</intent-contract>

## Code Map

- **Forgot password:** `src/Modules/Authentication/Core/PasswordResetService.cs:101-160` (`RequestAsync`; the rehearsal branch is :134-142). `OpenLinkAsync`/`CompleteAsync` (:184-278) are the pattern for link pages and for revocation and notification.
- **Hosted endpoints:** `src/Modules/Protocol/Core/HostedSignIn.cs`:
  - `LoginEndpoints.Map` :533;
  - `ResetPasswordPageAsync` :762 and `ResetCompleteAsync` :787 (link page pattern);
  - `ResetLinkExpired` :977;
  - `ResetLinkCsrf`/`LinkBoundCsrf` :116-148;
  - `Login.LimitAsync`/`OverLimitAsync` :1962-2019.
- **Passkey creation:** `src/Modules/Authentication/Core/PasskeyOfferService.cs:101-189` (`FinishAsync`: attestation verify, `AddAsync`, `RemoveAllExceptAsync`, the shared completion). `src/Modules/Protocol/Core/HostedPasskeyOffer.cs` holds the options and create endpoints.
- **Passkey-only lookup and recovery codes:** see spec 6.8b (its lookup, `IRecoveryCodes.RetireAsync`, the issue and reveal path).
- **Links:** `one_time_token`, `VerificationLinks.New`/`OwnHash`, `IdentityContract.MintDiscardedLink`, `IIdentity.IssueResetLinkAsync`/`FindResetLinkAsync` (the pattern for new purposes).
- **Jobs:**
  - `src/Gatekeep.Kernel/Jobs/IJobEnqueuer.cs` (`EnqueueAsync(runAfter)`, `RehearseAsync`);
  - `src/Modules/Operations/Core/JobGuardRenderer.cs`, `OperationsContract.RenderGuard`;
  - `AuditRetentionJobs.cs:144` (a delayed job example).
- **Email:** `Migration20261126000000SendEmail.cs:38` (template CHECK), `EmailTemplateDefaults.cs`, `NotificationsContract.cs:80-94`.
- **Settings:** `src/Modules/Tenancy/Contracts/TenantSettings.cs` (`EmailRecoveryEffective`), `Tenants.GetMfaSettingsAsync`.
- **Registries:** `TableRegistry`, `ArtifactRegistry`, `Fr48TriggerRegistry`, `RouteRegistry`, `CrossTenantRouteTests`, the audit catalogue generator.
- **Hosted UI:** `packages/hosted-screens`, `packages/ui/src/messages.tsx`, the 6.8b `RecoveryLoginScreen`, and `tests/browser/hosted-enrolment.spec.ts:1082-1083`, with the `hosted-step-server.mjs` stub.
- **Newest migration:** 20261228000000 (6.9a), count 66.

## Tasks & Acceptance

**Execution:**
- Migration (table, CHECKs, job type and guard), Identity tokens, service, Worker job, Hosted endpoints and pages, the Login link, templates, events, registries, tests.

**Acceptance Criteria:**
- Given the Tenant policy allows it, when recovery starts, the neutral confirmation is unchanged, and a 24-hour delay starts with a notification carrying a cancel link.
- Given the 24 hours pass, when the second email arrives, it links to enrol a new Passkey, single-use.
- Given policy Always, when a Passkey-only User asks, no email recovery is offered.
- Given a Passkey added through email recovery, when enrolment completes, a notification is sent and `RevokeAccess` ends every other Session.

## Spec Change Log

## Review Triage Log

## Design Notes

- **No Session at the end:** the link is opened outside any sign-in transaction, so, as after a password reset, the User signs in afresh with the new Passkey. Revoking every Session satisfies "ends every other Session".
- **Two clicks before the delay:** the offer link must be opened and confirmed, so a mistyped address or a scanner never starts a recovery. The delay and the cancel link protect against someone who controls the mailbox only briefly.
- **The Login link** reveals only the Tenant's setting, which is not per User.

## Verification

**Commands:**
- None locally: CI is the only test run.
- Build in Docker: `dotnet build Gatekeep.slnx` including the test projects, then `pnpm -r build`.
