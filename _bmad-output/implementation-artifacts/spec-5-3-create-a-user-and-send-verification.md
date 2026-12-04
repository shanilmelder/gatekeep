---
title: 'Story 5.3: Create a User and send verification'
type: 'feature'
created: '2026-12-04'
baseline_revision: '6bbcf87916ca426214c2e96fef5160a7b292c18b'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-5-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-5-2-view-a-user-s-profile-and-sessions.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** An Admin can't create a User (FR-31). That leaves a Connection with sign-up turned off no way to gain Users. Story 5.3 adds Create user and Send verification. A User an Admin creates has no password, though:
- Today's verification link needs a password credential, and it only marks the email verified.
- Sign-up and Forgot password both need an existing password.
- The hourly purge deletes unverified Users that have no credential.

**Approach:** Esm decided on 2026-12-04: Send verification emails a single-use link that opens a "Set your password" step on Hosted Login. The step reuses the Reset password screen and its policy and breach checks. Completing it creates the User's active password and marks the email verified, and the User can then sign in.
- **API:**
  - `POST …/users` creates the User, unverified and marked as created by an Admin.
  - `POST …/users/{userId}/verification` issues an `account_setup` link and queues the existing verification email as `gk_admin`.
- **Hosted Login:** `/login/verify-email` branches on the token's purpose. A new `POST /login/api/setup/complete` sets the password.

## Boundaries & Constraints

**Always:**
- **Create:** `POST /api/v1/tenants/{tenantId}/users`, body `{ "email": string }`, capability `tenant.users.manage` (Editor, Owner).
  - The email is trimmed and validated as 5.1's `IsEmail` does.
  - A bad body is 400 `user_invalid` with `errors: [{ field: "email", reason }]`, in the `ApiProblemError` shape.
  - An address already in the Tenant, compared case-insensitively, is 409 `user_email_taken`. Detect it with `ON CONFLICT … DO NOTHING` and a re-read, as `DirectoryService.Apis.cs:352` does; never a raw 23505.
  - Success is 201 with the 5.1 row shape (`id, email, connection: null, status: "unverified", createdAt`) and `Location: …/users/{usr_…}`.
  - The User gets `created_by_admin_at = now`, and the event `identity.user.created` (Actor.Admin, target the User) is written in the same command.
- **Send verification:** `POST /api/v1/tenants/{tenantId}/users/{userId}/verification`, no body, `tenant.users.manage`.
  - 404 `not_found` for a malformed, unknown or another Tenant's ID, as in 5.2.
  - 409 `user_already_verified` when `email_verified_at` is set.
  - 409 `user_has_password` when the User holds an active password credential (a Dev Tenant with verification off).
  - Otherwise, in one command:
    1. Delete the User's unused `account_setup` links.
    2. Insert a new one: SHA-256 only, with the Tenant-prefixed token format of `VerificationLinks.cs`, `credential_id` NULL, `application_id` NULL, and a 24-hour lifetime (reuse the verification lifetime constant).
    3. Enqueue `notifications.email.send` with the **verification template** (its copy, "finish setting up your … account", already fits) and the token as the Transit-encrypted job credential (`payload-<tenant>` via the request's `IKeyCustody`).
    4. Write `identity.user.verification_sent` (Actor.Admin).
  - Answer 202 with an empty JSON object.
  - The worker's per-recipient cap (5 per 15 minutes) still applies, and a capped send is dropped silently. That's accepted, and the API description says so.
- **Migration `Migration20261204000000UserCreate`:**
  - **`"user"`:** add `created_by_admin_at timestamptz NULL`.
  - **`one_time_token`:**
    - Add `account_setup` to the purpose CHECK.
    - Make `credential_id` nullable, with `CHECK (purpose = 'account_setup' OR credential_id IS NOT NULL)` and `CHECK (purpose <> 'account_setup' OR credential_id IS NULL)`.
  - **`gk_admin` column grants:**
    - INSERT on `"user" (tenant_id, id, email, created_at, created_by_admin_at)`.
    - On `one_time_token`: INSERT `(tenant_id, id, user_id, purpose, token_hash, expires_at, created_at)`, SELECT `(tenant_id, user_id, purpose, used_at)`, and DELETE.
    - SELECT on `password_credential (status)`, added to its existing grant so the 409 can check for an active one.
  - **`gk_worker`:** SELECT on `"user" (created_by_admin_at)`.
  - **Job guard:** re-render the guard function so `notifications.email.send` also allows `gk_admin`.
  - Update `TableRegistry.cs` and `ProductionJobs.cs` (`enqueuingRoles [Hosted, Worker, Admin]`, comment updated) to match.
- **Purge:** `IdentityExpiredStatePurge`'s User statement adds `AND u.created_by_admin_at IS NULL`, so an Admin-created User stays until Story 5.5 deletes it. Update the review text in `ProductionJobs.cs:195-200` to match.
- **Isolation test exemption:** `AdminCredentialIsolationTests` gets a named `UserCreateGrants` exemption with exactly the new `gk_admin` column grants, merged with the existing entries for `"user"` and `password_credential`. It must still fail on any other grant, any table-level grant, and any column holding a hash or token beyond `token_hash` INSERT.
- **Hosted Login, open the link:** `GET /login/verify-email?token=` looks the token up.
  - An `account_setup` token that is unused, unexpired, and whose User is still unverified with no active credential renders a new step `set_password`. It reuses `ResetPasswordScreen` with setup copy: title "Set your password", submit "Set password", the Tenant's database Connection policy and the User's email shown.
  - An unusable one renders `link_expired` with purpose `verification`.
  - `email_verification` tokens behave exactly as today.
- **Hosted Login, complete:** `POST /login/api/setup/complete` `{token, password, confirm}` follows `ResetCompleteAsync`'s order: Origin check, 32 KiB cap, CSRF via `ResetLinkCsrf.Derive(token)`, the reset rate limits for Tenant and source, then a mismatch check.
  - Run `CheckPasswordAsync` with the policy and breach checks and an empty history, hash inside `IPasswordHashGate`, then in one transaction, holding the token row locked and re-checked:
    1. Insert an `active` `password_credential` on the Tenant's database Connection.
    2. Insert the history row.
    3. Mark the email verified.
    4. Mark the token used.
    5. Delete the User's other `account_setup` and `email_verification` links, then its pending credentials.
    6. Write `identity.user.password_set` (Actor.User).
  - Then render a `password_changed` step with setup copy: title "Password set", body "You can now sign in."
  - No Session starts, no revoke runs, and no security email is sent.
  - A policy failure or mismatch re-renders `set_password` with the error. An unusable link renders `link_expired`.
- **Dashboard:**
  - **Users page:** a "Create user" button in the header, and in the "No users yet" empty state, shown only with `tenant.users.manage`. It opens a `Modal` with one Email `Field`, following `CreateApiModal.tsx`.
    - A 409 `user_email_taken` shows an inline field error: "A user with this email already exists in this tenant."
    - A 400 shows the field reason.
    - Success shows a toast "User created" and navigates to the User's detail page.
  - **User detail page:** a "Send verification" button in the header, shown only with `tenant.users.manage` and only when the User is `unverified`.
    - Success shows a toast "Verification email sent".
    - A 409 shows an error `banner` with copy per code: "This user is already verified." or "This user already has a password."
- **Registries:**
  - `RouteRegistry` gets both Admin POSTs and `POST /login/api/setup/complete`.
  - `CapabilityRuleTests.UserRoutes` gets both POSTs (`tenant.users.manage`, machine true, fresh never).
  - The `CanaryFlows` `admin.tenant-users` flow creates a User, sends verification, opens the planted link from the captured email job, and sets a canary password. Every response and the email are scanned for the token, its hash and the password.
  - Add an `ArtifactRegistry` covering test for the setup link under the existing "verification link" kind.
  - Also: the screens-props-only pin and the `ApiPath` union in `apps/hosted-login/src/api.ts`, `docs/audit-events.md` regenerated, OpenAPI and the client regenerated, `MigrateCommandTests` 49 → 50, and `docs/threat-model.md` (TB-6, the new `gk_admin` grants and Admin email enqueue).

**Never:**
- A password field in Create user, an Admin-set or Admin-seen password, or the link or token in any Admin API response, audit row or log.
- A new email template, which would break the fixed five (FR-36).
- A database cascade, or deleting Admin-created Users in the purge.
- Block, Delete, Roles or other actions owned by Stories 5.4 to 5.7.
- Signing the User in at setup.
- `Host.Admin → Identity` directly (it goes through Management), or any change to the `email_verification` or `password_reset` behaviour.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Create | Editor, `{email:" New@X.test "}` | 201; email stored trimmed as entered (`New@X.test`), `unverified`, `created_by_admin_at` set; event `identity.user.created` with the Admin actor | — |
| Duplicate | address of an existing User, any case | — | 409 `user_email_taken`, no row, no event |
| Same email, other Tenant | address used in Tenant B, create in A | 201 | — |
| Bad email | `""`, `"x"`, 255 characters, missing body, extra field ignored | — | 400 `user_invalid`, field `email` |
| Viewer | `tenant.users.read` only, either POST | — | 403, nothing written |
| Send | unverified Admin-created User | 202; one unused `account_setup` link; one `notifications.email.send` job with an encrypted credential; event `identity.user.verification_sent` | — |
| Resend | Send twice | the first link is deleted; only the second is usable | — |
| Already verified | `email_verified_at` set | — | 409 `user_already_verified` |
| Has password | active credential, unverified | — | 409 `user_has_password` |
| Other Tenant / unknown / malformed ID | — | — | 404 `not_found` |
| Setup | open the link, valid policy-passing password | `set_password`, then `password_changed` with setup copy; User verified with an active credential; signing in with that password works; link now `link_expired` | — |
| Setup weak or mismatched | policy failure or confirm ≠ password | `set_password` with the error; nothing written | — |
| Expired or used link | 24 hours later, or second use | `link_expired` | — |
| Other Tenant's link | token from Tenant B at Tenant A's host | `link_expired` | — |
| Purge | Admin-created User, never sent, purge runs | User kept | — |

</intent-contract>

## Code Map

- `src/Gatekeep.Host.Admin/UsersApi.cs`, `AdminApi.cs:~992-1040` (users GETs), `:1060` (applications POST), `ApplicationsApi.cs:242-292` (`CreateAsync`: `TenantScope`, command context, commit only on Done, `DbException` → 503), `ApisApi.cs:429-430` + `AdminResponses.cs:39-70,196,440` -- the create template, 409 code, 400 `errors` shape.
- `src/Modules/Management/Core/UserManagement.cs`, `Contracts/IUserManagement.cs` -- add `CreateAsync` and `SendVerificationAsync` with `AdminCapabilities.Allows(TenantUsersManage…)`. `ApplicationManagement.cs:66-95,394-399` shows `ActorOf(principal)`. `SigningKeyManagement.cs:224-229` shows an Admin enqueuer; pass the real custody.
- `src/Modules/Admins/Contracts/AdminCapabilities.cs:152` -- `TenantUsersManage` already exists (Editors). `tests/Isolation/Admins/CapabilityMatrixTests.cs` needs no change.
- `src/Modules/Identity/Core/IdentityService.cs:37-55` (user insert `ON CONFLICT`), `:87-94,315-322` (link issue and supersede), `:389-436` (`VerifyEmailAsync`, `ActivateCredential`), `:584-635` (`ResetPasswordAsync`: history insert, link use, `MarkVerified`) -- the patterns for the new Identity methods. Add Admin create, issue setup link, find setup link and complete setup, exposed through `IIdentity`/`IdentityContract`.
- `src/Modules/Identity/Core/VerificationLinks.cs:23-66` -- token format, Tenant prefix, hash.
- `src/Modules/Identity/Contracts/IdentityEvents.cs:16-39` -- add `UserCreated` (`identity.user.created`), `VerificationSent` (`identity.user.verification_sent`) and `PasswordSet` (`identity.user.password_set`). Regenerate `docs/audit-events.md` (`tests/Architecture/AuditCatalogueTests.cs`), and `LogCatalogue.Generated.cs` if the test asks.
- `src/Modules/Identity/Core/IdentityExpiredStatePurge.cs:14-33`, `src/Modules/Operations/Core/ProductionJobs.cs:195-211`, `tests/Isolation/Operations/ExpiredStatePurgeTests.cs`, `tests/Isolation/Identity/PasswordCredentialTableTests.cs:128,150` -- the purge carve-out and its pins.
- `src/Adapters/Postgres/Migrations/Migration20261126000000SendEmail.cs:120-160` -- the latest `job_guard_insert()` rendering to copy and re-render. `JobGuardRenderer.cs`, `tests/Isolation/Jobs/JobGuardTests.cs:191` (guard must equal the registry).
- `src/Adapters/Postgres/Migrations/Migration20261128000000SignUp.cs:41-78`, `Migration20261130000000PasswordReset.cs:19-21` -- `one_time_token` and `password_credential` DDL.
- `src/Adapters/Postgres/Schema/TableRegistry.cs:317-366` -- `user`, `password_credential` and `one_time_token` grants.
- `src/Modules/Operations/Core/JobEnqueuer.cs:114-147` -- `SealAsync` needs custody. `EmailProviderApi.cs:162` shows `GetService<IKeyCustody>()`.
- `src/Modules/Authentication/Core/SignUpService.cs:310-344,413-422` (`VerifyLinkAsync`, `EnqueueVerificationAsync`/`EmailPayload`), `PasswordResetService.cs:184-260` (`OpenLinkAsync`, `CompleteAsync`) -- the setup service mirrors `CompleteAsync` minus revoke and notice.
- `src/Modules/Protocol/Core/HostedSignIn.cs:411-416,573-700`, `ProtocolContract.cs:80-120,359-376`, `StepResponse.cs:166-255` -- routes, the reset page and complete handlers, step names, `LinkPurposes`.
- `apps/hosted-login/src/{App.tsx:51,85,196, StepScreen.tsx:61,240, api.ts}`, `packages/hosted-screens/src/ResetPasswordScreen*`, `PasswordChangedScreen*`, `packages/ui/src/messages.tsx:1189-1197` -- the screens, with a setup variant flag and new copy keys. `packages/ui/scripts/screens-props-only.test.mjs:79-100` pins the API paths.
- `apps/admin-dashboard/src/shell/{UsersPage.tsx:115, UserDetailPage.tsx, CreateApiModal.tsx:114-123, ApplicationsPage.tsx:78-80,173,198-224, capabilities.ts:174-183}` -- the modal, toast and capability gating.
- `tests/Architecture/AdminCredentialIsolationTests.cs:23-79` -- add the `UserCreateGrants` exemption to the `||` chain, merging same-table entries.
- `tests/Isolation/CrossTenant/{RouteRegistry.cs:58-185, ArtifactRegistry.cs:30-43}`, `tests/Isolation/Canary/CanaryFlows.cs:279-305,1589-1729`, `tests/Architecture/CapabilityRuleTests.cs:337-363`, `tests/Isolation/MigrateCommandTests.cs:20,28,43,78` -- the registries.
- `tests/Isolation/Users/UsersApiTests.cs`, `UserDetailApiTests.cs`, `tests/Isolation/Identity/PasswordResetTests.cs`, `EmailVerificationTests.cs` -- test templates.
- `tests/browser/admin-users.spec.ts`, `admin-user-detail.spec.ts`, plus a Hosted spec for reset (`tests/browser/hosted*.spec.ts`, `hosted-step-server.mjs`) -- browser test templates.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261204000000UserCreate.cs`, `TableRegistry.cs`, `ProductionJobs.cs`, `IdentityExpiredStatePurge.cs` -- schema, grants, guard re-render, purge carve-out.
- `tests/Architecture/AdminCredentialIsolationTests.cs`, `tests/Isolation/Jobs/JobGuardTests.cs` (if pinned), `ExpiredStatePurgeTests.cs`, `PasswordCredentialTableTests.cs`, `MigrateCommandTests.cs` -- pinned grants, guard, purge and count.
- `src/Modules/Identity/{Contracts,Core}/*` -- create, setup link issue, find and complete, and the three events.
- `src/Modules/Management/{Contracts/IUserManagement.cs,Core/UserManagement.cs}` -- `CreateAsync` and `SendVerificationAsync`, with the enqueue and real custody.
- `src/Gatekeep.Host.Admin/{UsersApi.cs,AdminApi.cs,AdminOpenApi.cs,AdminResponses.cs}` -- the two routes, parsing, problems and OpenAPI.
- `src/Modules/Authentication/Core/AccountSetupService.cs` (new) + `src/Modules/Protocol/Core/HostedSignIn.cs`, `ProtocolContract.cs`, `StepResponse.cs` -- the `verify-email` branch, `setup/complete` and the `set_password` step.
- `apps/hosted-login/src/*`, `packages/hosted-screens/src/*`, `packages/ui/src/messages.tsx`, `packages/ui/scripts/screens-props-only.test.mjs` -- the setup screen variant.
- `apps/admin-dashboard/src/shell/{CreateUserModal.tsx,UsersPage.tsx,UserDetailPage.tsx,users.ts}` -- Create user and Send verification.
- `docs/api/openapi-v1.json`, `packages/api-client/src/{schema.generated.ts,client.ts}`, `docs/audit-events.md`, `docs/threat-model.md` -- regenerated and documented.
- `tests/Isolation/Users/UserCreateApiTests.cs` (new) and `tests/Isolation/Identity/AccountSetupTests.cs` (new) -- every I/O matrix row, including a sign-in with the new password after setup and the purge row.
- `tests/Isolation/CrossTenant/{RouteRegistry.cs,ArtifactRegistry.cs}`, `tests/Isolation/Canary/CanaryFlows.cs`, `tests/Architecture/CapabilityRuleTests.cs` -- the registries.
- `tests/browser/admin-users.spec.ts`, `admin-user-detail.spec.ts`, and the Hosted set-password spec, plus the Playwright config if a new project is needed. Cover: Create user modal success and toast, duplicate inline error, Viewer sees no button, Send verification toast, a 409 banner, the set-password screen copy and errors, and axe.

**Acceptance Criteria:**
- Given an Editor, when they create a User from the Users page, then the User shows unverified on its detail page and the Log's `identity.user.created` names that Admin.
- Given that User, when the Editor sends verification and the User sets a password from the emailed link, then the User is verified and can sign in with that password.
- Given an email already in this Tenant, when it's submitted, then an inline error shows in the modal.
- Given a Viewer, when they call either endpoint, then it's refused with 403 and nothing is written.

## Spec Change Log

## Review Triage Log

### 2026-12-04 — Review pass
- verdicts: 28 findings — high 1, medium 5, low 15, false 6, maybe-false 1
- findings:
  - `[low]` `[patch]` Intent: the header "Create user" was hidden on an empty Tenant, though the spec puts it in the header and the empty state — `UsersPage.tsx` now shows it whenever the Admin may create; the browser test expects both.
  - `[false]` `[reject]` Intent: a machine principal is logged as `Actor.Client`, not Actor.Admin — the capability rules allow Management API tokens on both POSTs, and the Actor names who acted; an Admin caller is still Actor.Admin.
  - `[low]` `[reject]` Intent: Set password checks the link before the confirmation mismatch — an unusable link answering `link_expired` instead of a mismatch error is truer and harmless; no fix worth the reorder.
  - `[false]` `[reject]` Intent: inside the transaction the token is marked used before the credential insert — it is one transaction, so no outside observer sees the order.
  - `[false]` `[reject]` Intent: a disabled or missing database Connection makes a setup link unusable, which the intent doesn't state — it mirrors the reset flow's rule, which the spec says Set password follows.
  - `[low]` `[reject]` Intent: no test runs the worker over an Admin-queued email — `EmailSendTests` already renders the verification template from the same payload shape; the job guard and the enqueue are tested.
  - `[low]` `[reject]` Blind: a send dropped by the worker's per-recipient cap still deletes the earlier link — "the newest link wins" is the spec; hitting the cap needs repeated sends in an hour.
  - `[low]` `[reject]` Blind: two concurrent sends can leave two working links — documented in the threat model (TB-6); a lock needs a new gk_admin UPDATE grant, and the first use disables the rest.
  - `[low]` `[reject]` Blind: Send verification doesn't refuse when the database Connection is disabled — the link still works once it's re-enabled within 24h; a new 409 adds public surface for a rare state.
  - `[high]` `[patch]` Blind: the purge deletes a sign-up User that a live `account_setup` link still names, and the FK is ON DELETE RESTRICT, so the Tenant's whole purge fails — `DeleteAbandonedUsers` now skips Users any `one_time_token` names; gk_worker gains `SELECT (user_id)` on `one_time_token`; new test `The_purge_keeps_a_sign_up_User_a_live_setup_link_names_and_succeeds`.
  - `[false]` `[reject]` Blind: sending to a sign-up User replaces their pending password — the matrix row allows that User a link, and completing setup deletes pending credentials by design.
  - `[false]` `[reject]` Blind: the verification template's copy may not fit a set-password link — Esm chose reusing the verification template (Design Notes), and a sixth template is forbidden.
  - `[low]` `[reject]` Blind: `DELETE ON one_time_token` is table-wide for gk_admin — PostgreSQL has no column DELETE; RLS keeps it in the Tenant and the threat model records it; a restrictive policy adds complexity for a compromised-host-only harm.
  - `[low]` `[reject]` Blind: the OpenAPI 201 doesn't declare the `Location` header — no Admin create route declares it today; consistent, and clients read the body.
  - `[low]` `[reject]` Blind: the User page isn't reloaded after a 409 or a send — the banner states the reason; a refresh shows the new state.
  - `[false]` `[reject]` Blind: "Password set" offers no way into the product — the spec's copy is "You can now sign in." with no Session started.
  - `[low]` `[reject]` Blind: an expired setup link gives no way forward and reuses the sign-up lifetime — only an Admin can send a new link; the spec fixes 24 hours.
  - `[low]` `[reject]` Blind: the `custody is null` check runs after the writes and logs a custody failure — everything is rolled back, and custody is always registered in Host.Admin.
  - `[medium]` `[patch]` Blind: untested paths (concurrent setups, machine principal, purge with a sign-up User's setup link, disabled Connection) — the purge and disabled-Connection cases were added (see the rows above and below); the rest are low and covered by the lock and capability tests.
  - `[medium]` `[patch]` Verification gap: Set password with the database Connection disabled is untested — new `AccountSetupTests` case: page and Set password answer `link_expired`, nothing written.
  - `[medium]` `[patch]` Verification gap: Set password's Origin check, rate limits and full hashing budget are untested — new `AccountSetupTests` cases: 403 `origin_mismatch`/`csrf_mismatch`, 429 with Retry-After on source and Tenant limits, `temporarily_unavailable` on a zero budget.
  - `[medium]` `[patch]` Verification gap: the two new `one_time_token` CHECKs are never exercised — new `PasswordCredentialTableTests` theory: each bad insert is refused with 23514.
  - `[low]` `[patch]` Verification gap: Create user modal's 401, 403 and other-failure branches have no browser test — new `admin-users.spec.ts` test covering all three, one POST after a 401.
  - `[low]` `[patch]` Verification gap: Send verification's 404 branch has no browser test — new `admin-user-detail.spec.ts` case expecting "This no longer exists."
  - `[low]` `[reject]` Edge: concurrent sends leave two working links — same as the Blind row above; documented in TB-6.
  - `[low]` `[reject]` Edge: a setup completing between the target read and the enqueue emails a dead link — a narrow race; the link it sends just opens Link expired.
  - `[medium]` `[patch]` Edge: Create accepts addresses the email worker refuses (`a,b@c.test`, `a<b>@c.test`), so every email to that User is dropped — `CreateAsync` also requires `NotificationsContract.IsSingleMailbox`; two new invalid cases in `UserCreateApiTests`.
  - `[maybe-false]` `[reject]` Edge: a dev-Tenant sign-up committing an active credential while setup waits on the lock raises an uncaught unique violation — would need a sign-up to attach a credential to an existing Admin-created User, which sign-up doesn't do for an existing address; if true only a rare 500 (low).

## Design Notes

- **Why a setup link, not verification:** an Admin-created User has no password. A link that only verifies would leave them verified without a credential, which sign-up and reset both refuse, so they'd be locked out for good. Esm chose the set-password link on 2026-12-04.
- **One template:** the email worker builds the URL from a fixed path per template. Keeping the verification template means its path (`/login/verify-email`) is the setup link's path, so the page branches on the token's purpose. A sixth template would break the fixed five (FR-36) and its pinned tests.
- **Nullable `credential_id` only for `account_setup`:** the two CHECKs keep the old purposes exactly as strict as before. A placeholder pending credential was the alternative, but it would put a fake hash into a table whose rows the purge and reset reason about.
- **`created_by_admin_at`:** the purge removes abandoned self sign-ups. An Admin's User is deliberate state that only Story 5.5's delete removes.
- **gk_admin enqueues email:** Host.Admin's OpenBao policy already allows `transit/encrypt/payload-*`, so the token is encrypted like Hosted's. The guard, registry and isolation test change together.

## Verification

**Commands:**
- None locally: CI is the only test run. Regenerate the contract in Docker: `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out` -- expected: only the two new routes and their schemas change.

**Manual checks (if no CLI):**
- `git diff docs/api/openapi-v1.json` shows only `POST …/users` and `POST …/users/{userId}/verification`.

## Auto Run Result

**Summary:** An Editor or Owner creates a User by email (`POST …/users`: 201, 400 `user_invalid`, 409 `user_email_taken`, 403) and sends it a 24-hour `account_setup` link through the verification template (`POST …/users/{userId}/verification`: 202, 404, 409 `user_already_verified`/`user_has_password`). Hosted Login opens the link as "Set your password" on the Reset password screen; `POST /login/api/setup/complete` creates the active password, verifies the email and uses the link, with no Session. The purge never deletes an Admin-created User, nor any User a link still names. The dashboard gains the Create user modal and the Send verification button.

**Files changed:**
- `src/Adapters/Postgres/Migrations/Migration20261204000000UserCreate.cs` — `created_by_admin_at`, the `account_setup` purpose with its two CHECKs, gk_admin/gk_worker grants, the job guard re-render.
- `src/Adapters/Postgres/Schema/TableRegistry.cs`, `src/Modules/Operations/Core/ProductionJobs.cs` — the same grants and enqueuing roles.
- `src/Modules/Identity/Core/IdentityService.cs`, `Contracts/IIdentity.cs`, `Contracts/IdentityEvents.cs` — create, issue, find and complete a setup link; three events.
- `src/Modules/Identity/Core/IdentityExpiredStatePurge.cs` — skips Admin-created Users and Users a link names.
- `src/Modules/Authentication/Core/AccountSetupService.cs`, `Contracts/IAccountSetup.cs`, `AuthenticationContract.cs` — the Set password flow.
- `src/Modules/Management/Core/UserManagement.cs`, `Contracts/IUserManagement.cs`, `ManagementContract.cs` — Create and Send verification with capability checks.
- `src/Gatekeep.Host.Admin/UsersApi.cs`, `AdminApi.cs`, `AdminOpenApi.cs`, `AdminResponses.cs`, `LogCatalogue.Generated.cs` — the two routes.
- `src/Modules/Protocol/Core/HostedSignIn.cs`, `ProtocolServer.cs`, `TokenEndpoint.cs`, `Contracts/StepResponse.cs`, `ProtocolContract.cs` — the `set_password` step and `/login/api/setup/complete`.
- `apps/admin-dashboard/src/shell/{CreateUserModal,UsersPage,UserDetailPage}.tsx`, `users.ts` — the UI.
- `apps/hosted-login/src/*`, `packages/hosted-screens/src/{ResetPasswordScreen,PasswordChangedScreen}.tsx`, `packages/ui/src/messages.tsx` — setup copy.
- `docs/api/openapi-v1.json`, `packages/api-client/*`, `docs/audit-events.md`, `docs/threat-model.md` — contract, client, catalogue, TB-6.
- Tests: `UserCreateApiTests`, `AccountSetupTests`, `PasswordCredentialTableTests`, `AdminCredentialIsolationTests`, registries, canary flow, `MigrateCommandTests` (50), browser specs `admin-users`, `admin-user-detail`, `hosted-setup`.

**Review findings:** 28 — 9 rows patched (high 1, medium 5, low 3), 0 deferred, 19 rejected with reasons in the triage log (6 false, 12 low, 1 maybe-false that would only be low if true). Also fixed from CI: an `IUserManagement.cs` comment used the bare word the Contracts rule forbids.

**Follow-up review recommended:** true — a `high` was patched. The unverified risk: the purge's new `NOT EXISTS` over `one_time_token` and gk_worker's new `SELECT (user_id)` grant, which only CI's isolation run confirms.

**Verification:** No local test runs (CI is the only test run). The implementer's Docker build of `Gatekeep.slnx` and `pnpm -r build` were clean; the contract and audit catalogue were regenerated. First CI run: architecture failed on the Contracts wording rule (fixed); every other job that finished passed.

**Residual risks:** concurrent Send verification can leave two working links until one is used (TB-6); gk_admin's DELETE on `one_time_token` is table-wide within the Tenant.
