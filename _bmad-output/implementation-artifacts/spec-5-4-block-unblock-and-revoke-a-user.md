---
title: 'Story 5.4: Block, unblock and revoke a User'
type: 'feature'
created: '2026-12-04'
baseline_revision: 'cb8c86c9a1e932ed131c6ce76c328d6fcdf3b8ed'
status: 'in-review'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-5-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-5-3-create-a-user-and-send-verification.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** An Admin can't stop a User's access (FR-31, FR-48). There is no `user.blocked_at`, no Blocked account step on Hosted Login, and no way to end one Session or all of a User's Sessions from the Admin. Story 5.2 sent no Session ID, so a Session row can't be named.

**Approach:**
- **Block:** sets `blocked_at`, writes `identity.user.blocked`, and runs `RevokeAccess` with User scope and reason `user_blocked`, all in one command.
- **Unblock:** clears it.
- **Sign-in:** a blocked User sees a new `blocked` step, but only after a correct password.
- **Revoking Sessions:** the Admin revokes one Session or all of them through `RevokeAccess` with reason `admin_revoke`.
- **Session IDs:** Esm decided on 2026-12-04 that each Session row now carries its public `ses_` ID, the OIDC `sid`, which is not the cookie.

## Boundaries & Constraints

**Always:**
- **Routes:** four new routes under `/api/v1/tenants/{tenantId}/users/{userId}`, all `tenant.users.manage` (Editor, Owner; machine true; fresh never). Each is one `CommandContext` command in `TenantScope`, committed only on success. Malformed, unknown or another Tenant's `userId` → 404 `not_found`. Viewer → 403, nothing written.
  - `POST …/block` → 204. Already blocked → 409 `user_already_blocked`. In one command:
    1. `UPDATE "user" SET blocked_at = now … AND blocked_at IS NULL`.
    2. Write event `identity.user.blocked` (actor from `ActorOf(principal)`, target the User).
    3. Call `ISessions.RevokeAccessAsync(ctx, RevocationScope.User(id), null, RevocationReason.UserBlocked, actor)`.
  - `POST …/unblock` → 204. Not blocked → 409 `user_not_blocked`. Set `blocked_at = NULL` and write `identity.user.unblocked`. No revoke.
  - `DELETE …/sessions/{sessionId}`, where `sessionId` is a `ses_` public ID → 204, by `RevokeAccess` Session scope with `admin_revoke`. 404 `not_found` if malformed, or not a live (`ended_at IS NULL`) Session of this User in this Tenant.
  - `DELETE …/sessions` → 204, by `RevokeAccess` User scope with `admin_revoke`. Runs even when the User has no live Session.
- **Management:** `UserManagement` gets `BlockAsync`, `UnblockAsync`, `RevokeSessionAsync` and `RevokeSessionsAsync`. They decide the capability again (AD-5) and reach Identity and Sessions only through their contracts. Host.Admin never calls Identity or Sessions directly.
- **Status:** `ManagementContract` adds `blocked`, which wins over `unverified` and `active`. It appears in the list, the detail page and `?field=status&value=blocked`. Update the 5.1 tests and canary rows that refused `blocked`.
- **Session ID:** `GET …/users/{userId}` session entries gain `id: "ses_…"` (`PublicId.Format(PublicIdType.Session, row id)`). The row order becomes `created_at DESC, id DESC`.
- **Migration `Migration20261205000000UserBlock`:**
  - Add `"user".blocked_at timestamptz NULL`.
  - Grant `gk_admin` `SELECT (blocked_at)` and `UPDATE (blocked_at)` on `"user"`.
  - Grant `gk_admin` `SELECT (id)` on `user_session`.
  - Grant `gk_admin` exactly the further columns `SessionRevocation`'s Session and User scopes read (at least `authorization.user_session_id`). Never `id_hash`, a token value or a payload.
  - `gk_hosted` and `gk_worker` get no write on `blocked_at`.
  - Mirror every grant in `TableRegistry.cs`.
- **Isolation test exemptions:** in `AdminCredentialIsolationTests`, add a named `UserBlockGrants` exemption and widen `RevocationGrants`, merged as 5.3 did. Exactly the new columns, still failing on anything else.
- **Grant tests:** `PasswordCredentialTableTests` gets `gk_hosted` `UPDATE "user" SET blocked_at = now()` refused (42501), and gk_admin's update of other `"user"` columns still refused.
- **Sign-in:**
  - Authentication's password sign-in gets `SignInStatus.Blocked`. It is returned only when the password is correct and the User has `blocked_at`, checked before `VerificationRequired`. A wrong password for a blocked User stays the uniform `Incorrect`.
  - No Session, code or transaction advance on `Blocked`. The rate-limit and failure accounting is the same as for a correct password.
- **Blocked step:**
  - `HostedSignIn` renders a new step `blocked`.
  - A new `BlockedAccountScreen` in `packages/hosted-screens` shows a ⊘ bad-tone icon, the title "Your account is blocked", and the body "An administrator has suspended access. Contact your {Tenant name} admin or support for help."
  - It has no unblock or retry link and no button.
- **Refresh:** `RefreshTokens` refuses a refresh for a blocked User with `invalid_grant`, as its comment at :46-48 invites.
- **Dashboard, User detail header:** an "Actions" `Menu`, shown only with `tenant.users.manage`, replaces the 5.3 Send verification button. Its items, in order:
  - "Send verification email", only when `unverified`, with the same behaviour and copy as 5.3.
  - "Block user" (destructive) or "Unblock user", by status.
- **Block modal:** a `ConfirmModal`, tone destructive.
  - Title "Block {email}?", body "The user will be signed out of all sessions and unable to log in until unblocked.", confirm "Block".
  - On success, toast "User blocked" and reload.
- **Unblock:** runs directly. On success, toast "User unblocked" and reload.
- **Status badge:** a Blocked badge in the header and in the list (`messages.statusBlocked`).
- **Dashboard, Sessions tab** (`tenant.users.manage` only):
  - **Revoke one:** each row gets a "Revoke" button, which opens a destructive `ConfirmModal`: "Revoke this session?", body "The user is signed out of this session and its refresh tokens stop working.", confirm "Revoke". On success, the row disappears, the toast "Session revoked" shows, and focus moves to the next row or the tab.
  - **Revoke all:** under the table, when there are Sessions, a "Revoke all sessions" button opens a modal: "Revoke all sessions?", body "The user is signed out everywhere and every refresh token stops working." On success, toast "All sessions revoked".
- **Dashboard errors:** these follow `DeleteApplicationModal.tsx`:
  - 404 marks the row or page gone.
  - 409 `tenant_mismatch` is silent.
  - 401 shows `actionRetryAfterSignIn`.
  - 403 shows `actionForbidden`.
  - Any other error shows a `Banner` with `ErrorReference`.
  - A 409 `user_already_blocked` or `user_not_blocked` banner reads "This user is already blocked." or "This user isn't blocked." and the page reloads.
- **Registries and docs:**
  - **FR-48 registry:** `Fr48TriggerRegistry` marks `"User blocked"` and `"Admin revoke"` as `Covered("Class.Method")`. Each points at an unskipped test tagged `[Trait("FR-48", "<trigger>")]`, which proves that Sessions ended and that families and tokens were revoked by that path.
  - **Route registries:** `RouteRegistry` and `CapabilityRuleTests.UserRoutes` get the four routes. Update `CanaryFlows` `admin.tenant-users` to exercise all four, and stop banning `ses_` there and in `UserDetailApiTests`. Both still ban the session `id_hash` (hex, base64 and base64url) and the cookie value.
  - **Generated files:** `docs/audit-events.md`, OpenAPI and the API client, and `LogCatalogue.Generated.cs` if asked.
  - **Counts and pinned lists:** `MigrateCommandTests` 50 → 51. Add the new `packages/ui` or hosted-screens export to `tests/browser/fixture/src/main.tsx` HOSTED if it applies. Update the hosted `screens-props-only` pins if a new API path appears (none expected).
  - **Threat model:** add to `docs/threat-model.md`.

**Never:**
- A `gk_hosted` or `gk_worker` write to `blocked_at`.
- `id_hash`, a cookie value, or a refresh or access token value in any response.
- A revoke path other than `RevokeAccessAsync`.
- A self-service unlock or a "Contact support" button.
- Blocked shown before the password is verified.
- Access tokens ended early (they expire naturally, FR-48).
- A refresh-only revoke scope.
- A block check added to reset or set-password.
- Changes to the semantics of 5.3's routes.
- Delete, Roles or Impersonate controls.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Block | Editor, active User with 2 live Sessions and refresh families | 204; `blocked_at` set; both Sessions ended `user_blocked`; families and tokens revoked; events `identity.user.blocked` and `sessions.access.revoked`, both with the Admin actor; status `blocked` | — |
| Block twice | already blocked | — | 409 `user_already_blocked`, nothing written |
| Unblock | blocked User | 204; `blocked_at` NULL; `identity.user.unblocked` with the Admin actor; correct password signs in normally | — |
| Unblock not blocked | — | — | 409 `user_not_blocked` |
| Blocked sign-in | correct password | step `blocked`; no Session | — |
| Blocked, wrong password | — | the same `Incorrect` as any User | — |
| Blocked refresh | refresh token issued before the block (race) | — | `invalid_grant` |
| Revoke one | `ses_` of the User's live Session | 204; that Session ended `admin_revoke`, its families revoked, other Sessions untouched; Admin-actor event | — |
| Revoke other | `ses_` of another User's, an ended, or another Tenant's Session; malformed | — | 404 `not_found` |
| Revoke all | User with Sessions | 204; all ended `admin_revoke` | — |
| Viewer | any of the four | — | 403, nothing written |
| `gk_hosted` writes `blocked_at` | direct SQL | — | 42501 |
| Detail | GET a User | each Session has `id` `ses_…`; no `id_hash` in any encoding | — |
| Filter | `?field=status&value=blocked` | only blocked Users | — |

</intent-contract>

## Code Map

- `src/Gatekeep.Host.Admin/UsersApi.cs:53-69` (`UserSessionResponse`, add `id`), `:286-351` (`SendVerificationAsync`: `TenantScope.BeginAsync`, then `CreateCommandContext`, then the Management call, then `CommitAsync` on success — the route template). `AdminApi.cs:1071-1099` -- the mapping with `RequiresCapability`, `PathParameter` and `.Produces`, including 409 `tenant_mismatch`. `AdminResponses.cs` -- problem codes.
- `src/Modules/Management/Core/UserManagement.cs:23,209` (`ActorOf`), `Contracts/IUserManagement.cs`, `ManagementContract.cs:158-165` (status values; "Story 5.4 adds `blocked`") -- new methods and status. Contracts text must not contain the whole words `commit` or `rollback` (`PersistenceRuleTests`).
- `src/Modules/Management/Core/SigningKeyManagement.cs:195-259` -- an Admin calling `_sessions.RevokeAccessAsync(... RevocationReason.AdminRevoke, Actor.Admin(...))` in one command. `DirectoryService.cs:382-422` -- its own event plus the revoke event.
- `src/Modules/Sessions/Contracts/ISessions.cs:152-159`, `Revocation.cs:7-95` (scopes; reasons `AdminRevoke` and `UserBlocked` already exist and are database-allowed), `Core/SessionRevocation.cs:87-91,159-195` -- the columns its Session and User scopes read, which gk_admin lacks today.
- `src/Modules/Sessions/Core/SessionDirectoryReader.cs:16-24` -- add `id` to the select and the tie-break. `src/Kernel/.../PublicId.cs:45-49` -- `PublicIdType.Session`.
- `src/Modules/Identity/Core/IdentityService.cs`, `Contracts/IIdentity.cs`, `IdentityEvents.cs` -- block/unblock writes and the events `identity.user.blocked` / `identity.user.unblocked`. Also the User read for status, and the `blocked_at` read for sign-in.
- `src/Modules/Authentication/Contracts/ISignIn.cs:8-27` (`SignInStatus`), the sign-in service it backs -- `Blocked`.
- `src/Modules/Protocol/Core/HostedSignIn.cs:1132-1209` (`PasswordAsync`: `VerificationRequired` only after a correct password at :1186, uniform `Incorrect` at :1198), `Contracts/StepResponse.cs:179-221` (step names) -- the `blocked` step.
- `src/Modules/Protocol/Core/RefreshTokens.cs:46-48` -- the blocked-User refusal.
- `packages/hosted-screens/src/*` (`LinkExpiredScreen` as a template), `apps/hosted-login/src/{App.tsx,StepScreen.tsx,step.ts}`, `packages/ui/src/messages.tsx`, `tests/browser/hosted-step-server.mjs`, `tests/browser/fixture/src/main.tsx` -- the screen.
- `src/Adapters/Postgres/Schema/TableRegistry.cs:319-337,394-434` -- `user`, `user_session`, `authorization` and `token` grants. `Migration20261204000000UserCreate.cs` -- the newest migration, the template.
- `tests/Architecture/AdminCredentialIsolationTests.cs:53-63,85,121-137` -- the exemption chain and `RevocationGrants`. `tests/Isolation/Identity/PasswordCredentialTableTests.cs:32-68` -- the refused-statement table.
- `tests/Isolation/Revocation/Fr48TriggerRegistry.cs:77,80`, `Fr48WalkTests.cs:349-386`, `tests/Isolation/Identity/PasswordResetTests.cs:269-270` (the Trait precedent), `tests/Architecture/RevocationPathTests.cs`.
- `tests/Isolation/Users/UserDetailApiTests.cs:278-295,350-356` (`ses_` and `id` bans to relax; keep `id_hash`), `UsersApiTests.cs:244` (`blocked` filter), `tests/Isolation/Canary/CanaryFlows.cs:278-286,1639,1694-1772`, `tests/Isolation/CrossTenant/RouteRegistry.cs:113-116`, `tests/Architecture/CapabilityRuleTests.cs:350-371`, `tests/Isolation/MigrateCommandTests.cs`.
- `apps/admin-dashboard/src/shell/{UserDetailPage.tsx:99,283-393, UsersPage.tsx, users.ts:167-169}`, `DeleteApplicationModal.tsx` (the error-handling template), `packages/ui/src/components/{Menu.tsx,ConfirmModal.tsx}`. `messages.statusBlocked` exists (`messages.tsx:35,1149`).
- `tests/browser/admin-user-detail.spec.ts`, `admin-users.spec.ts`, `hosted-*.spec.ts` -- browser templates.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261205000000UserBlock.cs`, `TableRegistry.cs` -- the column and the grants.
- `tests/Architecture/AdminCredentialIsolationTests.cs`, `tests/Isolation/Identity/PasswordCredentialTableTests.cs`, `tests/Isolation/MigrateCommandTests.cs` -- the pins.
- `src/Modules/Identity/*`, `src/Modules/Sessions/Core/SessionDirectoryReader.cs` + contract -- block/unblock, the events, the session `id`.
- `src/Modules/Management/*` -- the four methods and the `blocked` status.
- `src/Gatekeep.Host.Admin/{UsersApi,AdminApi,AdminOpenApi,AdminResponses}.cs` -- the routes.
- `src/Modules/Authentication/*`, `src/Modules/Protocol/Core/{HostedSignIn,RefreshTokens}.cs`, `StepResponse.cs` -- Blocked sign-in and the refresh refusal.
- `packages/hosted-screens/src/BlockedAccountScreen.tsx`, `apps/hosted-login/src/*`, `packages/ui/src/messages.tsx` -- the screen.
- `apps/admin-dashboard/src/shell/{UserDetailPage.tsx,UsersPage.tsx,BlockUserModal.tsx (new),users.ts}` -- the menu, the modals, Sessions revoke and the badge.
- `docs/api/openapi-v1.json`, `packages/api-client/*`, `docs/audit-events.md`, `docs/threat-model.md` -- regenerated and documented.
- `tests/Isolation/Users/UserBlockApiTests.cs` (new; every matrix row, including the FR-48 Trait tests and a blocked sign-in through Hosted Login), `Fr48TriggerRegistry.cs`, `UserDetailApiTests.cs`, `UsersApiTests.cs`, `CanaryFlows.cs`, `RouteRegistry.cs`, `CapabilityRuleTests.cs`.
- `tests/browser/admin-user-detail.spec.ts`, `admin-users.spec.ts`, `hosted-blocked.spec.ts` (new) -- block modal and toast, unblock, Revoke row disappears with toast, Revoke all, Viewer sees no controls, the Blocked screen copy, axe.

**Acceptance Criteria:**
- Given an Editor, when they block a User from the Actions menu and confirm, then the User shows Blocked, every Session is gone from its tab, and the Log names that Admin on `identity.user.blocked` and `sessions.access.revoked`.
- Given that blocked User, when they sign in with their correct password, then Hosted Login shows "Your account is blocked". After unblock, the same sign-in succeeds.
- Given a Session row, when the Editor revokes it, then the row disappears and the toast "Session revoked" shows.
- Given `gk_hosted`, when it updates `blocked_at`, then the database refuses it.

## Spec Change Log

## Review Triage Log

## Design Notes

- **`ses_` is not a Session identifier in NFR-3's sense:** that term means the `__Host-gk_session` cookie value, which is stored only as `id_hash`. `ses_` is the row ID that every Application already receives as `sid`. Esm chose to expose it on 2026-12-04, so the bans move from `ses_` to `id_hash` and the cookie value.
- **No refresh-only revoke:** the design's "Revoke refresh tokens" maps onto Revoke all sessions. User scope ends both, and adding a new scope would widen the single revocation path.
- **Block checks the password first:** the same oracle rule as `VerificationRequired`, so Blocked never reveals that an account exists.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker and regenerate the contract: `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out` -- expected: only the four routes, the session `id` and the `blocked` status change.
