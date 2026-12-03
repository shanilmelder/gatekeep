---
title: "Story 5.2: View a User's profile and Sessions"
type: 'feature'
created: '2026-12-03'
baseline_revision: '8449081098f15a8617b5a9bf2de5a7d05df2ffe7'
status: 'in-review'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-5-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-5-1-search-users-by-field.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** Story 5.1 lets an Admin find a User, but not open one. There is no detail route or page, so an Admin can't see a User's profile, last login or live Sessions (FR-30). `gk_admin` also can't read `user_session`, except for `(tenant_id, ended_at)`.

**Approach:**
- **API:** add a read-only `GET /api/v1/tenants/{tenantId}/users/{userId}` under `tenant.users.read`. It returns the User's credential-free profile, a derived last login, and up to 50 of their live Sessions, newest first.
- **Path:** the request goes Host.Admin → `IUserManagement.GetAsync`, which reads the profile from Identity (`UserDirectoryReader`) and the Sessions from a new Sessions read port.
- **Grant:** a migration gives `gk_admin` column-level SELECT on the `user_session` columns the view needs. It never covers `id` or `id_hash`.
- **Page:** the Dashboard gets a User detail page with URL-addressable tabs (Details, Sessions & devices), and the rows of the 5.1 Users list open it.

## Boundaries & Constraints

**Always:**
- **Route:** `GET /api/v1/tenants/{tenantId}/users/{userId}`, built like GetApplication (`ApplicationsApi.cs:199-240`, `AdminApi.cs:1021-1035`).
  - The read runs in `TenantScope` for the path Tenant.
  - A `userId` that isn't a well-formed `usr_` ID answers 404 `AdminResponses.NotFound` before any database access.
  - An unknown ID, or another Tenant's User, gives the same 404.
  - Other errors: 403 `AccessDenied` (audited by the request checks, as in 5.1), and 503 on `DbException`.
- **Response shape:** `{ id: "usr_…", email, emailVerified: bool, connection: "database" | null, status: "unverified" | "active", createdAt, lastLoginAt: string | null, sessions: [...], moreSessions: bool }`.
  - `id`, `email`, `connection`, `status` and `createdAt` reuse the 5.1 row semantics: the same subquery and the same status rule.
- **`lastLoginAt`:** `max(auth_time)` over all of the User's `user_session` rows, ended ones included, or null if there are none.
  - `auth_time` is reset on every re-authentication. Purged Sessions drop out of it; Design Notes covers this.
- **Live Session:** `ended_at IS NULL AND idle_expires_at > now() AND absolute_expires_at > now()`.
- **Session rows:** at most 50, ordered `created_at DESC`, and `moreSessions` is true when more exist (look-ahead 51). Each row is `{ startedAt (created_at), authenticatedAt (auth_time), methods (amr, as stored), connection: "database" | null (from connection_id, as for the user row), expiresAt (the earlier of idle and absolute expiry) }`. Nothing else.
- **Grant:** a new migration `Migration20261203000000UserSessionView` widens `gk_admin` SELECT on `user_session` to exactly `(tenant_id, user_id, amr, auth_time, connection_id, idle_expires_at, absolute_expires_at, created_at, ended_at)`. The existing UPDATE `(ended_at, end_reason)` stays unchanged.
  - Update the `TableRegistry.cs:370-382` admin entry in the same migration.
- **Exemption:** in `AdminCredentialIsolationTests`, change the `RevocationGrants["user_session"]` SELECT string to exactly that column list, in the format and order the test produces. Update the class doc comment to name Story 5.2.
  - The test must still fail on `id`, `id_hash`, `end_reason` SELECT, or any other `gk_admin` grant on an Identity, Authentication or Sessions table.
- **Ports:** Identity gets a `GetUserAsync(tenant, userId)` on `UserDirectoryReader`/`IdentityContract`, reusing the list query's projection.
  - Sessions gets a new `SessionDirectoryReader` (not `*Events.cs`) behind a `SessionsContract` static: `ListUserSessionsAsync(scope, userId, limit)` plus `LastLoginAsync`, or one call returning both.
  - Management (`UserManagement.GetAsync`) checks `TenantUsersRead` in the handler, then calls both. Its result status is Done, NotFound or Forbidden.
- **Page:** `/tenants/{tenantId}/users/{userId}`, with the `TENANT_ROUTE` and `Shell.tsx` branch gated on `tenant.users.read`, and `userPath`/`userOfPath` helpers in `users.ts` copied from `applications.ts:34,44`.
  - **Header:**
    - A breadcrumb "Users / {email}", linking back to the list.
    - The email as the h1, with the status badge used by the 5.1 list.
    - A "✓ verified" or "Unverified" note.
    - A stat strip: Last login (relative time, or "—") and Signed up (date).
  - **Tabs:** `Tabs param="tab" defaultSelected="details"`, with ids `details` and `sessions`.
    - Details is a Profile card with these rows: Email, Email verified, Status, Connection ("Username-Password" or "—"), User ID (`usr_…`, copyable), Signed up, Last login. A missing value shows "—".
    - Sessions & devices is a real `<table>` with the columns Signed in (authenticatedAt), Started, Method ("Password" for `pwd`, else the raw value), Connection and Expires. Empty shows `EmptyState` "No active sessions". When `moreSessions` is true, a note under the table reads "Showing the 50 most recent sessions."
  - **Errors:** a 404 shows `notFoundTitle` ("This no longer exists.") in an `EmptyState`, with a link back to Users. A 403 shows `ForbiddenPage`. Other errors show `ErrorReference` with Retry, as on `ApplicationDetailPage.tsx:72-93`.
  - **Viewers** see the same page, with the `tenantViewOnly` banner.
- **List link:** in the 5.1 `UsersPage`, each row's email becomes a link to the detail page. Row click also opens it, keyboard-operable.
- **Registries:**
  - Add the route to `RouteRegistry.cs` (`TenantPath`, with `userId` route value as for applications) and to `CapabilityRuleTests.UserRoutes`.
  - Add it to the `admin.tenant-users` canary flow surfaces. The flow signs in the canary User so a live Session exists, then scans the detail response.
  - Regenerate the OpenAPI and client, add a `client.ts` method, and bump `MigrateCommandTests` from 48 to 49.

**Never:**
- In any response: the `ses_` public ID, a session UUID, `id_hash`, the cookie value, `end_reason`, a token, hash, credential, terms field or internal UUID. The canary flow and an Isolation test assert this.
- Controls owned by later stories:
  - Actions menu, Block/Unblock, Delete and "Sign out everywhere" (5.4/5.5).
  - Per-row Revoke and "Revoke all sessions" (5.4).
  - Roles, MFA and History tabs (5.7, Epic 6, 7.6).
- Design Delta items: Linked accounts, `user_metadata`/`app_metadata`, Impersonate, "Change password", "Generate recovery code", Organizations tab.
- The design's Last IP, Device, Logins or avatar initials. No data exists for them.
- A new capability, a write or an Audit event. `Host.Admin → Identity` or `→ Sessions` directly.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Signed-in User | User with 1 live Session (signed in by password) | profile, `lastLoginAt` = its auth_time, 1 session `methods: ["pwd"]`, `moreSessions: false` | — |
| Never signed in | User created by sign-up, no Session | `lastLoginAt: null`, `sessions: []` | — |
| Ended/expired only | Sessions ended or past idle/absolute expiry | `sessions: []`, `lastLoginAt` still the latest auth_time | — |
| Many Sessions | 51 live Sessions | 50 newest, `moreSessions: true` | — |
| Other Tenant | `usr_` ID of a User in Tenant B, path Tenant A | — | 404 `not_found`, same body as unknown |
| Malformed ID | `abc`, `app_…`, wrong length | — | 404 `not_found`, no DB access |
| Viewer | `tenant.users.read` only | 200 | — |
| No access | Admin with no role on the Tenant | — | 403 |
| Leak scan | Canary User signed in | the response contains no canary password, `ses_` ID, session UUID, cookie value or `id_hash` (hex or base64) | — |

</intent-contract>

## Code Map

- `src/Gatekeep.Host.Admin/UsersApi.cs` -- 5.1's list handler (`ListAsync` :57, response build :153 with `PublicId.Format(PublicIdType.User, …)`, `ApplicationsApi.Timestamp`). Add `GetAsync` and the detail/session response records here.
- `src/Gatekeep.Host.Admin/ApplicationsApi.cs:199-240` -- the detail template: malformed ID gives `RefuseAsync(404, AdminResponses.NotFound)` before the DB, and the `NotFound` status gives 404.
- `src/Gatekeep.Host.Admin/AdminApi.cs:992-1019` (ListUsers) and `:1021-1035` (GetApplication, with `.Produces<ApiProblem>(404, …)` and its description) -- route metadata to copy. Schema bounds are in `AdminOpenApi.cs` around :339 and :648 (`UserIdPattern`).
- `src/Modules/Management/Contracts/IUserManagement.cs:22-47`, `Core/UserManagement.cs:14-32` -- add `GetAsync` and the result type with Done, NotFound and Forbidden. The `RequireOwnContext` and `AdminCapabilities.Allows(TenantUsersRead…)` pattern is at :32.
- `src/Modules/Identity/Core/UserDirectoryReader.cs:14-48`, `Identity/Contracts/IdentityContract.cs:35`, `Identity/Contracts/UserDirectory.cs` -- reuse the projection (the `ById` filter at :31) for a single-User read.
- `src/Modules/Sessions/Contracts/ISessions.cs:31,57`, `Sessions/Contracts/SessionsContract.cs` -- add the new read port's static next to the existing stores. `SessionService.cs:26-34` shows that rotation keeps `id` and resets `auth_time`.
- `src/Adapters/Postgres/Migrations/Migration20261102090000CreateSessionTables.cs:32-53` -- `user_session` columns. The index `user_session_user (tenant_id, user_id)` exists.
- `src/Adapters/Postgres/Migrations/Migration20261202000000UserSearch.cs` -- the 5.1 grant migration to copy.
- `src/Adapters/Postgres/Schema/TableRegistry.cs:370-382` -- `user_session` grants. The admin entry is currently SELECT `(tenant_id, ended_at)` and UPDATE `(ended_at, end_reason)`.
- `tests/Architecture/AdminCredentialIsolationTests.cs:7-14,21-72` -- `RevocationGrants["user_session"]` (:61) is the entry to widen. The check at :42 is `RevocationGrants.TryGetValue || UserSearchGrants.TryGetValue`.
- `tests/Architecture/module-edges.txt:55-56` -- `Management -> Identity` and `Management -> Sessions` are already allowed.
- `src/Gatekeep.Kernel/Identifiers/PublicId.cs:45-49,89` -- `ses_` (never emit it) and `usr_`.
- `tests/Isolation/Users/UsersApiTests.cs` -- the 5.1 Isolation tests and helpers (sign-up, Admin host). Add `UserDetailApiTests.cs` beside it.
- `tests/Isolation/CrossTenant/RouteRegistry.cs:~113-114`, `tests/Isolation/Canary/CanaryFlows.cs:278-281,~1626` (`TenantUsersAsync`), `tests/Architecture/CapabilityRuleTests.cs:357-361` (`UserRoutes`), `tests/Isolation/MigrateCommandTests.cs:17,25,40,75` -- the registries.
- `apps/admin-dashboard/src/shell/Shell.tsx:179,532-580` -- `TENANT_ROUTE` (`\/users` needs `(\/[^/]+)?`) and the branch chain. The applications detail branch at :536-550 is the template, including the `NotFoundPage` fallback.
- `apps/admin-dashboard/src/shell/ApplicationDetailPage.tsx:72-93,156-164,197-230` -- load state machine, not-found `EmptyState`, `Tabs param="tab"`.
- `apps/admin-dashboard/src/shell/UsersPage.tsx`, `users.ts:25` -- add the row link, `userPath`, `userOfPath` and `getUser`.
- `packages/ui/src/components/Tabs.tsx:54`, `packages/ui/src/messages.tsx:1240` (`notFoundTitle`) -- add the new strings to `messages.tsx`. A new `packages/ui` export must go in `tests/browser/fixture/src/main.tsx` `HOSTED`/`ADMIN_ONLY`.
- `packages/api-client/src/client.ts` -- add the client method beside 5.1's `listUsers`.
- `tests/browser/admin-users.spec.ts`, `tests/browser/playwright.config.ts:26,74,207-215` -- extend the 5.1 spec, or add `admin-user-detail.spec.ts` with its header, `testIgnore` and project entries.
- `design/Gatekeep Admin.dc.html:624-690` -- User detail header, stat strip, Details and Sessions panels.
- `docs/threat-model.md` -- the 5.1 TB-6 note about `gk_admin` Identity grants. Extend it to name the `user_session` columns.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261203000000UserSessionView.cs` + `TableRegistry.cs` -- widen the `gk_admin` SELECT on `user_session` to the nine columns -- Admin reads Session metadata, never `id` or `id_hash`.
- `tests/Architecture/AdminCredentialIsolationTests.cs` -- the updated exemption string and doc -- keeps every other column fenced.
- `src/Modules/Identity/...` -- single-User read -- the owner's query.
- `src/Modules/Sessions/Core/SessionDirectoryReader.cs` (or wherever Sessions SQL lives) + `SessionsContract.cs` -- live Sessions (limit+1) and last login for a User in the scope -- the owner's query.
- `src/Modules/Management/Contracts/IUserManagement.cs`, `Core/UserManagement.cs` -- `GetAsync` with the capability check -- the cross-module edge.
- `src/Gatekeep.Host.Admin/UsersApi.cs`, `AdminApi.cs`, `AdminOpenApi.cs` -- route, ID parsing, 404 and OpenAPI metadata.
- `docs/api/openapi-v1.json`, `packages/api-client/src/schema.generated.ts`, `packages/api-client/src/client.ts` -- regenerated, plus the client method.
- `apps/admin-dashboard/src/shell/{UserDetailPage.tsx,users.ts,UsersPage.tsx,Shell.tsx}`, `packages/ui/src/messages.tsx` -- the page and the row link.
- `tests/Isolation/Users/UserDetailApiTests.cs` (new) -- every I/O matrix row. A shape assertion checks the JSON holds exactly the named properties at both levels, and a leak assertion covers the `ses_` ID, session UUID and `id_hash`.
- `tests/Isolation/CrossTenant/RouteRegistry.cs`, `tests/Isolation/Canary/CanaryFlows.cs`, `tests/Architecture/CapabilityRuleTests.cs`, `tests/Isolation/MigrateCommandTests.cs`, `docs/threat-model.md` -- registries and the threat-model note.
- `apps/admin-dashboard/test/users.test.mjs` -- tests for the `userPath`/`userOfPath` round-trip, the method labels and the expiry pick. `tests/browser/*` plus the Playwright config -- row opens the detail page, tab in URL and reload keeps it, "No active sessions", the 50-sessions note, 404 "This no longer exists.", the Viewer banner with no action buttons, and axe in light and dark.

**Acceptance Criteria:**
- Given a User with a live Session, when a Viewer opens them from the Users list, then the header, Details and Sessions & devices tabs show the profile, last login and that Session read-only, and `?tab=sessions` survives reload.
- Given another Tenant's User ID in the URL, when the page loads, then "This no longer exists." shows and the response body equals an unknown ID's.
- Given User detail responses for a signed-in canary User, when each is scanned, then none holds a Session identifier, cookie value, token, hash or the canary password.

## Spec Change Log

## Review Triage Log

## Design Notes

- **Last login from `auth_time`:** v1 stores no login counter or `last_login_at`. `max(auth_time)` across the User's Session rows, ended ones included, is the last real authentication, because rotation and re-auth update it. The Session purge eventually deletes old ended rows, so a long-idle User can show "—". Reading the Log for it is Story 7.6's User history, not this view. A dedicated column is a later choice if it's needed.
- **No `ses_` ID:** the AC forbids any Session identifier. `ses_` is the OIDC `sid` and not the cookie, but leaving it out keeps the rule simple and the grant smaller. Story 5.4's per-Session revoke can add a row handle and argue for it then.
- **One route:** Sessions come with the profile, capped at 50 with `moreSessions`, rather than a second paged route. A User rarely has more than 50 live Sessions, and a second route doubles the registry work for a case the note covers.

## Verification

**Commands:**
- None locally: CI is the only test run. Regenerate the contract in Docker: `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out` -- expected: `openapi-v1.json` and `schema.generated.ts` change only for the new route and its schemas.

**Manual checks (if no CLI):**
- `git diff docs/api/openapi-v1.json` shows only `/api/v1/tenants/{tenantId}/users/{userId}` and its schemas.
