---
title: 'Story 5.1: Search Users by field'
type: 'feature'
created: '2026-11-30'
baseline_revision: '44c829c86f8d66b0021a8a2694efcfe4924fe8a0'
status: 'done'
review_loop_iteration: 1
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-5-context.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** An Admin has no way to see or find a Tenant's Users. There is no Users page, no Admin API route, and `gk_admin` can't read the `user` table at all (FR-30, UX-DR12).

**Approach:**
- **API:** add a read-only, cursor-paged `GET /api/v1/tenants/{tenantId}/users` under the existing `tenant.users.read` capability. It takes one optional field filter (`field` plus `value`) and returns only credential-free columns.
- **Path:** the request goes Host.Admin → Management (a new `IUserManagement`, which checks the capability in the handler) → an Identity read port.
- **Grant:** a migration gives `gk_admin` column-level SELECT on just those columns.
- **Page:** the Dashboard gets a Users page, with a field select plus value kept in the URL, applied row by row against the Design Delta.

## Boundaries & Constraints

**Always:**
- **Route:** `GET /api/v1/tenants/{tenantId}/users?field=&value=&cursor=`, Tenant-scoped like `ApplicationsApi.cs:127-197`.
  - 50 rows per page, newest first.
  - `nextCursor` is the last row's `usr_` public ID, or null.
  - Read in `TenantScope` for the path Tenant.
  - Errors use the existing responses: 403 `AccessDenied`, 400 `AdminResponses.InvalidRequest`, 503 on `DbException`.
- **Filters:** `field` is one of `email`, `user`, `connection`, `status`. Both `field` and `value` are present, or both absent; absent lists every User. A parameter sent twice or empty is 400, as `TenantLogsApi.cs:269-395` does.
  - `email`: exact match, case-insensitive, on `lower(email)`. It uses the existing `user_email` index. No prefix or wildcard, and no query syntax.
  - `user`: a `usr_` public ID (`PublicIdType.User`). Anything else is 400.
  - `connection`: the Admin API Connection ID. Today only `database` (`ApplicationConnectionsApi.cs:11-12`) is accepted, matching Users who hold a `password_credential` on the Tenant's database Connection. Any other value is 400.
  - `status`: `unverified` (no `email_verified_at`) or `active` (verified). Any other value is 400. Story 5.4 adds `blocked`.
- **Row shape:** `{ id: "usr_…", email, connection: "database" | null, status: "unverified" | "active", createdAt }`. Nothing else, ever: no credential, hash, Session, token, terms field or internal UUID.
- **Grant:** a new migration grants `gk_admin` column-level SELECT only:
  - `user (tenant_id, id, email, email_verified_at, created_at)`
  - `password_credential (tenant_id, user_id, connection_id)`, never the hash or status columns.
- **Same migration:** the `TableRegistry` grant entries and an index `password_credential (tenant_id, connection_id, user_id)`.
- **Test exemption:** `AdminCredentialIsolationTests` (`tests/Architecture/AdminCredentialIsolationTests.cs:21-58`) gets a named, commented exemption listing exactly those columns. It must still fail on any other `gk_admin` grant on Identity tables.
- **Page:** `/tenants/{tenantId}/users`, under the nav's existing `users` group (label "Users"), and requiring `tenant.users.read`.
  - Title "Users" and subtitle "Everyone who can sign in to this tenant, across every connection."
  - A field `Select` (Email, User ID, Connection, Status) beside a value `Input`, both in the URL as `field` and `value` via `useUrlParams`. Search applies them. An empty value shows an inline field error and sends no request.
  - Columns: User (email), Connection ("Username-Password", or "—"), Status (toned badge: Active, Unverified), Created.
  - Load more appends the next page, as Logs does.
- **Empty and error states:**
  - An empty Tenant with no filter shows "No users yet", with no action until Story 5.3 adds Create user.
  - A filter with no matches shows "No results" with a Clear filters action. It clears `field` and `value` from the URL and reloads.
  - Viewers see the same page read-only (`tenantViewOnly` banner), with no action buttons.
  - Load errors use `ErrorReference`, as Logs does.
- **Registries:** add the route to `RouteRegistry.cs` and a canary flow in `CanaryFlows.cs`. The flow signs up a User with a canary password, then lists and searches Users and scans each response. Regenerate the OpenAPI and client (Verification).

**Never:**
- Any Design Delta item: Import, Export, bulk bar or checkboxes, the Organization filter, the lucene label or query bar.
- MFA, Logins or Last login columns. There is no data for them in v1, and Last login is Story 5.2's.
- Row activation or a detail link (Story 5.2), and a Create user button (Story 5.3).
- `Host.Admin → Identity` directly (module edges), or any Identity column beyond the list above.
- A new capability, a write, or an Audit event (it's a read).
- A total count ("of 52,118").

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| List | 51 Users, no filter | 50 newest, `nextCursor`; next page 1 row, `nextCursor: null` | — |
| Email any case | `field=email&value=A@B.test`, User `a@b.test` | that one User | — |
| Same email, two Tenants | `a@b.test` in Tenant A and B, search A | only A's User | — |
| User ID | `field=user&value=usr_…` of another Tenant's User | empty list | — |
| Status | `field=status&value=unverified` | only Users without `email_verified_at` | — |
| Connection | `field=connection&value=database` | Users with a database password credential | — |
| Bad filter | `field=name`, `value` only, `status=blocked`, `user=abc`, `connection=google`, twice-sent param | — | 400 `invalid_request` |
| Bad cursor | `cursor=abc` | — | 400 |
| No access | Admin without a role on the Tenant | — | 403 |
| Viewer | `tenant.users.read` only | 200 list | — |
| Canary | User signed up with a canary password | no response holds the canary, hash or any token | — |

</intent-contract>

## Code Map

- `src/Gatekeep.Host.Admin/ApplicationsApi.cs:113-197` -- the list template: `PageSize = 50`, `CursorQuery`, the public-ID cursor, `TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context))`, and the 403/400/503 mapping. The new `UsersApi.cs` mirrors it.
- `src/Gatekeep.Host.Admin/TenantLogsApi.cs:269-395` -- multi-parameter parsing (once, non-empty) to copy for `field`/`value`.
- `src/Gatekeep.Host.Admin/AdminApi.cs:971-990` -- the `MapGet` metadata pattern: `TenantApiEndpoint.Instance`, `RequiresCapability`, `QueryParameter`, `.Produces`, `ApiProblem` 400/403.
- `src/Gatekeep.Host.Admin/AdminApiServices.cs:~87-120` -- service wiring.
- `src/Modules/Management/Contracts/IApplicationManagement.cs:163,215` and `Core/ApplicationManagement.cs:24-43` -- the Management list shape and handler-side `AdminCapabilities.Allows`. The new `IUserManagement` uses `TenantUsersRead`, which already exists at `src/Modules/Management/.../AdminCapabilities.cs:133` and is unused; capability counts don't change.
- `src/Modules/Identity/Contracts/IIdentity.cs` -- the Identity contract with no read port yet. Add a list/search port and its query in `Identity/Core` or the adapter, wherever Identity's other SQL lives.
- `tests/Architecture/module-edges.txt` -- already allows `Host.Admin -> Management -> Identity`.
- `src/Adapters/Postgres/Migrations/Migration20261102090000CreateSessionTables.cs:24`, `Migration20261126000000SendEmail.cs:30-31` (`email`, `user_email` index), `…SignUp.cs:38,45` (`email_verified_at`, `password_credential.connection_id`) -- the columns. Check that `user.id` is UUIDv7; if not, order and page by `(created_at, id)`.
- `src/Adapters/Postgres/Schema/TableRegistry.cs:316-351` -- grants for `user`/`password_credential`; add the `gk_admin` column grants.
- `src/Gatekeep.Kernel/Identifiers/PublicId.cs:89` -- `PublicIdType.User` is `usr`.
- `src/Modules/Directory/.../DirectoryContract.cs:200,203` -- the single database Connection, named "Username-Password".
- `tests/Architecture/AdminCredentialIsolationTests.cs:21-58` -- add the named exemption.
- `tests/Isolation/MigrateCommandTests.cs` -- bump the migration count. Use a timestamp after main's newest migration.
- `tests/Isolation/Applications/ApplicationsApiTests.cs:204-293` and `tests/Isolation/Audit/TenantLogSearchTests.cs`, `tests/Isolation/Admins/AdminHost.cs` -- Isolation test templates.
- `tests/Isolation/CrossTenant/RouteRegistry.cs:~93-131` -- add `new("GET", "/api/v1/tenants/{tenantId}/users", CaseKind.TenantPath)`.
- `tests/Isolation/Canary/CanaryFlows.cs:271-277` -- the `admin.tenant-logs` flow to copy as `admin.tenant-users`.
- `tests/Architecture/CapabilityRuleTests.cs:119,338,352` -- the per-feature pinned route tables. Add a `UserRoutes` row in the same style.
- `apps/admin-dashboard/src/shell/LogsPage.tsx`, `logs.ts` -- field select, URL params, `queryOf`, Load more, `AbortController`. Copy them as `UsersPage.tsx` and `users.ts`.
- `apps/admin-dashboard/src/shell/ApplicationsPage.tsx:160-195` -- list plus `EmptyState` with no action for read-only.
- `apps/admin-dashboard/src/shell/Shell.tsx:178,531-576` -- `TENANT_ROUTE` regex (add `\/users`) and the page branch. Also `nav.ts` (add the item, `requires: 'tenant.users.read'`).
- `packages/ui/src/components/adminNav.tsx:52` (group `users`), `useUrlParams.ts:26`, `EmptyState.tsx:17-19`, and `messages.tsx:1200,1332` (`navUsers`, `tenantViewOnly`). Add the new strings ("Users", the subtitle, "No users yet", "No results", "Clear filters", the field labels, statuses and inline error) to `messages.tsx`.
- `apps/admin-dashboard/test/logs.test.mjs` -- the unit-test template for `users.ts`.
- `tests/browser/admin-logs.spec.ts` (`VIEWER` L27, route interception) and `tests/browser/playwright.config.ts:20-30,76,169-172` -- the new `admin-users.spec.ts` needs a header line, the default project's `testIgnore` and its own project. Check `shell.spec.ts` and `fixture/src/ShellFixture.tsx` for sidebar item assertions the new nav item changes.
- `design/Gatekeep Admin.dc.html:583-621` -- the Users screen. `EXPERIENCE.md:106,150,269,446`, `DESIGN.md:514,538` -- copy, the field search row and the Delta.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration<next>UserSearch.cs` + `TableRegistry.cs` -- the column grants and the `password_credential (tenant_id, connection_id, user_id)` index -- lets Admin read credential-free columns only.
- `tests/Architecture/AdminCredentialIsolationTests.cs` -- the named exemption for exactly those columns -- keeps every other Identity column fenced.
- `src/Modules/Identity/Contracts/*` + Identity's SQL location -- a `UserDirectoryReader` (not `*Events.cs`) with a filter record, a cursor and a look-ahead of 51 -- the query belongs to its owner.
- `src/Modules/Management/Contracts/IUserManagement.cs`, `Core/UserManagement.cs` -- `ListAsync` with the `TenantUsersRead` check -- the cross-module edge.
- `src/Gatekeep.Host.Admin/UsersApi.cs`, `AdminApi.cs`, `AdminApiServices.cs`, `AdminResponses.cs` (only if a response type is needed) -- the route, parsing and OpenAPI metadata.
- `docs/api/openapi-v1.json`, `packages/api-client/src/schema.generated.ts` -- regenerated.
- `apps/admin-dashboard/src/shell/{UsersPage.tsx,users.ts,Shell.tsx,nav.ts}`, `packages/ui/src/messages.tsx` -- the page.
- `tests/Isolation/Users/UsersApiTests.cs` (new) -- every I/O matrix row, plus a row-shape assertion that the JSON holds only the five named properties.
- `tests/Isolation/CrossTenant/RouteRegistry.cs`, `tests/Isolation/Canary/CanaryFlows.cs`, `tests/Architecture/CapabilityRuleTests.cs`, `tests/Isolation/MigrateCommandTests.cs` -- the registries.
- `apps/admin-dashboard/test/users.test.mjs`, `tests/browser/admin-users.spec.ts`, `tests/browser/playwright.config.ts` -- query building, URL round-trip, empty, no results with Clear filters, inline empty-value error, Load more, Viewer read-only, and axe in light and dark as the other Admin specs do.

**Acceptance Criteria:**
- Given an Admin with `tenant.users.read`, when they open Users and search Email for a User's address in any case, then only that Tenant's matching User shows, and the URL holds `field` and `value`, so reloading repeats the search.
- Given a search with no matches, when results load, then "No results" shows with Clear filters, which empties the URL filter and lists all Users.
- Given a Tenant with no Users, when Users opens, then "No users yet" shows with no button.
- Given 51 Users, when the list loads, then 50 show and Load more shows the 51st.
- Given any Users response, when it's scanned, then it holds no canary password, hash, token, Session identifier or internal UUID.

## Spec Change Log

## Review Triage Log

### 2026-11-30 — Review pass
- verdicts: 25 findings — high 0, medium 0, low 24, false 1, maybe-false 0
- findings:
  - `low` `patch` (Blind) An email value with a NUL or control character reaches PostgreSQL and answers 503 — TryParse validates the email as TenantLogsApi's `IsEmail` does and answers 400; cases added.
  - `low` `patch` (Blind) An over-length email silently answers an empty 200 and the server doesn't trim — same root cause and fix as the row above.
  - `low` `patch` (Blind) The 403's documented audit isn't asserted on this route — the request checks audit it (`admin.access.denied`), as for Applications; the test now asserts the row.
  - `low` `patch` (Blind) No server test pages a filtered search — 51 matching Users plus a non-match, 50 then 1 with the filter kept.
  - `low` `patch` (Blind) A row's Connection comes from `ORDER BY connection_id LIMIT 1` while the search uses `EXISTS`, so they can disagree — the subquery prefers the database Connection.
  - `low` `reject` (Blind) An email-less User shows only "—" and is always `unverified` — every v1 User is created by sign-up with an email; showing the ID adds a branch for a state nothing produces.
  - `low` `patch` (Blind) Any status but `active` renders Unverified, so Story 5.4's `blocked` would be mislabelled — exhaustive switch for label and tone.
  - `low` `patch` (Blind) Connection and Status values are exact-case, so `Active` or `Database` is a 400 — `queryOf` lower-cases every field but email; the Connection helper copy is a full sentence.
  - `low` `reject` (Blind) The Status filter has no index — the keyset scan stops at 51 matches; only a Tenant with very few matching Users among many walks far, and an index pair is more than a direct fix. Revisit with Story 5.4's `blocked`.
  - `low` `patch` (Blind) TB-6 still says `gk_admin` holds nothing on any Identity table — qualified to name the Story 5.1 column grants.
  - `false` `reject` (Blind) The spec's frontmatter wasn't finished — the workflow sets status and the loop counter, and it was `in-review` at review time.
  - `low` `patch` (Verification) `connection=database` in a Tenant with no database Connection is untested — a fact added: 200 and an empty list.
  - `low` `patch` (Verification) Re-submitting the unchanged search is meant to read again and is untested — a browser test added.
  - `low` `patch` (Verification) The client test pins `field` without `value`, which the server refuses — `listUsers` sends both or neither; the test asserts neither for an empty value.
  - `low` `patch` (Edge) A User with several credentials matches `connection=database` but shows no Connection — grouped with the Blind row: the subquery prefers the database Connection.
  - `low` `patch` (Edge) An unknown status is labelled Unverified — grouped with the Blind row: exhaustive switch.
  - `low` `patch` (Edge) `Active`, `Database` or `USR_…` typed in the value answers 400 — grouped with the Blind row: `queryOf` lower-cases.
  - `low` `patch` (Edge) A 400 on Load more offers Retry, which fails the same way forever — no Retry for a 400.
  - `low` `reject` (Intent) MFA, Logins and Last login columns are dropped — no data exists for MFA (Epic 6) or a login count, and last login is FR-30's profile view (Story 5.2).
  - `low` `reject` (Intent) No header total and "Showing x of N" Prev/Next pager — the AC is cursor paging at 50; a total needs a count query the cursor design avoids, and Load more is the Dashboard's pattern (Logs).
  - `low` `reject` (Intent) Rows open nothing — the detail page is Story 5.2.
  - `low` `reject` (Intent) A Created column the screen doesn't draw — it stands in for the dropped Last login as the row's recency; harmless.
  - `low` `reject` (Intent) "Status" means verified or unverified, not account state — `blocked_at` is Story 5.4, which adds the value.
  - `low` `reject` (Intent) Connection accepts only `database` — v1 has one Connection kind; social Connections (Epic 14) extend it.
  - `low` `reject` (Intent) The UI is tested only against a stubbed API — the project's pattern (server over HTTP in Isolation, client against the stub); the contract is pinned by the generated client.

## Design Notes

- **Why a `gk_admin` grant:** the architecture already plans Admin writes to `user.blocked_at` (Story 5.4), and Users can't be listed without reading `user`. Column-level SELECT on five `user` columns and three `password_credential` columns keeps the hash and status unreadable by Host.Admin, and the isolation test names the exact exemption.
- **Status before 5.4:** only verification state exists, so status is `unverified` or `active`. Story 5.4 adds `blocked_at` and the `blocked` value. The filter rejects unknown values, so adding one later is explicit.
- **Email match:** exact and case-insensitive. That matches the `lower(email)` unique index and is enough to "reach an account quickly" without a query syntax. A prefix search is a later choice.
- **Connection:** v1 has one database Connection per Tenant, so `connection` is a membership check on `password_credential`. Social Connections (Epic 14) will extend the accepted values.

## Verification

**Commands:**
- None locally: CI is the only test run (`ci-is-test-source-of-truth`). Regenerate the contract in Docker: `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out` -- expected: `openapi-v1.json` and `schema.generated.ts` updated with only the new route.

**Manual checks (if no CLI):**
- `git diff docs/api/openapi-v1.json` shows only `/api/v1/tenants/{tenantId}/users` and its schemas.

## Auto Run Result

Status: done

**Summary:**
- **Admin API:** `GET /api/v1/tenants/{tenantId}/users` (capability `tenant.users.read`) lists a Tenant's Users 50 at a time with a keyset cursor, filtered by one `field` (`email` exact and case-insensitive, `user` ID, `connection=database`, `status=unverified|active`). Malformed, repeated or half-sent filters are 400 `invalid_request`.
- **Rows** carry only `id`, `email`, `connection`, `status` and `createdAt`; never a credential, hash, Session, token or internal UUID.
- **Data access:** migration `20261202000000UserSearch` grants `gk_admin` column-level SELECT on five `user` columns and three `password_credential` columns; the hash and status stay unreadable, and the isolation test names the exemption.
- **Dashboard:** a Users page under the `users` nav group, with the field picker, search kept in the URL, "No users yet", "No results" with Clear filters, and Load more.

**Review findings:** 25 (some duplicated across reviewers). 15 patched, 10 rejected with reasons in the triage log, none deferred.
