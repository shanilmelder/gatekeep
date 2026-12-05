---
title: 'Story 5.7: Assign Roles and put Permissions in tokens'
type: 'feature'
created: '2026-12-04'
baseline_revision: '77f805cc99a405f84ad07a51d11eb37103418b78'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-5-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-5-6-manage-roles.md'
warnings: ['oversized']
deferred:
  - 'A deadlock between Role delete and the User purge answers 503 on the Admin side'
  - 'Assign modal and RBAC page silently cap at 1,000 Roles / 20 API pages'
  - 'No size guard on the permissions claim; no cap on Roles in the RBAC matrix or holders per Role'
  - 'User Roles read is two statements without a shared snapshot'
  - 'No concurrency race tests for assign vs Role delete or the 50-Role limit'
---

<intent-contract>

## Intent

**Problem:** Roles exist (Story 5.6), but no User can hold one. The API's `rbac` switch (Story 3.6) changes nothing, so a Tenant's APIs can't authorize Users by Permission (FR-32, FR-16).

**Approach:**
- **Data:** Directory gains `user_role`.
- **Admin:** Editors assign and remove Roles on the User page, in a new "Roles & permissions" tab. A read-only RBAC page shows the matrix of Permissions and Roles for one API.
- **Tokens:** when a User's access token targets an API with `rbac` on, its `permissions` claim holds the User's effective Permissions for that API. Those are the union of the API Permissions held by their Roles, read from current state at every code exchange and every refresh.

## Boundaries & Constraints

**Always:**
- **`user_role` table (migration `Migration20261208000000AssignRoles`):** columns `(tenant_id, user_id, role_id)`, primary key over all three. Two FKs: `(tenant_id, user_id)` → `"user"` and `(tenant_id, role_id)` → `role`, both `ON DELETE RESTRICT` with no cascade. Standard RLS and `tenant_row_guard`. `TableRegistry` entry: owner `Directory`, `TableUse.Configuration` (or the use the Hosted grants tests require).
  - **gk_admin:** SELECT, INSERT, DELETE.
  - **gk_worker:** DELETE plus SELECT on `(tenant_id, user_id)`, for the User and Tenant purges.
  - **gk_hosted** reads only what the token query needs:
    - `user_role(tenant_id, user_id, role_id)`;
    - `role_permission(tenant_id, role_id, api_id, value)`;
    - `api(rbac)`.
    It gets no write and never reads a Role's name or description.
- **Admin routes.** Writes need `tenant.users.manage` and reads `tenant.users.read`; Management re-checks the capability. Each write is one command writing its audit event with the acting Admin. A malformed, unknown, deleted or other-Tenant User or Role ID is a uniform 404.
  - **`GET /users/{usr_}/roles`** returns:
    - `roles[]` of `{id, name, description}`, ordered by name;
    - `permissions[]`, the User's effective Permissions across every API, as `{api: {id, name, identifier, rbac}, value, description}`, distinct, ordered by API name then value.
  - **`POST /users/{usr_}/roles {role: "rol_…"}`** returns 204.
    - If the User already holds the Role: 409 `user_role_taken`.
    - If the Role is unknown or belongs to another Tenant: 404.
    - Beyond `SecurityLimits.MaxRolesPerUser` (50): 400 `user_role_invalid`, reason `too_many`.
    - Locks the User row, then the Role row.
  - **`DELETE /users/{usr_}/roles/{rol_}`** returns 204, or 404 when the User doesn't hold the Role.
  - **`GET /apis/{api_}/roles`** (`tenant.configuration.read`), the RBAC matrix, returns:
    - `{api: {id, name, identifier, rbac}, permissions[{value, description}], roles[{id, name, values[]}]}`;
    - only the Roles that hold at least one of this API's Permissions;
    - for the built-in API: 404.
- **Audit.** Events `directory.user.role_assigned` and `directory.user.role_removed` target the User (`AuditTargetKind.User`) and carry no detail.
- **Cascades written as commands:**
  - **Role delete** (5.6 `RoleRows.DeleteAsync`) deletes the Role's `user_role` rows before the Role. It writes one `directory.user.role_removed` per affected User, with the same actor.
  - **User purge** (`identity.user.purge`): `user_role` joins `UserPurge.Tables`. A Directory step goes into `PurgeModules`, giving the order `Sessions, Authentication, Directory, Identity`. Update the pin in `OperationRuleTests`.
  - **Tenant purge:** `DirectoryPurge.Statements` deletes `user_role` before `role`. `TenantSeeds` seeds a `user_role` after `"user"`.
- **Tokens.** When the target API has `rbac` on:
  - The `authorization_code` exchange (`ApiTargets.SignInCode`) and the refresh (`RefreshTokens.SignInRefresh`) put `permissions`, a JSON array, distinct, sorted ordinally, into the access token only. They read it from current state in the same transaction, joining `user_role` and `role_permission` for the token's User and API.
  - An empty set is an empty array.
  - With `rbac` off, or with no API (userinfo audience), there is no `permissions` claim.
  - The ID token never carries the claim.
  - `scope` is unchanged: User flows still grant only `openid` and `offline_access`. Permissions travel in the `permissions` claim, never in `scope`.
  - Machine tokens (`client_credentials`) are unchanged.
- **Dashboard:**
  - **User detail:** a third, URL-addressable tab, `?tab=roles`, labelled "Roles & permissions".
    - **Roles card:** rows of Role name, linking to the Role, with Remove for managers. Remove opens a `ConfirmModal`: title "Remove {role}?", body "{email} loses this role's permissions from their next token.", confirm "Remove role". Its toast is "Role removed".
    - **Roles card, empty:** "No roles assigned", with "Assign" for managers only.
    - **Assign:** a header action opening a modal with a Role `select` of the Roles the User doesn't hold. Its toast is "Role assigned". When the User holds every Role, or none exist, the modal says "No roles to assign." with a link to Roles.
    - **Effective permissions card:** columns Permission and API. An API with `rbac` off shows the note "RBAC is off for this API" next to its name. Empty: "No permissions".
  - **RBAC page:** a nav entry "RBAC" in the `users` group (`tenant.configuration.read`), route `…/rbac?api=api_…`.
    - Title "Role-based access control".
    - An API `select`, listing non-built-in APIs that have Permissions.
    - The matrix: rows are Permissions, columns are Roles, cells are "✓" or "—", read-only. The RBAC status shows with a link to the API's settings.
    - Empty: "No API has permissions yet." with a link to APIs.
  - **Viewers** see everything read-only.
  - **Errors** follow the 5.6 Role pages.

**Never:**
- Permissions in `scope` for User tokens, or in the ID token.
- A cached or stored copy of the Permissions carried across a refresh.
- A new capability.
- A gk_hosted write.
- A database cascade.
- Organization or "via org" rows.
- Editing Role Permissions from the RBAC matrix.
- The design's second toggle ("Add permissions in the access token").
- Changing machine tokens.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Assign | Editor assigns Support (holds `orders:read`) | 204; event names Admin; GET lists it and the Permission | — |
| Re-assign | already held | 409 `user_role_taken` | — |
| Token, RBAC on | User holds Support; code exchange for Orders API (`rbac` on) | access token `permissions: ["orders:read"]`; ID token has none | — |
| Token, RBAC off | same, `rbac` off | no `permissions` claim | — |
| Removed Role | Role unassigned after the code | the next refresh has `permissions: []` | — |
| Removed Permission | `orders:read` removed from the Role or the API | the next refresh lacks it | — |
| Two Roles | Support and Billing share a Permission | it appears once, sorted | — |
| Role deleted | it is assigned to 2 Users | 204; their `user_role` rows go; 2 `role_removed` events | — |
| User deleted | it holds Roles | the purge removes its `user_role` rows | — |
| Limit | 50 Roles held | 400 `user_role_invalid` `too_many` | — |
| Viewer | `tenant.users.read` only | reads 200; writes 403 | — |
| Foreign | Role from Tenant B | 404 | — |
| gk_hosted | INSERT into `user_role`, SELECT `role.name` | refused (42501) | — |

</intent-contract>

## Code Map

- **Migration templates:** `src/Adapters/Postgres/Migrations/Migration20261207000000DefineRoles.cs` (5.6 tables, RLS and grants). `Schema/TableRegistry.cs`: the `api` gk_hosted columns are around L748-771; the `role` entries are around L815-845.
- **Directory:**
  - `src/Modules/Directory/Core/DirectoryService.Roles.cs`: `DeleteRoleAsync` L113-138 and `RoleRows.DeleteAsync` L407 (add the `user_role` delete). It is also the pattern for the new `DirectoryService.UserRoles.cs`.
  - `DirectoryService.Apis.cs`: `SelectTarget` L393-396 and `GrantedValues` L404-407 (the query pattern). `Contracts/DirectoryApi.cs:127`: `DirectoryApiTarget` gains `Rbac`. Add `EffectivePermissionsAsync(context, userId, apiId)` to Directory's contract.
  - `DirectoryPurge.cs` L14-35: the statement order.
- **Tokens:**
  - `src/Modules/Protocol/Core/ApiTargets.cs`: `PermissionsClaim` L51-52, `ReadAgainAsync` L124-152, `SignInCode` L247-276. It now re-signs whenever `rbac` is on.
  - `src/Modules/Protocol/Core/RefreshTokens.cs`: `SignInRefresh` L131-207, where L190-191 already drops `permissions`. Add the fresh read there. `TokenEndpoint.cs:422-479` (`SignInClient`) shows how the claim is written.
- **Purges:** `src/Modules/Operations/Core/UserPurge.cs` (`PurgeModules` L44, `Tables` L51-61, `PurgeOneAsync` L156-178), `Contracts/OperationsContract.cs` L131-150, `tests/Architecture/OperationRuleTests.cs:83`.
- **Admin routes:** `src/Gatekeep.Host.Admin/{UsersApi,RolesApi,ApisApi,AdminApi,AdminOpenApi,AdminResponses}.cs`, and the Management `UserManagement`/`RoleManagement` contracts.
- **Dashboard:**
  - `apps/admin-dashboard/src/shell/UserDetailPage.tsx`: Tabs L501-525, and the doc comment L110-112 that says "No Roles tab".
  - `RoleDetailPage.tsx` (5.6 patterns, plus the focus-after-pending `useEffect`), `nav.ts:68-76`, `Shell.tsx` routes, `ApiDetailPage.tsx:397-404` (RBAC toggle, link target), `packages/ui/src/messages.tsx`, `packages/api-client/src/client.ts`.
- **Tests and pins:**
  - `tests/Architecture/AdminApiRuleTests.cs` L170-203: the gk_hosted columns on `api`, `role` and `role_permission`, plus the doc comment "never … RBAC".
  - `tests/Isolation/CrossTenant/HostedGrantsTests.cs:83-94`.
  - `tests/Isolation/Directory/RolesApiTests.cs:625-635`: the gk_hosted refusal rows change.
  - `tests/Isolation/Tenancy/TenantTablesTests.cs:667-673` (worker columns), `TenantSeeds.cs`, `tests/Isolation/Users/UserReferenceRegistryTests.cs`.
  - `MigrateCommandTests.cs`: 53 → 54.
  - `RouteRegistry.cs`, `CanaryFlows.cs`, `CapabilityRuleTests.cs`.
  - Token tests: find the Story 3.x/4.9 tests that assert API audience access tokens (for example the `ApiTargets` or refresh tests) for helpers to decode tokens.

## Tasks & Acceptance

**Execution:**
- Migration and `TableRegistry`: `user_role`, its RLS and guard, and the grants above.
- Directory: the `user_role` service and contract, events, effective-Permissions read, matrix read, Role-delete cascade, purge statement, and the User purge entry `PurgeUsersAsync(ids)`.
- Operations: `UserPurge` gets the Directory step and the table.
- Management and Host.Admin: the four routes, problem codes, OpenAPI. Regenerate the contract and the api-client.
- Protocol: the `permissions` claim on code exchange and on refresh.
- Dashboard: the Roles & permissions tab, the Assign and Remove modals, the RBAC page, nav, routes and messages.
- Docs: `docs/audit-events.md`, `docs/threat-model.md` (TB-6: what gk_hosted reads, and the current-state read at each issue).
- Tests:
  - `tests/Isolation/Directory/UserRolesApiTests.cs` covering every API matrix row.
  - A token test class (`RbacTokenTests`) that decodes real access and ID tokens through a code flow and a refresh.
  - Update the pins, purge registries, routes, capability rules and canary.
  - Browser specs `admin-user-detail` (the roles tab) and `admin-rbac.spec.ts`, plus helpers in `.test.mjs`.

**Acceptance Criteria:**
- Given an API with `rbac` on and a User holding a Role with its Permission, when a token is issued for that API, then the access token's `permissions` contains it.
- Given a Role or Permission removed after a token was issued, when the next refresh is issued, then it is absent.
- Given no API with Permissions, when the RBAC page opens, then "No API has permissions yet." links to APIs.
- Given any assignment change, when it commits, then its `directory.user.role_*` event names the acting Admin and the User.

## Spec Change Log

## Review Triage Log

Four reviewers looked at the first full commit: Blind Hunter (8), Edge Case Hunter (12), Verification Gap (13) and Intent Alignment (8). That is 41 findings; after folding about 10 duplicates, the tally is high 1, medium 9, low 13, deferred 7.

**Patched**
- [high] A Role on an abandoned sign-up User blocked the Tenant's expired-state purge for good: `user_role`'s RESTRICT key failed `DeleteAbandonedUsers` and rolled the whole run back (EC1). The purge now skips Users holding a Role. An isolation test covers it.
- [medium] Role delete wrote one audit insert per holder while holding the Role lock (BH1, EC2). The events are now one set-based insert (`IAuditAppender.AppendManyAsync`).
- [medium] The matrix answered 200 with no Permissions for an API deleted mid-read (EC4). It is now 404.
- [medium] Assign modal: the re-check after a 404 ran unguarded once `pending` was cleared, and a 409 left the card stale (BH3, BH4, EC5, EC6). Both re-read now, and the select is derived from the held Roles.
- [medium] A 403 on the Roles tab or on the matrix showed a generic banner (IA4, EC11). Both now show the forbidden page, as the 5.6 pages do.
- [medium] A code principal whose `sub` isn't a `usr_` ID answered 500 (EC12). It is now `invalid_grant`. The built-in API never gets the claim (EC10).
- [medium] Missing token tests (VG1, VG3, VG4, VG8, VG12): no API audience, a Role change between authorize and exchange, RBAC on with offline access off, an exact `scope`, and machine tokens.
- [medium] Dashboard error branches untested (VG6, VG7): 409, the 404 re-check, no Roles in the Tenant, and 403.
- [medium] The Role select wasn't focused on open: it renders only after the Roles read. It is now focused once the read answers (CI).
- [low] The effective-Permissions order used `a.name` rather than `lower(a.name)` (IA2, BH8). Name-order fixtures prove case-insensitive order (VG9).
- [low] `/apis/rbac` and `/apis/roles` matched the RBAC and Roles routes (BH5). Matching is now exact.
- [low] The default API wasn't written into `?api=` (IA3).
- [low] OpenAPI text: the `roleId` and `apiId` path parameters, the DeleteRole description, and a stale `ApisApi` comment (IA1, IA6, IA8, BH8).
- [low] No audit-detail checks on `role_removed` (VG10).

**Deferred**
- A deadlock between Role delete and the User purge answers 503 to the Admin (BH2).
- The Assign modal and RBAC page silently stop at 1,000 Roles or 20 API pages (BH6, EC7).
- There is no size guard on the claim, and no cap on matrix Roles or holders per Role (BH7, EC3).
- The User Roles read takes no shared snapshot (EC8).
- There are no concurrency race tests, no cross-Tenant Remove superuser test, and no focus-to-next-row test (VG5, VG11, VG13).

**Rejected**
- Proving the stored refresh token carries no `permissions` (VG2). The reference token payload is encrypted. `CapRefreshTokenLifetime` strips the claim, and the refresh tests prove the effect.
- Events for soft-deleted holders on Role delete (EC9). Their `user_role` rows do go, and the event records that.
- Copy the spec didn't fix (IA5). It follows the 5.6 wording conventions.

## Design Notes

- **`permissions` claim, not `scope`.** User flows grant only `openid` and `offline_access` (Story 4.9). Putting Permissions in `scope` would make refresh's copied scopes stale, and its "no wider than granted" check would then fight the current-state rule. The claim is recomputed each time and dropped on refresh today (`RefreshTokens.cs:190`), so FR-16 holds by construction.
- **`tenant.users.manage` guards assignment.** It acts on a User from the User page. `tenant.roles.manage` stays for defining Roles.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker and regenerate the contract: `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out`. Expected result: only the four routes are added.

## Auto Run Result

Story 5.7 is built. Four reviewers ran in parallel, and their findings were patched. CI on the patch commit passed every isolation, architecture, stack and conformance job, including the new token tests. Three browser tests failed: a missed focus and two test assertions. They are fixed, and the fix commit is checked by CI before the merge.

**What was built:**
- **Table:** `user_role`, with RESTRICT keys to `user` and `role`, RLS and the row guard.
  - gk_admin can read, add and delete.
  - gk_worker can purge.
  - gk_hosted reads only `user_role`, the `role_permission` keys and `api.rbac`.
- **Routes:** `GET`, `POST` and `DELETE /users/{id}/roles`, and the matrix `GET /apis/{id}/roles`.
  - Re-assigning a held Role is 409 `user_role_taken`.
  - A 51st Role is 400 `too_many`.
  - Any bad ID is a uniform 404.
- **Audit:** `directory.user.role_assigned` and `directory.user.role_removed`.
- **Cascades written as commands:** Role delete, the User purge and the Tenant purge. The expired-state purge skips Role holders.
- **Tokens:** an RBAC-on API's access token carries `permissions`, read from current state at every code exchange and refresh. The ID token, `scope` and machine tokens are unchanged.
- **Dashboard:** a "Roles & permissions" tab with Assign and Remove, and a read-only RBAC matrix page in the Users group.
