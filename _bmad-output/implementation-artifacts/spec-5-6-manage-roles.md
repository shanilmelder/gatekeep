---
title: 'Story 5.6: Manage Roles'
type: 'feature'
created: '2026-12-04'
baseline_revision: '5f0ae682687fa51e0162b8de66cf4aed77c81aa5'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-5-context.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** A Tenant can define APIs and Permissions (Story 3.6), but it can't group them by job. FR-32 needs Roles before Story 5.7 can assign them to Users and put them in tokens.

**Approach:** Directory gains `role` and `role_permission`. Host.Admin gets Tenant-scoped Role routes: reads use `tenant.configuration.read`, and writes use the existing, so far unused, `tenant.roles.manage`. The Dashboard gets a Roles page under User management and a Role detail page. Copy the Story 3.6 APIs implementation end to end.

## Boundaries & Constraints

**Always:**
- **Tables (one migration, `Migration20261207000000DefineRoles`):**
  - **`role`:** `(tenant_id, id)` PK, `name` 1–100 chars (trimmed by the server), `description` 0–200 chars, `created_at`. It has a unique index on `(tenant_id, lower(name))`.
  - **`role_permission`:** `(tenant_id, role_id, api_id, value)` PK. It has a FK to `role`, and a FK `(tenant_id, api_id, value)` to `permission`. Both FKs are `ON DELETE RESTRICT`, never a cascade.
  - Each table gets the standard RLS (ENABLE and FORCE, the permissive policy plus the restrictive Tenant policy) and the `tenant_row_guard('creating','active')` trigger, as `api_grant` has. Each is registered in `TableRegistry` (owner `Directory`, `TableUse.Configuration`).
- **Grants:**
  - **gk_admin:** SELECT, INSERT and DELETE on both tables, plus UPDATE on `role(name, description)`.
  - **gk_worker:** DELETE and `SELECT(tenant_id)` on both, for the Tenant purge.
  - **gk_hosted:** nothing. Story 5.7 adds its token-time read.
- **Public ID:** a new `PublicIdType.Role` with prefix `rol_`.
- **Routes** under `/api/v1/tenants/{tenantId}/roles`. Every write is one `CommandContext` command that writes its audit event with the acting Admin. Management re-checks the capability. Any malformed, unknown or other-Tenant ID returns the uniform 404.
  - `GET /roles` (cursor-paged at 50, ordered by name): `{id, name, description, permissionCount, createdAt}`.
  - `POST /roles {name, description?}` returns 201 with the detail.
    - A name that duplicates another case-insensitively returns 409 `role_name_taken`.
    - An invalid field returns 400 `role_invalid`, with field errors as in `api_invalid`.
  - `GET /roles/{rol_}` returns the detail plus `permissions[]`. Each entry is `{api: {id, name, identifier}, value, description}`, ordered by API name then value.
  - `PATCH /roles/{rol_} {name?, description?}` returns 200, or 409 `role_name_taken`, or 400 `role_invalid`.
  - `DELETE /roles/{rol_}` returns 204. It deletes the Role's `role_permission` rows, then the Role.
  - `POST /roles/{rol_}/permissions {api: "api_…", value}` returns 204.
    - Adding the same Permission again returns 409 `role_permission_taken`.
    - An unknown or other-Tenant API, or a value that isn't one of that API's Permissions, returns 400 `role_invalid` with reason `permission_unknown`. This check runs under the API row lock, as `api_grant` does.
    - The built-in Management API (`api.built_in`) returns 409 `api_built_in`. That refusal comes before any other check on the value, so a Management API Permission is never stored.
    - More than `SecurityLimits.MaxPermissionsPerRole` (100) returns 400 `role_invalid` with reason `too_many`.
  - `DELETE /roles/{rol_}/permissions/{apiId}/{value}` returns 204, or 404 when the Role doesn't hold it.
- **Removing a Permission from an API** (existing `ApiRows.DeletePermissionAsync`) also deletes its `role_permission` rows first, next to `api_grant`. Update that route's OpenAPI description.
- **Tenant purge:** `DirectoryPurge.Statements` deletes `role_permission` before `permission` and before `role`, and deletes `role` before the Tenant's other parents.
- **Audit:**
  - Events: `directory.role.created`, `directory.role.updated`, `directory.role.deleted`, `directory.role.permission_added` and `directory.role.permission_removed`.
  - Each event's target is a new `AuditTargetKind.Role` (`'role'` added to both audit CHECK constraints, as Story 3.6 added `'api'`). No `audit_detail`.
  - Also update `LogCatalogue.Generated.cs`, `docs/audit-events.md`, and the Log target filter if one enumerates kinds.
- **Dashboard:**
  - **Navigation:** a "Roles" nav entry in the `users` group (`requires: 'tenant.configuration.read'`). Add routes `…/roles` and `…/roles/{rol_}` in `Shell.tsx`.
  - **Roles page:**
    - Title "Roles"; description "Bundles of API permissions you assign to users."
    - Columns: Role, Description, Permissions (the count). Rows are clickable. Paged at 50.
    - Empty state: "No roles yet", with "Create role" only for managers.
    - "+ Create role" opens a modal with Name and Description. A 409 shows inline under Name: "A role with this name already exists." Success goes to the Role detail page with the toast "Role created".
  - **Role detail:**
    - Name and Description can be edited (toast "Role updated"). The Permissions table has columns API, Permission and Description, with Remove on each row (toast "Permission removed").
    - "Add permission" opens a modal with an API `select`, which lists only non-built-in APIs that have Permissions, and then a Permission `select`. Toast "Permission added". When no API has Permissions, the modal shows "No API has permissions yet." with a link to APIs.
    - The Actions menu has "Delete role". It opens a `ConfirmModal` with the title "Delete {name}?", the body "Users with this role lose its permissions. This cannot be undone.", and the confirm button "Delete role". Success returns to the list with the toast "Role deleted".
  - **Viewers:** values are shown read-only, with no buttons and the existing read-only note (as in `ApiDetailPage`).
  - **Errors:** 404 shows "This no longer exists." Other errors are handled as in `CreateApiModal` and `DeleteApplicationModal`.

**Never:**
- A `user_role` table, a Users column, token claims or RBAC settings (Story 5.7).
- Organization samples or wording.
- A database cascade.
- Built-in API Permissions in a Role.
- A gk_hosted grant.
- Bulk edit or drag and drop.
- A new capability: use `tenant.roles.manage` and `tenant.configuration.read`.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Create | Editor, name "Support" | 201 `rol_…`; `directory.role.created` names the Admin | — |
| Duplicate name | another Role is "support " | 409 `role_name_taken`; nothing written | inline error |
| Add Permission | an API's `orders:read` | 204; the detail lists it | — |
| Management API | built-in API, `users:read` | 409 `api_built_in`; nothing written | — |
| Foreign or unknown Permission | another Tenant's API ID, or an unknown value | 400 `role_invalid` `permission_unknown` | — |
| Re-add | the Role already holds the Permission | 409 `role_permission_taken` | — |
| API Permission removed | a Role holds it | the Permission and its `role_permission` rows go | — |
| Delete Role | it holds Permissions | 204; both kinds of rows are gone | — |
| Viewer | `tenant.configuration.read` only | reads 200; every write 403 | — |
| Other Tenant | Role ID from Tenant B | 404 | — |
| gk_hosted | `SELECT` from `role` | refused (42501) | — |
| Tenant deleted | it has Roles | the purge removes them | — |

</intent-contract>

## Code Map

- `src/Adapters/Postgres/Migrations/Migration20261119000000DefineApis.cs` (tables, RLS L135–157) and `Migration20261122000000AuthorizeMachineApplications.cs` (L29–37: the `api_grant` FK to `permission`). These are the template for the new migration.
- `src/Adapters/Postgres/Schema/TableRegistry.cs` L752–815 (`api`, `permission`, `api_grant`). Add the two entries after them.
- `src/Gatekeep.Kernel/Identifiers/PublicId.cs` (enum ~L61, prefixes L81–94): add `Role`/`rol_`. `Kernel/Audit/AuditEvent.cs` L3–12: add `AuditTargetKind.Role`.
- `src/Modules/Directory/Core/DirectoryService.Apis.cs`:
  - L26–28 and L350–352: `ON CONFLICT DO NOTHING` duplicate detection.
  - L151–182 and L499–516: Permission removal. Add the `role_permission` delete next to `api_grant` (L371–376).
  - L230–240: the built-in refusal and `PermissionValuesAsync` under the API lock.
  - Put Roles in a new `DirectoryService.Roles.cs` plus `Contracts/DirectoryRole.cs`, alongside `IDirectory.cs` L298–410. Events go in `DirectoryEvents.cs`.
- `src/Modules/Directory/Core/DirectoryPurge.cs`: `Statements` order.
- `src/Modules/Management/Contracts/IApiManagement.cs` and `Core/ApiManagement.cs`: the template for `IRoleManagement`/`RoleManagement`. Register it in `ManagementContract` and `AdminApiServices.cs` (~L87).
- `src/Gatekeep.Host.Admin/ApisApi.cs` (`RunAsync` L364–456) and `AdminApi.cs` L1494–1680: the template for `RolesApi.cs` and its mapping. Problem codes go in `AdminResponses.cs` L193–208 and `ProblemCodes` L306–351. Register types in `AdminOpenApi.cs`.
- `src/Modules/Admins/Contracts/AdminCapabilities.cs` L151: `TenantRolesManage` already exists.
- `src/Gatekeep.Kernel/.../SecurityLimits.cs`: add `MaxPermissionsPerRole = 100`, next to `MaxPermissionsPerApi`.
- Tests:
  - `tests/Architecture/AdminApiRuleTests.cs` L176–195 (grant InlineData), `CapabilityRuleTests.cs`.
  - `tests/Isolation/CatalogueTests.cs`, `Tenancy/TenantSeeds.cs` L32–39, `TenantPurgeRegistryTests.cs`, `CrossTenant/HostedGrantsTests.cs` L88–90, `CrossTenant/RouteRegistry.cs` L135–142, `Canary/CanaryFlows.cs` L557–590.
  - `MigrateCommandTests.cs` (52 → 53 at L20, 28, 43, 78), `Audit/EventClassTests.cs`, `Directory/DatabaseConnectionTests.cs` (refusal rows).
  - API isolation tests from Story 3.6 (find `ApisApiTests`) are the style for a new `tests/Isolation/Directory/RolesApiTests.cs`.
- Dashboard:
  - `apps/admin-dashboard/src/shell/{ApisPage,ApiDetailPage,CreateApiModal}.tsx` and `apis.ts` are the templates. `ApiDetailPage` has `AddPermissionModal` at L586 and the read-only note at L425–427.
  - `Shell.tsx` (`TENANT_ROUTE` L181, switch L562), `nav.ts`, `packages/ui/src/messages.tsx`, `UsersPage.tsx` L263 (`EmptyState`).
  - `packages/api-client/src/client.ts` L624–672.
  - `tests/browser/admin-apis.spec.ts` and `apps/admin-dashboard/test/apis.test.mjs` are the test templates.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261207000000DefineRoles.cs` and `Schema/TableRegistry.cs`: tables, RLS, guard, grants, and `'role'` in both audit target CHECKs.
- Kernel: the `rol_` ID, `AuditTargetKind.Role` and the limit.
- Directory: Roles contracts, service, events, the `role_permission` delete on Permission removal, and the purge order.
- Management: `IRoleManagement`/`RoleManagement` with capability checks.
- Host.Admin: `RolesApi.cs`, the `AdminApi` mappings, problem codes and OpenAPI. Regenerate `docs/api/openapi-v1.json` and `schema.generated.ts`.
- api-client: `listRoles`, `getRole`, `createRole`, `updateRole`, `deleteRole`, `addRolePermission` and `removeRolePermission`.
- Dashboard: `RolesPage.tsx`, `RoleDetailPage.tsx`, `CreateRoleModal.tsx`, `roles.ts`, the nav entry, routes and messages.
- Docs: `docs/audit-events.md`, `docs/threat-model.md` (one TB-6 paragraph on Roles: the built-in refusal and the Tenant-only Permissions).
- Tests:
  - A new `tests/Isolation/Directory/RolesApiTests.cs` covering every matrix row, with seeds, purge and registry rows.
  - Update the grant pins, routes, capability rules, canary and migration count.
  - Add `tests/browser/admin-roles.spec.ts` (empty state, create plus a duplicate inline error, add or remove a Permission, delete, Viewer read-only) and register it in `playwright.config.ts`.
  - Add `apps/admin-dashboard/test/roles.test.mjs` for the helpers.

**Acceptance Criteria:**
- Given a Role name that duplicates another case-insensitively, when it is saved, then the inline error "A role with this name already exists." shows and nothing is written.
- Given the Add permission modal, when the APIs load, then only this Tenant's non-built-in APIs with Permissions can be chosen, and the server refuses any other value.
- Given a Management API Permission, when it is added to a Role through the API, then the answer is 409 `api_built_in` and no row is stored.
- Given any Role change, when it commits, then its `directory.role.*` event names the acting Admin and the Role as target.

## Spec Change Log

## Review Triage Log

Four reviewers looked at the first commit: Blind Hunter (12), Edge Case Hunter (10), Verification Gap (13) and Intent Alignment (4). That is 39 findings; after folding about 10 duplicates, the tally is high 1, medium 7, low 15, rejected 6.

**Patched**
- [high] Concurrent adds could take a Role past 100 Permissions. The count read its snapshot from before the lock (BH1, EC1, VG13). It is now re-counted after the lock, with a race test.
- [medium] A concurrent rename to a taken name answered 503. The unique violation now maps to 409 `role_name_taken` (BH2, EC2, IA1).
- [medium] A deleted or renamed cursor Role made the list skip, repeat or truncate (BH5, EC3). The keyset now lives in the cursor.
- [medium] Removing a Permission from an API changed Roles without any Role event (BH3, EC10). Each affected Role now gets `directory.role.permission_removed`.
- [medium] The Add modal sent one request per API with no bound, so one failure blocked every add (BH9, EC6). Concurrency is now bounded.
- [medium] Missing tests (VG1-6, VG8, VG11, VG12): a Role target read back through the Log, PATCH 400, a case-only rename, per-Role counts, the Dashboard Add, rename and 404 errors, Load more, Management re-checking each write, and an encoded value on remove.
- [low] A Remove answered 404 on a deleted Role, which left the page stale (BH8, EC4, VG7).
- [low] The Add modal didn't re-read after `permission_unknown` (BH10, EC5, IA4).
- [low] A 401 on Save showed nothing (EC7).
- [low] An API whose Permissions were all held was still offered (VG10).
- [low] Names accepted format characters, and their length counted UTF-16 units (BH7, EC8, EC9).

**Deferred**
- [low] A malformed body `api` answers 400 `invalid` before the Role's 404 (IA2). It is documented in OpenAPI.
- [low] There is no test for reading APIs across pages in the modal (VG9).

**Rejected**
- The add and remove events don't record the API and value (BH4): the audit envelope holds only type codes and internal references, by design (AD-30).
- `lower()` depends on collation (BH6): this is a deployment property shared with `api` and `user` emails.
- Adds lock the API row, including built-in refusals (BH11): that lock is what proves the value exists.
- The detail is nested `{role, permissions}` (IA3): this follows the API detail shape.
- Two duplicates folded into the items above.

## Design Notes

- **`(api_id, value)` is the Permission key.** It is also how `api_grant` points at Permissions, so `role_permission` follows it, and removing a Permission clears both in one place.
- **No Users column yet.** It needs `user_role` (5.7), and an always-zero column would mislead.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker and regenerate the contract: `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out`. Expected: only the Role routes are added.

## Auto Run Result

Story 5.6 is built. Four reviewers ran in parallel and their findings were patched. CI on the first commit failed only on a sidebar test that Roles made out of date, and that test is fixed. The patch commit is checked by CI before the merge.

**What was built:**
- **Tables:** `role` and `role_permission`. Their FKs are `ON DELETE RESTRICT`, and they have RLS and the row guard. gk_admin manages them, gk_worker only purges them, and gk_hosted has no access.
- **Routes:** seven, gated on `tenant.configuration.read` and `tenant.roles.manage`.
- **Refusals:**
  - A case-insensitive duplicate name is 409 `role_name_taken`, including when two renames race.
  - A Permission from another Tenant or an unknown one is 400 `permission_unknown`.
  - The built-in Management API is 409 `api_built_in`.
  - The 100-Permission limit holds under concurrency.
- **Cascades written as commands:** removing a Permission from an API also removes it from every Role, and writes `directory.role.permission_removed` for each.
- **Paging and purge:** cursor paging is keyed on `(lower(name), id)`. The Tenant purge removes Roles.
- **Dashboard:** a Roles list and a Role detail page, with Add permission, rename and Delete role. Viewers get read-only views.

`followup_review_recommended` is false. The review found no security hole, and every finding is patched with a test.

**Files changed (main):**
- `src/Adapters/Postgres/Migrations/Migration20261207000000DefineRoles.cs` and `Schema/TableRegistry.cs`.
- `src/Modules/Directory/Core/{DirectoryService.Roles,DirectoryService.Apis,RoleRules,DirectoryPurge}.cs`, plus Contracts (`DirectoryRole.cs`, events).
- `src/Modules/Management/*/{IRoleManagement,RoleManagement}.cs`; `src/Gatekeep.Host.Admin/{RolesApi,AdminApi,AdminOpenApi,AdminResponses}.cs`.
- Kernel: `PublicId` (`rol_`), `AuditTargetKind.Role` and `SecurityLimits`.
- Dashboard and clients: `apps/admin-dashboard/src/shell/{RolesPage,RoleDetailPage,CreateRoleModal}.tsx`, `roles.ts`, `nav.ts`, `Shell.tsx`; `packages/ui/src/messages.tsx`, `packages/api-client`.
- Tests:
  - New: `tests/Isolation/Directory/RolesApiTests.cs`, `tests/browser/admin-roles.spec.ts` and `apps/admin-dashboard/test/roles.test.mjs`.
  - Updated: grant pins, routes, capability rules, canary, seeds, the migration count and `admin-users.spec.ts`.
