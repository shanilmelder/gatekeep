---
title: "Story 5.9: Erase a User's data"
type: 'feature'
created: '2026-12-05'
baseline_revision: '2ac38760cdf32795160877b522d99b7a471f2e09'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-5-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-5-5-delete-a-user.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-5-8-export-a-user-s-data.md'
warnings: ['oversized']
deferred:
  - summary: >-
      The erase registry test only checks tenant tables reached by foreign key or listed in UserExportTables, so tables holding User data by value (job_payload with an encrypted email, tenant_attempt with an email-derived subject_hash) are in neither erase list and no test fails.
    evidence: |-
      UserEraseRegistryTests.Unlisted takes the FK walk plus ManagementContract.UserExportTables, as the spec's Always section scopes it. job_payload and tenant_attempt are TableClass.Tenant in TableRegistry. Unverified: whether either keeps a purged User's data past its own retention; settle by reading their retention and write paths.
    location: >-
      tests/Isolation/Users/UserEraseRegistryTests.cs
    severity: medium (unverified)
  - summary: >-
      A User deleted before an erasure was asked for can't be erased; their Log detail is kept once their purge runs.
    evidence: |-
      The intent's Never clause makes erasing an already-deleted User a 404, and T-69 records it as a follow-up. Covering them needs an ID-only erasure path for rows that may no longer exist.
    location: >-
      src/Modules/Management/Core/UserManagement.cs EraseAsync
    severity: medium
---

<intent-contract>

## Intent

**Problem:** A Tenant can't answer a person's erasure request (FR-49, NFR-14). Deleting a User (5.5) removes their rows, but the Log keeps the personal detail (email, IP address, User-Agent) of every event about them.

**Approach:**
- A Tenant Owner erases one User from the User page, through `POST /users/{usr_}/erase`.
- In one command, erasure does what deletion does: it hides the User, revokes their access and writes its event. It also marks the User for erasure.
- The User purge Operation (5.5) then removes the User's rows and, for a marked User, every `audit_detail` row that is about them.
- The `audit_event` envelope and the hash chain stay untouched.
- A registry test holds every `tenant` table holding personal data to an erase path.

## Boundaries & Constraints

**Always:**
- **Capability:** the existing `tenant.user_data.erase` (Owners only, machine-allowed, no fresh assertion). Management re-checks it.
  - Editors and Viewers get 403. Nothing is written beyond the standing `admin.access.denied` row.
  - A malformed, unknown, deleted or other-Tenant User gets one uniform 404, and nothing is written.
- **The command** runs in the Tenant scope and is one transaction. It locks the live User and then:
  - sets `deleted_at` and the new `erase_requested_at`, both to the same instant;
  - calls `RevokeAccess` with `RevocationScope.User` and `RevocationReason.UserDeleted`, so erasure is an FR-48 trigger;
  - appends `identity.user.erased`.
    - The Actor is the Admin or machine client; the target is the User, by internal reference. It has no detail.
    - Its catalogue summary stays at 200 characters or fewer, on one line. It's added to `docs/audit-events.md` and `LogCatalogue.Generated.cs`.
- **Then the Operation:** the purge is started or retried exactly as 5.5's delete does (`StartPurgeAsync`).
  - Answer 202 with the `operation` resource and `Location: /api/v1/tenants/{ten_}/operations/{op_}`.
  - If the purge didn't start, answer 503. The erasure stays committed, and the hourly sweep finishes it.
  - A failed command write is a 503, and nothing is changed.
- **The purge stage** (`UserPurge.PurgeOneAsync`), for a User with `erase_requested_at` set, deletes that User's `audit_detail` rows first, under the same savepoint, before the module purges. A User's detail rows are those whose event:
  - has `actor_kind = 'user'` and `actor_id` = the User; or
  - has `target_kind = 'user'` and `target_id` = the User; or
  - has a detail `email` equal to the User's email, compared case-insensitively. This covers anonymous attempts.
- **Detail deletion** lives in Audit (`AuditContract`/`IAuditErasure`, or the existing Audit core), runs as `gk_worker`, and is idempotent. A rerun deletes only what's left.
  - `gk_worker` already holds DELETE on `audit_detail` and SELECT on `audit_event`.
  - No row of `audit_event` changes: not `seq`, `hash`, `prev_hash`, nor any other column.
- **Schema:** one migration adds `"user".erase_requested_at timestamptz NULL` with a CHECK that it's null or `deleted_at` is set.
  - Grants: `gk_admin` gets UPDATE and SELECT on the column, and `gk_worker` gets SELECT. `gk_hosted` never writes it.
  - Update the `TableRegistry` entry in the same change.
- **Purge reads:** `DeletedUser` carries the mark, as `bool EraseRequested`, from `IdentityContract.DeletedUsersAsync`.
- **Registry:**
  - `OperationsContract.UserEraseTables` lists every table erasure deletes a User's rows from: `UserPurgeTables` plus `audit_detail`.
  - `OperationsContract.UserEraseExcludedTables` maps each excluded table to its reason. At least:
    - `audit_event`: an immutable, hash-chained envelope of type codes and internal references only (AD-30).
  - The test fails by name for each of these:
    - a `tenant` table that is in neither list, among the tables that reach `"user"` by foreign keys (the `UserReferenceRegistryTests` query) or are in `ManagementContract.UserExportTables`, which is what the export treats as a User's data;
    - an entry that names no catalogue table;
    - a table that is in both lists.
- **Dashboard:**
  - "Erase data" in the User Actions menu, after Export data and before Delete user, only with `tenant.user_data.erase`. The menu shows for an Owner.
  - It's destructive, so it opens a modal with typed email confirmation, like Delete user. The body states that the Log keeps its record of events but their personal detail is removed.
  - On 202: go to the Users list and toast "User erased".
  - On 404: "This no longer exists." Refusals follow `DeleteUserModal`'s outcomes.
- **Viewers and Editors** see no Erase item.

**Never:**
- A new table, a new capability, a new Operation type, or a per-User Operation. The Operation is the Tenant's `identity.user.purge`.
- Deleting or updating any `audit_event` row, or a detail row of another User's event, except a row matched by the User's email.
- Changing what 5.5's plain delete removes. A deleted User who wasn't erased keeps their Log detail.
- Erasing a User who is already deleted or purged. That's a 404 here.
- An Operation polling UI.
- Logging the User's email, or any value erased.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Erase | Owner; the User has a password, a Session, a Role, and Log events with detail as Actor, as target, and an anonymous event carrying their email; another User has an event with detail | 202 with the operation. Once it has run: the User's rows are gone; their three detail rows are gone; the other User's detail is kept; every `audit_event` row (seq, hash, prev_hash) is identical to before; `identity.user.erased` names the Owner and the User with no detail | — |
| Editor | `tenant.users.manage` only | 403; the User is unchanged; no `identity.user.erased` | — |
| Viewer | `tenant.users.read` | 403 | — |
| Foreign, unknown, deleted, malformed | — | 404; no event; nothing changes | — |
| Purge conflict | A Session starts on the User while the stage runs (as in 5.5's conflict test) | The step fails `purge_conflict` and keeps none of this User's purge, detail included. A retry finishes both | — |
| Event fails | The audit append throws | 503; the User isn't deleted or marked | — |
| Registry | A new `tenant` table referencing `"user"`, or a table added to `UserExportTables`, that neither erase list names | The registry test fails and names it | — |

</intent-contract>

## Code Map

- **Precedent (5.5 delete):**
  - Route: `src/Gatekeep.Host.Admin/AdminApi.cs:1210-1242` (`DeleteUser`).
  - Handler: `UsersApi.DeleteAsync` at `src/Gatekeep.Host.Admin/UsersApi.cs:434-506`. It opens a Tenant scope that commits first and a Deployment scope that commits on `Started`; 202 sets `Location` and returns `TenantsApi.Operation`; a `PurgeNotStarted` is a 503.
  - Mirror it in a new handler, or a sibling in `UsersApi.cs`. Remember the architecture rule: `TenantScope.BeginAsync(services.Source, AdminRequestChecks.PathTenant(context), ct)` with that literal argument.
- **Management:** `UserManagement.DeleteAsync` at `src/Modules/Management/Core/UserManagement.cs:328-368` (capability, `_identity.DeleteUserAsync`, `_sessions.RevokeAccessAsync(... RevocationReason.UserDeleted, actor)`, `StartPurgeAsync` L376-414). Add `EraseAsync` with an `UserEraseResult`/status mirroring `UserDeleteResult`, and declare it in `IUserManagement.cs`.
- **Identity:**
  - `IdentityService.DeleteUserAsync` at `src/Modules/Identity/Core/IdentityService.cs:947-963` (SQL `DeleteUser` L301-306).
  - Add an erase command that sets both columns and appends `IdentityEvents.UserErased`. The event sits beside `UserDeleted` and `UserExported` in `src/Modules/Identity/Contracts/IdentityEvents.cs:92-105`.
  - `DeletedUser` is at `src/Modules/Identity/Contracts/IIdentity.cs:33`. `DeletedUsersAsync` is at `IdentityContract.cs:80` and its SQL is in `Core/IdentityPurge.cs`.
- **Operations:** `src/Modules/Operations/Core/UserPurge.cs`.
  - `PurgeOneAsync` L159-182: add the detail erase first, inside the savepoint.
  - Update the class doc (it says the Log is "never touched").
  - Registry lists go in `src/Modules/Operations/Contracts/OperationsContract.cs:138-150`, next to `UserPurgeTables`.
- **Audit:**
  - Schema: `audit_event` and `audit_detail` in `Migration20261102010000CreateAuditTables.cs:14-43`. Detail's PK is `(tenant_id, event_id)` with an FK to the event.
  - Indexes: `audit_event_search_actor` and `_target`, and `audit_detail_search_email`, in `Migration20261106000000AuditSearchIndexes.cs:21-25`.
  - Delete SQL patterns: `ChainSql.DeleteDetail` in `src/Modules/Audit/Core/AuditRetention.cs:34-38`.
  - The email resolve to mirror: `TenantLogSearch.ResolveEmail` L18-30.
  - Existing proof that the worker may delete detail: `tests/Isolation/AuditTests.cs:661`.
- **Schema registry:** `src/Adapters/Postgres/Schema/TableRegistry.cs`. Add the `"user"` column grants.
- **Registry tests:**
  - `tests/Isolation/Users/UserReferenceRegistryTests.cs` (the CTE L17-27 and the `widget` proof L43-61).
  - `tests/Isolation/Users/UserExportRegistryTests.cs`, whose shape to copy.
- **Dashboard:**
  - `apps/admin-dashboard/src/shell/users.ts:181-196`: `userActions(status, canManage, canExport)`. Add `canErase` and an `'erase'` action.
  - `UserDetailPage.tsx`: `canExport` L144, labels L476-477, actions L479-488, `DeleteUserModal` usage L650-664.
  - `DeleteUserModal.tsx`: the pattern for `EraseUserModal.tsx`.
  - `packages/ui/src/messages.tsx`: the `userDelete*` keys L1161-1171 and L2101-2110.
  - `packages/api-client/src/client.ts:621` (`deleteUser`).
- **Pins:**
  - `RouteRegistry.cs` (user routes L114-150) and `CapabilityRuleTests.cs` (the capability foreach L370-371, the route table L387-404).
  - `CanaryFlows.cs` (a route entry, like L640).
  - `Fr48TriggerRegistry.cs` (erasure calls `RevokeAccess`).
  - `AdminApiRuleTests.cs` (~L146 grants), `AdminCredentialIsolationTests.cs`, `MigrateCommandTests.cs` (55 to 56).
  - `TenantTablesTests.cs:675` and `SessionTablesTests.UngrantedRoles` (`"user"` grants).
  - The audit catalogue (`AuditCatalogueTests`), the OpenAPI document and `schema.generated.ts`, `users.test.mjs`, `client.test.mjs`, `admin-user-detail.spec.ts` (Editor and Owner menu items), and `docs/threat-model.md` (a new T-row after T-68).

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261210000000UserErase.cs` (new) and `TableRegistry.cs`: the column, the CHECK and the grants.
- Identity (contracts and core): the erase command, the `identity.user.erased` event, and `DeletedUser.EraseRequested`.
- Audit (contracts and core): the idempotent erasure of a User's detail rows by actor, target or email.
- `UserPurge.cs` and `OperationsContract.cs`: erase detail first for a marked User, and add the two registry lists.
- Management: `EraseAsync`. Host.Admin: the route `POST /api/v1/tenants/{tenantId}/users/{userId}/erase` with its OpenAPI text. Then regenerate the contract and api-client in Docker.
- Dashboard: the menu item, `EraseUserModal.tsx`, messages, and the api-client call.
- Docs: `docs/audit-events.md`, `LogCatalogue.Generated.cs`, and `docs/threat-model.md`.
- Tests:
  - `tests/Isolation/Users/UserEraseApiTests.cs` covers every matrix row and runs the Operation the way `UserDeleteApiTests` does.
  - `tests/Isolation/Users/UserEraseRegistryTests.cs` uses the real catalogue plus synthetic-table failures.
  - The browser spec covers: an Owner sees Erase data, the modal confirms by email, then the list and toast follow; Editors and Viewers don't see it.
  - Update every pin in the Code Map.

**Acceptance Criteria:**
- Given an Owner erases a User, when the Operation completes, then no `audit_detail` row about them remains and every `audit_event` row is byte-identical to before, and `identity.user.erased` is in the Log by internal reference.
- Given an Editor, when they POST the erasure, then it is 403 and the User is unchanged.
- Given an erasure, when it starts, then the answer is 202 with the Tenant's `identity.user.purge` Operation.
- Given a later `tenant` table holding a User's data, when the registry test runs, then it fails until the table is erased or excluded with a reason.

## Spec Change Log

## Review Triage Log

### 2026-12-05 — Review pass
- verdicts: 33 findings — high 0, medium 6, low 15, false 10, maybe-false 2
- findings:
  - `[false]` `[reject]` Blind: the OpenAPI document and schema.generated.ts are missing from the patch — they were excluded from the review diff on purpose; both were regenerated in Docker, and CI's api-contract check compares them to the code.
  - `[medium]` `[patch]` Blind: `lower(email) = lower(@email)` can't use `audit_detail_search_email`, so each erased User scans the Tenant's detail — patched: an expression index on `audit_detail (tenant_id, lower(email)) WHERE email IS NOT NULL` added in the same migration, and the match now adds `email IS NOT NULL` so it uses that partial index.
  - `[false]` `[reject]` Blind: the target arm also deletes the acting Admin's IP address and User-Agent on events about the User — the intent requires it: a User's detail rows include every event with `target_kind = 'user'` and `target_id` = the User.
  - `[false]` `[reject]` Blind: events targeting the User's Sessions, Token Families or credentials are missed — `audit_event.target_kind` only allows tenant, admin, user, client and api, so no such target exists.
  - `[maybe-false]` `[defer]` Blind: the registry only covers FK-reaching or exported tables, so value-only tables are never reported — deferred, medium (unverified); see Edge Case finding 6.
  - `[false]` `[reject]` Blind: a 503 for PurgeNotStarted or a post-commit failure leaves the modal saying the erase failed — the intent mandates 503 with the erasure kept for the sweep, as 5.5's Delete does; this is not a defect in this change.
  - `[medium]` `[defer]` Blind: no way to erase a User deleted before this story — the intent's Never clause makes this a 404; deferred as the recorded follow-up.
  - `[low]` `[reject]` Blind: the erasure SQL is built by string concatenation — it is correct as written, and the fix is a rewrite with typed nullable parameters, not a direct correction.
  - `[low]` `[patch]` Blind: browser coverage misses Erase's 401, 409 and a double press — patched together with Verification Gap finding 2 (401 and 409 tests); the double-press guard is a copy of Delete's tested one.
  - `[low]` `[reject]` Blind: EraseUserModal duplicates DeleteUserModal — a refactor with no named breakage now; fixing it means a shared component.
  - `[low]` `[patch]` Blind: the `identity.user.erased` summary says the rows were "purged" when the purge runs later — patched: reworded to "queued for purge", identically in all three catalogue files.
  - `[false]` `[reject]` Blind: the gk_worker UPDATE refusal test sets NULL on a live row, so it proves nothing — Postgres checks column UPDATE privilege before reading any value, so a refusal proves the grant is missing whatever the value.
  - `[medium]` `[patch]` Verification Gap: the erase route's PurgeNotStarted and refused-Deployment-commit paths are untested — patched: a theory over both, asserting the 503, the kept erasure and that the sweep erases the detail.
  - `[low]` `[patch]` Verification Gap: EraseUserModal's 401 and 409 `tenant_mismatch` branches are untested — patched: two browser tests that mirror Delete user's.
  - `[low]` `[reject]` Verification Gap (other): the broad email match is untested on another User's event — T-69 records it as an accepted residual; a test would only pin a stated design choice.
  - `[medium]` `[patch]` Intent: the PurgeNotStarted 503 is never run — same root cause as Verification Gap finding 1; patched there.
  - `[low]` `[reject]` Intent: no HTTP test erases as a machine client — CapabilityRuleTests pins the flag, and the Management-level machine check matches 5.5 and 5.8's pattern.
  - `[low]` `[reject]` Intent: the Editor and Viewer cases don't assert the standing `admin.access.denied` row — existing refusal tests cover that row, and here the absence of every erase effect is asserted.
  - `[low]` `[reject]` Intent: Log events are seeded by the superuser rather than produced by real flows — this is the established 5.5 technique; the erasure's own event is real and the chain verifies over the mix.
  - `[false]` `[reject]` Intent: the purge conflict uses a static RESTRICT FK, not a real racing Session — the matrix says "as in 5.5's conflict test", which is exactly this technique.
  - `[false]` `[reject]` Intent: the registry's made-up cases don't change the real contract — the live test reads the real `UserExportTables` and catalogue; the helper tests only prove failures name the table.
  - `[low]` `[reject]` Intent: the broad email rule is untested on another User's event — same as Verification Gap's other finding; a documented residual.
  - `[medium]` `[defer]` Intent: Users deleted before an erasure keep their detail — same root cause as Blind finding 7; deferred.
  - `[low]` `[reject]` Intent: no test checks log output for the erased email — the only new log entry is the fixed code `purge_not_started`, and no logging path takes the email.
  - `[low]` `[reject]` Intent: the dashboard is tested against a fake API — the project's browser-suite convention; the server is covered by isolation tests.
  - `[false]` `[reject]` Intent: the OpenAPI changes weren't reviewed — same as Blind finding 1; CI's api-contract check verifies them.
  - `[low]` `[reject]` Edge: gk_admin could clear `erase_requested_at` on a deleted User — no code path does it; a guard trigger is extra complexity for defense in depth only.
  - `[low]` `[reject]` Edge: the CHECK allows a mark that differs from `deleted_at` — the only writer sets both to one `@now`; the spec's CHECK is as written.
  - `[medium]` `[patch]` Edge: no index for the email match risks a statement timeout — same root cause as Blind finding 2; patched there.
  - `[false]` `[reject]` Edge: a 503 after the erasure committed misleads the modal — same as Blind finding 6; the intent mandates it.
  - `[low]` `[reject]` Edge: a failed request with no problem body gives ErrorReference an empty trace ID — the same convention as DeleteUserModal and the shared component; not met in everyday use.
  - `[maybe-false]` `[defer]` Edge: job_payload and tenant_attempt hold User data by value and are in neither erase list — deferred, medium (unverified); settle by checking their retention.
  - `[false]` `[reject]` Edge: anonymous attempts naming the address after the purge keep their detail — those are new events after the erasure, not detail about the erased User's past records.
## Design Notes

- **Mark and sweep, not a per-User Operation.**
  - An Operation step carries only a Tenant (`OperationStepPlan(stage, tenantId)`), and only one is active per type and Tenant.
  - 5.5's purge already reads every marked User, so the erase mark rides on it. The hourly sweep finishes any erasure whose start failed.
- **Erasure is deletion plus the Log detail.**
  - Deletion keeps detail for audit. Erasure is the person's request to remove it too.
  - Detail is outside the hash (`ChainEnvelope`), so removing it leaves the chain verifiable.
- **Email match** catches events that name the person only by email, such as an anonymous sign-in attempt. The case-insensitive comparison mirrors how emails are compared for Users.
- **Already deleted Users** can't be erased here. That needs an ID-only path for rows that no longer exist; it's recorded as a follow-up.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker and regenerate the contract with `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out`. Expected: only the erase route and its schemas are added.

## Auto Run Result

**Summary:** A Tenant Owner (or machine client) can erase a User through `POST /users/{usr_}/erase`. One Tenant-scope command deletes the User, sets the new `erase_requested_at` mark at the same instant, revokes their access through the one revocation path, and writes `identity.user.erased`. It then starts or retries the Tenant's `identity.user.purge` Operation. For a marked User, that purge first deletes their `audit_detail` rows: events they caused, events about them, and rows carrying their email in any letter case. It does this under the same savepoint and never touches `audit_event`. The dashboard has an "Erase data" action with typed email confirmation.

**Files changed:**
- `Migration20261210000000UserErase.cs`: the `erase_requested_at` column, its CHECK, the gk_admin and gk_worker column grants, and the `audit_detail_erase_email` expression index.
- `TableRegistry.cs`: grants for the new column.
- `IAuditErasure.cs`, `AuditErasure.cs`, `AuditContract.cs`: Audit's detail erasure, run as gk_worker.
- `IdentityService.cs`, `IIdentity.cs`, `IdentityContract.cs`, `IdentityPurge.cs`: `EraseUserAsync`, and `DeletedUser.EraseRequested`.
- `IdentityEvents.cs`, `LogCatalogue.Generated.cs`, `docs/audit-events.md`: the `identity.user.erased` event.
- `UserManagement.cs`, `IUserManagement.cs`: `EraseAsync`, which re-checks the capability.
- `UserPurge.cs`, `OperationsContract.cs`: the detail erasure inside the purge, plus `UserEraseTables` and `UserEraseExcludedTables`.
- `UsersApi.cs`, `AdminApi.cs`, `openapi-v1.json`, `schema.generated.ts`, `client.ts`: the route and the client call.
- `EraseUserModal.tsx`, `UserDetailPage.tsx`, `users.ts`, `messages.tsx`: the dashboard action.
- `docs/threat-model.md`: T-69.
- Tests: `UserEraseApiTests.cs` and `UserEraseRegistryTests.cs` are new. The browser spec, `users.test.mjs` and `client.test.mjs` are updated, along with the route, capability, canary, FR-48, grant and migration-count pins.

**Review:** 33 findings: 4 patched, 2 deferred, 27 rejected. Every finding's reason is in the triage log above.
- **Patched (2 medium, 2 low):**
  - the email-match index;
  - a test for a purge that didn't start, or a Deployment commit refused after the erasure;
  - browser tests for Erase's 401 and 409;
  - a reworded event summary.
- **Deferred:** the registry doesn't see value-only tables (`job_payload`, `tenant_attempt`); Users deleted before an erasure can't be erased.

**Follow-up review recommended:** true. Two medium entries were patched. The specific unverified risk is the new email-index migration and the PurgeNotStarted theory, which no run has executed yet.

**Verification:** No tests were run locally (CI is the only test run). The .NET solution builds in Docker with 0 warnings and 0 errors, and every TypeScript workspace builds. The OpenAPI document and the generated schema were regenerated in Docker; only the erase route was added.

**Residual risks:**
- The email match also removes detail from another User's or an Admin's event that holds the erased address (T-69).
- Admins' IP address and User-Agent on events about the User are erased, as the intent defines.
- CI is the first real run of the trigger-based and seal-and-compare tests.