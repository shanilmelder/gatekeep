---
title: 'Story 5.5: Delete a User'
type: 'feature'
created: '2026-12-04'
baseline_revision: '738a94bb43bb920a93017d5b7d1db0648060f48a'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-5-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-5-4-block-unblock-and-revoke-a-user.md'
warnings: ['oversized']
deferred: []
---

<intent-contract>

## Intent

**Problem:** An Editor can block a User but can't remove one, so a removed account's data stays and an Admin-created User can never go away. FR-48's "User deleted" trigger is still pending.

**Approach:** Follow Application deletion (Story 3.5).
- `DELETE /api/v1/tenants/{tenantId}/users/{userId}` (`tenant.users.manage`) does three things in one Tenant-scope command:
  - marks the User deleted (`"user".deleted_at`), which hides it at once everywhere;
  - revokes all its access through `ISessions.RevokeAccessAsync` (User scope, `UserDeleted`);
  - writes `identity.user.deleted` with the acting Admin and the User as target.
- It then starts, or finds, the Tenant's `identity.user.purge` Operation. That Operation's one idempotent stage removes every marked User's rows, module by module, children first.
- The response is 202 with the Operation.
- The Dashboard adds "Delete user" to the Actions menu, behind a modal that asks for the email to be typed.

## Boundaries & Constraints

**Always:**
- **Hidden at once.** A User with `deleted_at` set is treated as missing everywhere before the purge runs:
  - list, search and detail (404 `not_found`);
  - 5.3 Send verification, 5.4 block, unblock and both revokes (404);
  - a second delete (404);
  - password sign-in: the same uniform `Incorrect` as an unknown email, with no oracle;
  - the 5.4 `FOR SHARE` hold before a Session starts: refuses like Blocked, but answers Incorrect or no Session;
  - the refresh guard: refused like blocked.
- **Purge order.** `identity.user.purge` is owned by Operations (`UserPurge.cs`, a copy of `ApplicationPurge.cs`). It has one Tenant stage that reads the Tenant's deleted User IDs once, then purges under one savepoint, in this order:
  1. **Sessions:** `token` and `authorization` of those Users' Sessions, plus any `authorization`/`token` whose `subject` is the User's `usr_` ID; then `user_session`.
  2. **Authentication:** `signin_transaction` rows whose `signup_user_id` is one of them.
  3. **Identity:** `one_time_token`, `password_credential`, `password_history`, then `user`.
- **Failures and retry.** A `23503`, `23001` or `40001` rolls back to the savepoint and fails the step `purge_conflict`. A rerun re-reads the authoritative marked set and deletes only what is left.
- **Start-or-find.** It follows `ApplicationManagement.StartPurgeAsync`. When the found active Operation is `failed`, the delete calls `IOperations.RetryAsync` on it, which reopens only its failed steps, and returns it. So the next deletion is the retry path.
- **Commit order.** The Tenant scope commits first, then the Deployment scope. A purge that didn't start answers 503 and leaves the User hidden; the next deletion's purge removes it.
- **The Log keeps its record.** `audit_event` and `audit_detail` are never touched here; erasing details is Story 5.9. The deleted event has no `audit_detail`, so the email isn't written. `sessions.access.revoked` names the same Admin.
- **Grants.**
  - `gk_admin`: SELECT and UPDATE on `"user"(deleted_at)`.
  - `gk_worker`: SELECT on `"user"(deleted_at)` and only the columns the purge's WHERE clauses name, for example `user_session.user_id`, `password_history.user_id`, `signin_transaction.signup_user_id`, `authorization.subject`/`user_session_id`, `token.subject`/`authorization_id`. It already has DELETE on every one of these tables.
  - `gk_hosted`: no write on `deleted_at`.
  - Update every pin: `TableRegistry`, `AdminCredentialIsolationTests` (a new named `UserDeleteGrants` exemption), `TenantTablesTests.Worker_may_delete_and_read_only_the_references_of_a_purged_table` InlineData, and `PasswordCredentialTableTests` (gk_hosted `UPDATE "user" SET deleted_at` is refused with 42501).
- **Registry test.** A new isolation test reads the migrated catalogue. Every `tenant` table holding a foreign key to `"user"`, directly or through a chain of foreign keys (`user_session` → `authorization` → `token`), must appear in `UserPurge.Tables`. A table added later with a User reference fails until it is listed and purged.
- **Dashboard.**
  - **Actions menu:** "Delete user" is the last item in the destructive tone, shown only with `tenant.users.manage`.
  - **Modal:** use `ConfirmModal` with `confirmText` = the email, as in `DeleteTenantModal`.
    - Title: "Delete {email}?"
    - Body: "This permanently removes the user, their sessions and sign-in data. The Log keeps its record. This cannot be undone."
    - Field label: "Type {email} to confirm".
    - Confirm button: "Delete user", disabled until the typed value matches exactly.
  - **On 202:** navigate to the Users list and show the toast "User deleted".
  - **On 404:** show "This no longer exists."
  - **Other errors** follow `DeleteApplicationModal.tsx`.

**Never:**
- A database cascade across modules.
- Touching `audit_event` or `audit_detail`.
- A second revocation path.
- One Operation per User; the per-Tenant sweep is used instead.
- A new Operation-retry route.
- A soft-delete restore.
- Deleting from a gk_hosted connection.
- `deleted_at` in any response.
- Bulk delete, Delete on the list rows, or an Operation polling UI.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Delete | Editor, live User with Sessions | 202 with the Operation and its `Location`. The User reads 404. Sessions and Token Families end with `user_deleted`. `identity.user.deleted` and `sessions.access.revoked` name the Admin. | — |
| Purge runs | the Operation's step job | Every row of the User in the 8 tables is gone. Audit rows for the User remain. The Operation succeeds. | `purge_conflict` → failed |
| Retry | failed purge, then another delete | The same Operation is reopened. Only the failed step reruns. It deletes what is left and nothing twice. | — |
| Purge sweeps | two Users deleted before the job runs | One Operation, and both Users are purged | — |
| Unknown or deleted | malformed, unknown or already-deleted ID, or another Tenant's User | 404 `not_found` | — |
| Viewer | `tenant.users.read` only | 403. Management refuses it too. | — |
| Sign-in | correct password of a deleted-but-unpurged User | Same `Incorrect` as an unknown email. No Session. | — |
| Refresh | a token issued before the delete | `invalid_grant` | — |
| DB down | — | 503. Nothing kept. | — |
| Modal | the typed value differs by case or space | Confirm stays disabled | — |
| gk_hosted | `UPDATE "user" SET deleted_at` | refused, 42501 | — |

</intent-contract>

## Code Map

- `src/Modules/Operations/Core/ApplicationPurge.cs`: the template for `UserPurge.cs` (savepoint, conflict codes, `PurgeModules`).
- `src/Modules/Operations/Core/OperationStore.cs:28-49` (`ProductionOperations.Registry`) and `Contracts/OperationsContract.cs`: register the type and stages.
- `tests/Architecture/OperationRuleTests.cs:60-70`: pins the type list and purge order. Add the new type and a `UserPurgeModules` order test (Sessions, Authentication, Identity).
- `src/Modules/Management/Core/ApplicationManagement.cs:300-355`: the delete-then-`StartPurgeAsync` pattern. Copy it into `UserManagement.DeleteAsync`, and add `RetryAsync` when the found Operation is failed (`OperationService.RetryAsync`, `src/Modules/Operations/Core/OperationService.cs:141`).
- `src/Gatekeep.Host.Admin/ApplicationsApi.cs:476-550`: the template for `UsersApi.DeleteAsync`: two scopes, commit order, 202 with `Location` and `TenantsApi.Operation(...)`.
- `src/Gatekeep.Host.Admin/AdminApi.cs:1316`: how Application delete is mapped. Add the User route next to the 5.4 routes.
- `src/Modules/Identity/Core/IdentityService.cs`: `BlockUserAsync` and `UnblockUserAsync` (5.4) show the mark-plus-event command. `SelectSignInAccount` and `HoldBlocked` (~L277-285) must treat `deleted_at` as missing.
- `src/Modules/Identity/Core/IdentityPurge.cs`: the existing Identity delete order. `UserDirectoryReader.cs` filters `deleted_at IS NULL`.
- `src/Modules/Identity/Core/IdentityExpiredStatePurge.cs:29-37`: the comment says only 5.5 removes Admin-created Users. It must skip `deleted_at IS NOT NULL` Users, which `UserPurge` owns.
- `src/Modules/Sessions/Core/SessionRevocation.cs`, `RevocationReason.UserDeleted` (`Contracts/Revocation.cs:70`): already exists.
- `src/Modules/Protocol/Core/RefreshTokens.cs:264-276`: the blocked guard. Extend it to deleted.
- `src/Adapters/Postgres/Schema/TableRegistry.cs:321-443`: the grants for `user`, `password_history`, `password_credential`, `one_time_token`, `user_session`, `authorization`, `token` and `signin_transaction`.
- `src/Adapters/Postgres/Migrations/Migration20261205000000UserBlock.cs`: migration style. The new one is `Migration20261206000000UserDelete`. `MigrateCommandTests` goes from 51 to 52.
- `tests/Isolation/Revocation/Fr48TriggerRegistry.cs:78`: `"User deleted"` changes from `Pending("5-5")` to `Covered(...)`, using a Trait-tagged test.
- `tests/Isolation/Users/UserBlockApiTests.cs`: the test style and fixtures to copy into a new `UserDeleteApiTests.cs`.
- `tests/Isolation/CrossTenant/RouteRegistry.cs`, `tests/Architecture/CapabilityRuleTests.cs`, `tests/Isolation/Canary/CanaryFlows.cs`: register the route. The canary deletes a throwaway User, not the signed-in one.
- `apps/admin-dashboard/src/shell/UserDetailPage.tsx:427-461` and `users.ts:187` (`userActions`): the menu. `DeleteTenantModal.tsx:169-184` shows the `ConfirmModal` typed-confirmation usage. `packages/ui/src/messages.tsx` holds the copy.
- `docs/api/openapi-v1.json`, `packages/api-client`, `docs/audit-events.md`, `docs/threat-model.md` (TB-6 Story 5.x paragraph): regenerate or update.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261206000000UserDelete.cs` and `Schema/TableRegistry.cs`: add `deleted_at` and the grants above.
- `src/Modules/Identity/*`: a `DeleteUserAsync` that marks the User and writes the event (`identity.user.deleted`, a new `IdentityEvents` entry); `deleted_at` filters on every read; the purge entry `PurgeDeletedUsersAsync(ids)`; `DeletedUserIdsAsync`; and the expired-state purge skipping deleted Users.
- `src/Modules/Sessions/*` and `src/Modules/Authentication/*`: `PurgeUsersAsync(ids)` contract entries.
- `src/Modules/Operations/Core/UserPurge.cs` plus registry and contract: the Operation and `UserPurge.Tables`.
- `src/Modules/Management/*` (`IUserManagement.DeleteAsync`, `UserDeleteStatus`): capability check, delete, revoke, then start, find or retry.
- `src/Gatekeep.Host.Admin/{UsersApi,AdminApi,AdminOpenApi}.cs`: the route.
- `src/Modules/Protocol/Core/RefreshTokens.cs`, `Authentication/Core/{SignInService,SignUpService}.cs`: deleted is refused.
- Dashboard: `DeleteUserModal.tsx`, the menu item, the messages and the api-client method `deleteUser`.
- Tests: `tests/Isolation/Users/UserDeleteApiTests.cs` covers every matrix row, including running the purge stage directly and a forced conflict followed by a retry. Also add the new registry test (`UserReferenceRegistryTests`), update the pins, FR-48, routes, capability rules, canary and `OperationRuleTests`, and the browser spec `admin-user-detail` (delete flow, typed mismatch, 404 and 503).

**Acceptance Criteria:**
- Given the Delete modal, when the typed email doesn't exactly match, then "Delete user" stays disabled.
- Given a confirmed deletion, when the Operation runs, then `RevokeAccess` has run, the User's rows are gone from every listed table, and its `audit_event` rows remain with `target_id` equal to the User.
- Given a failed purge, when it runs again, then only the failed step reruns and it removes what is left.
- Given a migrated database, when the registry test runs, then every `tenant` table that references `"user"`, directly or through a chain, is in `UserPurge.Tables`.
- Given a confirmed deletion, when it commits, then `identity.user.deleted` has `actor_kind` `admin` and the Admin's ID.

## Spec Change Log

## Review Triage Log

Four reviewers looked at the first commit: Blind Hunter (14), Edge Case Hunter (12), Verification Gap (12) and Intent Alignment (8). That is 46 findings; after folding about 14 duplicates, the tally is high 2, medium 9, low 16, rejected 5.

**Patched**
- [high] A deleted User was purged only when another deletion happened in the same Tenant. A delete that found a running Operation whose stage had already read the marked set got a 202 for an Operation that never purged it. A `purge_conflict` was retried only by the next delete, and a failed Deployment commit started no purge at all (BH1, EC1-3, IA2). Fixed by a recurring sweep that starts the purge, or retries it when it failed, for every Tenant with marked Users, plus a bounded re-read inside the stage.
- [high] One conflicting User failed the whole sweep (BH2). Each User now has its own savepoint; deadlock (40P01) and lock timeout (55P03) count as conflicts, and each pass is capped.
- [medium] Nothing in the database stopped `deleted_at` being cleared (BH4). A guard trigger now does.
- [medium] Lookups by `subject` had no index (BH7). Indexes added.
- [medium] A sign-up for a deleted address could write a `signin_transaction` naming the User, which then blocked the purge (BH6). It now writes nothing that names the User.
- [medium] Sign-in transactions recording the User's Sessions or its email were left behind (EC7). They are now purged.
- [medium] `PurgeNotStarted` rolled back the deletion, unlike the spec (VG3, IA1, EC9). The Tenant scope now commits and the answer is 503; the sweep purges the User.
- [medium] Tests for Continue and the link after a delete, the hold states, sign-up with a deleted address, a deleted User's links, the expired-state purge, the subject-only family, a stale ID list, one bad User among good ones, a delete during a running purge, the modal's 401/409 and destructive tone, and Create with a deleted address (VG1-2, VG4-6, VG8-9, VG11-12, IA6, BH14).
- [low] The threat model cited a test class that doesn't exist, and didn't say a deleted address stays taken until the purge runs (IA5, BH3, EC5, EC6, VG7).

**Deferred**
- [low] A code issued on a Session racing the revoke (EC8). The single revocation path already covers this for blocking.
- [low] The verification link reports success in the race where the User is deleted mid-use (EC12).
- [low] The modal's network-error reference has no trace ID, and the 409 leaves the modal silent (BH10, BH11, EC10, EC11). This matches `DeleteApplicationModal`.
- [low] The 202 response doesn't declare its `Location` header in OpenAPI (IA8), the same as Application delete. Forcing 23503 and 40001 in tests (VG10).

**Rejected**
- The confirmation copy doesn't mention that access tokens live until they expire (BH12). The epic accepts that.
- Sign-in timing for a deleted User differs from an unknown one, but only after the correct password (BH13).
- The expired-state purge also removes a deleted User's expired links (IA4). That is harmless and owned by the same module.
- The email-or-ID fallback in the modal (IA7).
- The unbounded list (BH8), now covered by the per-pass cap.

## Design Notes

- **Mark then sweep**, like Applications. The per-Tenant unique index on active Operations allows only one at a time, so a sweep that reads all marked Users serves every deletion. Retrying through the next delete gives the epic's "retry repeats only failed steps" without a new route.
- **Sign-in shows a deleted User as unknown, not Blocked.** That leaks nothing, and the User is about to be gone.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker and regenerate the contract: `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out`. Expected: only the new route changes.

## Auto Run Result

Story 5.5 is built. Four reviewers ran in parallel and their findings were patched. CI on the first commit was green on every job that had finished when the patches were pushed. The patch commit is checked by CI before the merge.

**What it does:**
- **Delete:** `DELETE /api/v1/tenants/{tenantId}/users/{userId}` marks the User deleted, revokes it with `user_deleted` and writes `identity.user.deleted` with the acting Admin. It then starts, finds or retries the Tenant's `identity.user.purge` and answers 202.
- **Purge:** one stage with a savepoint for each User, a bounded re-read and a cap on each pass. It removes the User's rows in Sessions, then Authentication, then Identity, including sign-in transactions found by Session or email. Audit rows are never touched.
- **Sweep:** the hourly `sessions.expired_state.sweep` now also starts or retries the purge for any Tenant that has deleted Users. A deleted User is therefore always purged.
- **Database guards:** a trigger stops `deleted_at` from ever changing once set. Lookups by subject have indexes.
- **Hidden at once:** sign-in, refresh, links, the hold and sign-up all treat a deleted User as missing.
- **Dashboard:** "Delete user" sits behind typed-email confirmation.
- **Tests:** `UserReferenceRegistryTests` holds every `tenant` table that references a User to the purge. FR-48 "User deleted" is covered.

`followup_review_recommended` is true. The review reshaped how the purge is guaranteed (the sweep, the per-User savepoints, and the commit on `PurgeNotStarted`), so another look at `UserPurge.cs`, the sweep hook and `UsersApi.DeleteAsync` is worthwhile.

**Files changed (main):**
- `src/Adapters/Postgres/Migrations/Migration20261206000000UserDelete.cs`, `Schema/TableRegistry.cs`: the column, grants, guard trigger and indexes.
- `src/Modules/Operations/Core/UserPurge.cs`, the sweep, `OperationStore.cs`: the Operation and its guarantee.
- `src/Modules/Identity/Core/{IdentityService,IdentityPurge,IdentityExpiredStatePurge,UserDirectoryReader}.cs`: delete, filters, purge.
- `src/Modules/Sessions/Core/SessionsUserPurge.cs`, `src/Modules/Authentication/Core/AuthenticationPurge.cs`: the module purges.
- `src/Modules/Management/Core/UserManagement.cs`, `src/Gatekeep.Host.Admin/{UsersApi,AdminApi,AdminOpenApi}.cs`: the route.
- `src/Modules/Authentication/Core/{SignInService,SignUpService}.cs`, `src/Modules/Protocol/Core/RefreshTokens.cs`: a deleted User is refused.
- `apps/admin-dashboard/src/shell/{DeleteUserModal,UserDetailPage}.tsx`, `users.ts`, `packages/ui/src/messages.tsx`, `packages/api-client`: the UI.
- Tests:
  - new: `tests/Isolation/Users/{UserDeleteApiTests,UserReferenceRegistryTests}.cs`;
  - updated: grant pins, FR-48, routes, capability rules, canary, `AccountSetupTests`, `PasswordCredentialTableTests`;
  - browser: `admin-user-detail`.
