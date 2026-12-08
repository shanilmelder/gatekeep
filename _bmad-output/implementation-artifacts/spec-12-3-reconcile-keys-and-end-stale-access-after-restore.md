---
title: 'Story 12.3: Reconcile keys and end stale access after restore'
type: 'feature'
created: '2026-12-08'
status: 'ready-for-dev'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-12-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-12-2-restore-a-deployment-onto-clean-hardware.md'
---

<frozen-after-approval reason="human-owned intent — do not modify unless human renegotiates">

## Intent

**Problem:** `gatekeep restore` (Story 12.2) clears the gate with its ordered step list empty. So a restored Deployment can hold `signing_key` rows whose Transit key the restored OpenBao snapshot never had, and every Session, refresh token and Admin session from backup time works again, along with any that an intruder took before the loss.

**Approach:** Fill AD-18 steps 1 and 3 as two `IRestoreStep`s. (1) **Reconcile Signing Keys:** in every live Tenant, a row with no Transit key moves to `revoked` and the Tenant gets a working current/next pair again. (3) **End stale access:** unless `--planned-rollback` is given, end every Session, Token Family and token in every live Tenant and every Admin session, and rotate every Signing Key. Story 12.4 inserts replay (step 2) between them and appends step 4.

## Boundaries & Constraints

**Always:**
- **Order.** `RestoreSteps.Ordered` = `[ReconcileSigningKeys, EndStaleAccess]`. Steps run as `gk_cli` with the cli AppRole custody (`RestoreStepContext`).
- **Safe to run twice** (IRestoreStep contract). A rerun after a later failure changes nothing more:
  - revoked rows stay revoked;
  - access that has ended stays ended;
  - a Tenant whose `current` keys were promoted at or after `deployment_restore.pending_since` isn't rotated again.
- **Live Tenants only.** Iterate `tenant` rows with status `creating` or `active`, as `RotateTransitKeysCommand` does, one `TenantScope` each. `deleting` and `deleted` Tenants are skipped and their purge path stays as it is.
- **Reconcile.** For each `signing_key` row in `next`, `current` or `previous` (both purposes), check its Transit key with `GetPublicKeysAsync`. A `Rejected` failure means missing; any other custody failure stops the restore.
  - A missing key's row moves to `revoked`.
  - The Tenant then has `current` and `next` rows with Transit keys for each purpose. A missing `current` is replaced by promoting a present `next` (unaged); any missing `next` is created.
  - `retired` rows are left alone.
- **Rotate (default only).** For each live Tenant and **both** purposes: `current` → `previous`, `next` → `current` (unaged, no 15-minute wait), and a new `next`. `previous` keys stay in JWKS until normal retirement.
- **End access (default only).**
  - Every live Tenant: `ISessions.RevokeAccessAsync(RevocationScope.Tenant, RevocationReason.Restore)`. That is the one revocation path (AD-13, `RevocationPathTests`).
  - Every live `admin_session`: ended with `end_reason = 'revoked'` and `admin.session.revoked` per session, with Actor System.
- **`--planned-rollback`.** It skips step 3 only: no Session, token, Admin session or key rotation is touched. The step prints that it was skipped and appends the Deployment Log event `deployment.restore.access_kept`. The flag is accepted alone or with `--allow-incomplete-bootstrap`, in either order.
- **Audit.**
  - Reconcile appends a new Tenant-chain code, `keys.signing_key.reconciled`, per revoked row.
  - Promotions and new keys use the existing `keys.signing_key.*` codes with Actor System.
  - The new codes are catalogued and `docs/audit-events.md` is regenerated.
- **Output.** Fixed lines with counts only: Tenants, rows revoked, keys rotated, Sessions ended, Admin sessions ended. Never a `kid` value or token material.

**Never:**
- No revocation replay, signed restore record or new `epoch`: that is Story 12.4.
- No destroy-job enqueue from the CLI (`gk_cli` can't). The daily rotation already re-queues destruction for undestroyed `revoked` rows.
- No direct write to `user_session` / `authorization` / `token` outside `SessionRevocation`.
- No grant to `gk_cli` beyond the columns these two steps write and read.
- No local test runs: CI is the test source of truth.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Missing current | A `current` row with no Transit key | Revoked, `next` promoted, new `next` created; out of JWKS | — |
| Missing next | A `next` row with no Transit key | Revoked, new `next` created | — |
| All present | Every row has its Transit key | Reconcile changes nothing | — |
| Default restore | Live Sessions, families, tokens, Admin sessions | All ended; every Tenant's `current` is new for both purposes | — |
| Planned rollback | Same, with `--planned-rollback` | Nothing ended or rotated; `deployment.restore.access_kept` logged | — |
| Rerun | Step 3 already ran, a later step failed | Second run rotates and ends nothing more | — |
| Custody refuses | `GetPublicKeysAsync` is `Refused` or unavailable | — | Restore exits 1 at that step; the gate stays set |
| Deleting Tenant | A Tenant in `deleting` | Skipped by both steps | — |

</frozen-after-approval>

## Code Map

- `src/Gatekeep.Cli/IRestoreStep.cs`, `RestoreCommand.cs:57-160,310-320`, `Program.cs:54,91-93,340-345` -- Add `bool PlannedRollback` and `DateTimeOffset PendingSince` to `RestoreStepContext`; read `pending_since` with the gate (`ReadGateAsync` :413). Add the flag and its usage text.
- `src/Gatekeep.Cli/RotateTransitKeysCommand.cs:123-164` -- Tenant iteration in a `DeploymentScope` as `gk_cli`, then `TenantScope.BeginAsync(source, tenantId)`.
- `src/Modules/Keys/Core/SigningKeyLifecycle.cs` -- Reuse the private `LockAsync`, `ReadOpenAsync`, `CreateReplacementAsync`, `InsertNextAsync`, `ChangeAsync`, `NotifyAsync` and `ExistsAsync` (:464-475). Revoke (:253-336) is the pattern, but it handles signing only, works by `kid` and enqueues destroy, so add new methods rather than calling it.
- `src/Modules/Keys/Contracts/KeysContract.cs:94-188`, `KeysEvents.cs` -- Expose `ReconcileTenantKeysAsync` and `RotateTenantKeysForRestoreAsync(…, DateTimeOffset rotatedSince)` beside the existing entry points. Add `keys.signing_key.reconciled`.
- `Migration20261105000000CreateSigningKeyTables.cs:28-70`, `Migration20261105010000RotateSigningKeys.cs:32-95` -- Schema, FORCE RLS, one `current`/`next` per Tenant and purpose, the transition guard (any non-retired state → `revoked`; `next → current`; `current → previous`).
- `src/Modules/Sessions/Core/SessionRevocation.cs:189`, `Contracts/Revocation.cs:66-80`, `SessionsContract.cs:30` -- `RevocationScope.Tenant` is idempotent and appends `sessions.access.revoked`. Add `RevocationReason.Restore` (`restore`) to `All`.
- `src/Modules/Admins/Core/AdminSessions.cs:58-63,253-282` -- Ending a session with its event. Add a Deployment-wide `RevokeAllAsync` on the contract.
- `src/Gatekeep.Cli/Gatekeep.Cli.csproj`, `tests/Architecture/module-edges.txt:35-43` -- Add the Sessions reference and `dependency Cli -> Sessions`.
- `src/Adapters/Postgres/Migrations/` (newest `Migration20261222000000CreateDeploymentRestore.cs`), `Schema/TableRegistry.cs:486-536,633-655,778-795` -- New migration, using the next timestamp free on `main` when pushing:
  - grants `gk_cli` exactly the SELECT, INSERT and column UPDATEs on `signing_key`, `user_session`, `"authorization"`, `token` and `admin_session` that the code paths above use;
  - redefines the `user_session.end_reason` CHECK (`Migration20261112000000AddClientRevokeReason.cs:20-23`) with `restore`.
- **Grant pins that break on a new grant** (story-loop pitfalls): `CatalogueTests`, `TenantTablesTests`, `DatabaseConnectionTests.Each_role_is_held_to_its_grants`, `SessionTablesTests.UngrantedRoles`, `AdminCredentialIsolationTests`, `MigrateCommandTests` (count 63 → 64).
- `src/Modules/Operations/Contracts/OperationsEvents.cs:32` -- Add `deployment.restore.access_kept`. Summaries must be a single line of 200 characters or fewer.
- `tests/Isolation/Restore/RestoreCommandTests.cs:349,367,447-487`, `tests/Isolation/Keys/SigningKeyRevokeTests.cs:323-352`, `tests/Isolation/Sessions/RevokeAccessTests.cs`, `tests/Isolation/Admins/AdminSessionTests.cs` -- Fixtures and helpers to reuse (`PendingDatabaseAsync`, `ProvisionAsync(bao, tenant)`, `StateAsync`).
- `deploy/ci/restore/run.sh` (check 13) -- After a default restore, the backup-time `kid`s are still in JWKS (as `previous`), and each Tenant has a new current `kid`.
- `docs/runbooks/restore.md:9,89`, `docs/threat-model.md:258` (T-33) -- Remove "12.3 isn't built". Document the steps, `--planned-rollback` (UJ-4, Story 12.6) and what Users and Admins see: signed out.

## Tasks & Acceptance

**Execution:**
- [ ] `src/Adapters/Postgres/Migrations/<new>RestoreStaleAccess.cs`, `TableRegistry.cs` -- Add the grants and the `restore` reason -- `gk_cli` must write these tables.
- [ ] `src/Modules/Keys/**` -- Add the reconcile and the restore rotation, the new code and its catalogue entry -- AD-18 steps 1 and 3 (keys).
- [ ] `src/Modules/Sessions/Contracts/Revocation.cs`, `src/Modules/Admins/**` -- Add the reason and the Deployment-wide Admin session ending -- step 3 (access).
- [ ] `src/Gatekeep.Cli/ReconcileSigningKeysStep.cs`, `EndStaleAccessStep.cs`, `IRestoreStep.cs`, `RestoreCommand.cs`, `Program.cs`, `Gatekeep.Cli.csproj`, `OperationsEvents.cs` -- Add both steps, the flag and the access-kept event -- the Operator surface.
- [ ] `tests/Isolation/Restore/RestoreStepsTests.cs` (+ the pins above, `module-edges.txt`, `docs/audit-events.md`, canary or CLI route tests for the flag combinations) -- Test every matrix row against Postgres and the OpenBao fixture. Delete a Transit key with the fixture's root client to make it "missing". Check JWKS contents and run each step twice.
- [ ] `deploy/ci/restore/run.sh`, `docs/runbooks/restore.md`, `docs/threat-model.md` -- Add the round trip's new check and update the docs.

**Acceptance Criteria:**
- Given a `signing_key` row with no Transit key, when reconciliation runs, then it moves to `revoked` and a replacement is created.
- Given no `--planned-rollback`, when restore runs, then all Sessions, refresh tokens and Admin sessions end, and every Signing Key rotates.
- Given `--planned-rollback`, when restore finishes, then Sessions and refresh tokens from backup time remain valid.

## Implementation Notes

## Spec Change Log

## Review Triage Log

## Design Notes

**Why rotate rather than revoke at step 3:** the backup can't reveal private keys without the Master Key, so the old keys aren't known to be compromised. Rotation moves signing to fresh keys while `previous` keeps verifying short-lived access tokens until normal retirement. Keys that are actually compromised are revoked by replay (12.4) or by `gatekeep rekey` (Epic 13).

**Why `pending_since` marks rotation as done:** one restore sets it once, and every key a restore rotation promotes carries a later `promoted_at`. So no new table is needed to make step 3 safe to rerun.

## Verification

**Commands:**
- Push and read CI (never run tests locally). Expected: `build`, `architecture`, `isolation 1–4`, `checks`, `stack`, `conformance`, `restore` and `release` all succeed.
