---
title: 'Story 12.3: Reconcile keys and end stale access after restore'
type: 'feature'
created: '2026-12-08'
status: 'done'
baseline_commit: 'fe4f97ac07e2e48958c6ef60dd0b440fd7373843'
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
- [x] `src/Adapters/Postgres/Migrations/<new>RestoreStaleAccess.cs`, `TableRegistry.cs` -- Add the grants and the `restore` reason -- `gk_cli` must write these tables.
- [x] `src/Modules/Keys/**` -- Add the reconcile and the restore rotation, the new code and its catalogue entry -- AD-18 steps 1 and 3 (keys).
- [x] `src/Modules/Sessions/Contracts/Revocation.cs`, `src/Modules/Admins/**` -- Add the reason and the Deployment-wide Admin session ending -- step 3 (access).
- [x] `src/Gatekeep.Cli/ReconcileSigningKeysStep.cs`, `EndStaleAccessStep.cs`, `IRestoreStep.cs`, `RestoreCommand.cs`, `Program.cs`, `Gatekeep.Cli.csproj`, `OperationsEvents.cs` -- Add both steps, the flag and the access-kept event -- the Operator surface.
- [x] `tests/Isolation/Restore/RestoreStepsTests.cs` (+ the pins above, `module-edges.txt`, `docs/audit-events.md`, canary or CLI route tests for the flag combinations) -- Test every matrix row against Postgres and the OpenBao fixture. Delete a Transit key with the fixture's root client to make it "missing". Check JWKS contents and run each step twice.
- [x] `deploy/ci/restore/run.sh`, `docs/runbooks/restore.md`, `docs/threat-model.md` -- Add the round trip's new check and update the docs.

**Acceptance Criteria:**
- Given a `signing_key` row with no Transit key, when reconciliation runs, then it moves to `revoked` and a replacement is created.
- Given no `--planned-rollback`, when restore runs, then all Sessions, refresh tokens and Admin sessions end, and every Signing Key rotates.
- Given `--planned-rollback`, when restore finishes, then Sessions and refresh tokens from backup time remain valid.

## Implementation Notes

- Step 3's rerun marker is `rotated_at >= pending_since` on any row of the purpose, not the current row's `promoted_at`. A `current` that step 1 promoted (its old `current` missing) also carries `promoted_at >= pending_since`, so `promoted_at` would wrongly skip that purpose's rotation, and the matrix needs every `current` to be new after a default restore. Only a restore rotation sets `rotated_at` after the gate goes pending, so it still needs no new table.
- `RestoreStepContext` gains `PlannedRollback` and `PendingSince`; `RestoreCommand` reads `pending_since` with the gate and refuses as not pending if it is null.
- `gatekeep restore` accepts `--allow-incomplete-bootstrap` and `--planned-rollback`, each at most once, in either order (`RestoreCommand.TryParseFlags`); anything else exits 2.
- Admin Sessions end with `end_reason = 'revoked'` and one `admin.session.revoked` event each (Actor System, the Admin as target), through `AdminsContract.RevokeAllSessionsAsync`; that event's catalogue summary now names a restore.
- The Cli gains a `Sessions` dependency (`module-edges.txt`), the one revocation path `ISessions.RevokeAccessAsync`.
- Tests make a Transit key "missing" through the Worker custody login's delete, which is what the fixture exposes for deletes.
- The round trip's new check: the JWKS holds every backup-time kid and a new one, and every live Tenant has a signing `current` promoted after stage 4 began.
- Step 3 ends a Tenant's access only when it rotated that Tenant in this run (same transaction), so a rerun writes no second `sessions.access.revoked`. A `--planned-rollback` run after a default step 3 already rotated a key (`rotated_at >= pending_since`) is refused with `EndStaleAccessStep.AlreadyEnded` and logs nothing.

## Spec Change Log

- Rerun marker for step 3: `rotated_at` rather than `current.promoted_at` (see Implementation Notes). Intent and matrix unchanged.
## Review Triage Log

### 2026-12-08 — Review pass
- verdicts: 24 findings — high 0, medium 5, low 12, false 5, maybe-false 2
- findings:
  - `[medium]` `[patch]` ECH+BH: a rerun appends another Tenant-wide `sessions.access.revoked` per live Tenant (`SessionRevocation.RevokeAsync` appends unconditionally), against "a rerun changes nothing more" — Patch: call `RevokeAccessAsync` only for a Tenant whose restore rotation rotated in this run (same transaction, so atomic per Tenant).
  - `[medium]` `[patch]` ECH+BH: a default run that failed after step 3 (e.g. the completed alert unanswered), rerun with `--planned-rollback`, logs `access_kept` and "no key rotated" though access already ended — Patch: with the flag, refuse when any live Tenant has a key `rotated_at >= PendingSince`.
  - `[medium]` `[patch]` VG: the `rotated_at` rerun marker is untested in the case that motivated it (reconcile promotes, then step 3 must still rotate) — Patch: test missing current → reconcile → end stale access still rotates that purpose.
  - `[medium]` `[patch]` VG+BH: reconcile with both `current` and `next` missing (insert-as-current path) is untested — Patch: test it, with the events and a following step 3.
  - `[medium]` `[patch]` BH: the runbook doesn't state `--planned-rollback`'s cost (stolen backup-time access stays valid; not for a suspected compromise) — Patch: runbook text.
  - `[low]` `[patch]` VG+BH: a missing `previous` key revoked and out of JWKS is untested — Patch: test it.
  - `[low]` `[patch]` VG: an expired, unended Admin Session left alone is untested — Patch: seed one and assert it is unchanged and uncounted.
  - `[low]` `[patch]` BH: runbook and T-33 say stale access "stops working", but access tokens signed by the now-`previous` key verify until they expire — Patch: name that window.
  - `[low]` `[patch]` BH: `promoted_unaged` ("a revoked Signing Key's next…") and `rotated` ("daily rotation or a Tenant Owner") summaries are now wrong — Patch: reword, regenerate the catalogue and docs.
  - `[low]` `[patch]` BH: `ReplaceAsync`'s new optional parameter follows the `CancellationToken` — Patch: make it required, before the token.
  - `[low]` `[patch]` BH: output prints "1 Tenants", "1 rows" on every single-Tenant Deployment — Patch: plural-safe wording, updating pins and run.sh greps.
  - `[low]` `[reject]` BH+ECH: a `creating` Tenant with no keys gets four from the reconcile — `EnsureTenantKeysAsync` only creates missing pairs, so provisioning then finds them and adds none; the counts overstate "replacement" only. Guard adds a branch for a rare state.
  - `[low]` `[reject]` ECH: `access_kept` duplicates on a planned-rollback rerun — one extra Deployment Log line on a rare rerun; the fix adds a log query.
  - `[low]` `[reject]` BH: the completed alert doesn't say which mode ran — the shipped Deployment chain carries `access_kept`; a mode-specific alert adds a code and a branch.
  - `[low]` `[reject]` BH: the CI check uses `promoted_at`, checks signing only, and `|| unrotated=""` gives a misleading message — CI deletes no key, so reconcile never promotes there; a psql failure still fails the job.
  - `[maybe-false]` `[reject]` ECH: a backup server clock ahead of the restore host makes a backup-time `rotated_at >= pending_since` — needs skew larger than the time from the last pre-backup rotation to restore stage 3 (hours); would settle with a skewed-clock rehearsal; low if true.
  - `[maybe-false]` `[reject]` BH: Ensure/provisioning conflicts with reconcile keys on the unique indexes — see the `creating` row; Ensure reads before inserting.
  - `[false]` `[reject]` BH: null `pending_since` with `pending` misreports "no restore is pending" — the row's CHECK requires `pending_since` when pending (12.2), so it can't occur.
  - `[false]` `[reject]` BH: spec `in-review` vs sprint `in-progress` — sprint status moves at `in-progress` and `done` only, by design.
  - `[false]` `[reject]` BH: no blank line before this section — fix edits this build's spec.
  - `[false]` `[reject]` ECH: a missing `previous` gets no replacement, against the AC — the frozen Always rule replaces a missing `current` or `next` only; a `previous` has nothing to replace.
  - `[false]` `[reject]` ECH: the reconcile/rotation counts mislead — they are documented as rows revoked and keys created.
  - `[false]` `[reject]` BH: an incomplete reconcile test list (management promotion) is a separate defect — covered by the both-missing test above, which pins the events.

## Design Notes

**Why rotate rather than revoke at step 3:** the backup can't reveal private keys without the Master Key, so the old keys aren't known to be compromised. Rotation moves signing to fresh keys while `previous` keeps verifying short-lived access tokens until normal retirement. Keys that are actually compromised are revoked by replay (12.4) or by `gatekeep rekey` (Epic 13).

**Why `pending_since` marks rotation as done:** one restore sets it once, and every key a restore rotation retires carries a later `rotated_at` (see Implementation Notes). So no new table is needed to make step 3 safe to rerun.

## Verification

**Commands:**
- Push and read CI (never run tests locally). Expected: `build`, `architecture`, `isolation 1–4`, `checks`, `stack`, `conformance`, `restore` and `release` all succeed.
