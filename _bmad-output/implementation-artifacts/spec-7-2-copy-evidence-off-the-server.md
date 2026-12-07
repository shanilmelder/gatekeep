---
title: 'Story 7.2: Copy evidence off the server'
type: 'feature'
created: '2026-12-06'
status: 'done'
baseline_revision: '1801211607f4d90ff9d193c2d851c4d916804f6b'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-7-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-7-3-verify-chains-and-apply-retention.md'
warnings:
  - oversized
deferred:
  - summary: >-
      A ship pass costs one transaction per Tenant every 5 seconds, so with many Tenants a pass can outlast the interval and lag can grow.
    evidence: |-
      AuditShipLoop opens a scope, takes the ship lock and reads the position for every Tenant each pass, even with nothing new. Tested with a handful of Tenants only. Settle it with a pass-duration measurement against Tenant count (same root as Story 7.1's seal-pass deferral); one query finding chains with sealed rows past their position would fix it.
    location: >-
      src/Modules/Operations/Core/AuditShipLoop.cs
    severity: medium (unverified)
  - summary: >-
      The replayable revocation table follows AD-17's list for codes that exist today; reversals (identity.user.unblocked), Role and Permission removals and future Passkey or Factor removals aren't in it.
    evidence: |-
      Replaying a block without its later unblock would block a User who was unblocked after the backup. Every event ships in the record's events array in seq order, so the replay story (12.4) can order them, but it must decide which reversal codes join the table, and add new removal codes as Epics 6 and 8 write them.
    location: >-
      src/Modules/Operations/Contracts/ReplayableRevocations.cs
    severity: medium
  - summary: >-
      A revocation entry carries only the envelope's IDs, which are coarse for some types (a client secret revocation targets the Application, not the secret; no time).
    evidence: |-
      AuditEvent has only actor and target. The same record's events array holds each event's occurred_at and actor. Story 12.4 must either replay at the coarse target or have the writing modules add finer references.
    location: >-
      src/Modules/Operations/Core/AuditShipLoop.cs
    severity: medium
  - summary: >-
      audit verify doesn't check chains against the off-server heads, and a signed record isn't bound to its object key when read back.
    evidence: |-
      The server's bucket credential can't read (Story 1.30), so verifying needs an Operator-held read credential. AD-16 wants verify to walk every off-server head. Belongs with the restore and verify work in Epic 12 (and Story 1.30's deferred key-binding item).
    location: >-
      src/Modules/Audit/Core/AuditVerifier.cs
    severity: medium
  - summary: >-
      Retention can cut a sealed range that hasn't shipped yet, if shipping is down for longer than the 90-day period.
    evidence: |-
      AuditRetention doesn't read audit_shipment. Only a 90-day bucket outage reaches it; the heartbeat story (11.3) would alert long before. A guard would cap the cut at the shipped seq (gk_retention SELECT on audit_shipment).
    location: >-
      src/Modules/Audit/Core/AuditRetention.cs
    severity: low
---

<intent-contract>

## Intent

**Problem:** Sealed audit chains live only in the server's database, so an intruder with database access can delete a chain's tail, or a whole chain, and nothing outside the server proves it existed (FR-40, AR-28, AD-17, T-31). The bucket, its write-only credential and the `dep-records` signed record writer exist since Story 1.30, but nothing ships audit evidence.

**Approach:** Add an Operations ship loop that `Host.Worker` runs as `gk_sealer` every 5 seconds. For each chain it reads the sealed rows past the chain's shipped position. It writes them as one signed `audit_segment` record through `OffServerRecordWriter`: every event's envelope and hashes, the chain head, and an entry for each event in a code-owned replayable revocation table. Then it advances the position in a new control table.

## Boundaries & Constraints

**Always:**
- Ship every sealed event of every chain: the Deployment chain and each Tenant in `tenant`, deleted Tenants included. Each shipped event holds exactly the canonical envelope members (`AuditContract.CanonicalEnvelope`, checkpoint members included), plus `prev_hash` and `hash` as lower-case hex (`prev_hash` null at genesis). So anyone can recompute each hash from the record alone.
- One record covers one contiguous run of one chain in one epoch: at most 500 events, in `seq` order, ending at an epoch change. It names its head `(epoch, seq, hash)`, which is the last event's.
- Revocation entries hold only `event_id`, `tenant_id` (null on the Deployment chain), `type_code`, `target_kind`, `target_id`, `epoch` and `seq`, copied from the envelope. Detail rows (`audit_detail`, `deployment_audit_detail`) are never read.
- The chain's shipped position advances only after the bucket answered 2xx, in the same transaction that read the rows, and never backwards. Two ship loops can't ship one chain at once: a per-chain transaction advisory lock, separate from the seal lock, stops that.
- A store or custody failure stops the pass. The rest is tried on the next pass, and the failure is logged once until a pass succeeds. A database failure on one chain is logged with its chain, and the pass goes on. Log lines carry fixed text, the chain, the failure kind and the exception type only.
- The new table's grants go to `gk_sealer` alone: `SELECT`, `INSERT` and `UPDATE (epoch, seq, shipped_at)`.

**Never:**
- No read-back from the bucket, and no change to `audit verify` (checking chains against off-server heads needs a read credential the server must not hold; deferred).
- No replay or restore logic (Epic 12). No new audit event type: shipping writes no event.
- No change to the sealer, retention, `IOffServerStore`, `OffServerRecordWriter`, the bucket credential or Compose. No new job type, route or Cli command.
- No personal data, detail value or free text in a record.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| First ship | Tenant chain sealed to seq 3, nothing shipped | One `audit_segment` record: seq 1–3, head (1, 3, hash of 3); position (1, 3) | N/A |
| Later ship | Shipped to 3, sealed to 5 | Record holds seq 4–5 only; position (1, 5) | N/A |
| Nothing new | Shipped to the head | No write; position unchanged | N/A |
| Unsealed rows | Rows with null `seq` | Never shipped | N/A |
| Large backlog | 1,200 sealed, none shipped | Records of 500, 500 and 200, each linking to the last; position 1,200 after one pass | N/A |
| Epoch change | Sealed rows in epoch 1 (seq 1–2), then epoch 2 (seq 3) | Two records, one per epoch | N/A |
| Deployment and two Tenants | Events in each | One record per chain; `chain` is `deployment` or the Tenant ID | N/A |
| Store down | Bucket answers 503 or is unreachable | Nothing advances; remaining chains skipped this pass; one log line; next pass ships the same range | `OffServerStoreException` caught |
| Custody down | `SignAsync` throws | Nothing written or advanced; same handling | `KeyCustodyException` caught |
| Revocation | A sealed `sessions.access.revoked` targeting a User | Its entry lists the 7 members only, IDs equal to the envelope's | N/A |
| Personal data | Events appended with detail holding canary email, IP and user agent | No canary in any record byte | N/A |
| Concurrent loops | Two passes on one chain at once | Each event shipped once; position monotonic | Second waits on the lock |

</intent-contract>

## Code Map

- `src/Gatekeep.Kernel/Records/OffServerRecordWriter.cs` -- `WriteAsync(kind, JsonObject payload)` signs with `dep-records` and PUTs at `records/{kind}/{yyyy}/{MM}/{dd}/{id}.json`. Kernel `CanonicalJson` holds strings, I-JSON integers, booleans and null only. Registered in DI by `src/Adapters/Hosting/GatekeepHosting.cs:100` (`AddOffServer`), which Worker gets through `UsesOffServer: true`. Custody is required on every host.
- `src/Modules/Audit/Core/AuditVerifier.cs:15-35` -- the column list and SQL for reading sealed rows of each chain table. Reuse its row-to-`ChainEnvelope` reading. `ChainHash.CanonicalEnvelope` (`Core/ChainHash.cs:17`) is the exact member set to parse into the shipped event.
- `src/Modules/Audit/Core/ChainLock.cs` -- the seal lock `pg_advisory_xact_lock(0x41554454, hashtext(chain))`. Use a different first key (`0x53484950`) for the ship lock. Chain name convention: `deployment`, or the Tenant ID `D`-formatted (as the verifier prints).
- `src/Modules/Audit/Contracts/AuditContract.cs` -- factory pattern; add `CreateShipping()`.
- `src/Modules/Operations/Core/AuditSealLoop.cs` -- the loop to mirror: role check, Deployment scope then each Tenant scope, per-chain catch, `RunAsync` with start line. `Contracts/IAuditSealLoop.cs`, `OperationsContract.CreateSealLoop`.
- `src/Gatekeep.Host.Worker/WorkerJobs.cs:57-64` -- register the ship loop beside `AuditSealService`, using the Sealer connection and `OffServerRecordWriter` from DI.
- `src/Modules/{Sessions,Keys,Identity,Admins,Directory}/Contracts/*Events.cs` -- the definitions for the replayable table: `SessionsEvents.AccessRevoked`, `KeysEvents.SigningKeyRevoked`, `IdentityEvents.UserBlocked`, `UserDeleted`, `UserErased`, `PasswordReset`, `PasswordSet`, `AdminsEvents.SessionRevoked`, `CredentialRemoved`, `RecoveryCodeUsed`, `EnrolmentUsed`, `DirectoryEvents.ClientSecretRevoked`, `ClientSecretRotated`. Operations may reference all these modules (`tests/Architecture/module-edges.txt`).
- `src/Adapters/Postgres/Migrations/Migration20261211000000CreatePasskeys.cs` -- newest migration and its pattern. New one is `20261212000000` (7.6 holds `20261213000000`).
- `src/Adapters/Postgres/Schema/TableRegistry.cs:102` -- add the table entry (Control, owner `Audit`, `TableUse.Runtime`). `tests/Isolation/CatalogueAudit.cs` compares the registry with the database, RLS off for Control.
- `tests/Isolation/MigrateCommandTests.cs:20,28,43,78` -- migration count 57 becomes 58.
- `tests/Isolation/OffServer/OffServerDoubles.cs` -- `SigningCustody` (HMAC stand-in, verifies via `OffServerRecords.VerifyAsync`) and `MemoryStore` (with `Fails`). `ObjectLockFixture.cs` -- MinIO with Object Lock, `Store()`, `VersionsAsync`, `LockAsync`, `ReadAsync`, `SendAsync(asRoot: false)`. `ObjectLockStoreTests.cs:62` -- the delete and shorter-retention attempts to repeat on a shipped record.
- `tests/Isolation/Audit/SealerTests.cs`, `AuditChains.cs` -- appending, sealing and backdating helpers, plus superuser seal statements for epoch-2 rows.
- `tests/Isolation/Jobs/WorkerStartupTests.cs` -- real `Host.Worker` process pattern (`Configured(database)`, `SealLoopStarted`). The harness bucket is `https://objects.invalid`.
- Pins to mind: a Contracts comment can't contain the whole words "commit" or "rollback" (`PersistenceRuleTests`). Only the audit catalogue may be named `*Events.cs`, so name the new table something like `ReplayableRevocations.cs`. Logging can't use a placeholder named `code`. No new route, job type, Cli command, UI export or compose change, so the route, nav, HOSTED, CanaryFlows and compose pins don't apply.
- `docs/threat-model.md:256` (T-31) and TB-6 -- record what's now built and what's left.

## Tasks & Acceptance

**Execution:**
- [x] `src/Adapters/Postgres/Migrations/Migration20261212000000ShipAuditEvidence.cs` -- create `audit_shipment (chain text PRIMARY KEY CHECK (chain = 'deployment' OR chain ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'), epoch bigint NOT NULL CHECK (epoch >= 1), seq bigint NOT NULL CHECK (seq >= 1), shipped_at timestamptz NOT NULL)` with the `gk_sealer` grants. `Down` is forward-only, like its neighbours.
- [x] `src/Adapters/Postgres/Schema/TableRegistry.cs` -- the matching entry, with a comment.
- [x] `src/Modules/Audit/Contracts/IAuditShipping.cs`, `Core/AuditShipping.cs`, `AuditContract.cs` -- `ReadUnshippedAsync(CommandContext, int maxEvents, CancellationToken)` takes the ship lock, reads the context's chain position and returns a batch: the chain name and sealed events past the position (envelope, `prev_hash`, `hash`), cut at an epoch change. `MarkShippedAsync(CommandContext, long epoch, long seq, CancellationToken)` upserts the position, monotonic. A public `AuditContract.ShippedEvent(...)` builds one event's `JsonObject`.
- [x] `src/Modules/Operations/Contracts/ReplayableRevocations.cs` -- the code-owned table (AD-17): the definitions listed in the Code Map, each with a one-line note on what a replay re-applies, plus `Contains(AuditTypeCode)`.
- [x] `src/Modules/Operations/Core/AuditShipLoop.cs`, `Contracts/IAuditShipLoop.cs`, `OperationsContract.cs` -- `CreateShipLoop(sealerDatabase, OffServerRecordWriter writer, TimeSpan interval, ILogger? logger)`. `PassAsync` and `RunAsync` work as the Boundaries say, with up to 20 batches per chain per pass. It logs "Audit ship loop started." once the role is confirmed.
- [x] `src/Gatekeep.Host.Worker/WorkerJobs.cs` -- `AuditShipService` with a 5-second interval, registered as a hosted service. Update the `UsesOffServer` comment.
- [x] `tests/Isolation/OffServer/AuditShipTests.cs` (name free, but not clashing with the existing `AuditShipTests.cs`, e.g. `AuditEvidenceShipTests.cs`) -- cover every matrix row with `MemoryStore` and `SigningCustody`. Verify each record's signature, recompute every shipped hash in C# from the record alone, and check linking across records.
- [x] Same file, against `ObjectLockFixture` -- run the real seal and ship loops together (1 s and 5 s). Append one Tenant event; within 60 seconds its record is in the bucket in compliance mode, retained at least `RetentionPeriods.LogDays - 1` days, with a verifying signature. The server credential's delete, version delete and shorter retention on that object are refused, and the version stays.
- [x] `tests/Isolation/OffServer/ReplayableRevocationTests.cs` -- every entry is a published definition, with no duplicates, and the set equals the pinned list. A shipped revocation entry has exactly the 7 members, each a UUID, a type code, a target kind, an integer or null.
- [x] `tests/Isolation/Jobs/WorkerStartupTests.cs` -- a configured Worker logs "Audit ship loop started." and keeps running.
- [x] `tests/Isolation/MigrateCommandTests.cs` -- count 58.
- [x] `docs/threat-model.md` -- T-31 and TB-6: shipping is built (name the tests). Still open: verifying against off-server heads, and retention can cut a range that hasn't shipped.

**Acceptance Criteria:**
- Given a running seal loop and ship loop against an Object Lock bucket, when a Tenant event is appended, then within 60 seconds a signed `audit_segment` record holding it arrives in compliance mode.
- Given a shipped record and the server's credential, when it tries to delete the object or a version, or shorten its retention, then the bucket refuses and the version stays.
- Given the replayable table and events with personal data in their detail, when they ship, then each revocation entry carries internal IDs only and no record byte holds the personal data.
- Given the migrated database, when the catalogue test runs, then `audit_shipment` matches the registry with only `gk_sealer` granted.

## Spec Change Log

## Review Triage Log

### 2026-12-06 — Review pass
- verdicts: 31 findings — high 0, medium 3, low 19, false 7, maybe-false 2
- findings:
  - `[low]` `[patch]` Gap: no ship test covers a retention checkpoint, so the checkpoint columns could be dropped unnoticed — added `Chain_cut_by_retention_ships_its_checkpoint_with_a_recomputable_hash`.
  - `[low]` `[reject]` Gap: the 20-records-per-chain cap is untested — exercising it needs over 10,000 sealed events for a throughput guard.
  - `[low]` `[reject]` Intent: the 60-second arrival is shown with in-process loops and a test signer, not the deployed Worker — a spawned Worker can't reach a private MinIO through EgressHttp (no relaxation outside tests, Story 1.30); the Worker test shows the loop starts in the real host.
  - `[low]` `[reject]` Intent: signing is checked with a stand-in custody — the real `dep-records` path is Story 1.30's `records test`, run in the stack check, and the Worker policy already grants sign.
  - `[false]` `[reject]` Intent: AC2 is shown on the fixture, not the deploy config — the bucket and credential are chosen at install (Story 1.30, `install.md`); the fixture's policy is the documented one, and refusals are asserted with the non-root credential.
  - `[false]` `[reject]` Intent: overwrite isn't tested — Story 1.30's `Second_write_to_the_same_key_adds_a_version_and_the_first_stays_locked` covers it, and record keys are fresh UUIDv7s.
  - `[false]` `[reject]` Intent: envelope UUIDs and times could count as personal data — AD-16 defines the envelope as internal references; personal data lives in detail tables, which are never read.
  - `[low]` `[reject]` Intent: the replayable "table" is a code list, not a stored table — AD-17 says "a code-owned table of event types".
  - `[medium]` `[defer]` Intent: retention can remove unshipped rows — recorded in `deferred` (low there: needs a 90-day outage).
  - `[false]` `[reject]` Blind: the position ignores epoch, so a later epoch restarting seq would be skipped — seq continues across epochs (Story 7.1 triage); a new epoch never restarts it.
  - `[low]` `[reject]` Blind: gaps aren't logged at ship time — each record names first_seq and links by prev_hash, so a reader sees a gap; logging adds a branch for a case only a 90-day outage or tampering reaches.
  - `[low]` `[patch]` Blind: any non-store, non-custody exception is logged as "Database" — the line now names the chain and error type only.
  - `[low]` `[reject]` Blind: a chain failing on the database logs every pass — same as the seal loop; the heartbeat story owns stalled-evidence alerts.
  - `[low]` `[reject]` Blind: the transaction stays open across the PUT — by design, so the position moves only with a 2xx, in the reading transaction (Boundaries).
  - `[maybe-false]` `[defer]` Blind: pass cost grows with Tenant count — deferred as medium (unverified); a pass-duration measurement settles it.
  - `[medium]` `[defer]` Blind: the replayable table lacks reversals, Role removals and future Passkey removals — deferred to the replay story.
  - `[medium]` `[defer]` Blind: revocation entries can't carry finer replay data — envelope-limited; deferred to Story 12.4.
  - `[low]` `[reject]` Blind: no dedupe rule for re-shipped records — Design Notes: duplicates are identical apart from `id` and `writtenAt`, and each event carries its `seq`.
  - `[low]` `[patch]` Blind: T-32 and T-33 not updated — one sentence each added.
  - `[low]` `[reject]` Blind: other untested paths (lower seq to MarkShipped, cancellation, column grants) — the monotonic upsert is shown by the concurrent-loops test, and the catalogue test pins the grants.
  - `[low]` `[reject]` Blind: READ COMMITTED isn't enforced — same contract as the sealer; a stricter level ships a range twice at worst, which is harmless.
  - `[low]` `[reject]` Blind: the chain name `deployment` is written in two modules — Operations can't reference Audit's internal `ChainLock`; the payload takes the name from Audit.
  - `[low]` `[reject]` Blind: the canary exclusion is a literal table name — one table; a registry flag adds surface.
  - `[low]` `[reject]` Blind: the Worker test sleeps 12 s and doesn't assert the failure line — the fake custody's sign answer isn't fixed, so asserting a kind would be brittle.
  - `[false]` `[reject]` Blind: spec status is stale — the workflow moves it at review.
  - `[maybe-false]` `[reject]` Edge: a purged chain resealed from seq 1 would hide rows under the old position — the purge runs only for a deleted Tenant past retention; it would be low if true, and the fix couples retention to shipping.
  - `[low]` `[reject]` Edge: a deterministic Rejected on one chain starves the rest — a bucket rejecting one 500-event record but not others isn't a known failure; Rejected is a credential or policy fault that hits every chain.
  - `[false]` `[reject]` Edge: a row CanonicalJson can't serialize stalls its chain — envelope values are UUIDs, validated type codes, kinds, integers and hex.
  - `[low]` `[reject]` Edge: server default isolation stricter than READ COMMITTED — same as the Blind isolation row.
  - `[low]` `[patch]` Edge: cancellation between the 2xx and the commit duplicates a record on every shutdown — MarkShipped and commit now take `CancellationToken.None`.
  - `[false]` `[reject]` Edge: epoch ignored in the position — same refutation as the Blind epoch row.

## Design Notes

- **Every event, not a subset.** AD-17 says "security events". Filtering by `TenantLogClass` would leave every Deployment event unshipped (Admin sign-in, recovery, bootstrap have no class), and it would add a rule to maintain. Envelopes hold internal references only, so shipping them all is a superset at no privacy cost.
- **Position table, not jobs.** A job payload holds Tenant-scoped GUIDs only, and a Deployment-wide job holds none, so per-batch ship jobs can't name a Deployment range. One control row per chain keeps it simple. It is operational bookkeeping keyed by chain name, not Tenant data.
- **Duplicates are safe.** If the transaction fails after a 2xx, the next pass ships the same range again under a new record ID. Both copies are signed and identical apart from `id` and `writtenAt`.
- **Payload shape** (`kind: audit_segment`):
  ```json
  { "chain": "0190…", "epoch": 1, "first_seq": 4, "last_seq": 5,
    "head": { "epoch": 1, "seq": 5, "hash": "ab…" },
    "events": [ { "actor_id": …, "actor_kind": "user", "epoch": 1, "id": "…", "occurred_at": "…",
                  "seq": 4, "target_id": …, "target_kind": …, "tenant_id": "…", "type_code": "…",
                  "prev_hash": "…", "hash": "…" } ],
    "revocations": [ { "event_id": "…", "epoch": 1, "seq": 5, "target_id": "…", "target_kind": "user",
                       "tenant_id": "…", "type_code": "sessions.access.revoked" } ] }
  ```
- **Latency:** sealing takes up to about 1 s, plus a 5-second ship interval and one sign and PUT, which is well inside 60 s.

## Verification

**Commands:**
- `dotnet build Gatekeep.slnx` (in a `mcr.microsoft.com/dotnet/sdk:10.0` container, since the host lacks SDK 10.0.403) -- expected: 0 warnings, 0 errors.
- Tests run in CI only (project rule): the `build` job's Architecture and Isolation suites -- expected: all pass.

## Auto Run Result

Status: done

**Summary:** `Host.Worker` now copies every sealed audit chain off the server. An Operations ship loop runs as `gk_sealer` every 5 seconds over the Deployment chain and each Tenant chain, deleted ones included. Each batch of up to 500 sealed events in one epoch becomes one signed `audit_segment` record, written through `OffServerRecordWriter` to the Object Lock bucket. The record holds the chain, range, head, every event's canonical envelope with `prev_hash` and `hash`, and an internal-ID-only entry for each event in the code-owned `ReplayableRevocations` table. The chain's position in the new control table `audit_shipment` moves only after a 2xx, in the reading transaction, under a per-chain ship lock.

**Files:**
- `src/Adapters/Postgres/Migrations/Migration20261214000000ShipAuditEvidence.cs`, `Schema/TableRegistry.cs` -- `audit_shipment` with `gk_sealer`-only grants.
- `src/Modules/Audit/Contracts/IAuditShipping.cs`, `Core/AuditShipping.cs`, `AuditContract.cs` -- read unshipped sealed rows, move the position, build a shipped event.
- `src/Modules/Operations/Contracts/ReplayableRevocations.cs`, `IAuditShipLoop.cs`, `Core/AuditShipLoop.cs`, `OperationsContract.cs` -- the revocation table and the loop.
- `src/Gatekeep.Host.Worker/WorkerJobs.cs` -- `AuditShipService` (5 s).
- `tests/Isolation/OffServer/AuditEvidenceShipTests.cs`, `ReplayableRevocationTests.cs`, `Jobs/WorkerStartupTests.cs`, `MigrateCommandTests.cs` (58), `Canary/CanaryScanTests.cs` (bookkeeping table excluded from the audit-table scan check).
- `docs/threat-model.md` -- T-31, T-32, T-33, TB-6.

**Review:** 31 findings across four layers. 4 patched, all low: a retention-checkpoint ship test, an accurate failure log line, a position commit that a shutdown can't cancel after a 2xx, and T-32/T-33 notes. 5 deferred: pass cost against Tenant count (medium, unverified), the completeness of the replayable table and reversals (medium), coarse revocation IDs (medium), verify against off-server heads (medium), and retention cutting an unshipped range (low). 22 rejected, each with its reason in the triage log.

**Follow-up review:** not recommended. Patched counts: high 0, medium 0, low 4.

**Verification:** `dotnet build Gatekeep.slnx` in `mcr.microsoft.com/dotnet/sdk:10.0.403-noble`: 0 warnings, 0 errors. CI run 47567548769 on PR #94 passed every job on the first full run: architecture (817/817), the 4 isolation shards, checks, conformance, stack and release. Every new test appears in the log, including the MinIO test of arrival within 60 seconds and refused delete and retention.

**Residual risks:** the 60-second arrival is shown with in-process loops and a stand-in signer, because a spawned Worker can't reach a private bucket through EgressHttp. The real Worker test shows only that the loop starts. Replay, verifying against off-server heads, and stopping retention from cutting unshipped rows are deferred.

**Merge note:** Story 6.2 (PR #95) merged first with `Migration20261212000000CreateRecoveryCodes`, so this story's migration was renamed to `20261214000000` (Story 7.6 holds `20261213000000`), and `MigrateCommandTests` now counts 59.
