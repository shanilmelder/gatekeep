---
title: 'Story 12.2: Restore a Deployment onto clean hardware'
type: 'feature'
created: '2026-12-07'
status: 'in-review'
baseline_revision: 'c6ea1009b85c91a4d9bca8ed12d43fa3bd06a8a6'
review_loop_iteration: 1
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-12-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-12-1-back-up-the-deployment.md'
warnings: [oversized]
deferred: []
---

<intent-contract>

## Intent

**Problem:** Story 12.1 ships a signed backup off the server, but nothing can bring it back. A dead server is the end of the Deployment: the bucket can't be read with any credential the code knows, OpenBao and PostgreSQL have no restore path, nothing reports what a restore loses, and a half-restored Deployment would serve traffic.

**Approach:** A Docker-only restore in four ordered stages, driven by `docs/runbooks/restore.md` and a `deploy/compose.restore.yaml` overlay. (1) `gatekeep restore fetch` reads the bucket with an Operator-supplied read credential, downloads and digest-checks one backup set and reports what is lost. (2) `openbao-restore` restores the Raft snapshot and reissues each AppRole's secret ID from the escrowed recovery shares. (3) `postgres-restore` restores the pgBackRest set to its consistency point, resets every role's password to this host's secrets and marks the database "restore pending". (4) `gatekeep restore` verifies the manifest signature with the restored `dep-records` key, applies the bootstrap guard, runs the ordered restore steps (an extension point Stories 12.3 and 12.4 fill), records the restore and clears "restore pending". Host.Hosted and Host.Admin answer 503 and Host.Worker idles while the database says a restore is pending.

## Boundaries & Constraints

**Always:**
- **Docker only.** Every stage runs as `docker compose -f compose.yaml -f compose.restore.yaml run --rm <tool>`. Overlay tools carry `profiles: [restore]`, the hardening anchors repeated (they don't cross files, as in `compose.rotate.yaml`), images by `${GATEKEEP_*_IMAGE:-gatekeep/*:local}` with `pull_policy: never`, and no network except where stated.
- **Same release only.** `fetch` and `gatekeep restore` refuse a manifest whose `version` differs from the running CLI's informational version, naming both.
- **The read credential is the Operator's, for the restore only.** `restore-fetch` gets it as two Compose secrets from files under `${GATEKEEP_RESTORE_CREDENTIAL_DIR:?}` (never under `secrets/`). The server's own records credential stays upload-only and nothing else gains a read. The runbook says to delete the files after `fetch`.
- **Bucket reads:** add GET object and ListObjectsV2 (`list-type=2`, `prefix`, `continuation-token`, paged to the end) to the S3 adapter as a separate read-only interface `IOffServerReader` in `Gatekeep.Kernel/Records`, with an `S3ObjectLockReader` signed with SigV4 like the store. Query values must be pre-encoded with `SigV4.UriEncode`. Add `OffServerOperation.Get` and `OffServerOperation.List`. The same error mapping and timeout as the store. Credential values never reach a log, error or exception message.
- **Picking the set.** `fetch` lists `records/backup_manifest/`, reads each record with `OffServerRecords.TryRead`, and skips any record that doesn't parse, with a count of skipped records reported. It picks `--label <label>` if given, otherwise the newest `takenAt`. When several records name the same label, it uses the newest `writtenAt`. It refuses when no manifest matches.
- **Download.** `fetch` writes every `objects[]` entry to `/restore/<label>/` on a new `restore-set` volume, streamed to disk and never held whole in memory, keeping the key's path below `backups/<label>/`. It checks each object's size and SHA-256 against the manifest. It saves the manifest record's exact bytes as `manifest.json`. It refuses, and leaves no `<label>` directory, on a missing object, a size or digest mismatch, or a key outside `backups/<label>/`. It also refuses a `restore-set` volume that already holds anything.
- **Report.** `fetch` lists `records/audit_segment/` for every UTC day from `takenAt`'s day to today. It downloads those records into `/restore/<label>/heads/`. It prints, and saves as `report.json`:
  - the backup's `takenAt`;
  - the lost-change window, from `takenAt` to now, as both times and a duration;
  - per chain (`deployment` or Tenant ID), the highest shipped `head (epoch, seq)` and that record's `writtenAt`, or `none since the backup`;
  - the Master Key generation the snapshot needs, as `gatekeep-master-<N>`;
  - the release version.

  The report says the signatures are checked by `gatekeep restore`.
- **OpenBao restore.** In a new `restore` mode of `deploy/openbao/start-openbao.sh` (like rotation mode, which reopens unauthenticated generate-root), the `openbao-restore` tool does the following against an uninitialized OpenBao:
  1. It refuses an initialized one.
  2. It initializes with throwaway recovery shares, kept only in memory.
  3. It runs `bao operator raft snapshot restore -force /restore/<label>/openbao.snap`.
  4. It waits for the static seal to unseal OpenBao. If it doesn't, it fails naming the generation the manifest needs.
  5. It generates a root token from the escrowed recovery shares (`openbao-init.json`), read on a prompt or from stdin with `-T`, as `master-key-rotate-root` does.
  6. It writes a fresh secret ID, plus the existing role ID, for each of the five AppRoles to `secrets/approle/<role>/`, with the owners and modes `setup.sh` uses.
  7. It revokes the root token, on success and on every failure after it is issued.

  No new OpenBao policy, and no `sys/` path in any policy.
- **PostgreSQL restore.** The `postgres-restore` tool runs as uid 999, from the postgres image, with no network, against an empty `postgres-data`. It refuses a non-empty one. It copies the downloaded repository into the empty `backup-repo` volume, so the cluster's own `archive-get` serves recovery. It renders the pgBackRest config with `render-config.sh`, using the escrowed repository key, and runs `pgbackrest --stanza=gatekeep --set=<label> --type=immediate --target-action=promote restore`. It then starts PostgreSQL locally, with no TCP listener, and waits until recovery has ended. Over the trusted socket it:
  - resets the `postgres` superuser's and every `gk_*` role's password from this host's secret files, reusing `deploy/postgres/role-passwords.sh`;
  - sets `deployment_restore` to pending with the label.

  Then it stops PostgreSQL cleanly.
- **The restore gate.** A new control table `deployment_restore`, owned by Operations, holds a single row with `id = 1`, `pending boolean`, `label text NULL`, `pending_since timestamptz NULL` and `finished_at timestamptz NULL`. The migration inserts the row as not pending.
  - `SELECT` is granted to every role a host or loop reads it as: `gk_hosted`, `gk_admin`, `gk_cli`, and every role a Host.Worker loop already connects as. Read each loop's role from `WorkerJobs.cs`, and grant nothing to a role that no loop uses.
  - `UPDATE (pending, finished_at)` is granted to `gk_cli` only.
  - Nothing may insert or delete. Only the superuser sets pending.
  - Hosted and Admin answer `503` with `Retry-After: 30` and a problem body (`restore_in_progress`) to every request on their public ports while pending, rechecked at most every 5 seconds. The health port is unchanged.
  - Worker loops skip their pass while pending and log once per transition.
- **`gatekeep restore`** (`cli` image, in an overlay service `restore` with `restore-set` read-only and the `cli` service's secrets and networks) runs, in order:
  1. It refuses unless exactly one complete `/restore/<label>/` exists and `deployment_restore` is pending for that label.
  2. It checks the version.
  3. It verifies `manifest.json` with `OffServerRecords.VerifyAsync` against `dep-records`, and refuses on failure.
  4. It verifies each saved head record. It reports and skips the ones that fail, then prints the report with verified heads.
  5. It applies the bootstrap guard: if `bootstrap_state.completed_at IS NULL`, it refuses unless given `--allow-incomplete-bootstrap`, and with that flag it raises the Security Alert `deployment.restore.incomplete_bootstrap`, which must be answered 2xx.
  6. It runs the ordered `IRestoreStep` list, which is empty in this story.
  7. It raises the Security Alert `deployment.restore.completed`, which must be answered 2xx.
  8. In one transaction, it appends the Deployment Log event `deployment.restore.completed` with the label, `takenAt` and version, and clears pending with `finished_at = now()`.
  9. It prints the elapsed time since `fetch` began, taken from `report.json`.

  Its failure messages name the phase, as `RecoverAdminCommand` does.
- **Codes.** `deployment.restore.completed` becomes a catalogued `OperationsEvents` code, with `docs/audit-events.md` regenerated. Both alert codes are added to `SecurityAlert`.

**Never:**
- No restore of a different release.
- No partial or Tenant-scoped restore.
- No Signing Key reconcile, Session invalidation or `--planned-rollback`: that is Story 12.3.
- No revocation replay, signed restore record or new `epoch`: that is Story 12.4.
- No read credential under `secrets/`, in an image, in the environment as a value, or on any other service.
- No `snapshot-force` or restore capability in any OpenBao policy.
- No docker socket in any Gatekeep container.
- No change to the production `compose.yaml` services except the new `restore-set` volume declaration, if Compose needs it in the base file.
- `compose.dev.yaml` must mirror `compose.yaml` exactly.
- No local test runs: CI is the test source of truth.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Happy path | Shipped set, escrowed Master Key, repository key and recovery shares, clean host | All four stages succeed. Credentials from backup time work. Pending is cleared. | — |
| No label given | Two shipped sets | The newer `takenAt` is restored | — |
| Unknown label | `--label` matches no manifest | — | Exit 1: `no backup manifest for label <label>` |
| Tampered object | An object's bytes differ from the manifest | — | Exit 1, naming the key. No `<label>` directory is left. |
| Unparseable record | A non-canonical `backup_manifest` object | Skipped and counted in the report | — |
| Wrong release | Manifest `version` ≠ CLI version | — | `fetch` and `restore` exit 1, naming both versions |
| Bad signature | `manifest.json` fails `dep-records` verification | — | `restore` exits 1. Pending stays set. |
| Head record fails verification | One saved `audit_segment` record is bad | Reported as unverified and left out of the heads | — |
| Incomplete bootstrap | `completed_at IS NULL`, no flag | — | Exit 1, naming `--allow-incomplete-bootstrap` |
| Incomplete bootstrap, with flag | Same, with `--allow-incomplete-bootstrap` | The alert is raised. Restore completes. | Exit 1 if the alert isn't answered 2xx; pending stays set |
| Not pending | `gatekeep restore` on a live Deployment | — | Exit 1: `no restore is pending` |
| Non-empty target | `postgres-data`, `restore-set` or OpenBao already holds data | — | The tool exits 1 and touches nothing |
| Wrong Master Key | The generation doesn't match the snapshot | — | `openbao-restore` exits 1, naming `gatekeep-master-<N>`. The root token is revoked if issued. |
| Traffic while pending | Hosted or Admin request | `503` with `Retry-After` and `restore_in_progress` | — |

</intent-contract>

## Code Map

- `src/Gatekeep.Cli/BackupShipCommand.cs` -- Shapes `fetch` must read:
  - backup keys are `backups/{label}/pgbackrest/{rel}` and `backups/{label}/openbao.snap` (:102, :110, :315);
  - the label regex is at :342;
  - the manifest payload (:191-200) holds `version`, `takenAt`, `snapshotTakenAt`, `masterKeyGeneration`, `label`, `pgbackrest{label,start,stop,walStart,walStop,version}` and `objects[{key,size,sha256}]`;
  - the release version comes from :443-446; reuse it.
- `src/Gatekeep.Kernel/Records/OffServerRecordWriter.cs` -- Records live at `records/{kind}/yyyy/MM/dd/{uuidv7}.json` (:46-51). `OffServerRecords.TryRead` (:79-137) parses a record and `VerifyAsync` (:66-76) checks its signature. The key is `KeyName.ForDeployment(DeploymentKeyClass.Records)` (:23).
- `src/Gatekeep.Kernel/Records/IOffServerStore.cs` -- `OffServerObjectKey.IsValid` (:84-95). Add `IOffServerReader` beside it. `OffServerStoreException.cs:4-6` holds the `OffServerOperation` enum.
- `src/Adapters/ObjectLock/S3ObjectLockStore.cs` -- `ObjectLockOptions` (:15-97), `ObjectUri(key, query)` (:214), per-call credential file reads (:218-243), and the PUT error mapping to mirror (:140-209).
- `src/Adapters/Egress/SigV4.cs` -- `Sign` (:30) and `UriEncode` (:130). `CanonicalQuery` (:149-167) doesn't encode, so callers do.
- `src/Gatekeep.Cli/OffServerSettings.cs` -- `GATEKEEP_RECORDS_*` (:19-23, :54-92). Add `GATEKEEP_RESTORE_ACCESS_KEY_ID_FILE` and `GATEKEEP_RESTORE_SECRET_ACCESS_KEY_FILE`, and reuse the endpoint, region and bucket.
- `tests/Isolation/OffServer/ObjectLockFixture.cs` -- MinIO (Bitnami), with an upload-only server user (:89-98) and root-signed reads (:162-194). Add a read-only user with `s3:GetObject` and `s3:ListBucket` for the reader tests.
- `src/Modules/Operations/Core/AuditShipLoop.cs:198-238` -- `audit_segment` payload: `chain`, `epoch`, `first_seq`, `last_seq`, `head{epoch,seq,hash}`. Kind constant at `src/Modules/Operations/Contracts/IAuditShipLoop.cs:13`.
- `src/Gatekeep.Cli/Program.cs:24-79, 315-322` -- `Usage` text and the `args switch`; database commands use `when cliReady`. Add `restore fetch` and `restore`.
- `src/Gatekeep.Cli/RecoverAdminCommand.cs:170-221, 340-355` -- Pattern for the alert (`SecurityAlert.Raise`, must be 2xx), the Deployment Log append and the phase-aware failure.
- `src/Gatekeep.Kernel/Alerts/SecurityAlert.cs:24-59` -- Add the two alert codes with `Define`.
- `src/Modules/Operations/Contracts/OperationsEvents.cs` -- Add `deployment.restore.completed`. `tests/Isolation/Audit/DeploymentLogTests.cs:17,27-28` uses it as an uncatalogued fixture code; swap in another uncatalogued code there.
- `src/Adapters/Postgres/Migrations/` + `src/Adapters/Postgres/Schema/TableRegistry.cs` -- New migration `deployment_restore` (control, no RLS), following `Migration20261214000000ShipAuditEvidence.cs`. Add its grants to the registry so `CatalogueTests` pins them.
- `src/Modules/Admins/Core/BootstrapIssuer.cs:22,43-50` -- The `completed_at IS NOT NULL` read used for the bootstrap guard. Complete means claimed, not enrolled.
- `src/Gatekeep.Host.Hosted/Program.cs:132`, `src/Gatekeep.Host.Admin/Program.cs:35-47`, `src/Adapters/Hosting/GatekeepHosting.cs:32,145-170` -- Put the restore gate first in both public pipelines, as a shared middleware in `Adapters/Hosting`. `HealthEndpoint.cs` stays untouched.
- `src/Gatekeep.Host.Worker/WorkerJobs.cs:220-280`, `src/Modules/Operations/Core/AuditShipLoop.cs:81-122` -- The four `BackgroundService`s (JobRunner, JobSchedule, AuditSeal, AuditShip). Each checks the gate before every pass, as the role it already uses.
- `deploy/compose.rotate.yaml`, `deploy/openbao/start-openbao.sh:31-86`, `deploy/openbao/rotate-root-key.sh`, `deploy/openbao/setup.sh:121-147` -- Patterns for the overlay, the generate-root mode, the recovery-shares root token and the AppRole file layout and owners.
- `deploy/backup/render-config.sh:36-49`, `deploy/backup/backup.sh:30-31,173-187` -- Repository path `/var/lib/pgbackrest`, stanza `gatekeep`, and the copy layout (the whole repository, `latest` symlinks dropped).
- `deploy/postgres/role-passwords.sh:16-46`, `deploy/compose.yaml:117-152, 603-604` -- Role passwords from `/run/secrets/{role}_password`, the trusted socket, and the `postgres` service mounts (`postgres-data:/var/lib/postgresql`, `backup-repo:/var/lib/pgbackrest`).
- `deploy/ci/conformance/run.sh:100-145`, `deploy/ci/conformance/seed.mjs` -- Install sequence and public-surface seeding. `seed.mjs` writes client secrets to `out/seed/suite-config.json`; reuse it for the round trip.
- `tests/Isolation/Canary/CanarySurfaceTests.cs:41,87,155`, `CanaryFlows.cs` -- Pinned CLI command lists; add `restore` and `restore fetch` with canary flows.
- `tests/Isolation/Stack/ComposeConfigTests.cs:308,375,548-575`, `ReleaseConfigTests.cs:75-105` -- Overlay, secret-per-service and image pins to extend for `compose.restore.yaml`.
- `docs/install.md:398`, `docs/runbooks/backup.md:69`, `docs/key-custody.md:98`, `docs/threat-model.md` (T-33, T-34, TB-10) -- Text that promises a restore; update all of it.

## Tasks & Acceptance

**Execution:**
- `src/Gatekeep.Kernel/Records/IOffServerReader.cs`, `OffServerStoreException.cs`, `src/Adapters/ObjectLock/S3ObjectLockReader.cs` -- Add the read-only list and get interface and its S3 adapter (paged ListObjectsV2 XML, streamed GET to a destination stream) -- restore needs bucket reads the server never has.
- `src/Adapters/Postgres/Migrations/<new>CreateDeploymentRestore.cs`, `TableRegistry.cs` -- Add the table, its single row and its grants -- the gate's single source of truth.
- `src/Adapters/Hosting/RestoreGate*.cs`, both host `Program.cs` files, `WorkerJobs.cs` / loops -- Add the cached reader, the 503 middleware and the worker skip -- Tenant traffic is refused until restore ends.
- `src/Gatekeep.Cli/RestoreFetchCommand.cs`, `RestoreCommand.cs`, `RestoreReport.cs`, `IRestoreStep.cs`, `Program.cs`, `OffServerSettings.cs` -- Add both commands, the report model and the empty ordered step list -- the Operator surface, with an extension point for Stories 12.3 and 12.4.
- `src/Gatekeep.Kernel/Alerts/SecurityAlert.cs`, `src/Modules/Operations/Contracts/OperationsEvents.cs`, `docs/audit-events.md` -- Add the codes -- the restore is alerted and logged.
- `deploy/compose.restore.yaml`, `deploy/openbao/start-openbao.sh`, `deploy/openbao/restore-openbao.sh`, `deploy/backup/restore-postgres.sh`, `deploy/docker/postgres.Dockerfile` (copy the new script) -- Add the overlay, OpenBao's restore mode and both restore tools -- data restore without a docker socket.
- `deploy/release/*` and `compose.release.yaml`, only where release tooling enumerates overlays -- Ship `compose.restore.yaml` with the release as `compose.rotate.yaml` ships.
- `deploy/ci/restore/run.sh`, `deploy/ci/restore/compose.minio.yaml`, `.github/workflows/ci.yml` (new `restore` job, `timeout-minutes: 60`, invoked like `conformance`) -- Run the end-to-end round trip:
  1. Install as `conformance/run.sh` does, but with a MinIO Object Lock bucket over TLS on the egress network. The CA is trusted through a CI-only overlay that mounts it and sets `SSL_CERT_FILE` on `backup-shipper` and `restore-fetch`. The bucket has an upload-only server user and a read-only restore user.
  2. Seed with `seed.mjs`, write a canary row, run `backup now` and wait for the shipper to ship.
  3. Save the escrow files: `master/`, `secrets/backup/repo-key` and `secrets/recovery/openbao-init.json`. Tear the stack down with its volumes, and wipe every other secret.
  4. Regenerate the secrets.
  5. Run `fetch`.
  6. Run `openbao-restore`, with the recovery shares on stdin.
  7. Run `postgres-restore`.
  8. Start the stack and check that Hosted answers 503 through Caddy.
  9. Run `gatekeep restore`.
  10. Check discovery returns 200.
  11. Check the canary row is present.
  12. Check the backup-time client secret authenticates at `/connect/token`: a bogus code gets `invalid_grant`, not `invalid_client`.
  13. Check JWKS still holds the backup-time `kid`s.
  14. Check `audit verify` passes.
  15. Check the elapsed time is under 60 minutes.

  This settles 12.1's deferred end-to-end item.
- `tests/Isolation/OffServer/RestoreFetchTests.cs`, `tests/Isolation/Restore/RestoreCommandTests.cs`, `tests/Isolation/Restore/RestoreGateTests.cs`, `ObjectLockFixture.cs` -- Test every I/O-matrix row that is reachable without Docker orchestration against MinIO, the OpenBao fixture and Postgres:
  - the reader pages past 1000 keys;
  - the server credential is refused a read;
  - the gate returns 503 on both hosts and lifts within 5 seconds;
  - the worker skips its passes;
  - the grants hold.
- `tests/Isolation/Canary/*`, `tests/Isolation/Stack/ComposeConfigTests.cs`, `ReleaseConfigTests.cs`, `InstallDocTests` (if it pins headings), `DeploymentLogTests.cs` -- Update the pins for the new commands, overlay, codes and docs.
- `docs/runbooks/restore.md`, `docs/install.md`, `docs/runbooks/backup.md`, `docs/key-custody.md`, `docs/threat-model.md` -- Write the runbook (before you start: what to have from escrow; the stages; what each failure means; a rehearsal record). Remove the "no restore yet" text, and record the new read credential and the gate in the threat model (TB-10, T-34, T-33 notes).

**Acceptance Criteria:**
- Given the off-server backup, the escrowed Master Key, repository key and recovery shares, and `docs/runbooks/restore.md`, when the runbook's stages run on a host with empty volumes, then the CI `restore` job finishes under 60 minutes, and a backup-time client secret, signing keys and data all work.
- Given `gatekeep restore fetch`, when it finishes, then it has printed the backup timestamp, the lost-change window and the last shipped `seq` per chain.
- Given the restored database before `gatekeep restore` ends, when anything requests a Hosted or Admin public port, then it gets 503.
- Given a backup whose bootstrap isn't complete, when `gatekeep restore` runs without `--allow-incomplete-bootstrap`, then it refuses. With the flag, it raises the Security Alert and completes.

## Spec Change Log

- **2026-12-07, implementation.** The audit envelope holds no payload (`PersistenceRuleTests`; `AuditDetail` is personal data only), so `deployment.restore.completed` can't carry the label, `takenAt` or version as Execution step 8 says. The label stays on the `deployment_restore` row the same transaction clears, and `takenAt` and version are in `report.json` and the command's output. Known-bad state avoided: free text in the envelope.
- **2026-12-07, implementation.** OpenBao's restore mode is chosen by the environment value `GATEKEEP_OPENBAO_RESTORE=1`, which only `deploy/compose.restore.yaml` sets on `openbao`, as the rotation overlay selects rotation mode.
- **2026-12-07, implementation.** `openbao-restore` also destroys the AppRoles' old secret-ID accessors after writing the fresh ones, so a secret ID copied from the old server stops working.
- **2026-12-07, implementation.** `deploy/ci/conformance/seed.mjs` gains an environment toggle to skip its sign-up step, which needs the conformance suite, so the `restore` job can reuse it.
- **2026-12-07, implementation.** The CI bucket is its own Compose project (`deploy/ci/restore/compose.minio.yaml`: MinIO behind a Caddy TLS front that also answers the alert channel 204), so tearing the Deployment down with its volumes keeps the bucket. Its CA is Caddy's internal one, trusted through `deploy/ci/restore/compose.trust.yaml`, which sets `SSL_CERT_FILE` on more services than the two named (the overlay-only tools get it through `run -e/-v`).
- **2026-12-07, implementation.** The `restore` service gets only the secrets `gatekeep restore` reads (`gk_cli`'s password, the cli AppRole and the alert token), not every `cli` secret. The `restore-set` volume is declared in the overlay, so `compose.yaml` is unchanged.
- **2026-12-07, implementation.** The `deployment_restore` row also checks its shape: `label` must be a backup label, and pending needs a label and `pending_since`.

- **2026-12-07, review pass 1 (bad_spec, BH2).** Triggering finding: fetch reads each object's current version and the newest manifest. The server's upload-only credential can add versions and manifests, so an intruder could make every set fail its digests or steer fetch to a planted manifest while the Object-Locked originals go unread. Amended Tasks (reader and fetch):
  - The reader also lists a key's versions (`?versions&prefix=<key>`) and GETs a given `versionId`.
  - Fetch downloads, per manifest object, the oldest version whose size and SHA-256 match the manifest.
  - Fetch prints every candidate manifest record key for the chosen label, and `restore fetch --manifest <record key>` picks one exactly. Manifest records are read by their oldest version too.
  - The restore credential needs `s3:ListBucketVersions` and `s3:GetObjectVersion`, and the docs and fixture say so.
  - The runbook says that a stage-4 signature refusal means wiping the volumes and re-fetching with another `--manifest`.

  Known-bad state avoided: one intruder upload makes every backup unrestorable. KEEP: everything else in the implementation stands as written. This is a targeted re-derivation of the fetch path only, not a revert.

- **2026-12-07, review patches.**
  - The job runner rechecks the gate every 5 seconds while pending, because clearing it sends no notification.
  - `restore fetch` refuses a malformed `--label` or `--manifest` before any read.
  - The generate-root check (`OpenBaoGenerateRoot`, in the adapter) runs after the restore steps and before the completed alert.

## Review Triage Log

### 2026-12-07 — Review pass
- verdicts: 35 findings — high 1, medium 12, low 16, false 4, maybe-false 2
- findings:
  - `[low]` `[reject]` IA: four stages, not one `gatekeep restore` command — The CLI has no docker socket (Docker-only decision), so volumes can only be restored by overlay tools. The runbook is the surface, and the CI round trip runs every stage.
  - `[maybe-false]` `[defer]` IA: the hour is measured on a tiny CI dataset — Settled by a rehearsal on spare hardware with a real dataset, which the runbook's rehearsal record holds (NFR rehearsal).
  - `[maybe-false]` `[defer]` IA: no end-user or Admin credential is exercised after restore, only a client secret and the JWKS — Settled by a User password sign-in in the round trip after restore.
  - `[false]` `[reject]` IA: the report comes at fetch, not when `gatekeep restore` starts — `gatekeep restore` prints the verified report again before it does anything else.
  - `[low]` `[reject]` IA: the lost window runs to fetch time, not to the last evidence — It is a conservative upper bound, and the heads show the last shipped evidence and when it was written.
  - `[false]` `[reject]` IA: stages 1–2 aren't gated — On clean hardware no host runs, and no database exists until stage 3 marks it pending.
  - `[low]` `[reject]` IA: the bootstrap guard runs after the data is restored — Restored data serves nothing while the gate stays shut, and a refusal leaves it shut.
  - `[false]` `[reject]` IA: AD-18 steps 1–4 aren't done — The epic assigns them to Stories 12.3 and 12.4, and `IRestoreStep` is in place for them.
  - `[medium]` `[patch]` VG: the job runner, seal loop and ship loop could stop pausing with no test failing — Patch: a test that sets the gate on a real Worker and checks nothing is claimed, sealed or shipped, then that all three resume.
  - `[medium]` `[patch]` VG: no test of a failed read after the gate read pending or clear — Patch: tests that the last state holds across a failed read.
  - `[low]` `[patch]` VG: CLI routing of `--allow-incomplete-bootstrap` and `--label` is untested — Patch: CliProcess tests of both routes.
  - `[medium]` `[patch]` BH: the signature check is rooted in the Master Key, which T-34 doesn't say — Patch: the threat model states the residual risk (an intruder holding the Master Key and bucket write can build a whole set).
  - `[high]` `[bad_spec]` BH: fetch takes the newest manifest and current object versions, so an intruder's added versions or manifests make restores fail or steer them — Spec amended (Change Log, review pass 1): version-aware fetch and `--manifest`.
  - `[low]` `[patch]` BH: the runbook doesn't say a stage-4 refusal means wiping the volumes — Patch: runbook text (part of the amendment).
  - `[medium]` `[patch]` BH: an invalid key in a listing crashes fetch with an ArgumentException — Patch: the reader skips, and fetch counts, keys failing `OffServerObjectKey.IsValid`.
  - `[low]` `[reject]` BH: the audit event lacks the label and override details — The envelope has no payload by design (PersistenceRuleTests). The override raises its own Security Alert, and the label is on the gate row.
  - `[medium]` `[patch]` BH: nothing makes OpenBao leave restore mode, and T-34 overstates it — Patch: `gatekeep restore` refuses to clear the gate while unauthenticated generate-root answers on the socket, and T-34 is reworded.
  - `[medium]` `[patch]` BH: three of four Worker loops are untested while pending (shell refusal paths too) — Patch: grouped with the VG Worker finding. Shell refusal paths are part of the same entry; they are one-line guards checked by the round trip's happy path only.
  - `[medium]` `[patch]` BH: the CI job timeout of 60 minutes includes install and seeding, so the script's own limit can't fire — Patch: `timeout-minutes: 120`.
  - `[low]` `[patch]` BH: lines in ci.yml and cli.Dockerfile lost their backslash continuations — Patch: restore the line breaks.
  - `[medium]` `[patch]` BH: the CI checks set `NODE_TLS_REJECT_UNAUTHORIZED=0` though the CA is saved — Patch: use `NODE_EXTRA_CA_CERTS` with the saved CA.
  - `[low]` `[patch]` BH: runbook gaps (empty rehearsal table, hardcoded project name, stopping a service before wiping its volume) — Patch: runbook text. The rehearsal row is filled after a green round trip.
  - `[low]` `[patch]` BH: TB-10 has two Tests lists — Patch: merge them.
  - `[low]` `[reject]` BH: set detection is written three times — The drift is hypothetical, and each stage refuses an incomplete set. A shared marker adds surface for no shown harm.
  - `[low]` `[reject]` BH: the lost window is longer than what is lost; no backup-time head — Same as the IA lost-window row: a deliberate upper bound.
  - `[low]` `[patch]` ECH: Lazy caches a data-source creation exception, so the gate answers 503 until restart — Patch: `LazyThreadSafetyMode.PublicationOnly`.
  - `[low]` `[reject]` ECH: ListObjectsV2 continuation could loop forever — Needs a misbehaving S3 endpoint, and each page has a timeout. The guard adds branches for an unshown case.
  - `[medium]` `[patch]` ECH: an invalid listed key crashes fetch — Grouped with the BH invalid-key finding.
  - `[false]` `[reject]` ECH: head records saved by final segment can collide across days — The final segment is a UUIDv7 record ID, unique across days.
  - `[low]` `[reject]` ECH: a manifest object path could overwrite manifest.json, report.json or heads/ — Only a forged manifest could list one, and stage 4's signature check refuses it.
  - `[medium]` `[patch]` ECH: restore-openbao.sh `|| true` on listing secret-ID accessors can leave the old server's secret IDs valid — Patch: fail on a list error other than "no entries".
  - `[medium]` `[patch]` ECH: restore-postgres.sh waits the full hour if the postmaster dies in recovery — Patch: check `pg_ctl status` inside the wait loop.
  - `[low]` `[reject]` ECH: a failure after the completed alert doesn't say the alert was sent — It is reachable only when the gate row changes underneath, and a rerun alerting again is acceptable.
  - `[medium]` `[patch]` ECH: the gate can clear while OpenBao is still in restore mode — Grouped with the BH restore-mode finding.
  - `[low]` `[patch]` ECH: a missing backup-repo mount passes the empty check — Patch: `[ -d "$REPO" ]` first.

## Design Notes

**Why the gate lives in the database:** the restored database is the one thing every host reads, and only the restore tool, as superuser over the socket, can mark it pending. A host started early by mistake therefore still refuses traffic. A file marker would need new volume mounts on every host. Compose profiles alone don't stop a plain `up`.

**Why signatures are checked last:** `dep-records` exists only inside the snapshot, so `fetch` can check digests but not signatures. Doing it this way is still sound. A forged snapshot can't be built without the Master Key, because the snapshot is barrier-encrypted. So the restored `dep-records` key is the original's, and `gatekeep restore` refuses before pending clears if the manifest's signature fails.

**Why `--type=immediate`:** it restores exactly the manifest's consistency point, so the reported lost-change window starts at `takenAt` precisely. Replaying later WAL would move that point by an amount nothing can report.

## Verification

**Commands:**
- Push and read CI (never run tests locally). Expected: `build`, `architecture`, `isolation 1–4`, `checks`, `stack`, `conformance`, `restore` and `release` all succeed.
