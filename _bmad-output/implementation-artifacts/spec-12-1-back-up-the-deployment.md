---
title: 'Story 12.1: Back up the Deployment'
type: 'feature'
created: '2026-12-06'
status: 'in-review'
baseline_revision: '720e1f73984cb66709ad28097efec46a630fca6c'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-12-context.md'
  - '{project-root}/docs/key-custody.md'
  - '{project-root}/docs/threat-model.md'
warnings: [oversized]
deferred: []
---

<intent-contract>

## Intent

**Problem:** Nothing backs up a Deployment. PostgreSQL runs the stock image with no WAL archiving, OpenBao's Raft data is never snapshotted, and nothing leaves the server, so a dead host loses everything (FR-4, NFR-13, AR-29, AD-18).

**Approach:** Every night, pgBackRest takes an encrypted full backup into a local staging repository. WAL is archived there continuously. A finished set is copied to an outbox volume. A new `gatekeep backup-ship` service (cli image) takes an OpenBao Raft snapshot and streams every outbox file plus the snapshot into the existing Object Lock bucket, where each object is locked in COMPLIANCE mode for 90 days. It then writes one signed manifest record listing every object with its SHA-256, the release version, the timestamp and the Master Key generation. Immutability uses the Object Lock method (AD-18's choice, recorded in the threat model). The server's bucket credential stays put-only.

## Boundaries & Constraints

**Always:**
- **Images.** A new `deploy/docker/postgres.Dockerfile` is `FROM` the pinned `postgres:18.6@sha256:3a42…` with pgBackRest **2.60.0** from the image's own PGDG apt source, pinned to an exact package version. It holds no key and no config with a key. `postgres`, `postgres-passwords` and the new `backup` service use it (`gatekeep/postgres:local`). The release pipeline builds, publishes, signs and verifies it like the others (`GATEKEEP_POSTGRES_IMAGE`).
- **Repository key.** It is a new 32-byte-or-longer random secret, `secrets/backup/repo-key`, written by a setup-profile generator with the same no-overwrite, atomic, mode-0400 rules as `generate-master-key.sh`, and escrowed with the Master Key. It is a Compose secret mounted **only** into `postgres` and `backup`. pgBackRest receives it only through a `0600` config file rendered onto a tmpfs from the secret (`repo1-cipher-type=aes-256-cbc`). It is never put in an env var, an argument, an image, a volume or a log.
- **WAL archiving.** `postgres` runs with `wal_level=replica`, `archive_mode=on`, and an `archive_command` that calls a wrapper script. The wrapper renders the config if missing, then `exec`s `pgbackrest archive-push %p` into the `backup-repo` volume (`/var/lib/pgbackrest`), stanza `gatekeep`.
- **Socket.** The PostgreSQL socket moves from a tmpfs to a `postgres-socket` volume, mounted only into `postgres` and `backup`, because pgBackRest reaches a local cluster only through its socket. `backup` mounts `postgres-data` read-only at the same path and runs as `999:999`.
- **`backup` service** (`deploy/backup/backup.sh`, long-running, hardened, no network):
  - On start, it runs `stanza-create` (idempotent) and `check`.
  - Each day at `GATEKEEP_BACKUP_TIME` (UTC `HH:MM`, default `02:30`), and on `backup.sh now`, it runs a `--type=full` backup, then a local `expire` with `repo1-retention-full=1`.
  - It copies the staging repo into `backup-outbox/<label>.partial/`, writes `set.json` (label, start and stop times, WAL start and stop, pgBackRest version), and renames the directory to `<label>/`. Only complete sets are ever visible.
  - On failure it exits that run non-zero, logs one line naming the step, and keeps no partial set.
  - Shared group `4502` (setgid outbox, umask 007) lets the shipper read and delete sets.
- **`backup-shipper` service** (`gatekeep backup-ship [--once]`, cli image, own uid, group 4502, egress only, records credential, a new `backup` AppRole, and the `master_key_id` secret, never `master_key`). For each complete outbox set, oldest first:
  1. Parse the generation from `master_key_id` (`gatekeep-master-<N>`, the `generation_of` rule). If the file is missing or malformed, refuse and ship nothing.
  2. `GET sys/storage/raft/snapshot` over the OpenBao socket with the `backup` AppRole token, then stream it to `backups/<label>/openbao.snap`.
  3. Stream each file under the set to `backups/<label>/pgbackrest/<relative path>` without holding a whole file in memory, with Content-MD5, COMPLIANCE lock and retain-until +90 days, exactly as `S3ObjectLockStore` does today.
  4. Last, write the manifest through `OffServerRecordWriter`, kind `backup-manifest`. Its payload holds `version` (the entry assembly's informational version), `takenAt` (the set's stop time), `masterKeyGeneration`, `label`, `pgbackrest` (from `set.json`), and `objects` (`key`, `size`, `sha256` for every object, snapshot included).
  5. Then delete the outbox set.
  - Any failure leaves the set for the next pass and is said once, until a pass succeeds (the `audit-ship` pattern). `--once` exits non-zero on failure.
- **`backup` AppRole**, created by `setup.sh` like the others, with policy `deploy/openbao/policies/backup.hcl`. It holds exactly `sys/storage/raft/snapshot` (read, plus `sudo` only if 2.7.2 demands it, proven by test) and `transit/sign/dep-records` (update). No other policy gains any `sys/*` path.
- **Never in a backup:** the outbox and snapshot never contain `master/`, `backup/repo-key`, recovery shares, AppRole secrets or any other `secrets/` file. The stack check's key search covers the outbox for the Master Key bytes and the repository key bytes.
- Every runbook shell line starts with `docker` (DockerOnlyRuleTests).

**Never:**
- No restore, no `gatekeep restore`, no manifest reading or freshness check (Stories 12.2 and 12.6).
- No delete, overwrite or retention-shortening right for any server credential. pgBackRest never talks to the bucket itself. No new bucket or credential.
- No breach dataset in the set. No new audit event type or Security Alert for backups.
- No `sys/*` path in `cli.hcl` or any host policy. No `bao` binary in the cli image.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Nightly ship | complete outbox set, OpenBao unsealed, bucket up | every file, plus `openbao.snap`, is under `backups/<label>/` with a matching SHA-256; one signed `backup-manifest` record; outbox empty | — |
| Bucket down | store throws `OffServerStoreException` | no manifest; set kept; said once | `--once` exits non-zero |
| OpenBao sealed or refused | snapshot call fails | no object of that set marked complete; no manifest; set kept | non-zero, names the failure kind only |
| Bad generation file | `master_key_id` missing or `gk-1` | nothing shipped | non-zero, names the file |
| Partial set | `<label>.partial/` only | ignored | — |
| Server deletes or overwrites | records credential tries DELETE, or PUT of an existing `backups/` key | delete refused; re-PUT adds a version and the original stays locked and readable by the admin | — |
| No Master Key | someone holds only the bucket's objects | pgBackRest files are ciphertext (no plaintext canary); the snapshot is barrier-encrypted; no key bytes anywhere | — |

</intent-contract>

## Code Map

- `deploy/compose.yaml:104-157` -- `postgres` (stock image, `/var/run/postgresql` tmpfs at :109) and `postgres-passwords`. :159-186 `openbao` socket volume. :403-424 `openbao-audit-shipper` is the shape to copy for `backup-shipper`. :426-433 `keygen` is the shape for a `backup-keygen` setup service. :83-88 `x-records-environment`, :479-481 `master_key_id` secret, :519-532 secrets and volumes. **Mirror every change in `deploy/compose.dev.yaml`** (`ComposeConfigTests` dev-mirror :501-509).
- `deploy/compose.release.yaml:21-66` and `deploy/release/{build,publish,verify}.sh` -- add the postgres image everywhere the openbao image appears. `tests/Isolation/Stack/ReleaseConfigTests.cs` pins them.
- `deploy/openbao/setup.sh:117-136` -- AppRole loop; add `backup`. `deploy/openbao/policies/cli.hcl:156-163` -- the `dep-records` sign path to copy.
- `deploy/openbao/generate-master-key.sh` -- no-overwrite and atomic rules for the repo-key generator. `rotate-master-key.sh:42-50` `generation_of` -- the generation parse to mirror in C#.
- `src/Gatekeep.Kernel/Records/IOffServerStore.cs:9-34` -- add a streaming put (stream, length, precomputed MD5). Update every implementer and double (`tests/Isolation/OffServer/OffServerDoubles.cs`). `OffServerObjectKey` rules: keys from pgBackRest paths must pass them; refuse a set that has a path that doesn't.
- `src/Adapters/ObjectLock/S3ObjectLockStore.cs:107-199` -- SigV4, COMPLIANCE headers, `RetainUntil` :133, credential re-read :199. Streaming must keep all of that.
- `src/Gatekeep.Kernel/Records/OffServerRecordWriter.cs:184-210` -- signs and writes the manifest.
- `src/Gatekeep.Cli/AuditShipCommand.cs:182-310` -- the long-running loop, `--once`, said-once failures; copy it for `BackupShipCommand.cs`. `Program.cs:24-74` usage and switch. `OffServerSettings.cs:54` and `InitCommand.cs:209-259` -- records and custody settings from `GATEKEEP_*`.
- `src/Adapters/OpenBao/OpenBaoKeyCustody.cs:44-58` -- socket `HttpClient` and AppRole login. The snapshot call reuses this transport but isn't an `IKeyCustody` method. Put it in a small OpenBao-adapter class.
- `tests/Isolation/OffServer/ObjectLockFixture.cs:22-35` (MinIO, put-only server user, admin client) and `ObjectLockStoreTests.cs:62,118` (delete and overwrite refusals to mirror). `tests/Isolation/Custody/OpenBaoFixture.cs:180-256` -- real OpenBao 2.7.2 with Raft. `tests/Isolation/CliProcess.cs`.
- `tests/Isolation/Stack/ComposeConfigTests.cs:14` (`HardenedServices`), `:205,223,392,454-485` secret shape; `tests/Architecture/KeyCustodyRuleTests.cs:123,170`. Pins to extend: only `postgres` and `backup` get `backup_repo_key`; only `openbao` gets `master_key`; `postgres-socket` only in `postgres` and `backup`.
- `deploy/ci/stack-check.sh:108-161` (install), `:469-493` (key search with `find-key.mjs`). The bucket is `objects.invalid`, so the stack check can't ship.
- `docs/install.md:19,393`, `docs/key-custody.md:89-90`, `docs/threat-model.md:61,105,173-174,259` (T-34 "method chosen in the backup story", TB-7 "no policy names a backup path") -- all must be updated.
- `_bmad-output/implementation-artifacts/deferred-work.md:412-413` -- the escrow and "never in a backup" check this story closes (stack-check key search).

## Tasks & Acceptance

**Execution:**
- `deploy/docker/postgres.Dockerfile`, `deploy/backup/{backup.sh,archive-push.sh,render-config.sh,generate-repo-key.sh}` -- image, scheduler, WAL wrapper, tmpfs config render, key generator, as in Boundaries.
- `deploy/compose.yaml` + `deploy/compose.dev.yaml` -- custom postgres image and WAL settings, `postgres-socket`, `backup`, `backup-shipper`, `backup-keygen` (setup profile), `backup_repo_key` secret, `backup-repo` and `backup-outbox` volumes.
- `deploy/compose.release.yaml`, `deploy/release/*.sh`, `.github/workflows/*` (wherever the 12.5 signing job lists images) -- the postgres image.
- `deploy/openbao/policies/backup.hcl`, `deploy/openbao/setup.sh` -- `backup` AppRole.
- `src/Gatekeep.Kernel/Records/IOffServerStore.cs`, `src/Adapters/ObjectLock/S3ObjectLockStore.cs` -- streaming put.
- `src/Adapters/OpenBao/OpenBaoSnapshot.cs` (name free) -- snapshot to a stream over the socket.
- `src/Gatekeep.Cli/BackupShipCommand.cs`, `Program.cs` -- `backup-ship [--once]` and a usage line.
- `tests/Isolation/Backup/BackupShipTests.cs` -- MinIO plus OpenBao 2.7.2 plus a temp outbox, through `CliProcess`. Cover every matrix row except "No Master Key". Check the manifest signature, fields and generation; that object bytes match the outbox; that the snapshot is non-empty and contains neither Master Key bytes nor a known Transit plaintext; and that no output contains a key or token.
- `tests/Isolation/OffServer/ObjectLockStoreTests.cs` -- streaming-put rows (bytes, MD5, lock headers, a large file).
- `tests/Isolation/Stack/ComposeConfigTests.cs`, `ReleaseConfigTests.cs`, `tests/Architecture/KeyCustodyRuleTests.cs` -- the new services hardened, secret and socket placement, release image, no `sys/*` outside `backup.hcl`.
- `deploy/ci/stack-check.sh` -- generate the repo key at install, then `docker compose exec backup … now`. Assert that a complete outbox set appears, `pgbackrest info` reports one full backup with archived WAL, and the shipper keeps the set (bucket unreachable). Extend the key search over the outbox for both keys and a plaintext canary (a table name such as `signing_key`) that must be absent.
- `docs/runbooks/backup.md`, `docs/install.md`, `docs/key-custody.md`, `docs/threat-model.md` -- what is backed up and when, the repo-key escrow (with the Master Key, apart from backups, kept as long as any backup needing it), bucket Object Lock prerequisites (versioned, ≥30-day lock, put-only server user), how to run one now, how to check the manifest, and threat rows for the socket volume, the `backup` AppRole and T-34 closed with Object Lock.

**Acceptance Criteria:**
- Given an installed stack, when the nightly time passes or `backup.sh now` runs, then a complete encrypted pgBackRest set with its WAL appears in the outbox, and the shipper sends it, an OpenBao snapshot and one signed manifest (version, timestamp, Master Key generation) to the bucket.
- Given only the bucket's contents, when they are searched, then neither key's bytes, nor a known plaintext from the database, is found.
- Given the server's bucket credential, when it deletes or overwrites a `backups/` object within retention, then the original version stays locked and readable.

## Spec Change Log

- **Manifest kind is `backup_manifest`, not `backup-manifest`.** `OffServerRecords.IsValidKind` allows only lower-case letters, digits and `_`, and `OffServerRecordTests` pins that `te-st` is refused. Widening the kind rule for one record would change every reader's contract, so the kind follows the existing rule. Objects land at `records/backup_manifest/...`.
- **Scripts live in `/opt/gatekeep/pgbackrest/`.** pgBackRest's `check` refuses an `archive_command` that doesn't contain the word `pgbackrest` (error 068), so the wrapper's directory carries the name.
- **Snapshot policy is `read` alone.** OpenBao 2.7.2 grants `GET sys/storage/raft/snapshot` without `sudo`; `PolicyMatrixTests.Only_the_backup_role_takes_a_Raft_snapshot_and_reaches_nothing_else_under_sys` proves the `backup` role gets it and no other role does.
- **Streaming put takes a digest, not only an MD5.** SigV4 signs the payload's SHA-256, so `IOffServerStore.PutAsync(key, stream, OffServerDigest, contentType, ct)` carries length, MD5 and SHA-256, all taken in one read beforehand (`OffServerDigest.OfAsync`); `SigV4.SignHashed` signs a precomputed hash.
- **Backup tests are in process.** `BackupShipTests` calls `BackupShipCommand.ShipAsync` with the isolation tests' egress permit, as `AuditShipTests` does, because the MinIO fixture is on a private address that the real Cli's `EgressHttp` refuses. Only the settings refusal runs through `CliProcess`.
- **`backup-shipper` reads `master_key_id` as a bind-mounted secret,** so after a Master Key rotation it keeps the old file until recreated, and `finish` shreds that file, so it refuses to ship until then rather than name the wrong generation. `docs/runbooks/backup.md` says to recreate it after a rotation.
- **A Deployment set up before this story has no `backup` AppRole**, and `setup.sh` runs only on a new OpenBao, so Compose refuses `backup-shipper` there. Adding it is left to `gatekeep upgrade` (Story 12.6).

## Review Triage Log

## Design Notes

Why a local staging repo plus our own uploader instead of pgBackRest's S3 repo: pgBackRest's S3 driver would need List, Get and Delete on the bucket, and `expire` deletes. With our uploader the server keeps today's put-only credential, every object gets the COMPLIANCE lock and MD5 our adapter already proves against MinIO, and each `backups/<label>/` prefix is a self-contained full set plus its WAL. That is exactly what Story 12.2 restores. The data-loss bound is one day, within NFR-13.

Why a socket volume: pgBackRest's local mode connects only through the unix socket and reads `PGDATA` directly. Only `backup` gets both, and it has no network.

## Verification

**Commands:**
- `dotnet build Gatekeep.slnx` -- expected: builds with no warnings. CI runs the tests: don't run them locally.
- CI `build`, `stack` and `checks` jobs -- expected: green, including the stack-check backup step.
