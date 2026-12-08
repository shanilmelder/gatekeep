# Backups

How a Deployment is backed up (Story 12.1, FR-4, NFR-13, AD-18). Every night, Gatekeep takes an encrypted full backup of PostgreSQL and a snapshot of OpenBao, and writes both, with a signed manifest, to the off-server bucket, where nothing on the server can delete or overwrite them for 90 days. Every command is a `docker` command, run from the repository root, with the same `GATEKEEP_SECRETS_DIR` as the install (`docs/install.md`). A Deployment installed from a signed release adds `-f deploy/compose.release.yaml --env-file deploy/release.env` after the other files in every command, as `docs/install.md` shows.

Restoring a backup is Story 12.2, and checking the manifests and their freshness is Story 12.6. Neither is built yet.

## What is backed up, and when

| What | How | Where it ends up |
| --- | --- | --- |
| PostgreSQL | pgBackRest 2.60.0 takes a full backup every day at `GATEKEEP_BACKUP_TIME` (UTC, `HH:MM`, default `02:30`), encrypted with the repository key (`aes-256-cbc`). WAL is archived to the same repository all day | `backups/<label>/pgbackrest/...`, the whole repository: that full backup and its WAL |
| OpenBao | A Raft snapshot, taken by the `backup` AppRole when the set is shipped. It is OpenBao's barrier-encrypted storage, so it opens only with the Master Key generation it was taken under | `backups/<label>/openbao.snap` |
| The manifest | A record signed with `dep-records`: the release version, the time the backup finished (`takenAt`), the time the OpenBao snapshot was taken (`snapshotTakenAt`, UTC, later than `takenAt` by the shipping delay), the Master Key generation, the pgBackRest label, WAL range and version, and every object's key, size and SHA-256 | `records/backup_manifest/<yyyy>/<MM>/<dd>/<id>.json` |

`<label>` is pgBackRest's, such as `20261206-023000F`. Each `backups/<label>/` prefix is a complete set on its own: one full backup and the WAL that makes it consistent.

**How much can be lost.** Only what is in the bucket counts. On a good night that is up to about 24 hours of PostgreSQL data plus the shipping delay (the 30-second poll and the upload). After a failed night it is a day more for each night missed, until a backup succeeds and ships: the WAL archived since the last set stays on the server and doesn't reach the bucket until the next set does. A missed scheduled backup is caught up the same day once `backup` is running again. OpenBao's snapshot is as of `snapshotTakenAt`, so it can be newer than the database by the shipping delay, longer if the bucket was down.

**Never in a backup:** the secrets directory. No set holds the Master Key, the repository key, a recovery share, an AppRole credential or a database password. The stack check searches every set for both keys.

## How it works

- **`postgres`** archives each finished WAL segment through pgBackRest into the local staging repository, the `backup-repo` volume.
- **`backup`** (no network, PostgreSQL's uid `999`) creates and checks the pgBackRest stanza `gatekeep` when it starts, and is healthy once that check passes. At the backup time it takes a full backup, keeps only that one in the staging repository, copies the repository into the `backup-outbox` volume as `<label>.partial/`, writes `set.json`, then renames it to `<label>/`. A set that isn't complete is never visible, and a failed run says one line naming the step and leaves no partial set.
- **`backup-shipper`** (uid `10007`, `egress` network only) looks at the outbox every 30 seconds. For each complete set, oldest first, it reads the Master Key generation from `master/master-key-id` (never the key), streams every file of the set into the bucket, then takes the OpenBao snapshot and streams it, each locked in compliance mode for 90 days with its `Content-MD5`, writes the manifest last, and only then renames the set to `<label>.shipped` and removes it. A `.shipped` directory is never shipped again; if removing it fails, the next pass tries again. Any failure keeps the set for the next pass, and is said once until a pass succeeds.

The server's bucket credential is the same write-only one as for every other record. pgBackRest never talks to the bucket.

## Before the first backup

The install sets all of this up (`docs/install.md`, steps 3, 4 and 6); nothing more is needed to start backing up.

1. **The bucket**, as `docs/install.md` "Off-server records" sets it up: versioning and Object Lock on, a default retention in compliance mode of at least 90 days, and a server credential that may only write. Backups use no other bucket or credential.

2. **The repository key.** `backup-keygen` writes 32 random bytes, as 64 hex characters, to `backup/repo-key` in the secrets directory, owned by PostgreSQL's uid with mode `0400`, and refuses to replace it:

   ```sh
   docker compose -f deploy/compose.yaml run --rm backup-keygen
   ```

3. **Escrow the repository key** with the Master Key, on the same two offline drives, apart from every backup, as `docs/key-custody.md` step 3 does for the Master Key. Label it `backup-repo-key-<UTC date>`. Without it, no PostgreSQL backup can be read.

4. **The `backup` AppRole.** `openbao-setup` creates it with the others, its credential owned by `backup-shipper`'s uid.

A Deployment set up before Story 12.1 has no `backup` AppRole, and `openbao-setup` runs only on a new OpenBao, so Compose refuses to start `backup-shipper` without its credential files. Adding the role to an existing Deployment is part of `gatekeep upgrade` (Story 12.6), which isn't built yet.

## Take a backup now

Before an upgrade, or to check the setup, run one now. It waits for any backup already running, and says the set's label when it is in the outbox. The shipper takes it within 30 seconds.

```sh
docker compose -f deploy/compose.yaml exec backup sh /opt/gatekeep/pgbackrest/backup.sh now
```

## Check the backups

- **The services' logs.** `backup` says one line for each backup, and `backup-shipper` one for each set it ships, naming the label, the number of files and the manifest's key. A failure is one fixed line, never a key, token or address:

  ```sh
  docker compose -f deploy/compose.yaml logs backup backup-shipper
  ```

- **pgBackRest's own view** of the staging repository: the current full backup and the archived WAL.

  ```sh
  docker compose -f deploy/compose.yaml exec backup sh /opt/gatekeep/pgbackrest/backup.sh info
  ```

- **The bucket.** In the provider's console, with the administrator's credential, not the server's: each night adds a `backups/<label>/` prefix and one `records/backup_manifest/` object, each in compliance mode until at least 90 days on. The manifest's `objects` list every object under the prefix with its SHA-256. Checking its signature is `gatekeep restore`'s job (`docs/runbooks/restore.md`) and, from Story 12.6, the freshness check's.

## Keys and retention

- **Each backup needs two keys to read**: the repository key for PostgreSQL, and the Master Key generation named in its manifest for OpenBao's snapshot. Neither is ever in the bucket.
- **Keep every repository key and Master Key generation escrowed until the last backup that needs it has expired** from the bucket: 90 days after it was written, or longer if the bucket's own retention is longer. `docs/runbooks/master-key-rotation.md` has the retirement rule for Master Key generations.
- **During a Master Key rotation**, `backup-shipper` is stopped before `prepare` and recreated after `finish`, so it reads the new generation's ID and writes no manifest in between (`docs/runbooks/master-key-rotation.md`, steps 1 and 6). Sets wait in the outbox meanwhile.

## If something fails

| What the log says | What it means | What to do |
| --- | --- | --- |
| `backup: failed at check (pgBackRest error NNN).` and `backup` restarting | The stanza check failed when it started: usually WAL archiving from `postgres` isn't working yet | Check `docker compose -f deploy/compose.yaml logs postgres` for `archive command failed`, then fix what it names. The backup key secret must exist (step 2) |
| `backup: failed at backup (pgBackRest error NNN).` | That night's backup failed. Nothing was put in the outbox | Run one now once the cause is fixed. pgBackRest's error code is in its documentation |
| `Off-server store unavailable: the backup set wasn't shipped. It will be tried again.` | The bucket didn't answer. The set stays in the outbox | Nothing, if it's brief. Check the provider and `GATEKEEP_RECORDS_ENDPOINT` otherwise |
| `Off-server store rejected a backup object: ...` | The bucket refused a write: usually the credential or its policy | Run `cli records test` (`docs/install.md`) to see the same failure |
| `OpenBao snapshot failed (...)` | OpenBao is sealed or down (`Unavailable`), or the `backup` AppRole can't log in (`LoginFailed`) or isn't allowed (`Refused`) | Check OpenBao is healthy. A missing `backup` AppRole can't be added by `openbao-setup`, which runs only on a new OpenBao (see "Before the first backup") |
| `Key custody failed (...), so the backup manifest wasn't signed` | The manifest couldn't be signed. Its objects are in the bucket, but no manifest names them yet | Fix custody; the next pass ships the set again under a new manifest |
| `Refusing to ship: ... doesn't hold a Master Key ID ...` | `master/master-key-id` is missing or malformed, or was replaced by a rotation since the shipper started | Recreate `backup-shipper` with `up -d --force-recreate backup-shipper`. If the file is missing or wrong, write it again: one line, `gatekeep-master-<N>`, where `<N>` is the generation on the current Master Key's escrow label (`master-key-gen<N>-<date>`, `docs/key-custody.md`), mode `0444`, then recreate the shipper |
| `Backup set <label> has a set.json that isn't the one backup.sh writes.` | A set in the outbox was changed by hand. It is kept and never shipped | Take a new backup now. Remove the bad set with `docker compose -f deploy/compose.yaml exec backup rm -rf /var/lib/gatekeep/backup-outbox/<label>` |

A set shipped twice, after a failure part way, only adds versions in the bucket: every object stays locked, and the manifest written last names the copy that is complete.
