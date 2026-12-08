# Restore onto clean hardware

How the Operator brings a Deployment back from its off-server backup onto a host with empty volumes (Story 12.2, AD-18). Every command is a `docker` command, run from the repository root, with the same `GATEKEEP_SECRETS_DIR` as the install (`docs/install.md`). Backups are `docs/runbooks/backup.md`'s; custody is `docs/key-custody.md`'s.

A restore brings back the Deployment as it was when the backup was taken. Everything that changed after it is lost: `restore fetch` prints exactly how long that window is. A restore runs only on the release that took the backup, and restores the whole Deployment, never one Tenant.

This runbook never holds a key, recovery share, token or credential, and nor may any note, ticket or chat about a restore.

Not yet part of a restore: replaying revocations shipped after the backup (Story 12.4). Until then, treat every revocation made after the backup as undone, and repeat it. A default restore already signs every User and Admin out and rotates every Signing Key (Story 12.3), so a stolen Session or refresh token from before the loss stops working either way. An access or ID token signed before the restore still verifies until it expires (15 minutes by default, at most 1 hour), because the key that signed it stays published as `previous`.

## What it does

| Stage | Service (`deploy/compose.restore.yaml`) | Result |
| --- | --- | --- |
| 1. Fetch | `restore-fetch` | Picks one backup set from the bucket, downloads it into the `restore-set` volume, checks every object's size and SHA-256 against its manifest, and prints what the restore loses |
| 2. OpenBao | `openbao-restore` | Restores the Raft snapshot into an empty OpenBao, which unseals with the escrowed Master Key, then gives each AppRole a fresh secret ID from a root token made with the escrowed recovery shares, and revokes that token |
| 3. PostgreSQL | `postgres-restore` | Restores the pgBackRest set to its consistency point, sets every role's password from this host's secret files and marks the database "restore pending" |
| 4. Finish | `restore` (`gatekeep restore`) | Verifies the manifest's signature with the restored `dep-records` key, applies the bootstrap guard, reconciles Signing Keys with key custody, ends every Session, token and Admin Session and rotates every Signing Key (unless `--planned-rollback`), raises a Security Alert, logs `deployment.restore.completed` and clears "restore pending" |

From stage 3 until stage 4 ends, Host.Hosted and Host.Admin answer every public request `503` with `Retry-After: 30` and the problem code `restore_in_progress`, and Host.Worker's loops idle. Each host's health port is unchanged. A host started early by mistake therefore serves nothing.

## Before you start

- **From escrow** (`docs/key-custody.md`), on the escrow drives:
  - the Master Key generation the backup was taken under, `master/master-key` and `master/master-key-id`. `restore fetch` names it, as `gatekeep-master-<N>`, so you can fetch first and fetch the key second;
  - the backup repository key, `backup/repo-key`;
  - the recovery shares, at least 3 of the 5 in `openbao-init.json`.
- **A restore credential** for the bucket: made in the provider's console with the administrator's credential, holding `s3:ListBucket`, `s3:ListBucketVersions`, `s3:GetObject` and `s3:GetObjectVersion` only (`docs/install.md`). The fetch reads by version, so it needs all four. The server's own records credential can't read the bucket, by design. Write it as two files, `access-key-id` and `secret-access-key`, in a directory outside the secrets directory, readable by uid `10008`, and set `GATEKEEP_RESTORE_CREDENTIAL_DIR` to that directory for every command below. Compose refuses the restore overlay without it.
- **The same release** as the backup, its images built (or loaded from the signed release), as at install:

  ```sh
  docker compose -f deploy/compose.yaml --profile tools --profile setup build
  ```

  A Deployment installed from a signed release adds `-f deploy/compose.release.yaml --env-file deploy/release.env` after the other files in every command here, as `docs/install.md` shows.

- **Volume names.** Compose names each volume `<project>_<volume>`, the project being `gatekeep` unless `COMPOSE_PROJECT_NAME` says otherwise; the commands here write it as `${COMPOSE_PROJECT_NAME:-gatekeep}`. Stop the service that holds a volume before removing it: `docker volume rm` refuses a volume a container still uses, stopped containers included, so remove those with `docker compose ... rm -sf <service>` first.
- **A clean host**: no `openbao-data`, `postgres-data`, `backup-repo` or `restore-set` volume. Put the escrowed `master/` files and `backup/repo-key` into the secrets directory with the owners and modes `docs/install.md` gives them, then make this host's own secrets. Don't run `keygen`, `backup-keygen` or `openbao-setup`: they would make a new Deployment.

  ```sh
  docker compose -f deploy/compose.yaml run --rm passwords
  docker compose -f deploy/compose.yaml run --rm bootstrap-dir
  ```

  Write the alert token (`alerts/token`) and the server's records credential (`records/access-key-id`, `records/secret-access-key`) as at install.

## Steps

1. **Fetch.** It takes the newest backup set, or the one `--label` names, or the one whose manifest record `--manifest` names exactly. It reads every manifest record and object by version: each record from its oldest version, and each object from its oldest version whose size and SHA-256 match the manifest, so versions added after the backup can't steer it. It prints every manifest record naming the chosen set, with the one it chose. Keep that list: if stage 5 refuses the manifest's signature, fetch again with another record. It refuses a set of another release, naming both versions, and keeps nothing when any object is missing or differs from the manifest. It prints the backup's time, the lost-change window, the last audit head each chain shipped since the backup, the Master Key generation the snapshot needs and the release, and saves the same as `report.json` in the set.

   ```sh
   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm restore-fetch
   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm restore-fetch restore fetch --label <label>
   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm restore-fetch restore fetch --manifest <record key>
   ```

   Then **delete the restore credential's two files**, and revoke the credential in the provider's console once the restore is done. Read the report: every change in its window is lost.

2. **OpenBao.** Start OpenBao in restore mode, then restore. The tool refuses an OpenBao that is already initialized, restores the snapshot and waits for the Master Key to unseal it. It reads the recovery shares from standard input with `-T`: either the escrowed `openbao-init.json` itself or one share per line. Without `-T` it prompts, without echo, for one share per line, ending with an empty line.

   ```sh
   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml up -d openbao
   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm -T openbao-restore < openbao-init.json
   ```

   It writes a fresh secret ID and the existing role ID for each AppRole into `approle/` in the secrets directory, destroys the old secret IDs, and revokes the root token it made, on success and on every failure.

3. **PostgreSQL.** With `postgres` stopped, restore the set. The tool refuses a `postgres-data` or `backup-repo` volume that holds anything.

   ```sh
   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm postgres-restore
   ```

4. **Start the stack.** This recreates OpenBao in base mode, which closes unauthenticated generate-root again. `gatekeep restore` refuses to clear the gate while OpenBao's socket still answers it, so don't skip this. Every host is healthy, but Hosted and Admin answer `503 restore_in_progress`.

   ```sh
   docker compose -f deploy/compose.yaml up -d --wait
   ```

5. **Finish.** `gatekeep restore` verifies the manifest's and every head record's signature with the restored `dep-records`, leaving out any head that fails, and prints the report again. It then raises the Security Alert `deployment.restore.completed`, which must be answered 2xx, logs the restore and clears "restore pending" together, and prints how long the restore took since the fetch began.

   ```sh
   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm restore
   ```

   A backup taken before bootstrap completed is refused, because whoever claims the bootstrap token first would become Deployment Owner. To restore it anyway, which raises the Security Alert `deployment.restore.incomplete_bootstrap` first:

   ```sh
   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm restore restore --allow-incomplete-bootstrap
   ```

   Before it alerts, it runs the restore steps, printing each one's name and counts, never a key ID or token:

   - **Reconcile Signing Keys.** In every live Tenant, a Signing or Management key row whose key the restored OpenBao doesn't hold is revoked (`keys.signing_key.reconciled`); a published one leaves the JWKS. If `current` was missing, `next` is promoted; if both were, a new `current` is made. Each purpose gets a new `next` if it needs one. If OpenBao refuses or can't be reached, the restore stops at this step with "restore pending" still set: fix OpenBao and run it again.
   - **End stale access.** A restore brings back every Session, refresh token and Admin Session from backup time, including any an intruder took. So in every live Tenant both purposes rotate (`current` becomes `previous` and stays in the JWKS until it retires, `next` becomes `current`, and a new `next` is made), and every Session, Token Family and token ends with reason `restore`; then every Admin Session ends. **Every User and Admin signs in again**, including you: sign in to the Admin console afresh after the restore. An access or ID token already issued keeps verifying until it expires, at most 1 hour (15 minutes by default), since its key stays published as `previous`; nothing ends it sooner.

   A planned rollback (UJ-4) keeps every Session, refresh token and Admin Session from backup time valid, rotates nothing, and logs `deployment.restore.access_kept`. Its cost: **any Session, refresh token or Admin Session stolen before the backup stays valid**. Use it only when you restore on purpose with no suspicion of compromise, such as rolling back a failed upgrade (Story 12.6); never after a suspected intrusion, a lost server you can't account for, or when unsure. A planned rollback run after a default `gatekeep restore` already ended access is refused: run it again without the flag. Both flags may be given, in either order:

   ```sh
   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm restore restore --planned-rollback
   ```

   Each step is safe to run twice: after a later failure, running `gatekeep restore` again rotates and ends nothing more.

6. **Check, then clean up.** `audit verify` is clean, and the fetched set is removed:

   ```sh
   docker compose -f deploy/compose.yaml run --rm cli audit verify
   docker volume rm "${COMPOSE_PROJECT_NAME:-gatekeep}_restore-set"
   ```

## If a stage fails

- **`restore fetch` names a setting**: the restore credential or a `GATEKEEP_RECORDS_*` setting is missing or unsafe. Nothing was read.
- **`restore fetch` says the restore directory already holds something**: a set was fetched before. Remove the `restore-set` volume (`docker volume rm "${COMPOSE_PROJECT_NAME:-gatekeep}_restore-set"`) and fetch again.
- **`restore fetch` says an object can't be listed or read**: the restore credential lacks `s3:ListBucketVersions` or `s3:GetObjectVersion`.
- **`no backup manifest for label <label>`**: no signed manifest names that label. Run without `--label` for the newest.
- **A backup object doesn't match the manifest in any version**, or is missing: the set can't be trusted, and nothing was kept. Fetch another manifest record of the set with `--manifest`, or an older set with `--label`.
- **The release differs**: run the restore with the images of the release the backup names.
- **Wiping OpenBao** (each case below that says so): stop and remove it, remove its volume, then start it in restore mode again before rerunning stage 2:

  ```sh
  docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml rm -sf openbao
  docker volume rm "${COMPOSE_PROJECT_NAME:-gatekeep}_openbao-data"
  docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml up -d openbao
  ```

- **`openbao-restore` refuses an initialized OpenBao**: wipe OpenBao and run stage 2 again.
- **`openbao-restore` says OpenBao didn't unseal**, naming `gatekeep-master-<N>`: the Master Key in `master/` isn't that generation. Put the right one in place from escrow, wipe OpenBao, and run stage 2 again.
- **`openbao-restore` refuses a share**, or too few were given: run stage 2 again with the right shares, after wiping OpenBao if the snapshot was already restored.
- **`postgres-restore` fails**: check that `backup/repo-key` is the escrowed key for this set, wipe PostgreSQL's volumes, and run stage 3 again:

  ```sh
  docker compose -f deploy/compose.yaml rm -sf postgres
  docker volume rm "${COMPOSE_PROJECT_NAME:-gatekeep}_postgres-data" "${COMPOSE_PROJECT_NAME:-gatekeep}_backup-repo"
  ```

  If other services still hold `backup-repo` (`backup`, `backup-shipper`), remove them the same way first.
- **`gatekeep restore` says no restore is pending**: stage 3 didn't run on this database, or the restore already finished.
- **`gatekeep restore` refuses the manifest's signature, or refuses at the bootstrap guard and you won't override it**: the restored data can't be used. Start over: stop the stack (`docker compose -f deploy/compose.yaml down`, without `--volumes`, which would also remove `restore-set`), remove the `openbao-data`, `postgres-data` and `backup-repo` volumes, start OpenBao in restore mode again, and run stages 2 to 5. After a signature refusal, remove `restore-set` too and fetch first with another `--manifest` from stage 1's list: the record fetched wasn't signed by the Deployment's own `dep-records`, which may mean an intruder wrote it. Investigate before trusting any set.
- **`gatekeep restore` says OpenBao still answers unauthenticated generate-root**: OpenBao is still in restore mode. Run step 4, then step 5 again.
- **`gatekeep restore` fails at the alert**: the alert channel didn't answer 2xx. Fix the channel and run stage 5 again. Each failure names its phase, and the gate stays set until a run succeeds.

## Rehearsal record

The CI `restore` job (`deploy/ci/restore/run.sh`) rehearses every stage above on each push: an install with a MinIO Object Lock bucket over TLS, a seeded stack with a canary row, a shipped backup, the stack destroyed with its volumes and secrets, then this runbook on a clean host. It checks the `503` before `gatekeep restore`, then discovery, the canary row, a backup-time client secret at `/connect/token`, the backup-time JWKS `kid`s, `audit verify`, and a total under 60 minutes.

| Date | Environment | Commit | Result |
| --- | --- | --- | --- |
