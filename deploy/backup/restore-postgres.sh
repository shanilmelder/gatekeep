#!/bin/sh
# The PostgreSQL stage of a restore (Story 12.2), run by the postgres-restore service of
# deploy/compose.restore.yaml: postgres's own uid, from the postgres image, with no network, on
# empty postgres-data and backup-repo volumes, with the restore-set volume read-only.
# docs/runbooks/restore.md has the whole restore; in short, with the postgres service stopped:
#
#   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm postgres-restore
#
# In order:
#   1. It refuses a postgres-data volume that holds a cluster, a backup-repo volume that holds
#      anything, and a restore-set volume without exactly one complete set. It touches nothing then.
#   2. It copies the set's pgBackRest repository into backup-repo, so the cluster's own archive-get
#      serves recovery from it, as archive-push will serve archiving after.
#   3. It renders pgBackRest's config with render-config.sh, from the escrowed repository key in
#      backup/repo-key, and restores the set to its consistency point:
#      pgbackrest --stanza=gatekeep --set=<label> --type=immediate --target-action=promote restore.
#   4. It starts PostgreSQL in this container, with no TCP listener and its socket on the /tmp
#      tmpfs, archiving as the postgres service does, and waits until recovery has ended.
#   5. Over that trusted socket it sets the postgres superuser's password and every gk_* role's from
#      this host's secrets (role-passwords.sh), and marks the restore pending with the set's label,
#      which keeps Host.Hosted and Host.Admin answering 503 until gatekeep restore ends.
#   6. It stops PostgreSQL cleanly.
#
# A failure after step 1 leaves the volumes half restored: remove postgres-data and backup-repo and
# run it again. It prints labels and steps only: never a password, key or row.
set -eu
umask 0077

RESTORE_DIR="${GATEKEEP_RESTORE_DIR:-/restore}"
REPO=/var/lib/pgbackrest
DATA_ROOT=/var/lib/postgresql
SOCKET=/tmp/postgresql
LOG=/tmp/postgres-restore.log
HERE=/opt/gatekeep/pgbackrest
ROLE_PASSWORDS="${GATEKEEP_ROLE_PASSWORDS:-/gatekeep/role-passwords.sh}"
SUPERUSER_PASSWORD_FILE=/run/secrets/postgres_password

say() { echo "postgres-restore: $*"; }
fail() { echo "postgres-restore: $*" >&2; exit 1; }

[ -n "${PGDATA:-}" ] || fail "PGDATA isn't set."
[ "$(id -u)" -eq 999 ] || fail "run as postgres's uid, 999."
[ -f "$ROLE_PASSWORDS" ] || fail "no $ROLE_PASSWORDS."
[ -s "$SUPERUSER_PASSWORD_FILE" ] || fail "no superuser password secret."

# 1. Empty targets, and one set.
if [ -d "$PGDATA" ] && [ -n "$(ls -A "$PGDATA")" ]; then
    fail "postgres-data already holds a cluster: restore only onto an empty postgres-data volume. Nothing was changed."
fi
[ -z "$(find "$DATA_ROOT" -maxdepth 4 -name PG_VERSION -print 2> /dev/null | head -n 1)" ] \
    || fail "postgres-data already holds a cluster: restore only onto an empty postgres-data volume. Nothing was changed."
[ -d "$REPO" ] || fail "backup-repo isn't mounted at $REPO. Nothing was changed."
[ -z "$(ls -A "$REPO")" ] \
    || fail "backup-repo already holds a repository: restore only onto an empty backup-repo volume. Nothing was changed."

SET=""
sets=0
for dir in "$RESTORE_DIR"/*; do
    [ -d "$dir" ] || continue
    name="$(basename "$dir")"
    printf '%s\n' "$name" | grep -Eqx '[0-9]{8}-[0-9]{6}F' || continue
    [ -f "$dir/manifest.json" ] && [ -f "$dir/report.json" ] || continue
    SET="$dir"
    sets=$((sets + 1))
done
[ "$sets" -eq 1 ] || fail "the restore-set volume holds $sets complete backup sets, and a restore takes exactly one: run gatekeep restore fetch first. Nothing was changed."
LABEL="$(basename "$SET")"
[ -f "$SET/pgbackrest/backup/gatekeep/backup.info" ] \
    || fail "backup set $LABEL holds no pgBackRest repository for stanza gatekeep. Nothing was changed."

# 2. The repository, as the lost server's backup-repo held it.
say "copying the pgBackRest repository of $LABEL into backup-repo."
cp -R "$SET/pgbackrest/." "$REPO/" || fail "couldn't copy the repository into backup-repo. Remove backup-repo and run this stage again."
rm -f "$REPO/set.json"

# 3. The restore, to the set's consistency point.
sh "$HERE/render-config.sh" || fail "couldn't render pgBackRest's config: check backup/repo-key holds the escrowed repository key."
pgbr() {
    pgbackrest --config=/tmp/pgbackrest/pgbackrest.conf --config-include-path=/tmp/pgbackrest/conf.d \
        --stanza=gatekeep "$@"
}
mkdir -p "$PGDATA"
chmod 0700 "$PGDATA"
say "restoring backup set $LABEL to its consistency point."
if ! out="$(pgbr --set="$LABEL" --type=immediate --target-action=promote restore 2>&1)"; then
    code="$(printf '%s\n' "$out" | sed -n 's/.*ERROR: \[\([0-9]*\)\].*/\1/p' | head -n 1)"
    fail "pgBackRest couldn't restore $LABEL${code:+ (pgBackRest error $code)}: check backup/repo-key is the escrowed repository key. Remove postgres-data and backup-repo and run this stage again."
fi
unset out

# 4. Recovery, in this container alone.
mkdir -p "$SOCKET"
chmod 0700 "$SOCKET"
stop() { pg_ctl -D "$PGDATA" -m fast -w -t 300 stop > /dev/null 2>&1 || true; }
trap stop EXIT
trap 'stop; exit 1' INT TERM HUP
say "starting PostgreSQL with no TCP listener, to replay to the consistency point."
pg_ctl -D "$PGDATA" -l "$LOG" -w -t 3600 start \
    -o "-c listen_addresses='' -c unix_socket_directories=$SOCKET -c wal_level=replica -c archive_mode=on -c archive_command='sh $HERE/archive-push.sh %p'" \
    > /dev/null || fail "PostgreSQL didn't start on the restored data. Remove postgres-data and backup-repo and run this stage again."

export PGHOST="$SOCKET" PGUSER=postgres
waited=0
until [ "$(psql --no-psqlrc -At -d postgres -c 'SELECT pg_is_in_recovery()' 2> /dev/null)" = f ]; do
    # A postmaster that died in recovery never answers: fail now, not after the hour.
    pg_ctl -D "$PGDATA" status > /dev/null 2>&1 \
        || fail "PostgreSQL stopped during recovery (see $LOG). Remove postgres-data and backup-repo and run this stage again."
    waited=$((waited + 2))
    [ "$waited" -le 3600 ] || fail "recovery didn't end within an hour. Remove postgres-data and backup-repo and run this stage again."
    sleep 2
done
say "recovery ended: the database is at backup set $LABEL's consistency point."

# 5. This host's passwords, and the restore gate.
psql --no-psqlrc --quiet -v ON_ERROR_STOP=1 -d postgres <<SQL > /dev/null || fail "couldn't set the postgres superuser's password."
\set pw \`cat $SUPERUSER_PASSWORD_FILE\`
ALTER ROLE postgres PASSWORD :'pw';
SQL
PGDATABASE=gatekeep sh "$ROLE_PASSWORDS" > /dev/null || fail "couldn't set the login roles' passwords from this host's secrets."
say "set the superuser's and every login role's password from this host's secrets."

gate="$(psql --no-psqlrc -At -v ON_ERROR_STOP=1 -v label="$LABEL" -d gatekeep <<'SQL'
UPDATE deployment_restore SET pending = true, label = :'label', pending_since = now(), finished_at = NULL WHERE id = 1;
SELECT count(*) FROM deployment_restore WHERE id = 1 AND pending AND label = :'label';
SQL
)" || fail "couldn't mark the restore pending."
[ "$(printf '%s\n' "$gate" | tail -n 1)" = 1 ] || fail "couldn't mark the restore pending."
say "marked the restore of $LABEL pending: Hosted and Admin answer 503 until gatekeep restore ends."

# 6. A clean stop, so the postgres service starts on a shut-down cluster.
trap - EXIT INT TERM HUP
pg_ctl -D "$PGDATA" -m fast -w -t 300 stop > /dev/null || fail "PostgreSQL didn't stop cleanly. Run this stage again on empty volumes."
say "restored PostgreSQL from backup set $LABEL. Next: start the stack, then run gatekeep restore."
