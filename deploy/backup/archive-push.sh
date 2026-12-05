#!/bin/sh
# postgres's archive_command (Story 12.1): archive_command = 'sh /opt/gatekeep/pgbackrest/archive-push.sh %p'.
# Renders pgBackRest's config if it isn't there yet, then hands the WAL segment to pgBackRest,
# which encrypts it into the local staging repository on the backup-repo volume, stanza gatekeep.
# A non-zero exit leaves the segment in pg_wal, and PostgreSQL tries it again.
set -eu

[ "$#" -eq 1 ] || { echo "archive-push: usage: archive-push.sh <wal path>" >&2; exit 2; }

sh /opt/gatekeep/pgbackrest/render-config.sh
exec pgbackrest --config=/tmp/pgbackrest/pgbackrest.conf --config-include-path=/tmp/pgbackrest/conf.d \
    --stanza=gatekeep archive-push "$1"
