# PostgreSQL 18.6 with pgBackRest 2.60.0, for the postgres, postgres-passwords and backup Compose
# services and the backup-keygen setup tool (Story 12.1). Base image pinned by digest; pgBackRest
# comes from the image's own PGDG apt source, pinned to an exact package version.
#
# It adds only pgBackRest, the backup and restore scripts (restore-postgres.sh, Story 12.2) and three directories whose ownership the named
# volumes copy on first use: the staging repository (/var/lib/pgbackrest, postgres's alone) and the
# outbox (/var/lib/gatekeep/backup-outbox, setgid group 4502, which the backup shipper reads and
# empties through). No key and no config holding one is ever in this image: the repository key
# arrives at runtime as the Compose secret backup_repo_key, and render-config.sh writes pgBackRest's
# config from it onto the /tmp tmpfs.

FROM postgres:18.6@sha256:3a4264520e121176619f54ff867d12774bc81e95e7b84db58d63bccdb6144b81

RUN apt-get update \
    && apt-get install -y --no-install-recommends pgbackrest=2.60.0-1.pgdg13+1 \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/pgbackrest.conf /etc/pgbackrest/pgbackrest.conf \
    && mkdir -p /var/lib/pgbackrest /var/lib/gatekeep/backup-outbox /opt/gatekeep/pgbackrest \
    && chown postgres:postgres /var/lib/pgbackrest \
    && chmod 0750 /var/lib/pgbackrest \
    && chown postgres:4502 /var/lib/gatekeep/backup-outbox \
    && chmod 2770 /var/lib/gatekeep/backup-outbox

COPY deploy/backup/backup.sh deploy/backup/archive-push.sh deploy/backup/render-config.sh \
    deploy/backup/generate-repo-key.sh deploy/backup/restore-postgres.sh /opt/gatekeep/pgbackrest/
