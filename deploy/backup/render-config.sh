#!/bin/sh
# Renders pgBackRest's config (Story 12.1) onto this container's /tmp tmpfs, once: archive-push.sh
# (postgres's archive_command) and backup.sh run it before every pgBackRest call, and it does
# nothing when the config is already there.
#
# The repository key reaches pgBackRest only here: read from the Compose secret backup_repo_key and
# written, by the shell's own printf, into a 0600 file in a 0700 directory on the tmpfs. It is never
# in an environment variable, an argument, an image, a volume or a log, and nothing here prints it.
#
# The repository is local, the backup-repo volume at /var/lib/pgbackrest, encrypted with
# aes-256-cbc. pgBackRest never talks to the bucket: backup-shipper copies finished sets there.
set -eu

KEY_FILE="${GATEKEEP_BACKUP_KEY_FILE:-/run/secrets/backup_repo_key}"
DIR=/tmp/pgbackrest
CONF="$DIR/pgbackrest.conf"

[ -s "$CONF" ] && exit 0

fail() { echo "backup-config: $*" >&2; exit 1; }

[ -f "$KEY_FILE" ] || fail "the repository key $KEY_FILE is missing. Write it with backup-keygen (docs/runbooks/backup.md)."
key="$(cat "$KEY_FILE")" || fail "can't read the repository key $KEY_FILE."
[ "${#key}" -ge 32 ] || fail "the repository key $KEY_FILE is shorter than 32 characters."
case "$key" in
    *[!0-9A-Za-z+/=_-]*) fail "the repository key $KEY_FILE holds characters other than letters, digits and + / = _ -." ;;
esac
[ -n "${PGDATA:-}" ] || fail "PGDATA isn't set."

umask 0077
mkdir -p "$DIR/conf.d" "$DIR/lock"
chmod 0700 "$DIR"
TMP="$(mktemp "$DIR/.pgbackrest.conf.XXXXXX")"
trap 'rm -f "$TMP"' EXIT
{
    printf '[global]\n'
    printf 'repo1-path=/var/lib/pgbackrest\n'
    printf 'repo1-cipher-type=aes-256-cbc\n'
    printf 'repo1-cipher-pass=%s\n' "$key"
    printf 'repo1-retention-full=1\n'
    printf 'start-fast=y\n'
    printf 'log-level-console=warn\n'
    printf 'log-level-stderr=off\n'
    printf 'log-level-file=off\n'
    printf 'lock-path=%s\n' "$DIR/lock"
    printf '\n[gatekeep]\n'
    printf 'pg1-path=%s\n' "$PGDATA"
    printf 'pg1-socket-path=/var/run/postgresql\n'
    printf 'pg1-user=postgres\n'
} > "$TMP"
chmod 0600 "$TMP"
mv "$TMP" "$CONF"
trap - EXIT
