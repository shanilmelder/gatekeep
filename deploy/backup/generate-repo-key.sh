#!/bin/sh
# Writes the pgBackRest repository key (Story 12.1): 32 CSPRNG bytes as 64 lower-case hex
# characters, mode 0400, owned by the postgres user of the postgres image, in the secrets
# directory's backup/ subdirectory. Run once, at install, by the backup-keygen Compose service:
#
#   docker compose -f deploy/compose.yaml run --rm backup-keygen
#
# The same rules as generate-master-key.sh: the secrets directory is a bind mount of a directory
# on the Docker host, never a Docker volume, so the key is in no data volume and no backup. It
# reaches the postgres and backup services only, as the read-only Compose secret backup_repo_key.
# This prints nothing about the key, and refuses to overwrite one: every backup encrypted with a
# key needs that key to restore, so a key is never replaced in place.
#
# Usage: generate-repo-key.sh [key-file]    (default /secrets/repo-key)
#
# After it runs, follow docs/runbooks/backup.md: escrow the file offline with the Master Key,
# apart from backups, and keep it as long as any backup needing it is retained.
set -eu

KEY_FILE="${1:-/secrets/repo-key}"
KEY_DIR="$(dirname "$KEY_FILE")"
# The postgres user and group of the postgres image, which the postgres and backup services run as.
KEY_OWNER="${GATEKEEP_KEY_OWNER:-999:999}"

fail() { echo "generate-repo-key: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "run as root."

# A bind mount, so the key lands on the host's secrets directory, not in this container.
if [ ! -d "$KEY_DIR" ] || ! mountpoint -q "$KEY_DIR"; then
    fail "$KEY_DIR isn't a mounted secrets directory."
fi

# Compose makes an empty directory for a secret file that's missing at start. That isn't a key.
if [ -d "$KEY_FILE" ]; then
    rmdir "$KEY_FILE" 2> /dev/null || fail "$KEY_FILE is a directory that isn't empty."
fi

[ ! -e "$KEY_FILE" ] || fail "$KEY_FILE already exists. Backups need the key they were made with, so it is never replaced."

chmod 0700 "$KEY_DIR"
umask 0077
TMP_FILE="$(mktemp "$KEY_DIR/.repo-key.XXXXXX")"
trap 'rm -f "$TMP_FILE"' EXIT

head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n' > "$TMP_FILE"
printf '\n' >> "$TMP_FILE"

[ "$(tr -d '\n' < "$TMP_FILE" | wc -c | tr -d ' ')" -eq 64 ] || fail "couldn't read 32 random bytes."
grep -qxE '[0-9a-f]{64}' "$TMP_FILE" || fail "couldn't write the key as hex."

chown "$KEY_OWNER" "$TMP_FILE"
chmod 0400 "$TMP_FILE"
# ln refuses an existing name, so a key that appeared since the check above survives.
ln "$TMP_FILE" "$KEY_FILE" 2> /dev/null || fail "$KEY_FILE already exists. Backups need the key they were made with, so it is never replaced."
rm -f "$TMP_FILE"
trap - EXIT

# A Docker Desktop bind mount from Windows or macOS takes the calls above and ignores them.
if [ "$(stat -c '%u:%g %a' "$KEY_FILE")" != "$KEY_OWNER 400" ]; then
    echo "generate-repo-key: WARNING: $KEY_FILE isn't $KEY_OWNER 0400 after setting it. This file system ignores ownership and modes, so the guarantees in docs/runbooks/backup.md hold only on a Linux host file system." >&2
fi

echo "generate-repo-key: wrote $KEY_FILE ($KEY_OWNER 0400). Escrow it with the Master Key now: docs/runbooks/backup.md."
