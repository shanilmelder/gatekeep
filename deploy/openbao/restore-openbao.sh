#!/bin/sh
# The OpenBao stage of a restore (Story 12.2), run by the openbao-restore service of
# deploy/compose.restore.yaml with no network, mounting OpenBao's socket, the restore-set volume
# read-only and approle/ in the secrets directory. docs/runbooks/restore.md has the whole restore.
# OpenBao must be running in restore mode, on an empty openbao-data volume:
#
#   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml up -d openbao
#   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm openbao-restore
#
# The recovery shares are typed at its prompt, which doesn't echo them, or come on standard input
# with no terminal (-T), as the escrowed openbao-init.json or one share per line:
#
#   docker compose -f deploy/compose.yaml -f deploy/compose.restore.yaml run --rm -T openbao-restore < openbao-init.json
#
# In order:
#   1. It refuses an OpenBao that is already initialized, and a restore-set volume without exactly
#      one complete set: the one gatekeep restore fetch downloaded.
#   2. It initializes OpenBao with one throwaway recovery share, kept in memory only, so it has a
#      root token to restore with. Both die with the restore.
#   3. It restores the set's openbao.snap with bao operator raft snapshot restore -force.
#   4. It waits for the static seal to unseal the restored data. That needs the Master Key the
#      backup was taken under, in master/: if OpenBao stays sealed, it names that generation.
#   5. It takes a root token from the escrowed recovery shares, through the unauthenticated
#      generate-root endpoints that only restore mode opens, and revokes every other root token.
#   6. For each AppRole it writes the existing role ID and a fresh secret ID into
#      approle/<role>/, mode 0400 and owned by the role's container user, as setup.sh does, then
#      destroys every other secret ID of the role: those were on the lost server.
#   7. It revokes the root token, on success and on every failure after it is issued.
#
# It adds no policy, and needs none: the throwaway and the generated root tokens do everything. It
# prints labels, generations and role names only: never a share, OTP, token or ID.
#
# Settings, all optional:
#   BAO_ADDR              default unix:///run/openbao/openbao.sock
#   GATEKEEP_RESTORE_DIR  default /restore
#   GATEKEEP_APPROLE_DIR  default /secrets/approle
set -eu
set -f
umask 0077

export BAO_ADDR="${BAO_ADDR:-unix:///run/openbao/openbao.sock}"
export HOME="${HOME:-/tmp}"
unset BAO_TOKEN VAULT_TOKEN
RESTORE_DIR="${GATEKEEP_RESTORE_DIR:-/restore}"
APPROLE_DIR="${GATEKEEP_APPROLE_DIR:-/secrets/approle}"

ROLES="host-hosted host-admin host-worker cli backup"

# The container user of each role, as in setup.sh.
owner_of() {
    case "$1" in
        host-hosted) echo 10001 ;;
        host-admin) echo 10002 ;;
        host-worker) echo 10003 ;;
        cli) echo 10004 ;;
        backup) echo 10007 ;;
        *) return 1 ;;
    esac
}

say() { echo "openbao-restore: $*"; }
fail() { echo "openbao-restore: $*" >&2; exit 1; }

# The value of "field": "..." in bao's JSON output on stdin, or nothing.
field() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" | head -n 1; }
number() { sed -n "s/.*\"$1\": *\([0-9][0-9]*\).*/\1/p" | head -n 1; }

[ "$(id -u)" -eq 0 ] || fail "run as root."
command -v bao > /dev/null || fail "bao isn't on PATH."

# 1. The set, and an OpenBao that holds nothing.
SET=""
sets=0
set +f
for dir in "$RESTORE_DIR"/*; do
    [ -d "$dir" ] || continue
    name="$(basename "$dir")"
    printf '%s\n' "$name" | grep -Eqx '[0-9]{8}-[0-9]{6}F' || continue
    [ -f "$dir/manifest.json" ] && [ -f "$dir/report.json" ] || continue
    SET="$dir"
    sets=$((sets + 1))
done
set -f
[ "$sets" -eq 1 ] || fail "the restore-set volume holds $sets complete backup sets, and a restore takes exactly one: run gatekeep restore fetch first. Nothing was changed."
LABEL="$(basename "$SET")"
SNAPSHOT="$SET/openbao.snap"
[ -f "$SNAPSHOT" ] || fail "backup set $LABEL has no openbao.snap. Nothing was changed."
GENERATION="$(tr -d ' \n\r\t' < "$SET/manifest.json" | sed -n 's/.*"masterKeyGeneration":\([0-9][0-9]*\).*/\1/p')"
[ -n "$GENERATION" ] || fail "backup set $LABEL's manifest names no Master Key generation. Nothing was changed."
MASTER_KEY="gatekeep-master-$GENERATION"

# Status exits 2 while sealed, which is expected before init. Wait up to 30 seconds for an answer.
tries=0
while :; do
    STATUS="$(bao status -format=json 2> /dev/null || true)"
    case "$STATUS" in *'"initialized"'*) break ;; esac
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || break
    sleep 1
done
case "$STATUS" in
    *'"initialized": false'*) ;;
    *'"initialized": true'*) fail "OpenBao is already initialized: restore only onto an empty openbao-data volume. Nothing was changed." ;;
    *) fail "OpenBao isn't answering at $BAO_ADDR: start it with deploy/compose.restore.yaml first. Nothing was changed." ;;
esac

# The shares, before anything changes, so a mistyped or short input changes nothing. At a
# terminal the count isn't known yet, so one share per line until an empty line.
if [ -t 0 ]; then
    trap 'stty echo 2> /dev/null || true' EXIT
    trap 'stty echo 2> /dev/null || true; exit 1' INT TERM HUP
    stty -echo 2> /dev/null || fail "couldn't turn the terminal's echo off. Nothing was changed."
    INPUT=""
    i=1
    while :; do
        printf 'Recovery share %s (an empty line when done): ' "$i" >&2
        IFS= read -r line || break
        printf '\n' >&2
        [ -n "$line" ] || break
        INPUT="$INPUT$line
"
        i=$((i + 1))
    done
    unset line
    stty echo 2> /dev/null || true
    trap - EXIT INT TERM HUP
else
    INPUT="$(cat)"
fi
case "$INPUT" in
    *'"recovery_keys_b64"'*)
        SHARES="$(printf '%s\n' "$INPUT" | tr ',[]{}' '\n\n\n\n\n' | awk '
            /"recovery_keys_b64"/ { on = 1; next }
            on && /:/ { on = 0 }
            on { gsub(/[" \t\r]/, ""); if (length($0) > 0) print }')"
        ;;
    *) SHARES="$(printf '%s\n' "$INPUT" | tr -d ' \t\r' | grep -v '^$' || true)" ;;
esac
unset INPUT
count=0
for share in $SHARES; do
    case "$share" in *[!A-Za-z0-9+/=]*) fail "the input holds a line that isn't a recovery share. Nothing was changed." ;; esac
    count=$((count + 1))
done
[ "$count" -gt 0 ] || fail "no recovery share was given. Nothing was changed."

# From here on a root token or an attempt may exist: revoke and cancel on the way out.
ATTEMPT_OPEN=0
cleanup() {
    if [ -n "${BAO_TOKEN:-}" ]; then
        bao token revoke -self > /dev/null 2>&1 || echo "openbao-restore: couldn't revoke the root token. Wipe openbao-data and run this stage again." >&2
        unset BAO_TOKEN
    fi
    if [ "$ATTEMPT_OPEN" = 1 ]; then
        bao delete sys/generate-root/attempt > /dev/null 2>&1 || true
        ATTEMPT_OPEN=0
    fi
}
trap cleanup EXIT
# sh doesn't run the EXIT trap on a signal, so an interrupt cleans up and exits itself.
trap 'cleanup; exit 1' INT TERM HUP

# 2. A throwaway init, for a token to restore with.
say "initializing OpenBao with a throwaway recovery share, to restore backup set $LABEL."
INIT="$(bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json 2> /dev/null)" \
    || fail "OpenBao refused to initialize. Wipe openbao-data and run this stage again."
BAO_TOKEN="$(printf '%s\n' "$INIT" | field root_token)"
unset INIT
[ -n "$BAO_TOKEN" ] || fail "init returned no root token. Wipe openbao-data and run this stage again."
export BAO_TOKEN

tries=0
until bao status > /dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || fail "OpenBao didn't unseal after the throwaway init: check this host's master/ holds a Master Key. Wipe openbao-data and run this stage again."
    sleep 1
done

# 3. The snapshot. It replaces everything, the throwaway token included.
say "restoring the OpenBao snapshot of $LABEL."
bao operator raft snapshot restore -force "$SNAPSHOT" > /dev/null 2>&1 \
    || fail "OpenBao refused the snapshot of $LABEL. Wipe openbao-data and run this stage again."
unset BAO_TOKEN

# 4. The static seal, with the backup's Master Key.
say "waiting for the static seal to unseal the restored data with $MASTER_KEY."
tries=0
until bao status > /dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 90 ] || fail "OpenBao stays sealed: the snapshot of $LABEL needs the Master Key $MASTER_KEY. Put that key and its ID from escrow in master/, wipe openbao-data and run this stage again."
    sleep 1
done

# 5. A root token from the escrowed recovery shares.
STATUS=""
tries=0
until STATUS="$(bao read -format=json sys/generate-root/attempt 2> /dev/null)"; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || fail "OpenBao isn't in restore mode: start it with deploy/compose.restore.yaml. The snapshot is restored: start OpenBao in restore mode and wipe openbao-data before running this stage again."
    sleep 1
done
REQUIRED="$(printf '%s\n' "$STATUS" | number required)"
[ -n "$REQUIRED" ] && [ "$REQUIRED" -gt 0 ] || fail "OpenBao didn't say how many recovery shares it needs."
[ "$count" -ge "$REQUIRED" ] || fail "the restored OpenBao needs $REQUIRED recovery shares and $count were given. Wipe openbao-data and run this stage again with the escrowed shares."
case "$STATUS" in
    *'"started": true'*) bao delete sys/generate-root/attempt > /dev/null 2>&1 || fail "couldn't cancel a root generation attempt already in progress." ;;
esac

ATTEMPT_OPEN=1
ATTEMPT="$(bao write -format=json -f sys/generate-root/attempt 2> /dev/null)" || fail "couldn't start a root generation attempt."
OTP="$(printf '%s\n' "$ATTEMPT" | field otp)"
NONCE="$(printf '%s\n' "$ATTEMPT" | field nonce)"
unset ATTEMPT
[ -n "$OTP" ] && [ -n "$NONCE" ] || fail "the attempt returned no OTP or nonce."

submitted=0
ENCODED=""
for share in $SHARES; do
    [ "$submitted" -lt "$REQUIRED" ] || break
    # The share goes on bao's standard input, never in an argument.
    PROGRESS="$(printf '%s' "$share" | bao write -format=json sys/generate-root/update key=- nonce="$NONCE" 2> /dev/null)" \
        || fail "OpenBao refused a recovery share: these aren't the shares escrowed with backup set $LABEL's OpenBao."
    submitted=$((submitted + 1))
    case "$PROGRESS" in
        *'"complete": true'*)
            ENCODED="$(printf '%s\n' "$PROGRESS" | field encoded_token)"
            break
            ;;
    esac
done
unset SHARES PROGRESS share
[ -n "$ENCODED" ] || fail "$submitted recovery shares didn't complete root generation."
ATTEMPT_OPEN=0

# The encoded token is base64 without padding; the token is it XOR the OTP, byte by byte.
while [ $((${#ENCODED} % 4)) -ne 0 ]; do ENCODED="$ENCODED="; done
TOKEN="$( {
    printf '%s' "$ENCODED" | base64 -d | od -An -tu1 -v
    echo X
    printf '%s' "$OTP" | od -An -tu1 -v
} | awk '
    $1 == "X" { second = 1; next }
    { for (i = 1; i <= NF; i++) if (second) b[nb++] = $i; else a[na++] = $i }
    END {
        if (na == 0 || na != nb) exit 1
        for (i = 0; i < na; i++) printf "%c", xor(a[i], b[i])
    }')" || fail "couldn't decode the root token."
unset ENCODED OTP
[ -n "$TOKEN" ] || fail "couldn't decode the root token."
export BAO_TOKEN="$TOKEN"
unset TOKEN

# Every other root token goes: one may be in the snapshot, left by a run on the lost server.
OWN="$(bao token lookup -format=json 2> /dev/null | field accessor)"
[ -n "$OWN" ] || fail "couldn't look up the root token."
others=0
ACCESSORS="$(bao list -format=json auth/token/accessors 2> /dev/null)" || fail "couldn't list the tokens."
for accessor in $(printf '%s\n' "$ACCESSORS" | grep -o '"[A-Za-z0-9.]*"' | tr -d '"'); do
    [ "$accessor" = "$OWN" ] && continue
    if bao token lookup -format=json -accessor "$accessor" 2> /dev/null | tr -d ' \n' | grep -q '"policies":\["root"\]'; then
        bao token revoke -accessor "$accessor" > /dev/null 2>&1 || fail "couldn't revoke another root token."
        others=$((others + 1))
    fi
done
unset OWN accessor ACCESSORS
[ "$others" -eq 0 ] || echo "openbao-restore: WARNING: revoked $others other root token(s) found in the snapshot." >&2

# 6. Each AppRole's IDs, for this host.
mkdir -p "$APPROLE_DIR"
chmod 0700 "$APPROLE_DIR"
for role in $ROLES; do
    owner="$(owner_of "$role")"
    dir="$APPROLE_DIR/$role"
    mkdir -p "$dir"
    chmod 0700 "$dir"
    ROLE_ID="$(bao read -field=role_id "auth/approle/role/$role/role-id" 2> /dev/null)" \
        || fail "the restored OpenBao has no AppRole $role."
    ISSUED="$(bao write -format=json -f "auth/approle/role/$role/secret-id" 2> /dev/null)" \
        || fail "couldn't issue a secret ID for $role."
    SECRET_ID="$(printf '%s\n' "$ISSUED" | field secret_id)"
    NEW_ACCESSOR="$(printf '%s\n' "$ISSUED" | field secret_id_accessor)"
    unset ISSUED
    [ -n "$ROLE_ID" ] && [ -n "$SECRET_ID" ] && [ -n "$NEW_ACCESSOR" ] || fail "OpenBao returned no IDs for $role."

    for file in role-id secret-id; do
        rm -f "$dir/.$file.tmp"
        if [ "$file" = role-id ]; then
            printf '%s\n' "$ROLE_ID" > "$dir/.$file.tmp"
        else
            printf '%s\n' "$SECRET_ID" > "$dir/.$file.tmp"
        fi
        chmod 0400 "$dir/.$file.tmp"
        chown "$owner" "$dir/.$file.tmp"
        mv -f "$dir/.$file.tmp" "$dir/$file"
        # A Docker Desktop bind mount from Windows or macOS takes chown and chmod and ignores them.
        if [ "$(stat -c '%u %a' "$dir/$file")" != "$owner 400" ]; then
            echo "openbao-restore: WARNING: $dir/$file isn't owned by $owner with mode 0400. This file system ignores ownership and modes, so the guarantees in docs/key-custody.md hold only on a Linux host file system." >&2
        fi
    done
    unset ROLE_ID SECRET_ID

    # The lost server's secret IDs end here.
    destroyed=0
    # Only "no entries" may pass as nothing to destroy: any other list failure would leave them valid.
    if ! LISTED="$(bao list -format=json "auth/approle/role/$role/secret-id" 2> /dev/null)"; then
        WHY="$(bao list "auth/approle/role/$role/secret-id" 2>&1 || true)"
        case "$WHY" in
            *"No value found"*) LISTED="" ;;
            *) fail "couldn't list the old secret IDs of $role, so they would stay valid. Wipe openbao-data and run this stage again." ;;
        esac
        unset WHY
    fi
    for accessor in $(printf '%s\n' "$LISTED" | grep -o '"[A-Za-z0-9-]*"' | tr -d '"'); do
        [ "$accessor" = "$NEW_ACCESSOR" ] && continue
        bao write "auth/approle/role/$role/secret-id-accessor/destroy" secret_id_accessor="$accessor" > /dev/null 2>&1 \
            || fail "couldn't destroy an old secret ID of $role."
        destroyed=$((destroyed + 1))
    done
    unset LISTED NEW_ACCESSOR accessor
    say "wrote AppRole $role's IDs for uid $owner, and destroyed $destroyed old secret ID(s)."
done

# 7. The root token, revoked.
bao token revoke -self > /dev/null 2>&1 || fail "restored, but couldn't revoke the root token. Wipe openbao-data and run this stage again."
unset BAO_TOKEN
trap - EXIT INT TERM HUP

say "restored OpenBao from backup set $LABEL, unsealed with $MASTER_KEY. The root token is revoked."
say "next: restore PostgreSQL with postgres-restore. Starting the stack without deploy/compose.restore.yaml ends restore mode."
