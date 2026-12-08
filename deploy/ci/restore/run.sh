#!/bin/sh
# The restore round trip (Story 12.2): back a Deployment up off the server, lose the server, and restore it onto clean
# volumes by docs/runbooks/restore.md. Runs inside the stack container of deploy/compose.dev.yaml, never on the machine
# itself, as CI's restore job does:
#
#   GATEKEEP_HOST_REPO=<this repository's path on the Docker host> \
#     docker compose -f deploy/compose.dev.yaml run --rm --build --entrypoint sh stack deploy/ci/restore/run.sh
#
# 1. It installs the production stack as deploy/ci/conformance/run.sh does, with the bucket and the alert channel of
#    compose.minio.yaml: MinIO with an Object Lock bucket, behind Caddy over TLS from Caddy's own CA, on an egress network
#    of a public-range subnet that EgressHttp lets through. compose.trust.yaml makes that CA the only one the egress
#    services trust. The bucket has an upload-only server user and a read-only restore user.
# 2. It seeds the stack through its public surfaces with conformance/seed.mjs (no sign-up: there is no suite to return
#    to), writes a canary row, takes a backup with backup now and waits until backup-shipper has shipped it.
# 3. It saves the escrow, master/, backup/repo-key and recovery/openbao-init.json, then tears the Deployment down with
#    its volumes and wipes every secret. The bucket and the alert channel stay up, as they would off the server.
# 4. It regenerates this host's secrets, and puts the escrowed Master Key and repository key back.
# 5-7. It runs restore-fetch, openbao-restore with the recovery shares on standard input, and postgres-restore.
# 8. It starts the stack, and checks Hosted answers 503 restore_in_progress through Caddy.
# 9. It runs gatekeep restore.
# 10-13. It checks discovery answers 200, the backup-time client secret authenticates at the token endpoint, the JWKS
#    still holds the backup-time key IDs and one the restore made (check.mjs), every live Tenant has both key purposes
#    rotated by the restore (Story 12.3), the canary row is there, and audit verify passes.
# 14. It checks the restore, from the fetch to the end of gatekeep restore, took under 60 minutes.
#
# Every service's log goes to deploy/ci/restore/out/logs/, never printed. The escrow, the credentials and the seed's
# client secrets stay under out/, which CI never uploads but for logs/. It always tears down: both projects, their
# volumes, the egress network and the secrets.
set -eu

[ -n "${GATEKEEP_HOST_REPO:-}" ] || { echo "restore: set GATEKEEP_HOST_REPO." >&2; exit 2; }
[ "$(pwd)" = "$GATEKEEP_HOST_REPO" ] && [ -f deploy/compose.yaml ] \
    || { echo "restore: run from the repository mounted at GATEKEEP_HOST_REPO." >&2; exit 2; }

ROOT="$GATEKEEP_HOST_REPO"
HERE=deploy/ci/restore
OUT="$ROOT/$HERE/out"
export COMPOSE_PROJECT_NAME=gatekeep-restore
export GATEKEEP_SECRETS_DIR=./secrets-restore
SECRETS="$ROOT/deploy/secrets-restore"
export GATEKEEP_RESTORE_CREDENTIAL_DIR="$OUT/restore-credential"

NETWORK=gatekeep-restore-egress
SUBNET=11.200.0.0/24
C="docker compose -f deploy/compose.yaml -f $HERE/compose.trust.yaml"
R="$C -f deploy/compose.restore.yaml"
O="docker compose -p gatekeep-restore-objects -f $HERE/compose.minio.yaml"
# compose.minio.yaml requires the root credential, which teardown has none of before it is made.
: "${GATEKEEP_RESTORE_MINIO_ROOT_USER:=unset}" "${GATEKEEP_RESTORE_MINIO_ROOT_PASSWORD:=unset}"
export GATEKEEP_RESTORE_MINIO_ROOT_USER GATEKEEP_RESTORE_MINIO_ROOT_PASSWORD
# restore-fetch and restore exist only in the restore overlay, so they get the CI CA on the command line.
TRUST="-e SSL_CERT_FILE=/run/gatekeep-ci-trust/ca.crt -v $OUT/trust/root.crt:/run/gatekeep-ci-trust/ca.crt:ro"
BUSYBOX=busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
# This container's own image: Node, and Chromium at the Playwright version the browser tests pin.
TOOLS=gatekeep/tests:local
BUCKET=gatekeep-restore
LIMIT_SECONDS=3600

export GATEKEEP_TENANT_ZONE=gatekeep.test
export GATEKEEP_ADMIN_HOST=admin.gatekeep-admin.test
export GATEKEEP_HTTPS_PORT=443
export GATEKEEP_CONFORMANCE_TENANT=conformance
TENANT_HOST="$GATEKEEP_CONFORMANCE_TENANT.$GATEKEEP_TENANT_ZONE"
NAMES="--add-host $TENANT_HOST:host-gateway --add-host $GATEKEEP_ADMIN_HOST:host-gateway"
export GATEKEEP_ALERT_URL=https://alerts.gatekeep-restore.test/hook
export GATEKEEP_RECORDS_ENDPOINT=https://objects.gatekeep-restore.test
export GATEKEEP_RECORDS_REGION=us-east-1
export GATEKEEP_RECORDS_BUCKET="$BUCKET"

say() { echo "restore: $*"; }
fail() { echo "restore: FAIL $*" >&2; $C ps -a >&2 || true; exit 1; }

container() { $C ps -aq "$1"; }

# Polls "$@" every 2 seconds until it succeeds, for at most $1 seconds.
until_true() {
    limit="$1"
    shift
    waited=0
    until "$@"; do
        waited=$((waited + 2))
        [ "$waited" -le "$limit" ] || return 1
        sleep 2
    done
}

# A file of random lower-case hex, 2 x $2 characters, readable by every uid: CI's throwaway credentials.
random_file() {
    docker run --rm -v "$OUT:/out" "$BUSYBOX" sh -c \
        'head -c "$2" /dev/urandom | od -An -tx1 | tr -d " \n" > "/out/$1" && chmod 0444 "/out/$1"' sh "$1" "$2"
}

check() {
    # shellcheck disable=SC2086
    docker run --rm $NAMES -v "$OUT:/out" -e NODE_EXTRA_CA_CERTS=/out/ca/root.crt "$TOOLS" node "/src/$HERE/check.mjs" "$1"
}

save_logs() {
    mkdir -p "$OUT/logs" 2> /dev/null && [ -w "$OUT/logs" ] || return 0
    $C logs --no-color > "$OUT/logs/gatekeep.log" 2>&1 || true
    $O logs --no-color > "$OUT/logs/objects.log" 2>&1 || true
}

teardown() {
    $R --profile tools --profile setup --profile restore down --volumes --remove-orphans > /dev/null 2>&1 || true
    $O down --volumes --remove-orphans > /dev/null 2>&1 || true
    docker network rm "$NETWORK" > /dev/null 2>&1 || true
    # Root-owned files, so a container removes them, through their parents.
    docker run --rm -v "$(dirname "$SECRETS"):/parent" "$BUSYBOX" rm -rf "/parent/$(basename "$SECRETS")" > /dev/null 2>&1 || true
    docker run --rm -v "$ROOT/$HERE:/here" "$BUSYBOX" sh -c 'rm -rf /here/out/escrow /here/out/minio /here/out/restore-credential /here/out/seed' > /dev/null 2>&1 || true
}

finish() {
    status=$?
    save_logs || true
    teardown
    exit "$status"
}

# Writes this host's alert token, and the server user's credential as the bucket's, into the secrets directory.
write_offserver_secrets() {
    docker run --rm -v "$(dirname "$SECRETS"):/parent" -v "$OUT/minio:/minio:ro" "$BUSYBOX" sh -c '
        set -eu
        dir="/parent/$1"
        mkdir -p "$dir/alerts" "$dir/records"
        chmod 0700 "$dir/alerts" "$dir/records"
        head -c 24 /dev/urandom | base64 | tr -d "\n" | tr "+/" "xy" > "$dir/alerts/token"
        cp /minio/server-key-id "$dir/records/access-key-id"
        cp /minio/server-secret "$dir/records/secret-access-key"
        chmod 0444 "$dir/alerts/token" "$dir/records/access-key-id" "$dir/records/secret-access-key"' sh "$(basename "$SECRETS")"
}

teardown
trap finish EXIT
docker run --rm -v "$ROOT/$HERE:/here" "$BUSYBOX" sh -c '
    rm -rf /here/out
    mkdir -p /here/out/ca /here/out/trust /here/out/seed /here/out/escrow /here/out/minio /here/out/restore-credential /here/out/logs
    chmod 0700 /here/out/seed /here/out/escrow' \
    || fail "couldn't make $HERE/out."

say "building images."
for service in $($C --profile tools --profile setup config --services); do
    $C --profile tools --profile setup build --quiet "$service"
done

say "the bucket and the alert channel, behind TLS on $SUBNET."
docker network create --subnet "$SUBNET" "$NETWORK" > /dev/null || fail "couldn't make the $NETWORK network."
random_file root-user 8
random_file root-password 16
random_file server-key-id 8
random_file server-secret 16
random_file reader-key-id 8
random_file reader-secret 16
GATEKEEP_RESTORE_MINIO_ROOT_USER="minio$(cat "$OUT/root-user")"
GATEKEEP_RESTORE_MINIO_ROOT_PASSWORD="$(cat "$OUT/root-password")"
export GATEKEEP_RESTORE_MINIO_ROOT_USER GATEKEEP_RESTORE_MINIO_ROOT_PASSWORD
docker run --rm -v "$OUT:/out" "$BUSYBOX" sh -c 'mv /out/server-key-id /out/server-secret /out/reader-key-id /out/reader-secret /out/minio/ && rm -f /out/root-user /out/root-password'
$O up -d || fail "the bucket didn't start."
minio_ready() { $O exec -T minio mc ready local > /dev/null 2>&1; }
until_true 120 minio_ready || fail "MinIO didn't become ready."
mc() { $O exec -T minio mc "$@" > /dev/null; }
printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectRetention"],"Resource":["arn:aws:s3:::%s/*"]}]}' "$BUCKET" \
    | $O exec -T minio sh -c 'cat > /tmp/server.json'
printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectVersion"],"Resource":["arn:aws:s3:::%s/*"]},{"Effect":"Allow","Action":["s3:ListBucket","s3:ListBucketVersions"],"Resource":["arn:aws:s3:::%s"]}]}' "$BUCKET" "$BUCKET" \
    | $O exec -T minio sh -c 'cat > /tmp/reader.json'
mc mb --with-lock "local/$BUCKET" || fail "couldn't make the bucket."
mc retention set --default GOVERNANCE 1d "local/$BUCKET" || fail "couldn't set the bucket's retention."
mc admin policy create local gatekeep-server /tmp/server.json || fail "couldn't make the server policy."
mc admin policy create local gatekeep-restore /tmp/reader.json || fail "couldn't make the restore policy."
mc admin user add local "$(cat "$OUT/minio/server-key-id")" "$(cat "$OUT/minio/server-secret")" || fail "couldn't add the server user."
mc admin policy attach local gatekeep-server --user "$(cat "$OUT/minio/server-key-id")" || fail "couldn't attach the server policy."
mc admin user add local "$(cat "$OUT/minio/reader-key-id")" "$(cat "$OUT/minio/reader-secret")" || fail "couldn't add the restore user."
mc admin policy attach local gatekeep-restore --user "$(cat "$OUT/minio/reader-key-id")" || fail "couldn't attach the restore policy."
front_ca() {
    $O exec -T front cat /data/caddy/pki/authorities/local/root.crt > "$OUT/trust/root.crt" 2> /dev/null \
        && [ -s "$OUT/trust/root.crt" ]
}
until_true 60 front_ca || fail "the bucket's TLS front has no root certificate."
chmod 0444 "$OUT/trust/root.crt"

say "install, as docs/install.md has it."
write_offserver_secrets || fail "couldn't write the alert and bucket secrets."
$C run --rm keygen
$C run --rm backup-keygen
$C run --rm passwords
$C run --rm bootstrap-dir
$C up -d openbao
$C run --rm openbao-setup
$C run --rm cli migrate
$C up -d --wait || fail "the stack didn't come up healthy."
$C run --rm cli init > /dev/null || fail "cli init didn't exit 0."
$C run --rm cli records test || fail "cli records test didn't reach the bucket over TLS."
say "the stack is up, and its bucket reachable."

ca_written() {
    docker exec "$(container caddy)" cat /data/caddy/pki/authorities/local/root.crt > "$OUT/ca/root.crt" 2> /dev/null \
        && docker exec "$(container caddy)" cat /data/caddy/pki/authorities/local/intermediate.crt > "$OUT/ca/intermediate.crt" 2> /dev/null
}
until_true 60 ca_written || fail "caddy has no internal root and intermediate certificate."

say "seeding the stack through its public surfaces."
# shellcheck disable=SC2086
docker run --rm $NAMES -v "$SECRETS/bootstrap:/bootstrap:ro" -v "$OUT:/out" -e GATEKEEP_SEED_SKIP_SIGNUP=1 "$TOOLS" \
    node "/src/deploy/ci/conformance/seed.mjs" || fail "seed.mjs didn't seed the stack."
check before || fail "the seeded stack doesn't answer as it should before the backup."

say "a canary row, then a backup."
CANARY="canary-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
$C exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 -q \
    -c "CREATE TABLE restore_canary (value text NOT NULL)" -c "INSERT INTO restore_canary VALUES ('$CANARY')" \
    || fail "couldn't write the canary row."
$C exec -T backup sh /opt/gatekeep/pgbackrest/backup.sh now || fail "backup now failed."
shipped() { $O exec -T minio mc ls --recursive "local/$BUCKET/records/backup_manifest/" 2> /dev/null | grep -q '\.json$'; }
until_true 600 shipped || fail "backup-shipper didn't ship the backup set within 10 minutes."
say "the backup set and its signed manifest are in the bucket."

say "losing the server: the escrow is saved, then the stack, its volumes and every secret are gone."
docker run --rm -v "$SECRETS:/secrets:ro" -v "$OUT/escrow:/escrow" "$BUSYBOX" sh -c '
    set -eu
    cp -a /secrets/master /escrow/master
    mkdir -p /escrow/backup /escrow/recovery
    cp -a /secrets/backup/repo-key /escrow/backup/repo-key
    cp -a /secrets/recovery/openbao-init.json /escrow/recovery/openbao-init.json' \
    || fail "couldn't save the escrow."
$C --profile tools --profile setup down --volumes --remove-orphans > /dev/null 2>&1 || fail "couldn't tear the stack down."
docker run --rm -v "$(dirname "$SECRETS"):/parent" "$BUSYBOX" rm -rf "/parent/$(basename "$SECRETS")" \
    || fail "couldn't wipe the secrets."

say "a clean host: this host's secrets regenerated, the escrowed Master Key and repository key in place."
docker run --rm -v "$(dirname "$SECRETS"):/parent" -v "$OUT/escrow:/escrow:ro" "$BUSYBOX" sh -c '
    set -eu
    dir="/parent/$1"
    mkdir -p "$dir"
    cp -a /escrow/master "$dir/master"
    cp -a /escrow/backup "$dir/backup"' sh "$(basename "$SECRETS")" \
    || fail "couldn't put the escrowed keys in place."
$C run --rm passwords
$C run --rm bootstrap-dir
write_offserver_secrets || fail "couldn't write the alert and bucket secrets."
docker run --rm -v "$OUT/minio:/minio:ro" -v "$OUT/restore-credential:/credential" "$BUSYBOX" sh -c '
    set -eu
    cp /minio/reader-key-id /credential/access-key-id
    cp /minio/reader-secret /credential/secret-access-key
    chmod 0444 /credential/access-key-id /credential/secret-access-key' \
    || fail "couldn't write the restore credential."

started="$(date +%s)"
say "stage 1: gatekeep restore fetch."
# Into a file, then printed: sh has no pipefail to keep the tool's exit status through tee.
# shellcheck disable=SC2086
$R run --rm $TRUST restore-fetch > "$OUT/logs/fetch.txt" 2>&1 || { cat "$OUT/logs/fetch.txt"; fail "restore-fetch failed."; }
cat "$OUT/logs/fetch.txt"
grep -q '^Lost-change window: ' "$OUT/logs/fetch.txt" || fail "restore-fetch printed no lost-change window."
grep -q '^Backup taken at ' "$OUT/logs/fetch.txt" || fail "restore-fetch printed no backup time."
grep -q '^  deployment: ' "$OUT/logs/fetch.txt" || fail "restore-fetch printed no line for the Deployment chain."
# The runbook has the Operator delete the credential now.
docker run --rm -v "$OUT/restore-credential:/credential" "$BUSYBOX" sh -c 'rm -f /credential/*'

say "stage 2: openbao-restore, with the recovery shares on standard input."
$R up -d openbao || fail "OpenBao didn't start in restore mode."
docker run --rm -v "$OUT/escrow:/escrow:ro" "$BUSYBOX" cat /escrow/recovery/openbao-init.json \
    | $R run --rm -T openbao-restore || fail "openbao-restore failed."

say "stage 3: postgres-restore."
$R run --rm postgres-restore || fail "postgres-restore failed."

say "the stack, started on the restored volumes: Hosted must refuse traffic until gatekeep restore ends."
$C up -d --wait || fail "the restored stack didn't come up healthy."
# The restored stack's caddy-data is new, and so is its internal CA: the checks trust that one.
until_true 60 ca_written || fail "the restored caddy has no internal root and intermediate certificate."
check gated || fail "Hosted didn't answer 503 restore_in_progress while the restore was pending."

say "stage 4: gatekeep restore."
# shellcheck disable=SC2086
$R run --rm $TRUST restore > "$OUT/logs/restore.txt" 2>&1 || { cat "$OUT/logs/restore.txt"; fail "gatekeep restore failed."; }
cat "$OUT/logs/restore.txt"
finished="$(date +%s)"
grep -q '^The restore took ' "$OUT/logs/restore.txt" || fail "gatekeep restore printed no elapsed time."

say "the restored Deployment."
# The gate is read again at most every 5 seconds.
lifted() { check after > /dev/null 2>&1; }
until_true 30 lifted || true
check after || fail "the restored Deployment doesn't answer as it did at the backup."
grep -q '^Signing Key rotation: Tenants: [0-9,]*, keys rotated: [0-9,]*' "$OUT/logs/restore.txt" || fail "gatekeep restore printed no rotation count."
grep -q '^Access ended: Sessions: [0-9,]*' "$OUT/logs/restore.txt" || fail "gatekeep restore printed no count of ended access."
# Story 12.3: the restore's own rerun marker. The gate keeps pending_since once cleared, and each purpose the
# restore rotated has a previous key rotated since then, signing and management alike.
unrotated="$($C exec -T postgres psql -U postgres -d gatekeep -v ON_ERROR_STOP=1 -At -c "
    SELECT count(*) FROM tenant t, deployment_restore r
    WHERE r.id = 1 AND t.status IN ('creating', 'active') AND (
        SELECT count(DISTINCT k.purpose) FROM signing_key k
        WHERE k.tenant_id = t.id AND k.state = 'previous' AND k.rotated_at >= r.pending_since) < 2" 2>&1)" ||
    fail "couldn't read the restore's key rotation: $unrotated"
[ "$unrotated" = "0" ] || fail "$unrotated live Tenant(s) have a key purpose the restore didn't rotate."
say "every live Tenant's Signing and Management keys were rotated, and the backup-time keys are still published."
canary="$($C exec -T postgres psql -U postgres -d postgres -At -c "SELECT value FROM restore_canary" 2> /dev/null)" || canary=""
[ "$canary" = "$CANARY" ] || fail "the canary row isn't in the restored database."
say "the canary row is there."
$C run --rm cli audit verify || fail "audit verify failed on the restored Deployment."
# shellcheck disable=SC2086
if output="$($R run --rm $TRUST restore 2>&1)"; then
    fail "a second gatekeep restore exited 0."
fi
echo "$output" | grep -q 'no restore is pending' || fail "a second gatekeep restore didn't say no restore is pending."

elapsed=$((finished - started))
[ "$elapsed" -lt "$LIMIT_SECONDS" ] || fail "the restore took ${elapsed}s, over the 60-minute limit."
say "passed: restored in ${elapsed}s, from the fetch to the end of gatekeep restore."
