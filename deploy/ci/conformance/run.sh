#!/bin/sh
# OpenID conformance (Story 4.14, FR-23, SM-4). Runs inside the stack container of deploy/compose.dev.yaml, never on the
# machine itself, as CI's conformance job does:
#
#   GATEKEEP_HOST_REPO=<this repository's path on the Docker host> \
#     docker compose -f deploy/compose.dev.yaml run --rm --build --entrypoint sh stack deploy/ci/conformance/run.sh
#
# It installs the production stack as deploy/ci/stack-check.sh does, with GATEKEEP_CONFORMANCE_TENANT=conformance, then
# brings up the OpenID Foundation conformance suite at release-v5.3.5 (compose.suite.yaml). It seeds the stack through its
# public surfaces only (seed.mjs: the bootstrap claim, the Admin API, then sign-up on Hosted Login), starts the browser
# agent (agent.mjs), and runs the Basic OP, Config OP and RP-Initiated Logout OP plans with the suite's own runner,
# run-test-plan.py, fetched at the same tag and checked against its digest. Every name, the Tenant's, the Admin hostname
# and the suite's, resolves to the Docker host (host-gateway) in each container, through Caddy's published 443 and
# nginx's published 8443.
#
# Results go to deploy/ci/conformance/out/: results/{basic,config,logout}/ (each plan's JSON and HTML exports), export/
# (run-test-plan.py's own), summary.md and logs/. The seed's secrets go to out/seed/, which nothing prints and CI never
# uploads; the suite's exports and log record its configuration, so the uploaded artifacts do carry the throwaway stack's
# client secrets and tokens, which die with the stack at teardown.
# It exits as run-test-plan.py does: 1 on any unexpected failure, warning or skip, an expected one that didn't happen, or
# a module that didn't finish. It always tears down, the suite, volumes and secrets included.
set -eu

[ -n "${GATEKEEP_HOST_REPO:-}" ] || { echo "conformance: set GATEKEEP_HOST_REPO." >&2; exit 2; }
[ "$(pwd)" = "$GATEKEEP_HOST_REPO" ] && [ -f deploy/compose.yaml ] \
    || { echo "conformance: run from the repository mounted at GATEKEEP_HOST_REPO." >&2; exit 2; }

ROOT="$GATEKEEP_HOST_REPO"
HERE=deploy/ci/conformance
OUT="$ROOT/$HERE/out"
export COMPOSE_PROJECT_NAME=gatekeep-conformance
export GATEKEEP_SECRETS_DIR=./secrets-conformance
SECRETS="$ROOT/deploy/secrets-conformance"

C="docker compose -f deploy/compose.yaml"
S="docker compose -p gatekeep-conformance-suite -f $HERE/compose.suite.yaml"
BUSYBOX=busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
# This container's own image: Node, and Chromium at the Playwright version the browser tests pin.
TOOLS=gatekeep/tests:local
PYTHON=python:3.13.11-alpine@sha256:2f607129b1b915a949320bf0c4831a73d1c1b1be663c2b1d8c93aa35a5f44a95
AGENT=gatekeep-conformance-agent
RUNNER=gatekeep-conformance-runner

# The suite's runner at the tag its images are, each file checked against its SHA-256.
SUITE_TAG=release-v5.3.5
SUITE_RAW="https://gitlab.com/openid/conformance-suite/-/raw/$SUITE_TAG/scripts"
RUNNER_FILES="run-test-plan.py:30bffed4f9796701eeb0d78a853010a9fdc16aad7e10a054a14f12bf19b4ef25
conformance.py:660214cc6ca9b3c09297f61908a575db7b1552e8f44eecd5740d1c27fa2cfca8
test_plan_parser.py:2b00870b2dc46f1d44d047c715c0ef6978f24ece97a4a9d3b48ceeea8d01830f"

# The names. Not .localhost, which Chromium resolves to loopback whatever --add-host says.
export GATEKEEP_TENANT_ZONE=gatekeep.test
export GATEKEEP_ADMIN_HOST=admin.gatekeep-admin.test
export GATEKEEP_HTTPS_PORT=443
export GATEKEEP_CONFORMANCE_TENANT=conformance
TENANT_HOST="$GATEKEEP_CONFORMANCE_TENANT.$GATEKEEP_TENANT_ZONE"
SUITE_HOST=suite.gatekeep.test
SUITE_URL="https://$SUITE_HOST:8443/"
NAMES="--add-host $TENANT_HOST:host-gateway --add-host $GATEKEEP_ADMIN_HOST:host-gateway --add-host $SUITE_HOST:host-gateway"

PLANS="oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]
oidcc-config-certification-test-plan
oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]"

say() { echo "conformance: $*"; }
fail() { echo "conformance: FAIL $*" >&2; $C ps -a >&2 || true; exit 1; }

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

# Every service's log, the agent's and the runner's, into out/logs/ for the job's artifact: never printed here. With
# no out/ to write to (its making failed), there is nothing to save.
save_logs() {
    mkdir -p "$OUT/logs" 2> /dev/null && [ -w "$OUT/logs" ] || return 0
    $C logs --no-color > "$OUT/logs/gatekeep.log" 2>&1 || true
    $S logs --no-color > "$OUT/logs/suite.log" 2>&1 || true
    docker logs "$AGENT" > "$OUT/logs/agent.log" 2>&1 || true
    docker logs "$RUNNER" > "$OUT/logs/runner.log" 2>&1 || true
}

teardown() {
    docker rm -f "$RUNNER" > /dev/null 2>&1 || true
    docker rm -f "$AGENT" > /dev/null 2>&1 || true
    $S down --volumes --remove-orphans > /dev/null 2>&1 || true
    $C --profile tools --profile setup down --volumes --remove-orphans > /dev/null 2>&1 || true
    # The secrets directory holds root-owned files, so a container removes it, through its parent.
    docker run --rm -v "$(dirname "$SECRETS"):/parent" "$BUSYBOX" rm -rf "/parent/$(basename "$SECRETS")" > /dev/null 2>&1 || true
}

finish() {
    status=$?
    save_logs || true
    teardown
    exit "$status"
}

teardown
# Set before out/ is made, so a failure from here on still tears down.
trap finish EXIT
docker run --rm -v "$ROOT/$HERE:/here" "$BUSYBOX" sh -c 'rm -rf /here/out && mkdir -p /here/out/ca /here/out/seed /here/out/export /here/out/results /here/out/runner/certs-keys /here/out/logs && chmod 0700 /here/out/seed' \
    || fail "couldn't make $HERE/out."

say "building images."
# One service at a time, as stack-check.sh builds them, so a small runner's memory holds.
for service in $($C --profile tools --profile setup config --services); do
    $C --profile tools --profile setup build --quiet "$service"
done

say "install, as docs/install.md has it, with GATEKEEP_CONFORMANCE_TENANT=$GATEKEEP_CONFORMANCE_TENANT."
# The alert channel and the bucket: placeholders under .invalid, as in stack-check.sh, so Host.Worker starts.
export GATEKEEP_ALERT_URL=https://alerts.invalid/gatekeep/conformance
export GATEKEEP_RECORDS_ENDPOINT=https://objects.invalid
export GATEKEEP_RECORDS_REGION=us-east-1
export GATEKEEP_RECORDS_BUCKET=gatekeep-conformance
docker run --rm -v "$(dirname "$SECRETS"):/parent" "$BUSYBOX" sh -c '
    set -eu
    dir="/parent/$1"
    mkdir -p "$dir/alerts" "$dir/records"
    chmod 0700 "$dir/alerts" "$dir/records"
    for file in alerts/token records/access-key-id records/secret-access-key; do
        head -c 24 /dev/urandom | base64 | tr -d "\n" | tr "+/" "xy" > "$dir/$file"
        chmod 0444 "$dir/$file"
    done' sh "$(basename "$SECRETS")" || fail "couldn't write the placeholder alert and bucket secrets."
$C run --rm keygen
$C run --rm backup-keygen
$C run --rm passwords
$C run --rm bootstrap-dir
$C up -d openbao
$C run --rm openbao-setup
$C run --rm cli migrate
$C up -d --wait || fail "the stack didn't come up healthy."
$C run --rm cli init > /dev/null || fail "cli init didn't exit 0."
say "the stack is up, and the bootstrap token issued."

say "Caddy's internal CA, which seed.mjs and agent.mjs trust by its keys."
ca_written() {
    docker exec "$(container caddy)" cat /data/caddy/pki/authorities/local/root.crt > "$OUT/ca/root.crt" 2> /dev/null \
        && docker exec "$(container caddy)" cat /data/caddy/pki/authorities/local/intermediate.crt > "$OUT/ca/intermediate.crt" 2> /dev/null
}
until_true 60 ca_written || fail "caddy has no internal root and intermediate certificate."

say "the conformance suite, $SUITE_TAG."
$S up -d || fail "the conformance suite didn't start."
suite_ready() {
    docker run --rm $NAMES "$TOOLS" sh -c 'curl -sk -o /dev/null -w "%{http_code}" --max-time 10 "$1api/runner/available"' sh "$SUITE_URL" \
        | grep -qx 200
}
until_true 300 suite_ready || fail "the conformance suite didn't answer at $SUITE_URL."

say "fetching run-test-plan.py at $SUITE_TAG."
echo "$RUNNER_FILES" | while IFS=: read -r file digest; do
    curl -sfL --max-time 60 -o "$OUT/runner/$file" "$SUITE_RAW/$file" || fail "couldn't fetch $file."
    echo "$digest  $OUT/runner/$file" | sha256sum -c - > /dev/null || fail "$file isn't the $SUITE_TAG file."
done

say "seeding the stack through its public surfaces."
# shellcheck disable=SC2086
docker run --rm $NAMES -v "$SECRETS/bootstrap:/bootstrap:ro" -v "$OUT:/out" "$TOOLS" node /src/$HERE/seed.mjs \
    || fail "seed.mjs didn't seed the stack."

say "starting the browser agent."
# shellcheck disable=SC2086
docker run -d --name "$AGENT" $NAMES -v "$OUT:/out" -e NODE_TLS_REJECT_UNAUTHORIZED=0 "$TOOLS" node /src/$HERE/agent.mjs > /dev/null \
    || fail "the browser agent didn't start."

say "running the plans."
# No globbing while the plan names split: their [variant=value] parts are bracket expressions.
set -f --
for plan in $PLANS; do
    set -- "$@" "$plan" /out/seed/suite-config.json
done
set +f
# Detached, so this script can watch the agent beside it: a runner left waiting on a browser that crashed would hold the
# job to its timeout. Its output, which carries no secret even with --verbose, is streamed here as it comes.
# shellcheck disable=SC2086
docker run -d --name "$RUNNER" --add-host "$SUITE_HOST:host-gateway" -v "$OUT:/out" -v "$ROOT/$HERE:/conformance:ro" -w /out/runner \
    -e CONFORMANCE_SERVER="$SUITE_URL" -e CONFORMANCE_DEV_MODE=1 -e PIP_DISABLE_PIP_VERSION_CHECK=1 "$PYTHON" sh -c '
        pip install --quiet --no-cache-dir --root-user-action=ignore httpx==0.28.1 pyparsing==3.2.3 || exit 3
        exec python run-test-plan.py --verbose --export-dir /out/export \
            --expected-failures-file /conformance/expected-failures.json \
            --expected-skips-file /conformance/expected-skips.json "$@"' sh "$@" > /dev/null \
    || fail "run-test-plan.py didn't start."
docker logs -f "$RUNNER" &
streaming=$!

# While the runner runs, the agent must too: without it no module that waits on the browser ever ends.
running() { [ "$(docker inspect --format '{{.State.Running}}' "$1" 2> /dev/null)" = true ]; }
agent_lost=
while running "$RUNNER"; do
    if ! running "$AGENT"; then
        agent_lost=1
        say "the browser agent stopped while the plans ran: stopping run-test-plan.py."
        docker stop "$RUNNER" > /dev/null 2>&1 || true
        break
    fi
    sleep 5
done
runner=$(docker wait "$RUNNER" 2> /dev/null) || runner=125
wait "$streaming" 2> /dev/null || true
echo "$runner" > "$OUT/runner.done"

[ -z "$agent_lost" ] || fail "the browser agent stopped before run-test-plan.py finished: see logs/agent.log in the conformance-logs artifact."

say "waiting for the agent's evidence."
agent_done() { ! running "$AGENT"; }
until_true 600 agent_done || say "the agent didn't finish its evidence in time."
[ -f "$OUT/summary.md" ] || say "no summary was written."

[ "$runner" -eq 0 ] || fail "run-test-plan.py exited $runner: see the results above and the artifacts."
say "passed."
