#!/bin/sh
# The backup Compose service (Story 12.1): encrypted pgBackRest backups of PostgreSQL into the local
# staging repository, each finished set copied to the outbox for backup-shipper to take off the
# server. docs/runbooks/backup.md has the whole procedure.
#
#   backup.sh [run]           The service's command. Creates the stanza (idempotent) and checks
#                             it, then runs a full backup every day at GATEKEEP_BACKUP_TIME, in
#                             UTC (HH:MM, default 02:30), until stopped.
#   backup.sh now             One full backup now, from inside the running service:
#                               docker compose -f deploy/compose.yaml exec backup sh /opt/gatekeep/pgbackrest/backup.sh now
#   backup.sh info [args...]  pgBackRest's info for the stanza, such as --output=json.
#
# Each backup is --type=full, then a local expire with repo1-retention-full=1, so the staging
# repository holds one full backup and the WAL from its start on. That whole repository is copied
# into <outbox>/<label>.partial/, set.json is written beside it (label, start and stop times, WAL
# start and stop, pgBackRest version), and the directory is renamed to <label>/: only complete
# sets are ever visible. The outbox is setgid group 4502, and everything in a set is group
# read-write (umask 007), so backup-shipper can read and delete it.
#
# A failed backup exits non-zero, says one line naming the step (with pgBackRest's error code,
# never its message), and leaves no partial set. The repository key never reaches this script's
# output: only render-config.sh reads it.
set -eu
umask 007

HERE="$(cd "$(dirname "$0")" && pwd)"
OUTBOX="${GATEKEEP_BACKUP_OUTBOX:-/var/lib/gatekeep/backup-outbox}"
REPO=/var/lib/pgbackrest
STANZA=gatekeep
AT="${GATEKEEP_BACKUP_TIME:-02:30}"
OUTBOX_GROUP=4502
LOCK=/tmp/gatekeep-backup.lock
# Written once the stanza is checked: the service's healthcheck, and what `now` waits for.
READY=/tmp/gatekeep-backup-ready

say() { echo "backup: $*"; }
failed() { echo "backup: failed at $*" >&2; }

pgbr() {
    pgbackrest --config=/tmp/pgbackrest/pgbackrest.conf --config-include-path=/tmp/pgbackrest/conf.d \
        --stanza="$STANZA" "$@"
}

# Runs "$@" with its output held in $out. On failure says one line naming the step, with
# pgBackRest's error code when it printed one, and returns 1.
step() {
    name="$1"
    shift
    if out="$("$@" 2>&1)"; then
        return 0
    fi
    code="$(printf '%s\n' "$out" | sed -n 's/.*ERROR: \[\([0-9]*\)\].*/\1/p' | head -n 1)"
    failed "$name${code:+ (pgBackRest error $code)}."
    return 1
}

prepare() {
    case "$AT" in
        [01][0-9]:[0-5][0-9] | 2[0-3]:[0-5][0-9]) ;;
        *) echo "backup: refusing to start: GATEKEEP_BACKUP_TIME must be HH:MM in UTC, from 00:00 to 23:59." >&2; exit 1 ;;
    esac
    [ -d "$OUTBOX" ] && [ -w "$OUTBOX" ] || { failed "outbox: $OUTBOX isn't a writable directory."; exit 1; }
    # The volume copies the image's owner and mode on first use; this keeps them if it didn't.
    chgrp "$OUTBOX_GROUP" "$OUTBOX" 2> /dev/null || true
    chmod 2770 "$OUTBOX" 2> /dev/null || true
    # A set a crash left half copied is never shipped: only <label>/ is.
    rm -rf "$OUTBOX"/*.partial
    step config sh "$HERE/render-config.sh" || exit 1
    step stanza-create pgbr stanza-create || exit 1
    step check pgbr check || exit 1
    : > "$READY"
    say "ready: a full backup runs every day at $AT UTC."
}

# One full backup into the outbox. $1 is "scheduled", which skips a run while another is going,
# or "now", which waits for the service to be ready and for any run to finish.
run_backup() (
    if [ "$1" = now ]; then
        waited=0
        until [ -e "$READY" ]; do
            [ "$waited" -lt 300 ] || { failed "ready: the backup service hasn't checked the stanza."; exit 1; }
            sleep 2
            waited=$((waited + 2))
        done
        waited=0
        until mkdir "$LOCK" 2> /dev/null; do
            [ "$waited" -lt 3600 ] || { failed "lock: another backup has been running for an hour."; exit 1; }
            sleep 5
            waited=$((waited + 5))
        done
    else
        mkdir "$LOCK" 2> /dev/null || { failed "lock: another backup is running."; exit 1; }
    fi

    partial=""
    trap '[ -z "$partial" ] || rm -rf "$partial"; rmdir "$LOCK" 2> /dev/null || true' EXIT
    trap 'exit 1' TERM INT HUP

    step config sh "$HERE/render-config.sh" || exit 1
    step backup pgbr --type=full backup || exit 1
    step expire pgbr expire || exit 1
    step info pgbr --output=json info || exit 1

    # The newest backup, which retention leaves the only one: label, start and stop (epoch
    # seconds), and its first and last WAL segment.
    fields="$(printf '%s' "$out" | perl -MJSON::PP -e '
        my $text = do { local $/; <STDIN> };
        my $info = decode_json($text);
        my @backups = @{ $info->[0]{backup} || [] };
        my $b = $backups[-1] or exit 1;
        $b->{type} eq "full" or exit 1;
        print join("\t", $b->{label}, $b->{timestamp}{start}, $b->{timestamp}{stop},
            $b->{archive}{start}, $b->{archive}{stop}), "\n";')" || { failed "info."; exit 1; }
    tab="$(printf '\t')"
    old_ifs="$IFS"
    IFS="$tab"
    # shellcheck disable=SC2086
    set -- $fields
    IFS="$old_ifs"
    [ "$#" -eq 5 ] || { failed "info."; exit 1; }
    label="$1" wal_start="$4" wal_stop="$5"
    printf '%s\n' "$label" | grep -Eqx '[0-9]{8}-[0-9]{6}F' || { failed "info."; exit 1; }
    printf '%s\n%s\n' "$wal_start" "$wal_stop" | grep -Eqvx '[0-9A-F]{24}' && { failed "info."; exit 1; }
    started="$(date -u -d "@$2" +%Y-%m-%dT%H:%M:%SZ)" || { failed "info."; exit 1; }
    stopped="$(date -u -d "@$3" +%Y-%m-%dT%H:%M:%SZ)" || { failed "info."; exit 1; }
    version="$(pgbackrest version | sed -n 's/^pgBackRest \([0-9][0-9.]*\)$/\1/p')"
    [ -n "$version" ] || { failed "version."; exit 1; }

    final="$OUTBOX/$label"
    [ ! -e "$final" ] || { failed "outbox: set $label is already there."; exit 1; }
    partial="$OUTBOX/$label.partial"
    rm -rf "$partial"
    step outbox mkdir "$partial" || exit 1
    step copy cp -R "$REPO/." "$partial/" || exit 1
    # Regular files and directories only: no symbolic link (pgBackRest's latest) and no
    # half-written archive-push temporary file.
    step copy find "$partial" \( -type l -o -name '*.pgbackrest.tmp' \) -delete || exit 1
    printf '{"label":"%s","start":"%s","stop":"%s","walStart":"%s","walStop":"%s","version":"%s"}\n' \
        "$label" "$started" "$stopped" "$wal_start" "$wal_stop" "$version" > "$partial/set.json" \
        || { failed "set."; exit 1; }
    step permissions chgrp -R "$OUTBOX_GROUP" "$partial" || exit 1
    step permissions chmod -R g+rwX,o-rwx "$partial" || exit 1
    step publish mv "$partial" "$final" || exit 1
    partial=""
    say "backup set $label is in the outbox."
)

schedule() {
    trap 'exit 0' TERM INT
    last=""
    while :; do
        today="$(date -u +%Y-%m-%d)"
        if [ "$(date -u +%H:%M)" = "$AT" ] && [ "$last" != "$today" ]; then
            last="$today"
            run_backup scheduled || true
        fi
        # Wake just after the next minute starts. In the background, so a stop isn't held up.
        seconds="$(date -u +%S)"
        seconds="${seconds#0}"
        sleep $((61 - seconds)) &
        wait $! || true
    done
}

case "${1:-run}" in
    run)
        prepare
        schedule
        ;;
    now)
        run_backup now
        ;;
    info)
        shift
        step config sh "$HERE/render-config.sh" || exit 1
        pgbr "$@" info
        ;;
    *)
        echo "backup: usage: backup.sh [run | now | info [pgBackRest options]]" >&2
        exit 2
        ;;
esac
