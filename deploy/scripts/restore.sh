#!/bin/bash
# Restore production from the backup repository (ADR-0033;
# docs/runbooks/production.md). This REPLACES the live database: run the
# restore drill first, so you know the backup you are about to use works.
#
# Usage: deploy/scripts/restore.sh --replace-the-database
#                                  [--target latest|backup] [--set LABEL]
#   --target latest  (default) the newest state the repository holds: the
#                    backup plus every archived WAL segment after it
#   --target backup  where the backup ended
#   --set LABEL      a particular backup (pgbackrest info lists them);
#                    default: the newest
#
# The hub and the backup scheduler are stopped, Postgres is stopped, the
# data directory is rewritten in place (--delta), and the stack starts
# again; Postgres replays WAL and starts a new timeline. A full backup is
# taken afterwards, the new base for later restores.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

confirmed=
args=(--delta)
while [ $# -gt 0 ]; do
	case $1 in
	--replace-the-database)
		confirmed=1
		shift
		;;
	--target | --set)
		[ $# -ge 2 ] || die "$1 needs a value"
		args+=("$1" "$2")
		shift 2
		;;
	*) die "usage: restore.sh --replace-the-database [--target latest|backup] [--set LABEL]" ;;
	esac
done
[ -n "$confirmed" ] || die "this replaces the live database; pass --replace-the-database to go ahead"

log() { echo "restore: $*" >&2; }

log "stopping the hub, the backup scheduler, and Postgres"
compose stop caddy hub backup db
log "restoring"
compose run --rm --no-deps -T --user postgres --entrypoint bash db \
	-c 'ax-pgbackrest-config && exec ax-restore "$@"' ax-restore "${args[@]}"
log "starting the stack (Postgres replays WAL first)"
compose up -d --wait --wait-timeout 3600
log "taking a full backup of the restored database"
compose exec -T backup ax-backup full
log "done"
