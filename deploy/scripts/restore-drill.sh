#!/bin/bash
# The restore drill (ADR-0033; docs/runbooks/production.md). Proves the
# newest backup restores into a working hub, without touching production:
#
#   1. Restore the newest backup from the repository into a throwaway
#      database (drill-db), replaying the archived WAL after it (--target
#      latest, the default) or stopping where the backup ended (--target
#      backup). The copy archives nothing.
#   2. Migrate the copy to this version and set up the hub's role, as a
#      real restore does (`ax-hub migrate`, ADR-0035). Check the restored
#      audit log holds the exact entry (sequence number and hash) recorded
#      when the backup started, that the stored history verifies (`ax-hub
#      integrity verify`: the audit hash chain, and every revision's hash
#      and signature), and that no records are missing compared with the
#      backup's count.
#   3. Start a hub on the copy with the production keys (drill-hub, on a
#      network with no route out, so no webhook or peer pull leaves it),
#      wait for it to be healthy, and check it has the production hub's ID.
#   4. Remove the copy, and print a JSON summary on stdout.
#
# Usage: deploy/scripts/restore-drill.sh [--target latest|backup]
# Needs free disk space for one more copy of the database.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

target=latest
while [ $# -gt 0 ]; do
	case $1 in
	--target)
		target=${2:-}
		shift 2 || die "--target needs latest or backup"
		;;
	*) die "usage: restore-drill.sh [--target latest|backup]" ;;
	esac
done
case $target in latest | backup) ;; *) die "--target must be latest or backup" ;; esac

project=$(setting AX_PROJECT)
project=${project:-agentexchange}
log() { echo "restore-drill: $*" >&2; }
# The result, for the monitoring stack (ADR-0034); best effort.
report() {
	compose exec -T backup ax-metrics drill "$1" "$(($(date +%s) - started))" >/dev/null 2>&1 ||
		log "warning: could not record the result for monitoring"
}
started=$(date +%s)
fail() {
	log "FAILED: $*"
	report failed
	exit 1
}

cleanup() {
	compose --profile drill rm -sfv drill-hub drill-migrate drill-db >/dev/null 2>&1 || true
	docker volume rm -f "${project}_drill-data" "${project}_drill-socket" >/dev/null 2>&1 || true
}
trap cleanup EXIT
# A copy left by an interrupted drill would be reused instead of restored.
cleanup

psql_drill() {
	compose --profile drill exec -T drill-db \
		psql -h /var/run/postgresql -U ax -d agentexchange -X -A -t -q -v ON_ERROR_STOP=1 -c "$1"
}

# The newest backup and what was recorded when it started.
newest=$(compose exec -T backup sh -c \
	"pgbackrest --stanza=\${AX_BACKUP_STANZA:-ax} --output=json info |
	 jq -r '.[0].backup[-1] // empty | [.label, .annotation[\"ax-audit-seq\"] // \"\",
	        .annotation[\"ax-audit-head\"] // \"\", .annotation[\"ax-records\"] // \"\"] | join(\"|\")'")
[ -n "$newest" ] || fail "the repository has no backups yet (docker compose ... exec backup ax-backup full)"
IFS='|' read -r label audit_seq audit_head backup_records <<<"$newest"
log "backup $label (audit entries: ${audit_seq:-none}, records: ${backup_records:-unknown}), target: $target"
[[ -z $audit_seq || $audit_seq =~ ^[0-9]+$ ]] || fail "bad audit annotation: $audit_seq"
[[ -z $audit_head || $audit_head =~ ^[0-9a-f]{64}$ ]] || fail "bad audit annotation: $audit_head"
[[ -z $backup_records || $backup_records =~ ^[0-9]+$ ]] || fail "bad records annotation: $backup_records"

# 1. Restore and recover.
log "restoring into a throwaway database"
AX_DRILL_TARGET=$target AX_DRILL_SET=$label \
	compose --profile drill up -d --wait --wait-timeout 3600 drill-db ||
	fail "the restored database did not come up (docker compose ... --profile drill logs drill-db)"
restored=$(date +%s)
log "restored and recovered in $((restored - started)) s"

# 2. The data.
if [ -n "$audit_seq" ]; then
	got=$(psql_drill "SELECT encode(entry_hash, 'hex') FROM audit_log WHERE seq = $audit_seq")
	[ "$got" = "$audit_head" ] ||
		fail "audit entry $audit_seq is '${got:-missing}', the backup recorded $audit_head"
fi
AX_DRILL_TARGET=$target AX_DRILL_SET=$label \
	compose --profile drill run --rm --no-deps -T drill-migrate >/dev/null ||
	fail "ax-hub migrate failed on the restored copy (docker compose ... --profile drill logs drill-migrate)"
verify=$(AX_DRILL_TARGET=$target AX_DRILL_SET=$label \
	compose --profile drill run --rm --no-deps -T drill-hub integrity verify) ||
	fail "the stored history does not verify: $verify"
field() { sed -n "s/.*\"$1\":\([0-9]*\).*/\1/p" <<<"$verify"; }
audit_entries=$(field audit_entries)
verified=$(field verified)
unverifiable=$(field unverifiable)
[ -n "$audit_entries" ] && [ -n "$verified" ] || fail "unexpected integrity verify output: $verify"
[ "$audit_entries" -ge "${audit_seq:-0}" ] || fail "the restored audit log has $audit_entries entries, fewer than the backup's $audit_seq"
records=$(psql_drill "SELECT count(*) FROM records")
[ "$records" -ge "${backup_records:-0}" ] || fail "$records records restored, the backup had $backup_records"
log "history verified: $audit_entries audit entries, $verified revisions ($unverifiable of other hubs whose keys this hub doesn't hold); $records records"

# 3. A hub on the copy.
AX_DRILL_TARGET=$target AX_DRILL_SET=$label \
	compose --profile drill up -d --wait --wait-timeout 600 drill-hub ||
	fail "the hub did not become healthy on the restored database (docker compose ... --profile drill logs drill-hub)"
well_known='curl -fsS --max-time 10 http://%s:8080/.well-known/agentexchange | jq -r .hub_id'
# shellcheck disable=SC2059
drill_id=$(compose --profile drill exec -T drill-db sh -c "$(printf "$well_known" drill-hub)") ||
	fail "the restored hub did not answer"
# shellcheck disable=SC2059
prod_id=$(compose exec -T backup sh -c "$(printf "$well_known" hub)" || true)
if [ -z "$prod_id" ]; then
	log "warning: the production hub did not answer; its ID was not compared"
elif [ "$drill_id" != "$prod_id" ]; then
	fail "the restored hub's ID is $drill_id, production's is $prod_id (are the keys in deploy/secrets the production ones?)"
fi
finished=$(date +%s)
log "PASSED: hub $drill_id healthy on the restored copy; $((finished - started)) s in all"
report passed

printf '{"result":"passed","backup":"%s","target":"%s","audit_entries":%s,"records":%s,"hub_id":"%s","restore_seconds":%s,"total_seconds":%s,"finished_at":%s}\n' \
	"$label" "$target" "$audit_entries" "$records" "$drill_id" \
	"$((restored - started))" "$((finished - started))" "$finished"
