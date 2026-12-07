#!/bin/bash
# The alert test (ADR-0034; docs/runbooks/production.md). Proves the whole
# path from a metric to the alert sink works:
#
#   1. The backup container reports ax_alert_test = 1 to the collector,
#      which passes it to Prometheus.
#   2. Prometheus's AxAlertTest rule fires and sends the alert to
#      Alertmanager (this waits until Alertmanager holds it).
#   3. Alertmanager sends it to the sink set in AX_ALERT_SINK (this waits
#      until Alertmanager counts a sent notification, and fails if one
#      fails). With AX_ALERT_SINK=none there is no sink: the alert shows
#      in Grafana only, and the test ends after step 2.
#   4. The test metric goes back to 0, so the alert resolves; the sink
#      gets a "resolved" message within about a minute.
#
# Prints a JSON summary on stdout. Look in the sink for a message titled
# AxAlertTest: that is the part only a person can check.
#
# Usage: deploy/scripts/alert-test.sh [--timeout SECS]   (default 180)
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

timeout=180
while [ $# -gt 0 ]; do
	case $1 in
	--timeout)
		timeout=${2:-}
		shift 2 || die "--timeout needs a number of seconds"
		;;
	*) die "usage: alert-test.sh [--timeout SECS]" ;;
	esac
done
[[ $timeout =~ ^[0-9]+$ ]] || die "--timeout must be a number of seconds"

sink=$(setting AX_ALERT_SINK)
sink=${sink:-none}
log() { echo "alert-test: $*" >&2; }

# Alertmanager's API and metrics, from inside its container (it publishes
# no port).
alertmanager() {
	compose exec -T alertmanager wget -qO- "http://localhost:9093$1"
}
# The sum of one of Alertmanager's notification counters, over all
# integrations.
notifications() {
	alertmanager /metrics | awk -v m="$1" '{ name = $1; sub(/\{.*/, "", name) } name == m { n += $2 } END { printf "%d\n", n }'
}

started=$(date +%s)
elapsed() { echo $(($(date +%s) - started)); }
stop_test() {
	compose exec -T backup ax-metrics alert-test stop >/dev/null 2>&1 || true
	wait "$reporter" 2>/dev/null || true
}
fail() {
	log "FAILED: $*"
	stop_test
	jq -n --arg run "$run" --arg sink "$sink" --arg error "$*" --argjson secs "$(elapsed)" \
		'{result: "failed", run: $run, sink: $sink, error: $error, seconds: $secs}'
	exit 1
}

sent_before=$(notifications alertmanager_notifications_total) ||
	die "cannot reach Alertmanager (docker compose ... ps alertmanager)"
failed_before=$(notifications alertmanager_notifications_failed_total)

# Its own label, so Alertmanager treats each run as a new alert (and
# doesn't hold it back as one it already sent).
run=$(date +%Y%m%d%H%M%S)-$$
log "raising AxAlertTest (run $run, sink: $sink)"
compose exec -T backup ax-metrics alert-test "$((timeout + 60))" "$run" &
reporter=$!
trap stop_test EXIT

# 2. Prometheus evaluates every 15 s and the test route waits 0 s, so the
# alert usually reaches Alertmanager within a minute.
deadline=$((started + timeout))
until grep -q "\"$run\"" <<<"$(alertmanager "/api/v2/alerts?active=true&filter=alertname%3D%22AxAlertTest%22&filter=ax_alert_test_run%3D%22$run%22")"; do
	[ "$(date +%s)" -lt "$deadline" ] ||
		fail "AxAlertTest did not reach Alertmanager in ${timeout}s: check the collector, Prometheus's rules, and its alerting target"
	sleep 5
done
in_alertmanager=$(elapsed)
log "Alertmanager has the alert after ${in_alertmanager}s"

# 3. Delivery to the sink.
sent=0
failed=0
if [ "$sink" != none ]; then
	until
		sent=$(($(notifications alertmanager_notifications_total) - sent_before))
		failed=$(($(notifications alertmanager_notifications_failed_total) - failed_before))
		[ "$sent" -gt 0 ] || [ "$failed" -gt 0 ]
	do
		[ "$(date +%s)" -lt "$deadline" ] ||
			fail "Alertmanager sent nothing to the $sink sink in ${timeout}s (docker compose ... logs alertmanager)"
		sleep 5
	done
	[ "$failed" -eq 0 ] ||
		fail "sending to the $sink sink failed (docker compose ... logs alertmanager)"
	log "sent to the $sink sink after $(elapsed)s; look there for a message titled AxAlertTest"
else
	log "AX_ALERT_SINK is none: alerts show in Grafana only"
fi

stop_test
trap - EXIT
jq -n --arg run "$run" --arg sink "$sink" --argjson am "$in_alertmanager" --argjson sent "$sent" \
	--argjson secs "$(elapsed)" \
	'{result: "passed", run: $run, sink: $sink, seconds_to_alertmanager: $am, notifications_sent: $sent, seconds: $secs}'
