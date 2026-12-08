#!/bin/bash
# Checks the monitoring configuration (ADR-0034) with each component's own
# validator, in the images compose.prod.yml pins, as CI runs it:
#
#   - the collector's configuration (otelcol validate)
#   - Prometheus's configuration and alert rules (promtool check), and the
#     rules' unit tests (promtool test rules, deploy/monitoring/tests/)
#   - Alertmanager's configuration as ax-alertmanager writes it for each
#     alert sink (amtool check-config)
#   - the Grafana dashboard is well-formed and queries only Prometheus
#
# deploy/tests/stack-test.sh checks the running stack.
# Usage: deploy/tests/monitoring-test.sh   (needs Docker and jq)
set -euo pipefail

deploy=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
# Git Bash on Windows: paths Docker Desktop understands, unconverted.
if command -v cygpath >/dev/null; then
	deploy=$(cygpath -m "$deploy")
	tmp=$(cygpath -m "$tmp")
	export MSYS_NO_PATHCONV=1
fi
trap 'rm -rf "$tmp"' EXIT
monitoring=$deploy/monitoring

step() { echo "=== $*" >&2; }
fail() {
	echo "FAILED: $*" >&2
	exit 1
}

touch "$tmp/empty.env"
images=$(AX_VERSION=ci AX_HOSTNAME=hub.ax.test AX_PUBLIC_URL=https://hub.ax.test \
	AX_ENV_FILE="$tmp/empty.env" docker compose --env-file "$tmp/empty.env" \
	-f "$deploy/compose.prod.yml" config --format json | jq -c '.services | map_values(.image)')
image() { jq -er --arg s "$1" '.[$s]' <<<"$images"; }

step "the collector"
# (It checks the host's root exists: any directory will do.)
docker run --rm -e AX_HOSTNAME=hub.ax.test -e AX_HTTPS_PORT=443 -v "$tmp:/hostfs:ro" \
	-v "$monitoring/otel-collector.yaml:/etc/otelcol-contrib/config.yaml:ro" \
	"$(image collector)" validate --config=/etc/otelcol-contrib/config.yaml

step "Prometheus and the alert rules"
promtool() {
	docker run --rm -v "$monitoring:/m:ro" -w /m --entrypoint promtool "$(image prometheus)" "$@"
}
# The configuration names the rules by their path in the container.
sed 's#/etc/prometheus/rules/#/m/rules/#' "$monitoring/prometheus.yml" >"$tmp/prometheus.yml"
docker run --rm -v "$monitoring:/m:ro" -v "$tmp/prometheus.yml:/prometheus.yml:ro" \
	--entrypoint promtool "$(image prometheus)" check config /prometheus.yml
promtool check rules rules/agentexchange.yml
promtool test rules tests/rules.test.yml

step "Alertmanager, for each alert sink"
printf 'https://alerts.example.invalid/hook\n' >"$tmp/alert_secret"
for sink in none webhook slack teams email; do
	echo "--- $sink" >&2
	docker run --rm -e AX_ALERT_SINK=$sink -e AX_ALERT_SLACK_CHANNEL='#ops' \
		-e AX_ALERT_EMAIL_TO=ops@example.invalid -e AX_ALERT_EMAIL_FROM=ax@example.invalid \
		-e AX_ALERT_SMTP_HOST=smtp.example.invalid:587 -e AX_ALERT_SMTP_USER=ax \
		-v "$monitoring/alertmanager/ax-alertmanager:/etc/alertmanager/ax-alertmanager:ro" \
		-v "$tmp/alert_secret:/run/secrets/alert_secret:ro" \
		--entrypoint /bin/sh "$(image alertmanager)" /etc/alertmanager/ax-alertmanager check
done
# A sink without its secret refuses to start.
printf 'unused\n' >"$tmp/alert_secret"
if docker run --rm -e AX_ALERT_SINK=webhook -v "$tmp/alert_secret:/run/secrets/alert_secret:ro" \
	-v "$monitoring/alertmanager/ax-alertmanager:/etc/alertmanager/ax-alertmanager:ro" \
	--entrypoint /bin/sh "$(image alertmanager)" /etc/alertmanager/ax-alertmanager check 2>/dev/null; then
	fail "AX_ALERT_SINK=webhook started without a webhook URL"
fi

step "the Grafana dashboard"
jq -e '
	.uid == "agentexchange" and (.panels | length > 10)
	and ([.. | objects | select(has("datasource")) | .datasource.uid] | unique == ["prometheus"])
	and ([.panels[] | select(.type != "row") | .targets[]?.expr] | all(length > 0))
' "$monitoring/grafana/dashboards/agentexchange.json" >/dev/null ||
	fail "the dashboard is malformed or queries something other than Prometheus"

step "PASSED"
