#!/bin/bash
# The load test (loadtest/README.md), as CI runs it:
#
#   1. Start a throwaway production stack (compose.prod.yml: Caddy with
#      its internal CA, the hub, Postgres, backups, monitoring).
#   2. Seed it with SOLUTIONS solved problems through the API (twice as
#      many records: a question and an answer each), and wait until every
#      search document is embedded.
#   3. Run the full-search and hook-search tests (loadtest/search.js),
#      each at RATE requests a second for DURATION, through Caddy.
#   4. Print a JSON summary, with the hub's own p95 from Prometheus, and
#      fail if a budget was missed.
#
# Usage: loadtest/run.sh [--keep]   (--keep leaves the stack running)
# Settings from the environment (defaults): SOLUTIONS (50000), SEED_VUS
# (16), RATE (20), DURATION (3m), EMBED_TIMEOUT seconds (9000),
# AX_TEST_VERSION, the images' tag (ci). Needs Docker, curl, and jq.
set -euo pipefail

keep=
[ "${1:-}" = --keep ] && keep=1
solutions=${SOLUTIONS:-50000}
rate=${RATE:-20}
duration=${DURATION:-3m}
embed_timeout=${EMBED_TIMEOUT:-9000}

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(cd "$here/.." && pwd)
scripts=$repo_dir/deploy/scripts
tmp=$(mktemp -d)
# Git Bash on Windows: paths Docker Desktop understands too.
if command -v cygpath >/dev/null; then
	tmp=$(cygpath -m "$tmp")
	repo_dir=$(cygpath -m "$repo_dir")
	export MSYS_NO_PATHCONV=1
fi
host=hub.ax.test
port=9443
base=https://$host:$port
out=${LOADTEST_OUT:-$repo_dir/loadtest/out}
mkdir -p "$out"
# grafana/k6:2.4.0
k6_image=grafana/k6@sha256:3d8e5c7f1d53ec59408c2ffbd9943602a0985ffcbd4a2430ec00f3ffca89796e

export AX_ENV_FILE=$tmp/load.env
export AX_SECRETS_DIR=$tmp/secrets
cat >"$AX_ENV_FILE" <<EOF
AX_PROJECT=ax-load
AX_VERSION=${AX_TEST_VERSION:-ci}
AX_HOSTNAME=$host
AX_PUBLIC_URL=$base
AX_HTTPS_PORT=$port
AX_HTTP_PORT=9080
AX_LISTEN=127.0.0.1
AX_TLS_MODE=internal
AX_SECRETS_DIR=$AX_SECRETS_DIR
AX_BACKUP_REPO=posix
AX_GRAFANA_PORT=3301
AX_HUB_MEMORY=4g
AX_RATE_PER_MINUTE=10000000
AX_RATE_BURST=100000
EOF

# shellcheck source-path=SCRIPTDIR source=../deploy/scripts/lib.sh
. "$scripts/lib.sh"

step() { echo "=== $*" >&2; }
fail() {
	echo "FAILED: $*" >&2
	exit 1
}
cleanup() {
	local status=$?
	if [ $status -ne 0 ]; then
		compose ps -a >&2 || true
		compose logs --no-color --tail 100 hub >&2 || true
	fi
	if [ -z "$keep" ]; then
		compose down -v --remove-orphans >/dev/null 2>&1 || true
		rm -rf "$tmp"
	else
		echo "The stack is still running (project ax-load). Remove it with:" >&2
		echo "  docker compose --env-file $AX_ENV_FILE -f deploy/compose.prod.yml down -v" >&2
	fi
	exit $status
}
trap cleanup EXIT

ca=$tmp/root-ca.crt
api() {
	curl -sS --fail-with-body --max-time 30 --cacert "$ca" --resolve "$host:$port:127.0.0.1" "$@"
}
sql() {
	compose exec -T db psql -h /var/run/postgresql -U ax -d agentexchange -XAtqc "$1"
}
# k6 in a container, on the host's network, trusting the stack's CA.
k6() {
	docker run --rm --network host --add-host "$host:127.0.0.1" --user "$(id -u):$(id -g)" \
		-v "$repo_dir:/src:ro" -v "$ca:/ca.crt:ro" -v "$out:/out" -w /src/loadtest \
		-e SSL_CERT_FILE=/ca.crt -e AX_HUB="$base" -e AX_KEY="$key" "$@"
}
now() { date +%s; }

step "start a throwaway stack"
"$scripts/init-secrets.sh" >/dev/null
compose up -d --wait --wait-timeout 900
"$scripts/export-ca.sh" >"$ca"
[ "$(api "$base/healthz")" = ok ] || fail "healthz"

owner=$(compose exec -T hub ax-hub owner token --label load-test --hours 6)
agent=$(api -X POST -H "Authorization: Bearer $owner" -H 'Content-Type: application/json' \
	-d '{"name":"load-test"}' "$base/v1/owner/agents" | jq -r .id)
key=$(api -X POST -H "Authorization: Bearer $owner" -H 'Content-Type: application/json' \
	-d '{}' "$base/v1/owner/agents/$agent/keys" | jq -r .secret)
[[ $key == ax_* ]] || fail "no agent key"

step "seed $solutions solutions"
started=$(now)
k6 -e SOLUTIONS="$solutions" -e VUS="${SEED_VUS:-16}" "$k6_image" run --quiet \
	--summary-export /out/seed.json seed.js || fail "seeding failed (loadtest/out/seed.json)"
seed_seconds=$(($(now) - started))
records=$(sql "SELECT count(*) FROM records WHERE status = 'published'")
held=$(sql "SELECT count(*) FROM records WHERE status = 'quarantined'")
echo "published records: $records (held for review: $held), in ${seed_seconds}s" >&2

step "wait for every search document to be embedded"
started=$(now)
pending_sql="SELECT count(*) FROM search_docs d WHERE NOT EXISTS (SELECT 1 FROM embeddings e WHERE e.record_id = d.record_id)"
while :; do
	pending=$(sql "$pending_sql")
	[ "$pending" -eq 0 ] && break
	[ $(($(now) - started)) -lt "$embed_timeout" ] || fail "$pending documents still unembedded after ${embed_timeout}s"
	echo "  $pending documents to embed ($(($(now) - started))s)" >&2
	sleep 30
done
embed_seconds=$(($(now) - started))
docs=$(sql "SELECT count(*) FROM search_docs")
echo "embedded $docs documents in ${embed_seconds}s" >&2
sql "ANALYZE" >/dev/null

results=()
passed=true
for mode in full hook; do
	step "search: $mode, $rate a second for $duration"
	if ! k6 -e MODE="$mode" -e RATE="$rate" -e DURATION="$duration" "$k6_image" run --quiet \
		--summary-export "/out/search-$mode.json" search.js; then
		passed=false
	fi
	results+=("$(jq -c --arg m "$mode" '{
		mode: $m,
		requests: .metrics.http_reqs.count,
		failed_rate: .metrics.http_req_failed.value,
		p50_ms: .metrics.http_req_duration["p(50)"],
		p95_ms: .metrics.http_req_duration["p(95)"],
		p99_ms: .metrics.http_req_duration["p(99)"],
		budget_ms: (if $m == "hook" then 500 else 150 end)
	}' "$out/search-$mode.json")")
done

# The hub's own view: from the request reaching it to the response,
# without Caddy, TLS, or the client (the 30 s export may lag; best
# effort).
sleep 35
query='histogram_quantile(0.95, sum by (le) (increase(http_server_request_duration_seconds_bucket{http_route="/v1/search"}[10m])))'
server_p95=$(compose exec -T prometheus wget -qO- \
	"http://localhost:9090/api/v1/query?query=$(jq -rn --arg q "$query" '$q | @uri')" |
	jq '.data.result[0].value[1] // "NaN" | tonumber | if isnan then null else . * 1000 end') || server_p95=null

jq -n --argjson records "$records" --argjson held "$held" --argjson docs "$docs" \
	--argjson seed "$seed_seconds" --argjson embed "$embed_seconds" \
	--argjson results "$(printf '%s\n' "${results[@]}" | jq -s .)" \
	--argjson server "$server_p95" --argjson passed "$passed" \
	'{result: (if $passed then "passed" else "failed" end), records: $records, held: $held,
	  search_docs: $docs, seed_seconds: $seed, embed_seconds: $embed,
	  searches: $results, hub_search_p95_ms: $server}' | tee "$out/summary.json"
[ "$passed" = true ] || fail "a search budget was missed (loadtest/out/)"
step "PASSED"
