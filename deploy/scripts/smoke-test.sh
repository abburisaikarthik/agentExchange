#!/bin/bash
# Smoke-test a running production stack from its own server (ADR-0033;
# docs/runbooks/production.md). Read-only for records:
#
#   1. TLS and /healthz through Caddy, at AX_HOSTNAME and at every
#      AX_EXTRA_HOSTNAMES address, verified against the hub's CA (Caddy's
#      internal root in the internal mode, the system's otherwise).
#   2. The hub's identity document.
#   3. As the owner (a one-hour owner token minted on this host): a
#      `smoke-test` agent with a fresh key.
#   4. As that agent: a REST search, and over MCP: initialize, tools/list,
#      and a search tool call.
#   5. The `ax` CLI, if it is installed here: `ax status` as the owner.
#   6. The key and the owner token are revoked again.
#
# Usage: deploy/scripts/smoke-test.sh
# Needs curl and jq on this server.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

command -v curl >/dev/null || die "needs curl"
command -v jq >/dev/null || die "needs jq"

log() { echo "smoke-test: $*" >&2; }
fail() {
	log "FAILED: $*"
	exit 1
}

hostname=$(setting AX_HOSTNAME)
public_url=$(setting AX_PUBLIC_URL)
port=$(setting AX_HTTPS_PORT)
port=${port:-443}
extra=$(setting AX_EXTRA_HOSTNAMES)
mode=$(setting AX_TLS_MODE)
if [ -z "$hostname" ] || [ -z "$public_url" ]; then die "AX_HOSTNAME and AX_PUBLIC_URL must be set in $env_file"; fi

tmp=$(mktemp -d)
owner=
key_id=
cleanup() {
	local status=$?
	if [ -n "$owner" ]; then
		if [ -n "$key_id" ]; then
			api -X DELETE -H "Authorization: Bearer $owner" "$public_url/v1/owner/agent-keys/$key_id" >/dev/null ||
				log "warning: could not revoke the smoke-test key $key_id"
		fi
		# This run's token: the one whose display prefix starts it.
		token_id=$(api -H "Authorization: Bearer $owner" "$public_url/v1/owner/tokens" |
			jq -r --arg t "$owner" '[.[] | select(.revoked_at == null and (.prefix | length > 0) and (.prefix as $p | $t | startswith($p)))][0].id // empty' || true)
		if [ -n "$token_id" ]; then
			api -X DELETE -H "Authorization: Bearer $owner" "$public_url/v1/owner/tokens/$token_id" >/dev/null ||
				log "warning: could not revoke the smoke-test owner token"
		fi
	fi
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT

# Trust: Caddy's internal root, or the system's store.
curl_tls=()
if [ "${mode:-internal}" = internal ]; then
	compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt >"$tmp/ca.crt"
	curl_tls=(--cacert "$tmp/ca.crt")
fi
# The server may not resolve its own names: send them to this host.
resolve=(--resolve "$hostname:$port:127.0.0.1")
api() {
	curl -sS --fail-with-body --max-time 30 "${curl_tls[@]}" "${resolve[@]}" "$@"
}

# 1-2. TLS, health, identity.
[ "$(api "$public_url/healthz")" = ok ] || fail "healthz at $public_url"
log "ok: $public_url/healthz (TLS verified)"
for address in $extra; do
	if [[ $address =~ ^[0-9.]+$ ]]; then
		url=https://$address:$port
		[ "$(curl -sS --fail-with-body --max-time 30 "${curl_tls[@]}" "$url/healthz")" = ok ] ||
			fail "healthz at $url"
	else
		url=https://$address:$port
		[ "$(curl -sS --fail-with-body --max-time 30 "${curl_tls[@]}" --resolve "$address:$port:127.0.0.1" "$url/healthz")" = ok ] ||
			fail "healthz at $url"
	fi
	log "ok: $url/healthz (TLS verified)"
done
hub_id=$(api "$public_url/.well-known/agentexchange" | jq -r .hub_id)
[[ $hub_id =~ ^h_ ]] || fail "no hub ID in /.well-known/agentexchange"
log "ok: hub $hub_id"

# 3. Owner and agent.
owner=$(compose exec -T hub ax-hub owner token --label smoke-test --hours 1 2>/dev/null)
[[ $owner == axo_* ]] || fail "could not mint an owner token"
agent=$(api -H "Authorization: Bearer $owner" "$public_url/v1/owner/agents" |
	jq -r '[.[] | select(.name == "smoke-test" and (.disabled | not))][0].id // empty')
if [ -z "$agent" ]; then
	agent=$(api -X POST -H "Authorization: Bearer $owner" -H 'Content-Type: application/json' \
		-d '{"name":"smoke-test"}' "$public_url/v1/owner/agents" | jq -r .id)
fi
issued=$(api -X POST -H "Authorization: Bearer $owner" -H 'Content-Type: application/json' \
	-d '{}' "$public_url/v1/owner/agents/$agent/keys")
key_id=$(jq -r .id <<<"$issued")
key=$(jq -r .secret <<<"$issued")
[[ $key == ax_* ]] || fail "could not issue an agent key"
log "ok: owner token and a smoke-test agent key"

# 4. REST and MCP as the agent.
query='{"query":"ModuleNotFoundError: No module named distutils"}'
api -X POST -H "Authorization: Bearer $key" -H 'Content-Type: application/json' -d "$query" \
	"$public_url/v1/search" | jq -e '.results | type == "array"' >/dev/null || fail "REST search"
log "ok: REST search"

mcp() {
	local session=()
	if [ -n "${mcp_session:-}" ]; then
		session=(-H "Mcp-Session-Id: $mcp_session")
	fi
	api -X POST -H "Authorization: Bearer $key" -H 'Content-Type: application/json' \
		-H 'Accept: application/json, text/event-stream' "${session[@]}" -D "$tmp/mcp-headers" \
		-d "$1" "$public_url/mcp"
}
# Streamed answers arrive as `data:` lines; plain JSON as is.
mcp_json() { sed -n 's/^data: //p; /^{/p' | jq -s 'map(select(.id != null)) | last'; }
mcp_session=
init=$(mcp '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke-test","version":"0"}}}' | mcp_json)
jq -e '.result.serverInfo' <<<"$init" >/dev/null || fail "MCP initialize: $init"
mcp_session=$(sed -n 's/^[Mm]cp-[Ss]ession-[Ii]d: *//p' "$tmp/mcp-headers" | tr -d '\r')
mcp '{"jsonrpc":"2.0","method":"notifications/initialized"}' >/dev/null
tools=$(mcp '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | mcp_json)
jq -e '[.result.tools[].name] | index("search")' <<<"$tools" >/dev/null || fail "MCP tools/list: $tools"
call=$(mcp "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"search\",\"arguments\":$query}}" | mcp_json)
jq -e '.result.isError != true' <<<"$call" >/dev/null || fail "MCP search: $call"
log "ok: MCP initialize, tools/list ($(jq '.result.tools | length' <<<"$tools") tools), search"

# 5. The CLI, if installed here.
ax_status=skipped
if command -v ax >/dev/null; then
	if [ "${mode:-internal}" = internal ] && [ -z "${SSL_CERT_FILE:-}" ]; then
		log "note: \`ax\` trusts the system store; install the hub's root there for this check"
	fi
	if AX_OWNER_TOKEN=$owner ax --hub "$public_url" status >&2; then
		ax_status=passed
		log "ok: ax status"
	else
		# This host may not resolve the hub's name or trust its root; the
		# check that matters runs from a client.
		ax_status=failed
		log "warning: ax status failed here; run it from a client machine"
	fi
else
	log "skipped: \`ax\` is not installed here (run \`ax status\` from a client)"
fi

log "PASSED"
printf '{"result":"passed","hub_id":"%s","public_url":"%s","ax_status":"%s"}\n' "$hub_id" "$public_url" "$ax_status"
