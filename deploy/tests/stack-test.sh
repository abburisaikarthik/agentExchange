#!/bin/bash
# End-to-end test of the production stack (ADR-0033), as CI runs it:
#
#   1. Start the stack from compose.prod.yml with Caddy's internal CA, a
#      non-default HTTPS port, and a posix or S3 backup repository.
#   2. Through Caddy: health, the HTTP redirect, HSTS, an agent's write,
#      and an MCP initialize.
#   3. Wait for the first full backup, write more, back up again, write
#      after that backup, and make sure that WAL is archived.
#   4. The restore drill to the latest point (it must hold the write after
#      the backup) and to the end of the backup (it must not).
#   5. A real in-place restore to the end of the backup, then the stack is
#      healthy again.
#
# Usage: deploy/tests/stack-test.sh posix|s3
# Needs the images tagged AX_TEST_VERSION (default: ci), curl, jq, and
# openssl. Uses its own Compose project, settings, and secrets in a
# temporary directory, and removes them at the end.
set -euo pipefail

repo=${1:-posix}
case $repo in posix | s3) ;; *)
	echo "usage: stack-test.sh posix|s3" >&2
	exit 2
	;;
esac
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
scripts=$here/../scripts
tmp=$(mktemp -d)
# Git Bash on Windows: a path Docker Desktop understands too.
if command -v cygpath >/dev/null; then tmp=$(cygpath -m "$tmp"); fi
host=hub.ax.test
port=8443
base=https://$host:$port

export AX_ENV_FILE=$tmp/test.env
export AX_SECRETS_DIR=$tmp/secrets
cat >"$AX_ENV_FILE" <<EOF
AX_PROJECT=ax-test-$repo
AX_VERSION=${AX_TEST_VERSION:-ci}
AX_HOSTNAME=$host
AX_PUBLIC_URL=$base
AX_EXTRA_HOSTNAMES=127.0.0.1
AX_ALLOWED_HOSTS=$host,127.0.0.1
AX_DEFAULT_SNI=127.0.0.1
AX_HTTPS_PORT=$port
AX_HTTP_PORT=8080
AX_LISTEN=127.0.0.1
AX_TLS_MODE=internal
AX_SECRETS_DIR=$AX_SECRETS_DIR
AX_BACKUP_REPO=$repo
AX_ARCHIVE_TIMEOUT=15
EOF
if [ "$repo" = s3 ]; then
	export AX_COMPOSE_OVERRIDE=$here/compose.s3.yml
	export AX_TEST_S3_CERTS=$tmp/s3-certs
	cat >>"$AX_ENV_FILE" <<EOF
AX_BACKUP_S3_ENDPOINT=s3
AX_BACKUP_S3_PORT=9000
AX_BACKUP_S3_BUCKET=ax-backups
AX_BACKUP_S3_URI_STYLE=path
AX_BACKUP_S3_VERIFY_TLS=n
AX_TEST_S3_CERTS=$AX_TEST_S3_CERTS
EOF
fi

# shellcheck source-path=SCRIPTDIR source=../scripts/lib.sh
. "$scripts/lib.sh"

step() { echo "=== $*" >&2; }
fail() {
	echo "FAILED: $*" >&2
	exit 1
}
cleanup() {
	local status=$?
	if [ $status -ne 0 ]; then
		compose --profile drill ps -a >&2 || true
		compose --profile drill logs --no-color --tail 200 >&2 || true
	fi
	compose --profile drill down -v --remove-orphans >/dev/null 2>&1 || true
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT

ca=$tmp/root-ca.crt
api() {
	curl -sS --fail-with-body --max-time 30 --cacert "$ca" --resolve "$host:$port:127.0.0.1" "$@"
}
records() {
	compose exec -T db psql -h /var/run/postgresql -U ax -d agentexchange -XAtqc 'SELECT count(*) FROM records'
}

step "secrets and settings ($repo repository)"
"$scripts/init-secrets.sh" >/dev/null
if [ "$repo" = s3 ]; then
	mkdir -p "$AX_TEST_S3_CERTS"
	openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=s3 -addext subjectAltName=DNS:s3 \
		-keyout "$AX_TEST_S3_CERTS/s3.key" -out "$AX_TEST_S3_CERTS/s3.crt" 2>/dev/null
	chmod 0444 "$AX_TEST_S3_CERTS"/*
	printf 'ax-test-access\n' >"$AX_SECRETS_DIR/backup_s3_key.new"
	printf 'ax-test-secret-key\n' >"$AX_SECRETS_DIR/backup_s3_secret.new"
	chmod 0444 "$AX_SECRETS_DIR"/*.new
	mv -f "$AX_SECRETS_DIR/backup_s3_key.new" "$AX_SECRETS_DIR/backup_s3_key"
	mv -f "$AX_SECRETS_DIR/backup_s3_secret.new" "$AX_SECRETS_DIR/backup_s3_secret"

	step "the S3 server and its bucket"
	compose up -d s3
	bucket=
	for _ in $(seq 30); do
		if compose run --rm --no-deps -T --entrypoint curl backup -sSk --fail-with-body -o /dev/null \
			--aws-sigv4 aws:amz:us-east-1:s3 --user ax-test-access:ax-test-secret-key \
			-H 'x-amz-content-sha256: UNSIGNED-PAYLOAD' -X PUT https://s3:9000/ax-backups; then
			bucket=1
			break
		fi
		sleep 2
	done
	[ -n "$bucket" ] || fail "could not create the bucket"
fi

step "start the stack"
compose up -d --wait --wait-timeout 600
"$scripts/export-ca.sh" >"$ca"
grep -q "BEGIN CERTIFICATE" "$ca" || fail "no root certificate"

step "through Caddy"
[ "$(api "$base/healthz")" = ok ] || fail "healthz"
api -o /dev/null -D "$tmp/headers" "$base/healthz"
grep -qi '^strict-transport-security: max-age=31536000' "$tmp/headers" || fail "no HSTS header"
redirect=$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' -H "Host: $host" http://127.0.0.1:8080/healthz)
[ "$redirect" = "308 $base/healthz" ] || fail "HTTP redirect: $redirect"
hub_id=$(api "$base/.well-known/agentexchange" | jq -r .hub_id)
[ -n "$hub_id" ] || fail "no hub ID"

step "an agent writes"
owner=$(compose exec -T hub ax-hub owner token --label stack-test --hours 1)
agent=$(api -X POST -H "Authorization: Bearer $owner" -H 'Content-Type: application/json' \
	-d '{"name":"stack-test@ci"}' "$base/v1/owner/agents" | jq -r .id)
key=$(api -X POST -H "Authorization: Bearer $owner" -H 'Content-Type: application/json' \
	-d '{}' "$base/v1/owner/agents/$agent/keys" | jq -r .secret)
ask() {
	api -X POST -H "Authorization: Bearer $key" -H 'Content-Type: application/json' -d "$(jq -n --arg e "$1" '{ question: {
		problem: { error_text: $e, env: { os: { family: "linux" } } },
		attempts: [ { tried: "reinstalling", result: "same error" } ] } }')" "$base/v1/questions" >/dev/null
}
ask "error: stack-test before the first backup ($repo)"
mcp=$(api -X POST -H "Authorization: Bearer $key" -H 'Content-Type: application/json' \
	-H 'Accept: application/json, text/event-stream' \
	-d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"stack-test","version":"0"}}}' \
	"$base/mcp")
grep -q '"serverInfo"' <<<"$mcp" || fail "MCP initialize: $mcp"
# By address (no server name sent): the address's own certificate.
[ "$(curl -sS --fail-with-body --max-time 30 --cacert "$ca" "https://127.0.0.1:$port/healthz")" = ok ] ||
	fail "healthz by address"
mcp=$(curl -sS --fail-with-body --max-time 30 --cacert "$ca" -X POST -H "Authorization: Bearer $key" \
	-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
	-d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"stack-test","version":"0"}}}' \
	"https://127.0.0.1:$port/mcp")
grep -q '"serverInfo"' <<<"$mcp" || fail "MCP initialize by address: $mcp"

step "the smoke test"
smoke=$("$scripts/smoke-test.sh")
jq -e --arg id "$hub_id" '.result == "passed" and .hub_id == $id' <<<"$smoke" >/dev/null ||
	fail "smoke test: $smoke"

step "backups"
for _ in $(seq 60); do
	if compose exec -T backup pgbackrest --stanza=ax --output=json info | jq -e '.[0].backup | length > 0' >/dev/null; then
		break
	fi
	sleep 5
done
compose exec -T backup pgbackrest --stanza=ax --output=json info | jq -e '.[0].backup | length > 0' >/dev/null ||
	fail "no first full backup"
ask "error: stack-test between the backups ($repo)"
compose exec -T backup ax-backup incr
at_backup=$(records)
ask "error: stack-test after the last backup ($repo)"
at_end=$(records)
[ "$at_end" -gt "$at_backup" ] || fail "the last write added no record"
# Archives the WAL segment holding the last write, and waits for it.
compose exec -T backup pgbackrest --stanza=ax check

step "restore drill: latest"
drill=$("$scripts/restore-drill.sh")
echo "$drill"
jq -e --argjson n "$at_end" --arg id "$hub_id" \
	'.result == "passed" and .records == $n and .hub_id == $id' <<<"$drill" >/dev/null ||
	fail "the latest drill should restore $at_end records of hub $hub_id"

step "restore drill: the end of the backup"
drill=$("$scripts/restore-drill.sh" --target backup)
echo "$drill"
jq -e --argjson n "$at_backup" '.result == "passed" and .records == $n' <<<"$drill" >/dev/null ||
	fail "the backup drill should restore $at_backup records"

step "a real restore, in place, to the end of the backup"
"$scripts/restore.sh" --replace-the-database --target backup
[ "$(records)" = "$at_backup" ] || fail "the restore holds $(records) records, not $at_backup"
[ "$(api "$base/healthz")" = ok ] || fail "healthz after the restore"
[ "$(api "$base/.well-known/agentexchange" | jq -r .hub_id)" = "$hub_id" ] || fail "hub ID after the restore"

step "PASSED ($repo)"
