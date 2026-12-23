#!/bin/bash
# Guided first deploy on this server (ADR-0033; docs/runbooks/production.md).
#
#   1. Checks Docker and Compose, and whether the CPU can run the embedding
#      models (AVX2); without it the hub uses AX_EMBEDDER=hash.
#   2. Asks for the settings (Enter keeps the default shown) and writes
#      deploy/prod.env, unless it already exists (then it is used as is).
#   3. Creates the secrets (deploy/scripts/init-secrets.sh) and the backup
#      directory, owned by the containers' postgres user.
#   4. Pulls the release images, or builds them from this checkout
#      (--build), and starts the stack.
#   5. Saves Caddy's root certificate (internal TLS) to deploy/local/, and
#      prints the owner's setup link and token and what to do next.
#
# Usage: deploy/scripts/setup.sh [--build]
# Safe to run again: existing settings and secrets are kept.
set -euo pipefail

deploy_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export AX_ENV_FILE=${AX_ENV_FILE:-$deploy_dir/prod.env}
build=
case ${1:-} in
--build) build=1 ;;
"") ;;
*)
	echo "usage: setup.sh [--build]" >&2
	exit 2
	;;
esac

say() { printf '\n== %s\n' "$*" >&2; }
die() {
	echo "setup: $*" >&2
	exit 1
}
ask() {
	local prompt=$1 default=${2:-} answer
	if [ -n "$default" ]; then
		read -r -p "$prompt [$default]: " answer
	else
		read -r -p "$prompt: " answer
	fi
	printf '%s' "${answer:-$default}"
}
is_ipv4() { [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }
# Whether this CPU can run the ONNX embedding models: on x86 they need AVX2,
# and die with "Illegal instruction" without it.
cpu_runs_models() {
	case $(uname -m) in
	x86_64 | amd64 | i?86) grep -qw avx2 "${AX_CPUINFO:-/proc/cpuinfo}" ;;
	*) true ;;
	esac
}

say "Checking Docker"
docker info >/dev/null 2>&1 || die "docker isn't usable by this user (is it installed and running, and are you in the docker group?)"
compose_version=$(docker compose version --short 2>/dev/null) || die "the Docker Compose plugin is missing (docker compose version)"
IFS=. read -r major minor _ <<<"${compose_version#v}"
if [ "$major" -lt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -lt 20 ]; }; then
	die "Docker Compose $compose_version is too old; 2.20 or newer is needed"
fi
echo "Docker $(docker version --format '{{.Server.Version}}'), Compose $compose_version" >&2

no_models=
if ! cpu_runs_models; then
	no_models=1
	say "This CPU has no AVX2, which the embedding models need: the hub will use AX_EMBEDDER=hash"
	echo "Search then matches error text and shared words, not the same problem in other words." >&2
fi

if [ -f "$AX_ENV_FILE" ]; then
	say "Using the settings in $AX_ENV_FILE"
else
	say "Settings (written to $AX_ENV_FILE, which git ignores)"
	if [ -n "$build" ]; then
		version=$(ask "Image tag for this build" "local")
	else
		version=$(ask "Release to run (a tag such as v0.1.0)")
		[ -n "$version" ] || die "a release tag is needed (or run with --build)"
	fi
	address=$(ask "The name or IPv4 address agents will use to reach this server")
	[ -n "$address" ] || die "an address is needed"
	extra=
	allowed=
	sni=
	if is_ipv4 "$address"; then
		echo "Agents can use the address. Signing in as the owner with a passkey needs a name: pick one, and" >&2
		echo "map it to $address in the hosts file of the machine you sign in from (or in your DNS)." >&2
		hostname=$(ask "Name for the owner's browser" "agentexchange.internal")
		extra=$address
		allowed=$hostname,$address
		sni=$address
	else
		hostname=$address
	fi
	https_port=$(ask "HTTPS port" "443")
	http_port=$(ask "HTTP port (redirects to HTTPS)" "80")
	public_url=https://$hostname
	[ "$https_port" = 443 ] || public_url=$public_url:$https_port
	tls=$(ask "TLS: internal (Caddy's own CA, for a LAN), acme (a public name), or files (your certificate)" "internal")
	case $tls in internal | acme | files) ;; *) die "TLS must be internal, acme, or files" ;; esac
	acme_email=
	if [ "$tls" = acme ]; then
		acme_email=$(ask "Email address for the certificate authority")
	fi
	repo=$(ask "Backups: posix (a directory) or s3" "posix")
	backup_dir=
	s3_endpoint=
	s3_bucket=
	s3_region=
	case $repo in
	posix)
		echo "Use a directory on another disk or a NAS mount, so a failed disk doesn't take the backups too." >&2
		backup_dir=$(ask "Backup directory (empty: a Docker volume on this disk)")
		;;
	s3)
		s3_endpoint=$(ask "S3 endpoint host")
		s3_bucket=$(ask "S3 bucket")
		s3_region=$(ask "S3 region" "us-east-1")
		;;
	*) die "backups must be posix or s3" ;;
	esac
	backup_hour=$(ask "Hour of the daily backup (UTC, 0-23)" "2")

	umask 077
	cat >"$AX_ENV_FILE" <<EOF
# Written by deploy/scripts/setup.sh; see deploy/prod.env.example.
AX_VERSION=$version
AX_HOSTNAME=$hostname
AX_PUBLIC_URL=$public_url
AX_EXTRA_HOSTNAMES=$extra
AX_ALLOWED_HOSTS=${allowed:-$hostname}
AX_DEFAULT_SNI=${sni:-$hostname}
AX_HTTPS_PORT=$https_port
AX_HTTP_PORT=$http_port
AX_TLS_MODE=$tls
AX_ACME_EMAIL=$acme_email
AX_BACKUP_REPO=$repo
AX_BACKUP_DIR=$backup_dir
AX_BACKUP_S3_ENDPOINT=$s3_endpoint
AX_BACKUP_S3_BUCKET=$s3_bucket
AX_BACKUP_S3_REGION=${s3_region:-us-east-1}
AX_BACKUP_HOUR=$backup_hour
EOF
	echo "wrote $AX_ENV_FILE" >&2
fi

# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$deploy_dir/scripts/lib.sh"

if [ -n "$no_models" ]; then
	case $(setting AX_EMBEDDER) in
	hash) ;;
	"")
		# No models in a local build either: fetching them runs them.
		printf '%s\n' "# This CPU has no AVX2, which the embedding models need." \
			AX_EMBEDDER=hash AX_MODELS= >>"$AX_ENV_FILE"
		echo "added AX_EMBEDDER=hash to $AX_ENV_FILE" >&2
		;;
	*) die "AX_EMBEDDER=$(setting AX_EMBEDDER) in $AX_ENV_FILE can't run on this CPU: set AX_EMBEDDER=hash and AX_MODELS= (empty) there, then run setup.sh again" ;;
	esac
	if [ -n "$build" ] && { ! grep -q '^AX_MODELS=' "$AX_ENV_FILE" || [ -n "$(setting AX_MODELS)" ]; }; then
		die "building the models in can't work on this CPU: set AX_MODELS= (empty) in $AX_ENV_FILE, then run setup.sh again"
	fi
fi

say "Secrets"
secrets_dir=$(setting AX_SECRETS_DIR)
secrets_dir=${secrets_dir:-./secrets}
AX_SECRETS_DIR=$secrets_dir "$deploy_dir/scripts/init-secrets.sh"
# Relative paths are relative to deploy/, as in Compose.
case $secrets_dir in /*) ;; *) secrets_dir=$deploy_dir/${secrets_dir#./} ;; esac
if [ "$(setting AX_BACKUP_REPO)" = s3 ] && grep -qx unused "$secrets_dir/backup_s3_key" 2>/dev/null; then
	die "write the S3 access key ID to $secrets_dir/backup_s3_key and the secret key to $secrets_dir/backup_s3_secret, then run setup.sh again"
fi
if [ "$(setting AX_TLS_MODE)" = files ] && [ ! -s "$secrets_dir/tls/cert.pem" ]; then
	die "put cert.pem (the full chain) and key.pem in $secrets_dir/tls/, then run setup.sh again"
fi

say "Images"
if [ -n "$build" ]; then
	compose build
else
	compose pull
fi

backup_dir=$(setting AX_BACKUP_DIR)
if [ -n "$backup_dir" ]; then
	say "Backup directory $backup_dir"
	# Compose mounts it at /var/lib/pgbackrest (creating it if missing).
	# Hand it to the containers' postgres user from inside, so no sudo.
	compose run --rm --no-deps -T --user 0 --entrypoint sh db -c \
		'chown postgres:postgres /var/lib/pgbackrest && chmod 0700 /var/lib/pgbackrest'
fi

say "Starting (the first start can take a few minutes)"
compose up -d --wait --wait-timeout 900

mkdir -p "$deploy_dir/local"
if [ "$(setting AX_TLS_MODE)" = internal ]; then
	ca=$deploy_dir/local/agentexchange-root-ca.crt
	compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt >"$ca"
	say "Clients must trust this root certificate: $ca"
	if command -v openssl >/dev/null; then
		echo "Its fingerprint, to compare on each client:" >&2
		openssl x509 -noout -fingerprint -sha256 -in "$ca" >&2
	fi
fi

public_url=$(setting AX_PUBLIC_URL)
grafana_port=$(setting AX_GRAFANA_PORT)
grafana_port=${grafana_port:-3000}
token=$(compose logs --no-log-prefix hub 2>/dev/null | sed -n 's/.*setup_token=\([A-Za-z0-9_]*\).*/\1/p' | tail -n 1)
say "Done"
cat >&2 <<EOF
The hub is running at $public_url$( [ -n "$(setting AX_EXTRA_HOSTNAMES)" ] && printf ' (and https://%s)' "$(setting AX_EXTRA_HOSTNAMES)")

Next:
  1. Become the owner: open $public_url/setup and enter the setup token
     ${token:-(see: docker compose ... logs hub | grep setup_token)}
     It works once, for 30 minutes; restart the hub for a new one.
  2. Copy $secrets_dir somewhere safe and offline.
  3. Check it:   deploy/scripts/smoke-test.sh
  4. Prove backups restore:   deploy/scripts/restore-drill.sh
  5. The dashboard: Grafana listens on this server's loopback, port $grafana_port. From your
     machine: ssh -L 3000:localhost:$grafana_port <this server>, then open http://localhost:3000
     and sign in as admin (the password is in $secrets_dir/grafana_admin_password).
  6. Alerts: pick a sink (AX_ALERT_SINK in $AX_ENV_FILE), then run deploy/scripts/alert-test.sh
     (docs/runbooks/production.md, "Monitoring").
EOF
