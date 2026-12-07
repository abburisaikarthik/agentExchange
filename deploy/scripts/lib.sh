# Shared by the deploy scripts: run Compose on the production stack.
# shellcheck shell=bash
#
#   AX_ENV_FILE          the settings file (default: deploy/prod.env)
#   AX_COMPOSE_OVERRIDE  an extra Compose file layered on compose.prod.yml
#                        (local changes: more memory, another network)

deploy_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
env_file=${AX_ENV_FILE:-$deploy_dir/prod.env}

die() {
	echo "$(basename "$0"): $*" >&2
	exit 1
}

[ -f "$env_file" ] || die "no settings file at $env_file (copy deploy/prod.env.example; or set AX_ENV_FILE)"

compose() {
	local files=(-f "$deploy_dir/compose.prod.yml")
	if [ -n "${AX_COMPOSE_OVERRIDE:-}" ]; then
		files+=(-f "$AX_COMPOSE_OVERRIDE")
	fi
	docker compose --env-file "$env_file" "${files[@]}" "$@"
}

# A setting from the env file (the last assignment wins, as in Compose);
# empty if unset.
setting() {
	sed -n "s/^$1=//p" "$env_file" | tail -n 1
}
