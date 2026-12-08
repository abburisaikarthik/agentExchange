#!/bin/bash
# Move this server to a release, or rebuild it from a branch (ADR-0036;
# docs/runbooks/production.md, Upgrades):
#
#   1. Checks the checkout has no local changes, fetches, and checks the
#      release tag exists.
#   2. Takes an incremental backup.
#   3. Checks out the release (its deploy/ files go with it) and sets
#      AX_VERSION in the settings file.
#   4. Verifies the release images' cosign signatures (this repository's
#      release workflow, that tag), when cosign is installed; --build
#      builds the images from the checkout instead.
#   5. Creates any new secret, pulls or builds, restarts (the migrate
#      service runs first), and runs the smoke test.
#
# Usage:
#   deploy/scripts/update.sh vX.Y.Z            a release from the registry
#   deploy/scripts/update.sh vX.Y.Z --build    that release, built here
#   deploy/scripts/update.sh --branch NAME     a branch's head, built here
#                                             (AX_VERSION=local)
#
# On failure it prints how to go back to the version that ran before.
set -Eeuo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
scripts=$deploy_dir/scripts
repo=$(cd "$deploy_dir/.." && pwd)

usage() {
	echo "usage: update.sh vX.Y.Z [--build] | update.sh --branch NAME" >&2
	exit 2
}
tag='' branch='' build=''
while [ $# -gt 0 ]; do
	case $1 in
	v[0-9]*.[0-9]*.[0-9]*) tag=$1 ;;
	--build) build=1 ;;
	--branch)
		branch=${2:-}
		[ -n "$branch" ] || usage
		build=1
		shift
		;;
	*) usage ;;
	esac
	shift
done
{ [ -n "$tag" ] && [ -z "$branch" ]; } || { [ -z "$tag" ] && [ -n "$branch" ]; } || usage

log() { echo "update: $*" >&2; }
git() { command git -C "$repo" "$@"; }

# 1. The checkout.
[ -z "$(git status --porcelain --untracked-files=no)" ] ||
	die "the checkout has local changes (git -C $repo status); commit or drop them first"
previous_version=$(setting AX_VERSION)
previous_ref=$(git rev-parse HEAD)
git fetch --quiet --tags origin
if [ -n "$tag" ]; then
	git rev-parse --verify --quiet "refs/tags/$tag^{commit}" >/dev/null ||
		die "no release $tag (git -C $repo tag -l 'v*')"
	target=$tag
	version=$tag
else
	git rev-parse --verify --quiet "refs/remotes/origin/$branch^{commit}" >/dev/null ||
		die "no branch origin/$branch"
	target=origin/$branch
	version=local
fi
log "from $previous_version ($(git rev-parse --short HEAD)) to $version ($(git rev-parse --short "$target^{commit}"))"

rollback() {
	log "FAILED. To go back to $previous_version:"
	log "  git -C $repo checkout --detach $previous_ref"
	log "  set AX_VERSION=$previous_version in $env_file"
	log "  docker compose --env-file $env_file -f deploy/compose.prod.yml up -d --wait --remove-orphans"
	log "If the new version migrated the database, restore the backup taken just now instead"
	log "(docs/runbooks/production.md, Restoring for real): an older hub refuses a newer schema."
}
trap rollback ERR
fail() {
	log "$*"
	rollback
	exit 1
}

# 2. A backup first.
if grep -qx backup <<<"$(compose ps --status running --services 2>/dev/null)"; then
	log "backing up"
	compose exec -T backup ax-backup incr >/dev/null
else
	log "warning: the backup service isn't running; no backup taken"
fi

# 3. The release's files and the version.
if [ -n "$branch" ]; then
	git checkout --quiet -B "$branch" "$target"
else
	git -c advice.detachedHead=false checkout --quiet --detach "$target"
fi
if grep -q '^AX_VERSION=' "$env_file"; then
	sed -i.bak "s/^AX_VERSION=.*/AX_VERSION=$version/" "$env_file" && rm -f "$env_file.bak"
else
	echo "AX_VERSION=$version" >>"$env_file"
fi

# 4. The images.
"$scripts/init-secrets.sh" >/dev/null
if [ -n "$build" ]; then
	log "building the images from the checkout"
	compose build --pull
else
	hub_image=${AX_HUB_IMAGE:-$(setting AX_HUB_IMAGE)}
	db_image=${AX_DB_IMAGE:-$(setting AX_DB_IMAGE)}
	hub_image=${hub_image:-ghcr.io/abburisaikarthik/agentexchange-hub}
	db_image=${db_image:-ghcr.io/abburisaikarthik/agentexchange-db}
	if command -v cosign >/dev/null; then
		identity="https://github.com/abburisaikarthik/agentExchange/.github/workflows/release.yml@refs/tags/$tag"
		for image in "$hub_image:$tag" "$db_image:$tag"; do
			cosign verify "$image" \
				--certificate-oidc-issuer https://token.actions.githubusercontent.com \
				--certificate-identity "$identity" >/dev/null 2>&1 ||
				fail "$image: no valid signature from $identity"
		done
		log "image signatures verified"
	else
		log "warning: cosign isn't installed, so the images' signatures weren't checked (see the runbook)"
	fi
	compose pull --quiet
fi

# 5. Restart and check.
log "restarting"
compose up -d --wait --wait-timeout 900 --remove-orphans
"$scripts/smoke-test.sh" >/dev/null
trap - ERR
log "now on $version; the smoke test passed"
