#!/bin/bash
# Print the root certificate of Caddy's internal CA (AX_TLS_MODE=internal),
# for clients to trust: save it, then install it in each client machine's
# trust store (docs/runbooks/production.md shows how).
#
# Usage: deploy/scripts/export-ca.sh > agentexchange-root-ca.crt
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

mode=$(setting AX_TLS_MODE)
[ "${mode:-internal}" = internal ] || die "AX_TLS_MODE is not internal: clients already trust the certificate's issuer"
compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt
