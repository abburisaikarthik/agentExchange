#!/bin/bash
# Create the production secrets in deploy/secrets/ (or AX_SECRETS_DIR; set
# the same in prod.env) (ADR-0033), once, before the first
# `docker compose up`. Existing files are never overwritten.
#
#   db_password          the Postgres password (random)
#   hub_key              the hub's Ed25519 signing key (random; its
#                        identity: peers pin it, records are signed by it)
#   webhook_key          the key webhook secrets are derived from (random)
#   backup_cipher_pass   the backup repository's encryption passphrase
#                        (random)
#   backup_s3_key,       an S3 repository's access key; write them yourself
#   backup_s3_secret     (placeholders are created for a posix repository)
#   grafana_admin_password  Grafana's `admin` password (random)
#   alert_secret         the alert sink's webhook URL or SMTP password
#                        (ADR-0034); write it yourself for a sink other
#                        than `none` (a placeholder is created)
#   tls/                 cert.pem and key.pem for AX_TLS_MODE=files
#
# The directory is private to you (0700). The files inside are readable by
# the containers' users (0444), which a 0700 directory keeps away from the
# host's other users.
#
# KEEP A COPY OF THIS DIRECTORY OFFLINE (a password manager, an encrypted
# drive). Backups are useless without backup_cipher_pass, and a hub
# restored without hub_key and webhook_key gets a new identity and new
# webhook secrets.
set -euo pipefail

deploy_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dir=${AX_SECRETS_DIR:-./secrets}
# Relative to deploy/, as in Compose.
case $dir in /* | [A-Za-z]:/*) ;; *) dir=$deploy_dir/$dir ;; esac
umask 077
mkdir -p "$dir/tls"
chmod 0700 "$dir"

random_hex() {
	od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

create() {
	local name=$1 value=$2
	if [ -e "$dir/$name" ]; then
		echo "kept     secrets/$name"
		return
	fi
	printf '%s\n' "$value" >"$dir/$name"
	chmod 0444 "$dir/$name"
	echo "created  secrets/$name"
}

create db_password "$(random_hex)"
create hub_key "$(random_hex)"
create webhook_key "$(random_hex)"
create backup_cipher_pass "$(random_hex)"
create backup_s3_key "unused"
create backup_s3_secret "unused"
create grafana_admin_password "$(random_hex)"
create alert_secret "unused"

cat <<EOF

Copy $dir somewhere safe and offline now: the
backups can't be decrypted without backup_cipher_pass, and the hub's
identity is hub_key.
EOF
