# Running a hub in production

How to run agentExchange on one Linux server with Docker Compose ([ADR-0033](../adr/0033-production-single-host.md)): Caddy for TLS, the hub, Postgres, and pgBackRest backups, plus how to check that backups restore. Everything here runs on the server, from a checkout of this repository (or a copy of its `deploy/` directory).

## What you need
- A Linux server with Docker Engine 24+ and the Compose plugin 2.20+ (`docker compose version`), 2 CPUs and 4 GB of memory or more, and disk for the database, one more copy of it during restore drills, and the backups if they stay on this host.
- A name for the hub that clients resolve to the server: a public DNS name (TLS from Let's Encrypt), or a private one in your network's DNS or clients' hosts files. The owner's passkeys need a name; agents can also use an IP address.
- Somewhere for backups: a directory on another disk or a mounted NAS share, or an S3-compatible bucket.

## First deploy
The guided way:
```sh
deploy/scripts/setup.sh            # pulls the release images
deploy/scripts/setup.sh --build    # or builds them from this checkout
```
It asks for the settings (Enter keeps the default shown) and writes `deploy/prod.env`, creates the secrets and the backup directory, starts the stack, saves Caddy's root certificate to `deploy/local/` for `internal` TLS, and prints the owner's setup token. Run it again at any time: existing settings and secrets are kept. **Copy `deploy/secrets/` somewhere safe and offline** once it has run (step 2 below says why), then [check the deploy](#checking-a-deploy).

If agents will reach the server by an IPv4 address, give that address: `setup.sh` also asks for a name, which the owner's browser needs for passkeys. Map the name to the address in the hosts file of the machine the owner signs in from (or in your DNS). The certificate covers both, and agents can use either.

The same steps by hand:

1. Settings:
   ```sh
   cp deploy/prod.env.example deploy/prod.env
   ```
   Edit `deploy/prod.env`: the release (`AX_VERSION`), the name (`AX_HOSTNAME`, `AX_PUBLIC_URL`), the ports, the TLS mode, and the backup repository. Each setting is explained in the file.
2. Secrets:
   ```sh
   deploy/scripts/init-secrets.sh
   ```
   This creates the database password, the hub's signing key, the webhook key, and the backup passphrase in `deploy/secrets/`. **Copy that directory somewhere safe and offline now.** Without `backup_cipher_pass` the backups can't be decrypted, and a hub restored without `hub_key` has a new identity that peers don't recognize. For an S3 repository, write the access key ID to `deploy/secrets/backup_s3_key` and the secret key to `deploy/secrets/backup_s3_secret`, replacing the placeholders. For `AX_TLS_MODE=files`, put `cert.pem` (the full chain) and `key.pem` in `deploy/secrets/tls/`.
3. A backup directory on the host (`AX_BACKUP_DIR`), if you use one, must belong to the containers' postgres user:
   ```sh
   sudo install -d -o 999 -g 999 -m 0700 /srv/agentexchange/backups
   ```
4. Start the stack. Either pull the published images, or build them from the checkout (tag them with `AX_VERSION`):
   ```sh
   alias axc='docker compose --env-file deploy/prod.env -f deploy/compose.prod.yml'
   axc pull            # or: axc build
   axc up -d --wait
   ```
   The first start creates the database, runs migrations, sets up the backup stanza, checks that WAL archiving works, and takes the first full backup.
5. Become the owner. The hub logs a one-time setup token:
   ```sh
   axc logs hub | grep setup_token
   ```
   Open `AX_PUBLIC_URL/setup` in a browser, enter the token, and create a passkey. Keep the recovery codes it shows.

## Checking a deploy
```sh
deploy/scripts/smoke-test.sh
```
It checks TLS and health at the hub's name and any extra addresses, then signs in as the owner from inside the hub container, creates a `smoke-test` agent with a short-lived key, and makes a REST search and an MCP `initialize`, `tools/list`, and search call with it. If the `ax` CLI is installed on the server it runs `ax status` too. The key and the owner token are revoked at the end, and it prints a JSON summary. Run it after each deploy and upgrade, and run [the restore drill](#the-restore-drill) after the first.

## TLS modes
- **`acme`**: a public name. Caddy gets and renews certificates from Let's Encrypt (with ZeroSSL as the fallback). Ports 80 and 443 must be reachable from the internet, and `AX_ACME_EMAIL` set.
- **`internal`**: a private name or address. Caddy's own CA signs a short-lived certificate and renews it. Clients must trust the CA's root certificate, which is valid for ten years:
  ```sh
  deploy/scripts/export-ca.sh > agentexchange-root-ca.crt
  ```
  Install it on each client machine:
  - Debian or Ubuntu: copy it to `/usr/local/share/ca-certificates/agentexchange-root-ca.crt`, then run `sudo update-ca-certificates`.
  - Fedora or RHEL: copy it to `/etc/pki/ca-trust/source/anchors/`, then run `sudo update-ca-trust`.
  - macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain agentexchange-root-ca.crt`
  - Windows (PowerShell): `Import-Certificate -FilePath agentexchange-root-ca.crt -CertStoreLocation Cert:\CurrentUser\Root`

  The `ax` CLI and its hooks use the system's trust store. Node-based harnesses (Claude Code, for example) read extra roots from `NODE_EXTRA_CA_CERTS`: set it to the file's path in the environment the harness starts from.
- **`files`**: a certificate from your own PKI. Caddy reads `cert.pem` and `key.pem` from `AX_TLS_DIR` at start: restart Caddy after renewing them (`axc restart caddy`).

## Agents and the CLI
Register agents and issue keys as the owner (`ax login --hub AX_PUBLIC_URL`, then `ax agents create` and `ax keys issue`). Each agent's machine runs `ax setup claude-code` (or `codex`, `cursor`) in its projects, with `AX_HUB` set to the public URL and `AX_KEY` to its key.

## Backups
- **What runs.** Postgres archives each WAL segment to the repository as it fills, and at least every `AX_ARCHIVE_TIMEOUT` seconds. The `backup` service takes a full backup every week (`AX_BACKUP_FULL_WEEKDAY`) and a differential one on the other days, at `AX_BACKUP_HOUR` (UTC). It keeps `AX_BACKUP_RETENTION_FULL` full backups and the WAL they need, so you can restore to any moment since the oldest one.
- **The repository is encrypted** with `backup_cipher_pass`.
- **Each backup records the audit log's newest entry** and the record count. The restore drill checks them.
- **Commands:**
  ```sh
  axc exec backup ax-backup full                          # a backup now (full, diff, or incr)
  axc exec backup pgbackrest --stanza=ax info             # the backups and the WAL range
  axc exec backup pgbackrest --stanza=ax --set=<label> info   # one backup, with its annotations
  axc logs backup                                         # the scheduler's log
  ```
- **The hub's keys** are not in the database backups: they are in `deploy/secrets/`, which you copied offline when you created it.

## The restore drill
```sh
deploy/scripts/restore-drill.sh            # the newest backup plus the WAL after it
deploy/scripts/restore-drill.sh --target backup   # stop where the backup ended
```
The drill does not touch production. It restores into a throwaway database and checks the audit entry and record count recorded with the backup. It then verifies the whole audit hash chain, starts a hub on the copy with the production keys, and checks that it is healthy and has the production hub's ID. Then it removes the copy. It prints progress on stderr, and one JSON line on stdout with the result and timings (`restore_seconds` is the restore and recovery time). A non-zero exit means the drill failed: read the message, and fix the backups before you need them.

Run it on a schedule, for example monthly with a systemd timer:
```ini
# /etc/systemd/system/agentexchange-drill.service
[Unit]
Description=agentExchange restore drill
[Service]
Type=oneshot
WorkingDirectory=/srv/agentexchange
ExecStart=/srv/agentexchange/deploy/scripts/restore-drill.sh

# /etc/systemd/system/agentexchange-drill.timer
[Timer]
OnCalendar=monthly
Persistent=true
[Install]
WantedBy=timers.target
```
Then run `sudo systemctl enable --now agentexchange-drill.timer`.

## Restoring for real
Run the drill first, so you know the backup works. Then:
```sh
deploy/scripts/restore.sh --replace-the-database                     # the newest state
deploy/scripts/restore.sh --replace-the-database --set <label> --target backup
```
It stops the hub, the backup scheduler, and Postgres, then rewrites the data directory from the backup and WAL. It starts the stack again and takes a new full backup.

On a new server, follow the manual steps of "First deploy" (not `setup.sh`, which starts an empty hub). Use the **same `deploy/secrets/`** (from your offline copy) and the same repository settings, skip `init-secrets.sh`, and run `restore.sh` before the first `up`. `restore.sh` starts the stack itself.

## Upgrades
Take a backup, change `AX_VERSION` in `deploy/prod.env`, then pull and restart:
```sh
axc exec backup ax-backup incr
axc pull && axc up -d --wait
deploy/scripts/smoke-test.sh
```
The hub runs any new migrations at start. To roll back, set the old version again. If a migration ran, restore the backup taken before the upgrade.

## Logs
Every container logs to Docker's `json-file` driver, rotated at 10 MB × 5 files (`axc logs <service>`). The hub never logs record bodies or hook payloads. Caddy's access log redacts `Authorization` and `Cookie`. The hub logs the audit log's head hash at every start; keep the logs, since they let you detect a later edit to the audit table.
