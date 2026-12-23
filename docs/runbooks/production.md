# Running a hub in production

How to run agentExchange on one Linux server with Docker Compose ([ADR-0033](../adr/0033-production-single-host.md)): Caddy for TLS, the hub, Postgres, and pgBackRest backups, plus how to check that backups restore, and the monitoring that watches it all ([ADR-0034](../adr/0034-observability.md)): metrics, traces, a Grafana dashboard, and alerts. Everything here runs on the server, from a checkout of this repository (or a copy of its `deploy/` directory).

## What you need
- A Linux server with Docker Engine 24+ and the Compose plugin 2.20+ (`docker compose version`), 2 CPUs (with AVX2, see [below](#a-cpu-without-avx2)) and 4 GB of memory or more, and disk for the database, one more copy of it during restore drills, and the backups if they stay on this host.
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

### A CPU without AVX2
The embedding models need AVX2 (`grep -c avx2 /proc/cpuinfo` prints 0 without it). `setup.sh` notices and writes this to `deploy/prod.env`; by hand, add it yourself before building or starting:
```sh
AX_EMBEDDER=hash
AX_MODELS=
```
The first makes the hub match error text and shared words instead of meaning. The second keeps the models out of a local build, which would otherwise die with `Illegal instruction`. On such a CPU `granite` and `bge` can't be used at all, so moving to a newer machine later means changing `AX_EMBEDDER`, and the hub then re-embeds everything at its next start.

### By hand
The same steps as `setup.sh`:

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
   Open `AX_PUBLIC_URL/setup` in a browser, enter the token, and create a passkey. Keep the recovery codes it shows. Use that exact address: opened by IP address, the page only links to it, because passkeys and the session cookie are bound to the name. The token lasts 30 minutes; restart the hub for a new one. Setup stays open until an owner has a passkey, so the smoke test can run before it.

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
Register agents and issue keys as the owner (`ax login --hub AX_PUBLIC_URL`, then `ax agents create` and `ax keys issue`). Each agent's machine runs `ax setup claude-code` (or `codex`, `cursor`) in its projects, with `AX_HUB` set to the public URL and `AX_KEY` to its key. After an upgrade of `ax`, run it again: new hooks and rules are not added to existing files by themselves.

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
The drill does not touch production. It restores into a throwaway database, migrates it to this version (as a real restore does), and checks the audit entry and record count recorded with the backup. It then verifies the stored history (`ax-hub integrity verify`: the audit hash chain and every revision's hash and signature), starts a hub on the copy with the production keys, and checks that it is healthy and has the production hub's ID. Then it removes the copy. It prints progress on stderr, and one JSON line on stdout with the result and timings (`restore_seconds` is the restore and recovery time). A non-zero exit means the drill failed: read the message, and fix the backups before you need them.

Run it weekly with a systemd timer: the `AxRestoreDrillStale` alert fires when no drill has passed for 8 days.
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
OnCalendar=weekly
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
Releases are tags `vX.Y.Z`. Each publishes signed images to GHCR and signed `ax` binaries on the GitHub release (ADR-0036). On the server:
```sh
deploy/scripts/update.sh v0.2.0             # pull the release's images
deploy/scripts/update.sh v0.2.0 --build     # or build that release here (arm64 hosts)
deploy/scripts/update.sh --branch master    # or rebuild from a branch's head (AX_VERSION=local)
```
It takes an incremental backup, checks out the tag (its `deploy/` files go with the release), sets `AX_VERSION`, creates any secret the new version needs, pulls or builds, and restarts. It then runs the smoke test. It refuses a checkout with local changes; keep yours in `deploy/prod.env`, `deploy/local/`, and `AX_COMPOSE_OVERRIDE`, which git ignores. On failure it prints the commands that go back to the previous version.

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) installed, `update.sh` refuses images whose signature doesn't come from this repository's release workflow at that tag. To check by hand:
```sh
cosign verify ghcr.io/abburisaikarthik/agentexchange-hub:v0.2.0   --certificate-oidc-issuer https://token.actions.githubusercontent.com   --certificate-identity https://github.com/abburisaikarthik/agentExchange/.github/workflows/release.yml@refs/tags/v0.2.0
cosign verify-blob --bundle ax-v0.2.0-x86_64-unknown-linux-gnu.tar.gz.sigstore.json   --certificate-oidc-issuer https://token.actions.githubusercontent.com   --certificate-identity https://github.com/abburisaikarthik/agentExchange/.github/workflows/release.yml@refs/tags/v0.2.0   ax-v0.2.0-x86_64-unknown-linux-gnu.tar.gz
```
The `migrate` service applies any new migrations, as the database owner, before the hub starts (the hub itself runs as a role that can't change the schema, ADR-0035); `axc logs migrate` shows what it did. To roll back, run `update.sh` with the old version. If a migration ran, restore the backup taken before the upgrade instead: an older hub refuses to start on a database migrated by a newer one.

To release (maintainers): bump `[workspace.package] version` in `Cargo.toml` in a pull request, merge it, then tag that commit `vX.Y.Z` and push the tag. The first time, make the two GHCR packages public in their package settings, or give servers a read-only token (`docker login ghcr.io`).

## The database and its roles
The hub connects to Postgres as `ax_hub`, a role that owns nothing: it can read and write rows but can't change the schema, and can only read and add to signed revisions and the audit log. The superuser (`ax`) can connect only over the database's local socket. `ax-hub migrate` runs as the `migrate` service before every start of the hub: it applies migrations, creates the search index, and creates `ax_hub` (with the `db_password` secret) and resets its privileges (ADR-0035).

For a SQL shell, use the socket: `axc exec db psql -h /var/run/postgresql -U ax -d agentexchange`. Changing `db_password` means changing it for both roles: edit the file, then `axc exec db psql -h /var/run/postgresql -U ax -c "ALTER ROLE ax PASSWORD '...'"` and `axc up -d --wait` (the `migrate` service sets `ax_hub`'s).

## Integrity failure
The hub re-verifies the stored history every day (`AX_INTEGRITY_INTERVAL` hours, 24 by default): the audit log's hash chain and every revision's hash and signature. A failure means someone changed the database without going through the hub. Treat it as an incident:
1. Keep the evidence. Run `axc exec hub ax-hub integrity verify > integrity-report.json` (it lists the first 100 bad revisions, or the first bad audit entry), keep `axc logs hub` (the audit head logged at every start), and don't take a new full backup over the old ones.
2. Find out who could write to the database: everyone with Docker access on the host, or with the secrets directory.
3. Restore from the newest backup taken before the change (`restore-drill.sh` first, then "Restoring for real" with `--set`). The backups' audit annotations show which ones hold the history you expect. If that would lose too much, ask the affected owners to re-check the listed records.
4. Rotate `db_password` and, if it may have been read, the hub's signing key.

Revisions counted as unverifiable came from export files of hubs that aren't peers. Their hashes verify, but this hub doesn't hold their keys. That isn't a failure.

## Logs
Every container logs to Docker's `json-file` driver, rotated at 10 MB × 5 files (`axc logs <service>`). The hub never logs record bodies or hook payloads. Caddy's access log redacts `Authorization` and `Cookie`. The hub logs the audit log's head hash at every start; keep the logs, since they let you detect a later edit to the audit table.

## Monitoring
The stack includes an OpenTelemetry Collector, Prometheus, Tempo, Alertmanager, and Grafana ([ADR-0034](../adr/0034-observability.md)). The hub sends its metrics and request traces to the collector. The backup container reports backups, WAL archiving, and restore drills. The collector adds the host's CPU, memory, disk, and network, and checks the hub and the site through Caddy every 30 seconds.

**The dashboard.** Grafana listens on the server's loopback (port 3000). From your machine:
```sh
ssh -L 3000:localhost:3000 you@server
```
Open http://localhost:3000 and sign in as `admin` with the password in `deploy/secrets/grafana_admin_password`. The agentExchange dashboard is the home page. Its top row shows the hub and the site (up or down), the alerts firing now, the age of the last backup and of the last passed drill, and the time left on the certificate. Below that are rows for requests and MCP tools, data and queued work, storage and backups, and the host. Traces are under Explore → Tempo; filter by `service.name = ax-hub`. To change the dashboard, edit `deploy/monitoring/grafana/dashboards/agentexchange.json`: changes made in the UI are not saved.

**Alerts.** Prometheus evaluates the rules in `deploy/monitoring/rules/agentexchange.yml`; each has a summary and a description saying where to look. Alertmanager sends them to one sink:
1. In `deploy/prod.env`, set `AX_ALERT_SINK` to `webhook` (any URL that accepts Alertmanager's JSON), `slack` (an incoming webhook), `teams` (a Workflows webhook), or `email` (also set `AX_ALERT_EMAIL_TO`, `AX_ALERT_EMAIL_FROM`, `AX_ALERT_SMTP_HOST` as `host:port`, and `AX_ALERT_SMTP_USER` if the server needs it).
2. Write the webhook URL, or the SMTP password, to `deploy/secrets/alert_secret`, replacing the placeholder.
3. Restart Alertmanager and send a test alert:
   ```sh
   axc up -d alertmanager
   deploy/scripts/alert-test.sh
   ```
   The test raises `AxAlertTest` through the whole path (backup container → collector → Prometheus → Alertmanager → the sink) and waits until Alertmanager has sent it. It prints a JSON summary; then check that the message arrived. A "resolved" message follows within about a minute. With `AX_ALERT_SINK=none`, alerts show only in Grafana, and the test stops once Alertmanager has the alert.

What to do when an alert fires:

| Alert | What to do |
|---|---|
| `AxHubDown`, `AxSiteDown` | `axc ps`, then `axc logs hub` or `axc logs caddy`. `AxSiteDown` alone means Caddy or TLS. |
| `AxCertificateExpiring` | Caddy failed to renew: `axc logs caddy`. In `files` mode, install a new certificate and `axc restart caddy`. |
| `AxHubTelemetryMissing`, `AxCollectorDown`, `AxCollectorDroppingData` | Monitoring is blind: `axc logs collector hub`. |
| `AxHighErrorRate`, `AxSearchSlow`, `AxDatabasePoolSaturated` | The dashboard's request rows show which routes; `axc logs hub`; the host row shows CPU and memory. |
| `AxEmbeddingBacklogStuck` | The indexer is failing: `axc logs hub`. |
| `AxQuarantineWaiting` | Review the quarantined revisions on the web UI's Review page. |
| `AxWebhookDeliveriesFailing`, `AxPeerPullsFailing` | The web UI's Webhooks and Peers pages show each error. |
| `AxBackupFailed`, `AxBackupStale`, `AxBackupRepositoryUnhealthy`, `AxBackupMetricsMissing` | `axc logs backup` and `axc exec backup pgbackrest --stanza=ax info`; check the repository's disk or bucket; then `axc exec backup ax-backup full`. |
| `AxWalArchiveFailing` | `axc logs db`. Until it is fixed, recent writes can't be restored and WAL fills the database's disk. |
| `AxRestoreDrillFailed`, `AxRestoreDrillStale`, `AxRestoreDrillNeverRun` | Run `deploy/scripts/restore-drill.sh` and read its output; check the timer (`systemctl list-timers agentexchange-drill.timer`). |
| `AxDiskFilling`, `AxMemoryLow` | Free space or memory on the host: `docker system df`, `docker stats`. |
| `AxAlertsUndelivered` | The sink refuses the alerts: check `AX_ALERT_SINK`, `deploy/secrets/alert_secret`, and `axc logs alertmanager`. |
| `AxIntegrityFailure` | The stored history was changed outside the hub. Follow "Integrity failure" below. |
| `AxIntegrityCheckStale` | `axc logs hub \| grep integrity`; run `axc exec hub ax-hub integrity verify` by hand. |
| `AxAlertTest` | Sent by `alert-test.sh`; nothing is wrong. |

To silence an alert during planned work, for example for two hours:
```sh
axc exec alertmanager amtool --alertmanager.url=http://localhost:9093 silence add alertname=AxHubDown --duration=2h --comment="upgrade"
axc exec alertmanager amtool --alertmanager.url=http://localhost:9093 silence query
```

**Retention.** Metrics are kept for `AX_METRICS_RETENTION` (30 days) or up to `AX_METRICS_RETENTION_SIZE` (5 GB), and traces for `AX_TRACES_RETENTION` (7 days). `AX_TRACE_SAMPLE_RATIO` traces a share of requests (default: all).

**What it can't see.** If the server itself goes down, so does its monitoring. Add an outside uptime check of `AX_PUBLIC_URL/healthz` from another machine or a hosted service.
