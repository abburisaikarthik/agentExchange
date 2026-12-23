# ADR-0033: Production on one host: Compose, Caddy, secret files, pgBackRest

Status: Accepted (2026-12-07). Refines ADR-0021's deployment and defers its OpenTofu provisioning.

## Context
ADR-0021 put production on a VPS behind Caddy, with Postgres in a container, continuous WAL backups to S3-compatible storage, restore drills, and OpenTofu for provisioning. The first production hubs run on a single Linux server their operator already has: a rented VPS or a machine on an office or home network, where the hub's name may be private and its backups may go to a local disk or a NAS rather than S3. The deployment has to work for both without forking, keep secrets out of images and the environment, and prove that backups restore.

## Decision
- **One Compose file for production** (`deploy/compose.prod.yml`) with four services: Caddy, the hub, Postgres, and a backup scheduler. Settings live in `deploy/prod.env` (from `prod.env.example`); secrets are files in `deploy/secrets/`. Both are ignored by git and by the Docker build context. The development Compose file builds the same hub image.
- **The hub image** (`deploy/Dockerfile`) pins its base images by digest, runs as uid 10001, and ships the web UI and both embedding models at their pinned revisions (`ax-hub models fetch` at build time), so the hub starts without network access. Its healthcheck is `ax-hub healthcheck`, which asks `/healthz` (and so the database) over loopback; the image has no shell tools to do it. Both models need a CPU with AVX2 (the prebuilt ONNX Runtime ends with an illegal instruction without it), so `setup.sh` checks for it and otherwise sets `AX_EMBEDDER=hash` and builds no models (`AX_MODELS=`); the hub itself refuses to load a model there, with an error that says so. Compose runs it with a read-only root filesystem, every capability dropped, `no-new-privileges`, a process limit, and a memory limit.
- **TLS at Caddy, in one of three modes** (`AX_TLS_MODE`):
  - `acme`: a public name, certificates from Let's Encrypt or ZeroSSL;
  - `internal`: a private name or address, signed by Caddy's own CA, whose root clients install (`deploy/scripts/export-ca.sh` prints it);
  - `files`: a certificate from the operator's own PKI.

  Caddy redirects HTTP to HTTPS, sends HSTS, passes `/mcp`'s event streams through unbuffered, and replaces any client-sent `X-Forwarded-For` with the address it sees; the hub reads that header's rightmost value. Caddy's admin API is off. Passkeys need a DNS name (WebAuthn has no IP-address relying parties), so an owner who signs in needs one, even on a LAN; agents and the CLI also work by address.
- **Secrets are files, never environment variables or image layers.**
  - The hub reads the database password from `AX_DATABASE_PASSWORD_FILE` (it replaces any password in `AX_DATABASE_URL`), and its signing and webhook keys from `AX_KEY_FILE` and `AX_WEBHOOK_KEY_FILE`. Postgres reads `POSTGRES_PASSWORD_FILE`, and pgBackRest's config is written at container start from secret files, readable only by the postgres user.
  - `deploy/scripts/init-secrets.sh` creates them once, in a directory only the operator can enter.
  - Production sets `AX_CREATE_KEYS=false`: a missing or unmounted key stops the hub, instead of quietly giving it a new identity that peers don't know and that signs nothing they pinned.
- **Backups with pgBackRest** to a `posix` repository (a host directory, another disk, or a NAS mount) or any S3-compatible store (`AX_BACKUP_REPO`):
  - Postgres archives every WAL segment as it fills, and at least every `AX_ARCHIVE_TIMEOUT` (60 s by default), which bounds the work lost with the server.
  - The scheduler takes a full backup weekly and a differential one on the other days, at a set hour, and keeps four full backups and the WAL between them. That gives point-in-time recovery to any moment in that window.
  - The repository is always encrypted (AES-256-CBC) with a passphrase from the secrets, so a copied NAS share or bucket reveals nothing.
  - Each backup is annotated with the audit log's newest entry (its sequence number and hash) and the record count, read as it starts. With the head hash also logged at every boot, a later edit to the audit table can be detected against both.
- **A restore drill** (`deploy/scripts/restore-drill.sh`) restores the newest backup, plus the WAL after it, into a throwaway database. It then checks four things:
  - the annotated audit entry is there, byte for byte;
  - the audit chain verifies end to end (`ax-hub audit verify`);
  - no records are missing;
  - a hub started on the copy with the production keys becomes healthy and has the production hub's ID.

  The copy archives nothing, and its hub sits on a network with no route out, so no webhook delivery or peer pull leaves the drill. CI runs the drill against both kinds of repository on every change to `deploy/`. Production runs it on a schedule (the runbook has a systemd timer). `deploy/scripts/restore.sh` performs a real restore in place, then takes a fresh full backup.
- **OpenTofu is deferred.** A single existing host needs no provisioning: the deployment unit is the Compose project. When a cloud target comes (a VPS created from code, or managed DNS and storage), `deploy/opentofu/` will hold it, and the Compose project stays what runs on the machine.

## Consequences
- One server with Docker Engine and the Compose plugin is enough. The same files serve a public VPS (ACME, S3) and a private LAN server (internal CA, local or NAS backups).
- The operator must keep an offline copy of `deploy/secrets/`. Backups can't be decrypted without the passphrase, and a hub restored without its keys has a different identity.
- Clients of a hub using the `internal` mode must trust its root certificate: the operating system's store for `ax` (which uses the platform verifier), and `NODE_EXTRA_CA_CERTS` for Node-based harnesses.
- A drill needs disk space for one more copy of the database while it runs.

## Alternatives considered
- **WAL-G.** Also continuous archiving to S3 or a directory, but it is a downloaded binary rather than a signed package from the PostgreSQL repository, and pgBackRest's verification, retention, delta restore, and encryption are more complete.
- **Nightly `pg_dump`.** It loses up to a day of work and restores slowly at size. No point-in-time recovery.
- **Secrets in environment variables.** They show up in `docker inspect`, crash reports, and child processes.
- **Kubernetes or Swarm.** A cluster to run one hub; more to operate than it saves.
- **Plain systemd services without containers.** No pinned, reproducible runtime, and the hub's dependencies (ONNX Runtime, glibc version) become the host's problem.
