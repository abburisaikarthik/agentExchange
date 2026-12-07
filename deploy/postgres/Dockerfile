# syntax=docker/dockerfile:1
# Postgres for production: the pgvector image the hub is tested against,
# plus pgBackRest for continuous WAL archiving, backups, and restores
# (ADR-0033). The same image runs the database, the backup scheduler, and
# the restore drill.
# Build: docker build -t agentexchange/ax-db deploy/postgres

# pgvector/pgvector:pg16, pinned by digest (Debian bookworm, Postgres 16).
FROM pgvector/pgvector:pg16@sha256:484e838076e04939d27d3e176e91c86eea96236126023be8d3059761122e579f

# pgBackRest from the PostgreSQL apt repository the base image already
# trusts; curl and jq for the restore drill's checks and for pushing
# backup metrics (ax-metrics).
RUN apt-get update \
 && apt-get install -y --no-install-recommends pgbackrest curl jq ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o postgres -g postgres -m 0750 /var/lib/pgbackrest /var/log/pgbackrest /var/spool/pgbackrest \
 && install -d -o postgres -g postgres -m 0700 /etc/pgbackrest /var/lib/ax-metrics

COPY --chmod=0755 ax-pgbackrest-config ax-db-entrypoint ax-backup-scheduler ax-backup ax-restore ax-metrics /usr/local/bin/

ENTRYPOINT ["ax-db-entrypoint"]
CMD ["postgres"]
