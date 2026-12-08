# ADR-0035: Database roles and integrity checks

Status: Accepted (2026-12-07). Extends ADR-0033's production stack.

## Context
The security review for M8 found three gaps between the threat model and the production stack:

- The hub connected to Postgres over the Docker network as the bootstrap superuser, using the same password the backups use. A stolen hub password, or SQL injected through the hub, could do anything the superuser can: drop the append-only triggers, rewrite signed revisions and the audit log, or read files on the database host.
- The threat model said revisions have "no UPDATE grants for the app role". There was no app role.
- The threat model said "an integrity job re-verifies them" (signed revisions). Nothing re-verified stored revisions. The audit chain was verified only by the restore drill.

## Decision
- **Two roles.**
  - The bootstrap superuser (`ax`) owns the schema. It may connect only over the database's local socket. The socket's volume is mounted only by the database, the backup container, and the one-shot `migrate` service.
  - The hub connects as `ax_hub` over the Docker network, with a SCRAM password. `ax_hub` owns nothing. It can't create objects, roles, or databases, inherits nothing, and has these privileges:
    - `SELECT`, `INSERT`, `UPDATE`, and `DELETE` on the tables it writes;
    - only `SELECT` and `INSERT` on `revisions` and `audit_log`;
    - only `SELECT` on the migrations table;
    - use of the sequences.

  Without ownership, `ax_hub` also can't disable or drop the append-only triggers. `PUBLIC` loses `CONNECT` on the database and `CREATE` on the schema.
- **`pg_hba` from outside the data directory.**
  - The database container writes its client-authentication rules at every start to a file outside the data directory, and passes it to Postgres with `hba_file`:
    - the superuser, over the local socket only;
    - `ax_hub`, over TCP, to the hub's database only;
    - everyone else, nowhere.
  - A restored backup therefore gets the same rules as production.
- **`ax-hub migrate`.** A new subcommand runs as the owner over the socket. It:
  - applies migrations;
  - creates the search index for the configured embedding model;
  - creates or updates `ax_hub` with the database password from the existing secret file;
  - re-applies the grants, so tables added by new migrations get them.

  An `ax_hub` given extra rights by hand is reset. If it owns objects or is the connecting role, the command refuses. Compose runs it as the `migrate` service (no network, only the socket and the password) before every hub start. The hub waits for it with `service_completed_successfully`.
- **The hub no longer migrates in production.**
  - With `AX_MIGRATE=false`, which the production Compose file sets, `serve` and the owner commands check that every migration the build knows is applied, unchanged, and that the database knows none the build doesn't. Otherwise they stop and name `ax-hub migrate`.
  - The search-index step at startup checks whether the index exists before it creates one, so it needs no DDL rights.
  - Development keeps the old behaviour: `AX_MIGRATE` defaults to `true`.
- **An integrity check.** `ax_core::integrity::verify` reads the stored history in pages and checks:
  - the audit log's hash chain;
  - every revision's content hash and Ed25519 signature:
    - this hub's own revisions, against its key table;
    - other hubs' revisions, against the keys their owners pinned;
  - that the indexed columns (record, revision, hash, previous hash, key) say what the signed envelope says;
  - that every revision's `prev_hash` is its predecessor's content hash.

  Revisions of hubs whose keys this hub doesn't hold (imported from an export file of a hub that isn't a peer) are counted as unverifiable once their hash checks out, not as failures. The check runs:
  - as `ax-hub integrity verify`, which prints a JSON report and fails when anything doesn't verify;
  - in the restore drill, after `drill-migrate`, in place of `ax-hub audit verify`;
  - in the hub every 24 hours (`AX_INTEGRITY_INTERVAL`), the first time 10 minutes after start (`AX_INTEGRITY_DELAY`). It exports `ax.integrity.*` metrics, and the dashboard shows them.

  Two alerts follow it:
  - `AxIntegrityFailure` (critical) when a check fails;
  - `AxIntegrityCheckStale` (warning) when no check has finished in two days, or none since the hub came up an hour ago.

## Consequences
- **Upgrades.** An existing installation upgrades without manual steps. The new database image writes the `pg_hba` rules, and the `migrate` service creates `ax_hub` from the existing `db_password` secret before the hub starts. Upgrading also needs the restore drill script from the same version, because the drill now runs `drill-migrate`.
- **What a stolen hub password still allows.** It reaches only `ax_hub`, and only from the Docker network. That allows reading and adding rows, but not rewriting or deleting history, changing the schema, or switching triggers off. A compromised hub process still holds the signing key, so it can add validly signed new revisions. It can't change existing ones without the check noticing.
- **What remains.**
  - The superuser stays one `docker exec` away for anyone with Docker access on the host, which is root-equivalent anyway.
  - Someone with the superuser can rewrite history and recompute the audit chain. The daily check catches edits that don't re-sign. Re-signing needs the hub's key, kept in the secrets directory.
  - The audit head recorded with every backup and logged at every boot still bounds what can be rewritten unnoticed.
- **Cost.** The check is CPU-bound (one hash and one signature check per revision) and runs off the async threads in pages of 500. At 100k revisions it takes seconds to a minute, once a day.
- **Same password.** The hub's role and the superuser share the `db_password` secret. This keeps upgrades free of a new secret. It is safe while `pg_hba` refuses the superuser over TCP. A separate secret would only matter if the socket boundary were removed.
