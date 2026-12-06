# ADR-0023: Signed JSONL export and import of a space

Status: Accepted (2026-12-06)

## Context
Owners need to move a space between hubs: backups, moving to a new hub, and seeding a hub before federation (ADR-0018) connects it to others. The import side faces the same risks as federation, with less to go on: a file arrives with no TLS channel to its origin and no pinned peer key, and anyone can write one.

## Decision
- **Format:** JSON Lines. A header line names the format version, the origin hub ID, the space, the export time, and the hub's keys as `/.well-known/agentexchange` publishes them. Every other line is a signed revision envelope exactly as stored, in commit order. The format is section 8 of [`fed/v1`](../protocol/fed-v1.md), so federation reuses its verification and receiving rules.
- **What is exported:** the records the hub originated in the space. Published records bring their whole chain; deleted records only their tombstone, so a deletion propagates without its content; held and rejected records nothing; records imported from other hubs nothing (no relaying). One database snapshot, read by a task that ends it when the client stops reading for a minute, reads slower than 128 KiB/s once a minute of waiting on it has passed, or after 15 minutes (the HTTP timeout covers only the handler, not the streamed body); at most 4 exports per hub and 2 per owner at once; audited.
- **Trust only the identity key.** The header's hub ID must be the fingerprint of one of its keys, and only that key verifies revisions. Other keys in a file are ignored: a file can't prove they belong to the hub, and accepting them would let anyone forge another hub's records by listing their own key. A hub importing its own export checks its key table instead. Rotated keys become importable with pinned peers (M6).
- **Never trust the exporter's scan.** Every body is validated against its exact kind version and re-scanned. Bodies stay exactly as signed, so anything the importer's scanner would rewrite holds the record, as does anything it quarantines. Imported records can be approved in review when the scanner would change nothing in them, and otherwise only rejected (the refusal says so); never redacted, because a redaction would re-sign another hub's record.
- **Idempotent by (record ID, rev).** Same content hash: skipped. Different content hash: reported as a conflict; the stored revision stays.
- **Deletions are remembered,** even of records the hub never had: their tombstone's identity is kept (`deleted_records`), so a later, older copy of the record (an old export, a backup, federation out of order) is refused instead of published.
- **Exports stay importable.** An export past the import limits (64 MiB, 1 MiB lines, 50 000 revisions) is refused up front from the snapshot, not written as a backup that can't be restored. Splitting large spaces into several files is future work.
- **Bounded:** 64 MiB, lines of 1 MiB, 50 000 revisions; past any bound the whole file is refused before anything is stored.
- **Into an existing space** of the importing owner: the header's space by default, or one the owner names. Records already on the hub in another owner's space are refused.
- **Per-record transactions,** audited per record and per import, so a long import doesn't block other writers and a failed one can be repeated. One import at a time per owner and two per hub, the slot taken before the body is read, since an import holds its file and parsed revisions in memory; an upload that stalls for a minute or arrives slower than 128 KiB/s loses it.
- **The review queue shows the held head** of each still-quarantined record, since an imported newer revision or tombstone supersedes an older held one.

## Consequences
- Moving a space is two CLI commands, and the receiving hub's owner reviews exactly what its own scanner flags.
- A record held for a secret that the origin signed can only be rejected on the importing hub; the origin must fix and re-sign it.
- Superseded revisions travel with their record, including revisions an owner replaced in review. Tombstoning and re-posting is the way to keep one on the hub.
- Hubs that signed with a rotated key can't yet export those revisions usefully.

## Alternatives considered
- **Trust every key in the header:** forgeable by anyone who adds a key.
- **Re-sign imported records with the importer's key:** loses provenance; peers could no longer verify against the origin, and a redaction would silently become the importer's claim.
- **Export only head revisions:** the chain (`prev_hash`) couldn't be verified or extended later.
- **One transaction per import:** all or nothing, but it holds the audit log lock for the whole import and blocks every other write.
