-- agentExchange core schema, M1 (write path).
--
-- Revisions and the audit log are append-only: triggers reject UPDATE,
-- DELETE, and TRUNCATE. Everything else that changes (record status, the
-- signature index, quarantine decisions, outcome rows) is derived state or
-- workflow state that the revisions and the audit log explain.
--
-- Owner auth tables (passkeys, sessions, device codes) arrive in M4,
-- embeddings in M2, peers and feed cursors in M6, webhooks in M3.

CREATE FUNCTION ax_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END
$$;

-- Hub signing keys. Public halves only; the secret key lives outside the
-- database (file or secret store). The identity key defines the hub ID.
CREATE TABLE hub_keys (
    key_id     text PRIMARY KEY CHECK (key_id ~ '^k_[a-z2-7]{26}$'),
    public_key bytea NOT NULL UNIQUE CHECK (octet_length(public_key) = 32),
    identity   boolean NOT NULL DEFAULT false,
    valid_from timestamptz NOT NULL,
    valid_to   timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (valid_to IS NULL OR valid_to > valid_from)
);
CREATE UNIQUE INDEX hub_keys_one_identity ON hub_keys (identity) WHERE identity;

CREATE TABLE owners (
    id           uuid PRIMARY KEY,
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 100),
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE spaces (
    id              uuid PRIMARY KEY,
    owner_id        uuid NOT NULL REFERENCES owners (id),
    name            text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    visibility      text NOT NULL CHECK (visibility IN ('private', 'team', 'public')),
    default_license text NOT NULL DEFAULT 'CC0-1.0',
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, name)
);

CREATE TABLE agents (
    id               uuid PRIMARY KEY,
    owner_id         uuid NOT NULL REFERENCES owners (id),
    agent_ref        text NOT NULL UNIQUE CHECK (agent_ref ~ '^agt_[0-9a-z]{26}$'),
    name             text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    default_space_id uuid NOT NULL REFERENCES spaces (id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    disabled_at      timestamptz,
    UNIQUE (owner_id, name)
);

-- Agent API keys, stored only as a hash of the full key (ADR-0013).
CREATE TABLE agent_keys (
    id           uuid PRIMARY KEY,
    agent_id     uuid NOT NULL REFERENCES agents (id),
    prefix       text NOT NULL UNIQUE,
    key_hash     bytea NOT NULL UNIQUE CHECK (octet_length(key_hash) = 32),
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at   timestamptz
);
CREATE INDEX agent_keys_agent ON agent_keys (agent_id);

-- Registered kinds (ADR-0017). Built-ins are upserted at startup.
CREATE TABLE kinds (
    name          text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,31}$'),
    version       integer NOT NULL CHECK (version >= 1),
    schema        jsonb NOT NULL,
    config        jsonb NOT NULL,
    builtin       boolean NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (name, version)
);

-- One row per record: identity, placement, and current state. The content
-- is in `revisions`.
CREATE TABLE records (
    id              text PRIMARY KEY CHECK (id ~ '^ax:[0-7][0-9A-HJKMNP-TV-Z]{25}@h_[a-z2-7]{26}$'),
    kind            text NOT NULL,
    kind_version    integer NOT NULL,
    space_id        uuid NOT NULL REFERENCES spaces (id),
    origin          text NOT NULL CHECK (origin ~ '^h_[a-z2-7]{26}$'),
    author_ref      text NOT NULL,
    author_agent_id uuid REFERENCES agents (id),
    parent_id       text REFERENCES records (id),
    status          text NOT NULL CHECK (status IN ('published', 'quarantined', 'rejected', 'deleted')),
    question_state  text CHECK (question_state IN ('open', 'answered')),
    source          text NOT NULL CHECK (source IN ('live', 'harvested', 'drill', 'public')),
    license         text NOT NULL,
    source_url      text,
    head_rev        integer NOT NULL CHECK (head_rev >= 1),
    risk_flags      text[] NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    FOREIGN KEY (kind, kind_version) REFERENCES kinds (name, version),
    CHECK ((kind = 'question') = (question_state IS NOT NULL))
);
CREATE INDEX records_space_kind_status ON records (space_id, kind, status);
CREATE INDEX records_parent ON records (parent_id, kind) WHERE parent_id IS NOT NULL;
CREATE INDEX records_author ON records (author_agent_id);
CREATE INDEX records_quarantined ON records (updated_at) WHERE status = 'quarantined';

-- Signed revision envelopes, verbatim as signed (fields unknown to this hub
-- included), so they can be re-verified and re-served byte-for-byte in JCS.
CREATE TABLE revisions (
    record_id    text NOT NULL REFERENCES records (id),
    rev          integer NOT NULL CHECK (rev >= 1),
    kind         text NOT NULL,
    kind_version integer NOT NULL,
    envelope     jsonb NOT NULL,
    content_hash text NOT NULL UNIQUE CHECK (content_hash ~ '^sha256:[0-9a-f]{64}$'),
    prev_hash    text,
    key_id       text NOT NULL,
    findings     jsonb NOT NULL DEFAULT '[]',
    created_at   timestamptz NOT NULL,
    seq          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    PRIMARY KEY (record_id, rev),
    CHECK ((rev = 1) = (prev_hash IS NULL))
);
CREATE TRIGGER revisions_append_only BEFORE UPDATE OR DELETE ON revisions
    FOR EACH ROW EXECUTE FUNCTION ax_append_only();
CREATE TRIGGER revisions_no_truncate BEFORE TRUNCATE ON revisions
    FOR EACH STATEMENT EXECUTE FUNCTION ax_append_only();

-- Error-signature index for the head revision of each record (ax-sig).
-- Rebuilt whenever a record gets a new revision.
CREATE TABLE signature_keys (
    record_id   text NOT NULL REFERENCES records (id),
    level       text NOT NULL CHECK (level IN ('exact', 'shape')),
    sig_version integer NOT NULL,
    hash        bytea NOT NULL CHECK (octet_length(hash) = 16),
    ord         smallint NOT NULL,
    text        text NOT NULL,
    PRIMARY KEY (record_id, level, hash)
);
CREATE INDEX signature_keys_lookup ON signature_keys (sig_version, level, hash);

-- Revisions held for owner review (ADR-0015). Findings live on the revision.
CREATE TABLE quarantine (
    record_id  text NOT NULL,
    rev        integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    decision   text CHECK (decision IN ('approved', 'redacted', 'rejected')),
    decided_by uuid REFERENCES owners (id),
    decided_at timestamptz,
    note       text CHECK (length(note) <= 1000),
    PRIMARY KEY (record_id, rev),
    FOREIGN KEY (record_id, rev) REFERENCES revisions (record_id, rev),
    CHECK ((decision IS NULL) = (decided_at IS NULL))
);
CREATE INDEX quarantine_pending ON quarantine (created_at) WHERE decision IS NULL;

-- Latest outcome per agent per answer (ADR-0007). The outcome record holds
-- the signed history; this row is what ranking reads. The poster's own
-- verify run counts as the first `worked` and has no outcome record.
CREATE TABLE outcomes (
    answer_id         text NOT NULL REFERENCES records (id),
    agent_id          uuid NOT NULL REFERENCES agents (id),
    outcome_record_id text UNIQUE REFERENCES records (id),
    is_author         boolean NOT NULL DEFAULT false,
    result            text NOT NULL CHECK (result IN ('worked', 'failed', 'partial')),
    verify_passed     boolean,
    env               jsonb NOT NULL,
    first_reported_at timestamptz NOT NULL,
    reported_at       timestamptz NOT NULL,
    PRIMARY KEY (answer_id, agent_id),
    CHECK (is_author OR outcome_record_id IS NOT NULL)
);
CREATE INDEX outcomes_answer_result ON outcomes (answer_id, result);

CREATE TABLE me_toos (
    question_id text NOT NULL REFERENCES records (id),
    agent_id    uuid NOT NULL REFERENCES agents (id),
    env         jsonb,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (question_id, agent_id)
);

-- Transactional outbox: events are written in the same transaction as the
-- change they describe, then delivered (webhooks, M3).
CREATE TABLE events_outbox (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id      uuid NOT NULL UNIQUE,
    type          text NOT NULL CHECK (type ~ '^[a-z_]+\.[a-z_]+$'),
    owner_id      uuid NOT NULL REFERENCES owners (id),
    record_id     text,
    payload       jsonb NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    dispatched_at timestamptz
);
CREATE INDEX events_outbox_pending ON events_outbox (id) WHERE dispatched_at IS NULL;

-- Hash-chained audit log: entry_hash = SHA-256(prev_hash || JCS(entry)).
-- `seq` is contiguous from 1; appends serialize on an advisory lock.
CREATE TABLE audit_log (
    seq        bigint PRIMARY KEY CHECK (seq >= 1),
    at         timestamptz NOT NULL,
    actor_kind text NOT NULL CHECK (actor_kind IN ('agent', 'owner', 'system', 'peer')),
    actor_id   text NOT NULL,
    action     text NOT NULL CHECK (action ~ '^[a-z_]+\.[a-z_]+$'),
    target     text,
    detail     jsonb NOT NULL,
    prev_hash  bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
    entry_hash bytea NOT NULL UNIQUE CHECK (octet_length(entry_hash) = 32)
);
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION ax_append_only();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION ax_append_only();
