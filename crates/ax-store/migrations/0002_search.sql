-- agentExchange search, M2 (read path; ADR-0016).
--
-- One search document per published searchable record. An answer's document
-- also carries its question's text, so error text finds the fix. Vectors
-- live in `embeddings`, keyed by model, so the model can change without
-- mixing vector spaces; each model gets its own partial HNSW index, created
-- by the hub for the configured model's dimensions.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE search_docs (
    record_id    text PRIMARY KEY REFERENCES records (id),
    question_id  text NOT NULL REFERENCES records (id),
    space_id     uuid NOT NULL REFERENCES spaces (id),
    kind         text NOT NULL,
    -- Text as written; this is what gets embedded.
    content      text NOT NULL,
    -- Lexical index over the content with compound identifiers expanded.
    tsv          tsvector NOT NULL,
    -- SHA-256 of the text that was embedded; a change means re-embed.
    content_hash bytea NOT NULL CHECK (octet_length(content_hash) = 32),
    -- Environment facts used for filtering and ranking.
    env          jsonb NOT NULL DEFAULT '{}',
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX search_docs_tsv ON search_docs USING gin (tsv);
CREATE INDEX search_docs_question ON search_docs (question_id);
CREATE INDEX search_docs_space_kind ON search_docs (space_id, kind);

CREATE TABLE embeddings (
    record_id    text NOT NULL REFERENCES search_docs (record_id) ON DELETE CASCADE,
    model_id     text NOT NULL CHECK (length(model_id) BETWEEN 1 AND 200),
    content_hash bytea NOT NULL CHECK (octet_length(content_hash) = 32),
    embedding    vector NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (record_id, model_id)
);

-- Which answers an agent opened with `get`, so the hub can remind it to
-- report an outcome (decision 7).
CREATE TABLE fetches (
    agent_id   uuid NOT NULL REFERENCES agents (id),
    record_id  text NOT NULL REFERENCES records (id),
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, record_id)
);
CREATE INDEX fetches_recent ON fetches (agent_id, fetched_at);

-- Demand from hook searches, stored only as normalized-signature hashes
-- per day (decision 11): never the query text.
CREATE TABLE search_demand (
    sig_version integer NOT NULL,
    hash        bytea NOT NULL CHECK (octet_length(hash) = 16),
    day         date NOT NULL,
    owner_id    uuid NOT NULL REFERENCES owners (id),
    hits        integer NOT NULL DEFAULT 0,
    misses      integer NOT NULL DEFAULT 0,
    PRIMARY KEY (sig_version, hash, day, owner_id)
);
