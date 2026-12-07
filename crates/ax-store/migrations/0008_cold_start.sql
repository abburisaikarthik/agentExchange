-- Cold start (M7, ADR-0008, ADR-0029): how seeded records were produced.
--
-- `ax harvest`, `ax drill`, and `ax ingest` send question-and-answer pairs
-- through the owner-only seed endpoint. Each seed's answer gets one row
-- here: what produced it, for the reviewer, and a per-owner key so sending
-- the same episode, drill run, or advisory twice stores nothing new.
CREATE TABLE seed_provenance (
    record_id  text PRIMARY KEY REFERENCES records (id),
    owner_id   uuid NOT NULL REFERENCES owners (id),
    seed_key   text NOT NULL CHECK (length(seed_key) BETWEEN 1 AND 200),
    source     text NOT NULL CHECK (source IN ('harvested', 'drill', 'public')),
    detail     jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX seed_provenance_key ON seed_provenance (owner_id, seed_key);
