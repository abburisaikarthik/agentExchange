-- Federation, M6 (ADR-0018, ADR-0025, fed/v1).
--
-- Peers are per owner: an owner pins another hub's keys, says which of
-- their spaces it may read (public ones unless they list others; never
-- private ones), and whether to pull its feed into one of their spaces.

CREATE TABLE peers (
    id                   uuid PRIMARY KEY,
    owner_id             uuid NOT NULL REFERENCES owners (id),
    hub_id               text NOT NULL CHECK (hub_id ~ '^h_[a-z2-7]{26}$'),
    url                  text NOT NULL CHECK (char_length(url) BETWEEN 1 AND 2048),
    description          text NOT NULL DEFAULT '' CHECK (char_length(description) <= 200),
    -- Whether the peer may read the feed and is pulled from at all.
    enabled              boolean NOT NULL DEFAULT true,
    -- The owner's spaces the peer may read; NULL: the owner's public
    -- spaces. Checked against the spaces' owner and visibility when the
    -- feed is served, so a private space never leaves.
    shared_spaces        uuid[] CHECK (cardinality(shared_spaces) <= 100),
    -- Where records pulled from the peer go; NULL: don't pull.
    pull_space_id        uuid REFERENCES spaces (id),
    -- Weight of the peer's outcome reports in ranking.
    trust                real NOT NULL DEFAULT 1 CHECK (trust >= 0 AND trust <= 1),
    -- How far the peer's feed has been read (its opaque cursor).
    pull_cursor          text CHECK (char_length(pull_cursor) <= 200),
    last_pull_at         timestamptz,
    last_pull_error      text CHECK (char_length(last_pull_error) <= 500),
    consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    next_pull_at         timestamptz NOT NULL DEFAULT now(),
    -- A pull worker's lease on the peer, as for webhooks.
    lease_token          uuid,
    leased_until         timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, hub_id)
);
CREATE INDEX peers_hub ON peers (hub_id);
CREATE INDEX peers_due ON peers (next_pull_at) WHERE enabled AND pull_space_id IS NOT NULL;

-- A peer's signing keys, pinned when the owner added (or refreshed) it.
-- Requests and revisions from the peer verify only against these.
CREATE TABLE peer_keys (
    peer_id    uuid NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    key_id     text NOT NULL CHECK (key_id ~ '^k_[a-z2-7]{26}$'),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    valid_from timestamptz NOT NULL,
    valid_to   timestamptz,
    revoked_at timestamptz,
    pinned_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (peer_id, key_id)
);
CREATE INDEX peer_keys_key ON peer_keys (key_id);

-- The federation feed: revisions in the order they became readable, so a
-- cursor (a position here) never skips one. Rows are written at commit by
-- the trigger below, under one advisory lock, so positions follow commit
-- order: no row can commit behind a position a peer has already read.
-- A record that becomes published (again) gets its whole chain re-queued
-- at the end, so a peer that started reading while it was held still
-- gets every revision in order; a deleted record keeps only its tombstone.
CREATE TABLE fed_feed (
    seq       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    record_id text NOT NULL,
    rev       integer NOT NULL,
    UNIQUE (record_id, rev),
    FOREIGN KEY (record_id, rev) REFERENCES revisions (record_id, rev)
);

CREATE FUNCTION ax_feed_enqueue() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    cur records%ROWTYPE;
    r   integer;
BEGIN
    -- Deferred to commit: read the record as the transaction leaves it.
    SELECT * INTO cur FROM records WHERE id = NEW.id;
    IF NOT FOUND OR cur.status NOT IN ('published', 'deleted') THEN
        RETURN NULL;
    END IF;
    -- "axfeed01": positions follow commit order.
    PERFORM pg_advisory_xact_lock(7023476204563083313);
    IF cur.status = 'deleted' THEN
        DELETE FROM fed_feed WHERE record_id = cur.id AND rev <> cur.head_rev;
        INSERT INTO fed_feed (record_id, rev) VALUES (cur.id, cur.head_rev)
            ON CONFLICT DO NOTHING;
        RETURN NULL;
    END IF;
    IF TG_OP = 'INSERT' THEN
        DELETE FROM fed_feed WHERE record_id = cur.id;
    ELSIF OLD.status <> 'published' THEN
        DELETE FROM fed_feed WHERE record_id = cur.id;
    END IF;
    FOR r IN SELECT v.rev FROM revisions v
             WHERE v.record_id = cur.id
               AND NOT EXISTS (SELECT 1 FROM fed_feed f
                               WHERE f.record_id = v.record_id AND f.rev = v.rev)
             ORDER BY v.rev
    LOOP
        INSERT INTO fed_feed (record_id, rev) VALUES (cur.id, r);
    END LOOP;
    RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER records_feed_insert AFTER INSERT ON records
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ax_feed_enqueue();
CREATE CONSTRAINT TRIGGER records_feed_update AFTER UPDATE OF status, head_rev ON records
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.head_rev IS DISTINCT FROM NEW.head_rev)
    EXECUTE FUNCTION ax_feed_enqueue();

-- Records already readable when federation arrived, in commit order.
INSERT INTO fed_feed (record_id, rev)
SELECT v.record_id, v.rev
FROM revisions v JOIN records r ON r.id = v.record_id
WHERE r.status = 'published'
   OR (r.status = 'deleted' AND v.rev = r.head_rev AND v.kind = 'tombstone')
ORDER BY v.seq;

-- Outcome reports that arrived as records from other hubs (federation or
-- an export file). One counts per reporting agent of the origin hub and
-- answer, the latest winning, weighted by the importing owner's trust in
-- the origin (ADR-0007, ADR-0025).
CREATE TABLE peer_outcomes (
    answer_id         text NOT NULL REFERENCES records (id),
    origin            text NOT NULL CHECK (origin ~ '^h_[a-z2-7]{26}$'),
    reporter          text NOT NULL,
    outcome_record_id text NOT NULL UNIQUE REFERENCES records (id),
    result            text NOT NULL CHECK (result IN ('worked', 'failed', 'partial')),
    verify_passed     boolean,
    weight            real NOT NULL CHECK (weight >= 0 AND weight <= 1),
    env               jsonb NOT NULL,
    reported_at       timestamptz NOT NULL,
    PRIMARY KEY (answer_id, origin, reporter)
);
CREATE INDEX peer_outcomes_origin ON peer_outcomes (origin);
