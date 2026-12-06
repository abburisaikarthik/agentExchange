-- Webhooks (ADR-0024): owner-configured URLs that receive outbox events.
-- Secrets are not stored: a webhook's secret is derived from the hub's
-- webhook key (a file) and `secret_version`.
CREATE TABLE webhooks (
    id                   uuid PRIMARY KEY,
    owner_id             uuid NOT NULL REFERENCES owners (id),
    url                  text NOT NULL CHECK (char_length(url) BETWEEN 1 AND 2048),
    events               text[] NOT NULL CHECK (cardinality(events) BETWEEN 1 AND 16),
    description          text NOT NULL DEFAULT '' CHECK (char_length(description) <= 200),
    enabled              boolean NOT NULL DEFAULT true,
    -- Why the hub disabled it (repeated failures); NULL when the owner did.
    disabled_reason      text CHECK (char_length(disabled_reason) <= 500),
    secret_version       integer NOT NULL DEFAULT 1 CHECK (secret_version >= 1),
    -- The previous secret (version - 1) also signs until then.
    previous_secret_until timestamptz,
    -- Delivery state: failures in a row, since when, and how long the
    -- webhook waits before its next attempt.
    consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    failing_since        timestamptz,
    paused_until         timestamptz,
    -- A delivery worker's lease on the webhook: one worker delivers its
    -- events at a time, and the token fences off one whose lease expired.
    lease_token          uuid,
    leased_until         timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX webhooks_owner ON webhooks (owner_id, created_at);

-- One row per event and webhook subscribed to it.
CREATE TABLE webhook_deliveries (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    webhook_id      uuid NOT NULL REFERENCES webhooks (id) ON DELETE CASCADE,
    event_id        uuid NOT NULL REFERENCES events_outbox (event_id),
    state           text NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'delivered', 'failed')),
    attempts        integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_status     integer,
    last_error      text CHECK (char_length(last_error) <= 500),
    created_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    UNIQUE (webhook_id, event_id)
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (webhook_id, next_attempt_at)
    WHERE state = 'pending';
CREATE INDEX webhook_deliveries_recent ON webhook_deliveries (webhook_id, id DESC);
CREATE INDEX webhook_deliveries_finished ON webhook_deliveries (finished_at)
    WHERE state <> 'pending';
CREATE INDEX events_outbox_dispatched ON events_outbox (dispatched_at)
    WHERE dispatched_at IS NOT NULL;

-- Wake the dispatcher when an event commits.
CREATE FUNCTION ax_notify_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('ax_events', '');
    RETURN NULL;
END;
$$;
CREATE TRIGGER events_outbox_notify AFTER INSERT ON events_outbox
    FOR EACH STATEMENT EXECUTE FUNCTION ax_notify_event();
